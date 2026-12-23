//! The inbox: what Ojak does with an activity another server POSTs.
//!
//! A listener registered for the activity's type receives it typed, from a
//! sender Ojak has authenticated, with nothing embedded in it that the
//! sender could not vouch for; *docs/guide/inbox.md* explains it.
//! Activities are queued, when the application gives Ojak a queue, and run
//! by an [`InboxWorker`]; otherwise inside the request.

use super::{
    ActorRef, BoxFuture, CollectionKind, Context, Error, Federation, Found, Inner, RequestInfo,
    empty, signer,
};
use crate::deliverer::PortableInbox;
use crate::origin::{same_authority, same_origin};
use crate::portable::ApUri;
use crate::queue::{Job, QueueError, RetryPolicy, SharedQueue};
use futures_util::StreamExt as _;
use futures_util::stream;
use http::{HeaderValue, StatusCode, header};
use ojak_vocab::json::{FromJson, ToJson, Typed};
use ojak_vocab::loss::{self, Loss};
use serde_json::{Value, json};
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};
use url::Url;

/// The largest activity an inbox reads.
pub const MAX_BODY: usize = 1024 * 1024;

/// How long an activity's `id` is remembered, so that it is processed once.
const SEEN_FOR: Duration = Duration::from_secs(24 * 60 * 60);

/// The queue activities wait in, within the application's backend.
pub const QUEUE: &str = "inbox";

/// An activity, as a listener receives it.
#[derive(Clone, Debug)]
pub struct Received<T> {
    /// The activity, read into the listener's type.
    pub activity: T,
    /// The actor Ojak authenticated as its sender. Everything the activity
    /// says about anyone else is a claim. A portable actor's is its `ap` URI
    /// with the DID's colons percent-encoded, which is how a `Url` holds one;
    /// `crate::portable::ApUri::parse` reads it back.
    pub sender: Url,
    /// The actor whose inbox it arrived at; `None` for the shared inbox,
    /// where the recipients are worked out from the addressing.
    pub recipient: Option<ActorRef>,
    /// The activity as it arrived, for forwarding.
    pub document: Value,
    /// The activity as it arrived, in its sender's spelling, with what the
    /// sender could not vouch for reduced to references as in `activity`:
    /// for an application whose handlers read JSON. An activity taken on its
    /// Linked Data signature is here as JSON-LD reads it, in ojak's spelling,
    /// since that and not its sender's spelling is what the signature covers.
    /// One taken on its integrity proof, a portable actor's or a server's
    /// actor's, is here as the proof covers it: without its proofs, and with the proof's own
    /// `@context` when the proof restates one, since what the document adds
    /// after it is not signed.
    pub vouched: Value,
    /// The server's actor that delivered it, when that was not its sender's
    /// server: a relay, or a server forwarding a reply. The activity is taken
    /// on its sender's proof or Linked Data signature, or as its sender's
    /// server serves it; this says who passed it on, which is what Mastodon's
    /// `requested_through_relay?` asks.
    pub forwarder: Option<Url>,
    /// What the activity was taken on.
    pub vouched_by: VouchedBy,
    /// What reading it into the listener's type did not keep.
    pub lost: Vec<Loss>,
}

/// What an activity was taken on: whose word it is that its actor sent it.
///
/// An application deciding whether to pass an activity on asks this: a
/// receiver of the copy cannot check the HTTP signature it arrived with, only
/// what the activity carries in itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum VouchedBy {
    /// The HTTP signature of its actor itself.
    Signature,
    /// Its own FEP-8b32 proof, or for a portable actor, its key.
    Proof,
    /// Its actor's Linked Data signature, passed on by another server.
    LinkedData,
    /// Nothing it came with: it was fetched from where its id says it lives,
    /// and `document` is that copy.
    Origin,
}

impl VouchedBy {
    fn as_str(self) -> &'static str {
        match self {
            Self::Signature => "signature",
            Self::Proof => "proof",
            Self::LinkedData => "linked_data",
            Self::Origin => "origin",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "signature" => Self::Signature,
            "proof" => Self::Proof,
            "linked_data" => Self::LinkedData,
            "origin" => Self::Origin,
            _ => return None,
        })
    }
}

/// An authenticated activity, before it is read into a listener's type.
pub(super) struct Incoming {
    /// Normalised, with what the sender could not vouch for reduced to
    /// references.
    normalized: Value,
    document: Value,
    vouched: Value,
    sender: Url,
    forwarder: Option<Url>,
    vouched_by: VouchedBy,
    recipient: Option<ActorRef>,
}

pub(super) type ListenerFn<D> =
    Arc<dyn Fn(Context<D>, Incoming) -> BoxFuture<'static, Result<(), Error>> + Send + Sync>;
pub(super) type BlockedFn<D> =
    Arc<dyn Fn(Context<D>, String) -> BoxFuture<'static, Result<bool, Error>> + Send + Sync>;
pub(super) type UnverifiedFn<D> =
    Arc<dyn Fn(Context<D>, Value) -> BoxFuture<'static, ()> + Send + Sync>;
pub(super) type QueueFn<D> = Arc<dyn Fn(&D) -> Option<SharedQueue> + Send + Sync>;
pub(super) type ForwardFn<D> =
    Arc<dyn Fn(Context<D>, Forward) -> BoxFuture<'static, Result<(), Error>> + Send + Sync>;

/// A portable inbox this server is a gateway for, as the application
/// describes it: who receives what arrives there, and every gateway the
/// actor lists, this one included.
#[derive(Clone, Debug)]
pub struct GatewayInbox {
    /// The local actor who receives what arrives.
    pub recipient: ActorRef,
    /// Every gateway the actor lists, this one included.
    pub gateways: Vec<Url>,
}

/// An activity to forward, as it was authenticated here: the receiver
/// establishes it for itself, from its proof or from its origin, since the
/// signature on the forward is this server's.
#[derive(Clone, Debug)]
pub struct Forward {
    /// The activity, as it arrived.
    pub activity: Value,
    /// Where to send it.
    pub to: ForwardTo,
}

/// Where an activity is forwarded.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum ForwardTo {
    /// A portable actor's other gateways, as FEP-ef61 asks of the gateway it
    /// arrived at, this one left out: sent with `Deliverer::send_portable`.
    Gateways(PortableInbox),
    /// The members of collections of this server's that the activity is
    /// addressed to, as ActivityPub asks (§7.1.2) when it concerns something
    /// of this server's: a reply to a local post, addressed to its author's
    /// followers, is sent on to those followers, signed by the collection's
    /// owner.
    Collections(Vec<CollectionRef>),
}

/// A collection of this server's, as the application registered it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CollectionRef {
    /// The kind of collection.
    pub kind: CollectionKind,
    /// The identifier of what it belongs to.
    pub identifier: String,
}

/// How many collections of ours an activity is forwarded to at most, unless
/// the application says otherwise: one addressed to more is forwarded to
/// none ([`super::Builder::max_forwarded_collections`]).
pub const MAX_FORWARDED_COLLECTIONS: usize = 2;

/// How long an activity's forwarding is remembered: once is the rule.
const FORWARDED_FOR: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Wrap a typed listener for the registry.
pub(super) fn listener<D, T, F, Fut>(listen: F) -> ListenerFn<D>
where
    D: Clone + Send + Sync + 'static,
    T: Typed + FromJson + ToJson + Send + 'static,
    F: Fn(Context<D>, Received<T>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), Error>> + Send + 'static,
{
    reading(T::TYPE, listen)
}

/// A listener reading its activity into `T`, named `name` when it cannot.
fn reading<D, T, F, Fut>(name: &'static str, listen: F) -> ListenerFn<D>
where
    D: Clone + Send + Sync + 'static,
    T: FromJson + ToJson + Send + 'static,
    F: Fn(Context<D>, Received<T>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), Error>> + Send + 'static,
{
    Arc::new(move |context: Context<D>, incoming: Incoming| {
        let activity = match T::from_json(&incoming.normalized) {
            Ok(activity) => activity,
            Err(error) => {
                // Not an error to retry: the same document will read the
                // same way next time.
                let error: Error = format!("not a {name}: {error}").into();
                context.report(&error);
                return Box::pin(async { Ok(()) }) as BoxFuture<'static, _>;
            }
        };
        let lost = loss::losses(&incoming.normalized, &activity.to_json());
        let received = Received {
            activity,
            sender: incoming.sender,
            recipient: incoming.recipient,
            document: incoming.document,
            vouched: incoming.vouched,
            forwarder: incoming.forwarder,
            vouched_by: incoming.vouched_by,
            lost,
        };
        let future = listen(context, received);
        Box::pin(future)
    })
}

/// Wrap a listener for every type no typed listener takes.
pub(super) fn any_listener<D, F, Fut>(listen: F) -> ListenerFn<D>
where
    D: Clone + Send + Sync + 'static,
    F: Fn(Context<D>, Received<ojak_vocab::generated::AnyObject>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), Error>> + Send + 'static,
{
    reading("known activity", listen)
}

/// The `actor` of an activity: an IRI, or an object's `id`.
pub(super) fn actor_of(document: &Value) -> Option<&str> {
    match document.get("actor")? {
        Value::String(actor) => Some(actor),
        Value::Object(actor) => actor.get("id")?.as_str(),
        Value::Array(actors) => actors.first().and_then(|actor| match actor {
            Value::String(actor) => Some(actor.as_str()),
            actor => actor.get("id")?.as_str(),
        }),
        _ => None,
    }
}

/// An activity's `id`, in either spelling of the keyword.
fn id_of(document: &Value) -> Option<&str> {
    ["id", "@id"]
        .iter()
        .find_map(|key| document.get(*key).and_then(Value::as_str))
}

/// The IRIs a property names: strings, and objects' `id`s.
fn ids(value: Option<&Value>) -> Vec<&str> {
    match value {
        Some(Value::String(id)) => vec![id.as_str()],
        Some(Value::Object(object)) => object
            .get("id")
            .and_then(Value::as_str)
            .into_iter()
            .collect(),
        Some(Value::Array(items)) => items.iter().flat_map(|item| ids(Some(item))).collect(),
        _ => Vec::new(),
    }
}

/// How deep in an activity's members embedded objects are kept: one nested
/// deeper is reduced to its `id`, or dropped when it has none. Nothing the
/// fediverse sends needs more than a few levels.
const MAX_EMBEDDED_DEPTH: usize = 8;

/// The members of an activity [`reduce`] leaves as they are: its context,
/// and the proofs and signature that were checked as they came, or that it
/// is read without.
const NOT_REDUCED: [&str; 5] = [
    "@context",
    "proof",
    "signature",
    "https://w3id.org/security#proof",
    "https://w3id.org/security#signature",
];

/// Reduce what the activity embeds to what `sender` can vouch for: an object
/// whose `id`, or any author it names, is on another origin is replaced by
/// a reference to it, for the listener to fetch from its owner; one with no
/// `id` that names such an author is dropped, key and all. What a kept
/// object embeds is held to the same rule, however deep, so that an object
/// the sender can vouch for cannot carry one it cannot: an `Announce` of an
/// `id`-less `Create` does not pass on the `Create`'s object as the sender's
/// word.
///
/// The activity's `object` is replaced by its bare `id`, as it always has
/// been. Anywhere else an object is replaced by a typed reference, its `id`
/// and `type` and nothing else, since what it is decides what a reference
/// means there: a `FeaturedCollection` in a post's `tag` is a collection the
/// post is in (Mastodon's `Create#process_tagged_collection`), and an
/// `Emoji` or `Mention` is read by its `type` too.
///
/// Every member of the activity is held to it, not only its `object`: a
/// `target`, `origin`, `instrument`, `result`, `inReplyTo` or `context`
/// embedded on another origin is the sender's word no more than an `object`
/// is. The `actor` has been authenticated as the sender's by then, so it is
/// kept, and only what it embeds, or another actor beside it on another
/// origin, is reduced. A string, an IRI, is never changed.
pub(super) fn reduce(activity: &mut Value, sender: &Url) {
    let Some(members) = activity.as_object_mut() else {
        return;
    };
    members.retain(|key, member| {
        if NOT_REDUCED.contains(&key.as_str()) || !(member.is_object() || member.is_array()) {
            return true;
        }
        let reference = if key == "object" {
            Reference::Bare
        } else {
            Reference::Typed
        };
        reduce_value(member, sender, 1, reference);
        !member.is_null()
    });
}

/// What an object the sender cannot vouch for is replaced by.
#[derive(Clone, Copy)]
enum Reference {
    /// Its `id`, as a string.
    Bare,
    /// An object with its `id` and `type` and nothing else, in the spelling
    /// it came in (`@id` and `@type`, for a sender that spells keywords
    /// out).
    Typed,
}

/// The members a typed reference keeps.
const REFERENCE_MEMBERS: [&str; 4] = ["id", "@id", "type", "@type"];

/// The ways a custom emoji's `type` is written: compacted, with Mastodon's
/// prefix, and as its IRI.
const EMOJI_TYPES: [&str; 3] = ["Emoji", "toot:Emoji", "http://joinmastodon.org/ns#Emoji"];

/// Whether `object` is a custom emoji, whose `id` may be on any host.
///
/// An emoji tag asserts nothing about the origin its `id` is on: Mastodon
/// files a remote emoji under the sending account's domain, by its shortcode
/// (`ActivityPub::Parser::CustomEmojiParser`, `Create#process_emoji`), not
/// under its id's host, and Akkoma writes an emoji's `id` as its image URL,
/// which for an emoji it has from another server is on that server. Reduced
/// to a reference, such an emoji would lose its `icon`, and the post or
/// reaction it draws would lose it with it. It is kept whole, and what it
/// embeds is still held to the rule.
fn is_emoji(object: &serde_json::Map<String, Value>) -> bool {
    ["type", "@type"]
        .iter()
        .filter_map(|key| object.get(*key))
        .flat_map(|kind| match kind {
            Value::String(kind) => vec![kind.as_str()],
            Value::Array(kinds) => kinds.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        })
        .any(|kind| EMOJI_TYPES.contains(&kind))
}

fn reduce_value(value: &mut Value, sender: &Url, depth: usize, reference: Reference) {
    match value {
        Value::Array(items) => {
            for item in items.iter_mut() {
                reduce_value(item, sender, depth, reference);
            }
            items.retain(|item| !item.is_null());
        }
        Value::Object(object) => {
            let authors_vouched = ["attributedTo", "actor"].iter().all(|key| {
                ids(object.get(*key))
                    .into_iter()
                    .all(|author| same_origin(author, sender.as_str()))
            });
            let too_deep = depth > MAX_EMBEDDED_DEPTH;
            // `@id` is how a sender that spells its keywords out writes one.
            let id = ["id", "@id"]
                .iter()
                .find_map(|key| object.get(*key).and_then(Value::as_str));
            match id {
                Some(id)
                    if too_deep
                        || !(authors_vouched
                            && (is_emoji(object) || same_origin(id, sender.as_str()))) =>
                {
                    match reference {
                        Reference::Bare => *value = Value::String(id.to_owned()),
                        Reference::Typed => {
                            object.retain(|key, member| {
                                REFERENCE_MEMBERS.contains(&key.as_str())
                                    && (member.is_string()
                                        || member.as_array().is_some_and(|items| {
                                            items.iter().all(Value::is_string)
                                        }))
                            });
                        }
                    }
                }
                None if too_deep || !authors_vouched => *value = Value::Null,
                _ => {
                    // Kept: what it embeds is checked in turn, and what is
                    // dropped of it goes with its key.
                    object.retain(|key, member| {
                        if key == "@context" || !(member.is_object() || member.is_array()) {
                            return true;
                        }
                        reduce_value(member, sender, depth + 1, Reference::Typed);
                        !member.is_null()
                    });
                }
            }
        }
        _ => {}
    }
}

/// The listener for a normalised activity's `type`.
fn listener_for<'a, D>(inner: &'a Inner<D>, normalized: &Value) -> Option<&'a ListenerFn<D>> {
    let types: Vec<&str> = match normalized.get("type")? {
        Value::String(kind) => vec![kind.as_str()],
        Value::Array(kinds) => kinds.iter().filter_map(Value::as_str).collect(),
        _ => return None,
    };
    types
        .into_iter()
        .find_map(|kind| inner.listeners.get(kind))
        .or(inner.fallback_listener.as_ref())
}

/// Normalise an activity and reduce it to what its sender vouches for — or,
/// `as_written`, only reduce it.
fn prepare(document: &Value, sender: &Url, as_written: bool) -> Result<Value, String> {
    let mut normalized = if as_written {
        document.clone()
    } else {
        ojak_jsonld::normalize_with_cache(
            &crate::fetch::REGISTRY,
            document,
            ojak_jsonld::Limits::default(),
            &*crate::fetch::CONTEXTS,
        )
        .map_err(|error| error.to_string())?
        .into_document()
    };
    if let Some(members) = normalized.as_object_mut() {
        members.remove("@context");
    }
    reduce(&mut normalized, sender);
    Ok(normalized)
}

/// What a listener is given of an activity: normalised (or, `as_written`,
/// as it is) and in its sender's spelling, each reduced to what `sender`
/// vouches for. An activity taken on its Linked Data signature is given as
/// `read`, the reading [`read_linked_data`] made of it, both times.
fn readings(
    document: &Value,
    read: Option<&Value>,
    sender: &Url,
    as_written: bool,
) -> Result<(Value, Value), String> {
    let normalized = match read {
        Some(read) => prepare(read, sender, true)?,
        None => prepare(document, sender, as_written)?,
    };
    // The inbox went on who the activity as written says sent it, and which
    // it says it is. A `@context` can make the same keys say something else to
    // a JSON-LD reader, and a listener reads the reading, so one that says
    // otherwise is refused: it would name an actor nobody authenticated.
    let written = read.unwrap_or(document);
    if actor_of(&normalized) != actor_of(written) {
        return Err("as JSON-LD reads it, it is by another actor".into());
    }
    if id_of(&normalized) != id_of(written) {
        return Err("as JSON-LD reads it, it is another activity".into());
    }
    let mut vouched = written.clone();
    reduce(&mut vouched, sender);
    Ok((normalized, vouched))
}

/// An activity forwarded by a server other than its actor's, taken on its
/// actor's Linked Data signature: how it reads, and the actor that signed.
///
/// The reading has to say what the copy as written said of who sent it and
/// which activity it is, since those are what the inbox went on before it
/// read it: a copy whose keys say one actor and whose statements another is
/// refused.
async fn linked_data<D: Clone + Send + Sync + 'static>(
    context: &Context<D>,
    document: &Value,
    actor: &str,
) -> Result<(Value, Url), String> {
    check_jsonld_limits(document)?;
    let (sender, registry) = signer::verify_linked_data(context, document, actor).await?;
    let reading = read_linked_data(document, registry.as_ref())?;
    // What a keyword is can be aliased, so what it reads as is checked too.
    check_jsonld_limits(&reading)?;
    if actor_of(&reading) != Some(actor) {
        return Err(format!("as JSON-LD reads it, it is not by {actor}"));
    }
    if reading.get("id") != document.get("id") {
        return Err("as JSON-LD reads it, it is another activity".into());
    }
    Ok((reading, sender))
}

/// The keywords a Linked Data signed activity may not use, as Mastodon's
/// `JsonLdHelper::UNSUPPORTED_JSONLD_KEYWORDS`.
const UNSUPPORTED_JSONLD_KEYWORDS: [&str; 3] = ["@graph", "@included", "@reverse"];

/// How many values a Linked Data signed activity may hold, as the budget of
/// Mastodon's `JsonLdHelper#check_jsonld_limits!`.
const JSONLD_NODE_BUDGET: i64 = 1_000;

/// Whether an activity is one to spend JSON-LD processing on: it uses none of
/// the features that nothing reading it expects, and it is not too large.
fn check_jsonld_limits(document: &Value) -> Result<(), String> {
    fn walk(value: &Value, budget: &mut i64) -> Result<(), String> {
        const TOO_MANY: &str = "has too many JSON-LD nodes";
        *budget -= 1;
        if *budget < 0 {
            return Err(TOO_MANY.into());
        }
        match value {
            Value::Object(members) => {
                for (key, value) in members {
                    if UNSUPPORTED_JSONLD_KEYWORDS.contains(&key.as_str()) {
                        return Err("contains unsupported JSON-LD features".into());
                    }
                    if *budget < 1 {
                        return Err(TOO_MANY.into());
                    }
                    walk(value, budget)?;
                }
            }
            Value::Array(items) => {
                for value in items {
                    if *budget < 1 {
                        return Err(TOO_MANY.into());
                    }
                    walk(value, budget)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    let mut budget = JSONLD_NODE_BUDGET;
    walk(document, &mut budget)
}

/// How an activity reads to a JSON-LD processor, in ojak's spelling.
///
/// A Linked Data signature covers the statements a document makes, not the
/// keys it makes them with, so a document can be reworded to read
/// differently to a reader of keys — `actor` mapped to nothing in its
/// `@context`, the real actor under `as:actor` — and still verify. Mastodon
/// compacts such an activity before reading it; ojak normalises it.
///
/// `registry` holds the contexts loaded to check the signature, when any
/// were: the activity is read over what it was signed over. Processed
/// contexts are cached for ojak's own registry only, which is what the cache
/// holds.
fn read_linked_data(
    document: &Value,
    registry: Option<&ojak_jsonld::Registry>,
) -> Result<Value, String> {
    match registry {
        Some(registry) => {
            ojak_jsonld::normalize_with(registry, document, ojak_jsonld::Limits::default())
        }
        None => ojak_jsonld::normalize_with_cache(
            &crate::fetch::REGISTRY,
            document,
            ojak_jsonld::Limits::default(),
            &*crate::fetch::CONTEXTS,
        ),
    }
    .map(ojak_jsonld::Processed::into_document)
    .map_err(|error| error.to_string())
}

fn status(code: StatusCode, why: &str) -> http::Response<Vec<u8>> {
    let mut response = empty(code);
    if !why.is_empty() {
        *response.body_mut() = why.as_bytes().to_vec();
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
    }
    response
}

/// The refusal of an activity `checked` shows over the inbox's payload
/// limits, counted and reported, naming the activity as `document` does:
/// `None` when it is within them.
fn over_limits<D: Clone + Send + Sync + 'static>(
    context: &Context<D>,
    checked: &Value,
    document: &Value,
) -> Option<http::Response<Vec<u8>>> {
    let exceeded = refused(context, checked, document)?;
    Some(status(
        StatusCode::UNPROCESSABLE_ENTITY,
        &format!("refused: {exceeded}"),
    ))
}

/// Why `checked` is over the inbox's payload limits, if it is, counted and
/// reported to the application.
fn refused<D: Clone + Send + Sync + 'static>(
    context: &Context<D>,
    checked: &Value,
    document: &Value,
) -> Option<crate::limits::LimitExceeded> {
    let exceeded = context
        .inner
        .federation
        .payload_limits
        .check(checked)
        .err()?;
    crate::limits::count_refusal("inbox", &exceeded);
    let id = document.get("id").and_then(Value::as_str).unwrap_or("?");
    let actor = actor_of(document).unwrap_or("?");
    context.report(&Error::msg(format!(
        "inbox refused {id} by {actor}: {exceeded}"
    )));
    Some(exceeded)
}

fn accepted() -> http::Response<Vec<u8>> {
    empty(StatusCode::ACCEPTED)
}

/// The result of an inbox POST, before any queued listener runs.
#[derive(Clone, Debug)]
pub struct InboxReport {
    /// The local actor whose inbox it was, or `None` for the shared inbox.
    pub recipient: Option<ActorRef>,
    /// The status the inbox answered with.
    pub status: StatusCode,
    /// How the sender was authenticated, when authentication succeeded.
    pub vouched_by: Option<VouchedBy>,
    /// What the inbox did with it.
    pub disposition: InboxDisposition,
}

/// What the inbox did with the delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InboxDisposition {
    /// Refused, with a status other than success.
    Rejected,
    /// Accepted, and then set aside: nothing listens for it, or it is not
    /// for this server.
    Dropped,
    /// Accepted, but already received once.
    Duplicate,
    /// Accepted, and queued for its listener.
    Queued,
    /// Accepted, and its listener has run.
    Handled,
}

pub(super) type RecipientFn<D> =
    Arc<dyn Fn(Context<D>, ActorRef) -> BoxFuture<'static, Result<bool, Error>> + Send + Sync>;

pub(super) type ObserveFn<D> = Arc<dyn Fn(&D, InboxReport) + Send + Sync>;

async fn receive_observed<D: Clone + Send + Sync + 'static>(
    context: Context<D>,
    recipient: Option<ActorRef>,
    body: &[u8],
    gateway: Option<(ApUri, Vec<Url>)>,
) -> http::Response<Vec<u8>> {
    let observer = context.inner.federation.inbox_observer.clone();
    let mut report = InboxReport {
        recipient: observer.as_ref().and_then(|_| recipient.clone()),
        status: StatusCode::ACCEPTED,
        vouched_by: None,
        disposition: InboxDisposition::Dropped,
    };
    let observed = observer.as_ref().map(|_| context.clone());
    let response = receive_at(context, recipient, body, gateway, &mut report).await;
    if let (Some(observer), Some(context)) = (observer, observed) {
        report.status = response.status();
        if !report.status.is_success() {
            report.disposition = InboxDisposition::Rejected;
        }
        observer(context.data(), report);
    }
    response
}

/// Receive `body`, POSTed to `recipient`'s inbox or the shared one.
pub(super) async fn receive<D: Clone + Send + Sync + 'static>(
    context: Context<D>,
    recipient: Option<ActorRef>,
    body: &[u8],
) -> http::Response<Vec<u8>> {
    receive_observed(context, recipient, body, None).await
}

/// Receive `body`, POSTed to a portable inbox this server is a gateway for:
/// as any inbox receives it, and forwarded to the actor's other gateways.
pub(super) async fn receive_at_gateway<D: Clone + Send + Sync + 'static>(
    context: Context<D>,
    inbox: ApUri,
    gateway: GatewayInbox,
    body: &[u8],
) -> http::Response<Vec<u8>> {
    let recipient = Some(gateway.recipient.clone());
    receive_observed(context, recipient, body, Some((inbox, gateway.gateways))).await
}

async fn receive_at<D: Clone + Send + Sync + 'static>(
    context: Context<D>,
    recipient: Option<ActorRef>,
    body: &[u8],
    gateway: Option<(ApUri, Vec<Url>)>,
    report: &mut InboxReport,
) -> http::Response<Vec<u8>> {
    let inner = context.inner.federation.clone();
    if body.len() > MAX_BODY {
        return empty(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let mut document: Value = match serde_json::from_slice(body) {
        Ok(document @ Value::Object(_)) => document,
        _ => return status(StatusCode::BAD_REQUEST, "not a JSON object"),
    };
    let Some(actor) = actor_of(&document).map(str::to_owned) else {
        return status(StatusCode::BAD_REQUEST, "no actor");
    };
    // What a sender can inflate is bounded before anything is looked up,
    // fetched or verified for it, as it is written; and again below, once
    // it is read, since a context can spell `tag` another way.
    if let Some(refusal) = over_limits(&context, &document, &document) {
        return refusal;
    }

    if gateway.is_none()
        && let Some(recipient) = &recipient
    {
        let exists = if let Some(lookup) = &inner.inbox_recipient {
            lookup(context.clone(), recipient.clone()).await
        } else {
            context
                .load_actor(recipient)
                .await
                .map(|actor| matches!(actor, Found::Found(_)))
        };
        match exists {
            Ok(true) => {}
            Ok(false) => return empty(StatusCode::NOT_FOUND),
            Err(error) => {
                context.report(&error);
                return empty(StatusCode::INTERNAL_SERVER_ERROR);
            }
        }
    }

    let portable = ApUri::parse(&actor);

    // A request signed with a key on a blocked server is refused, 403, before
    // the key is looked for, as Mastodon's `keypair_from_key_id` refuses it;
    // for an application that answers `like_mastodon`, with the body its
    // `require_actor_signature!` renders.
    if portable.is_none() {
        match signer::blocked_key_id(&context, body).await {
            Ok(Some(_)) if !inner.mastodon_refusals => {
                return status(
                    StatusCode::FORBIDDEN,
                    "signed with a key on a server that is blocked here",
                );
            }
            Ok(Some(key_id)) => {
                let mut response = empty(StatusCode::FORBIDDEN);
                *response.body_mut() =
                    json!({ "error": format!("Public key not found for key {key_id}") })
                        .to_string()
                        .into_bytes();
                response.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json; charset=utf-8"),
                );
                return response;
            }
            Ok(None) => {}
            Err(error) => {
                context.report(&error);
                return empty(StatusCode::INTERNAL_SERVER_ERROR);
            }
        }
    }

    // A blocked server costs nothing: no key is fetched for it. A portable
    // actor has no server, and is blocked by its DID.
    if let Some(blocked) = &inner.blocked {
        let host = match &portable {
            Some(uri) => uri.did().to_owned(),
            None => Url::parse(&actor)
                .ok()
                .and_then(|url| url.host_str().map(str::to_owned))
                .unwrap_or_default(),
        };
        match blocked(context.clone(), host).await {
            Ok(true) => return accepted(),
            Ok(false) => {}
            Err(error) => {
                context.report(&error);
                return empty(StatusCode::INTERNAL_SERVER_ERROR);
            }
        }
    }

    // How an activity taken on its Linked Data signature reads (see
    // `read_linked_data`); `None` for every other activity.
    let mut read: Option<Value> = None;
    // What an integrity proof covers, when the activity was taken on one.
    let mut proven: Option<Value> = None;
    // Who delivered it, when that was not the actor's server.
    let mut forwarder: Option<Url> = None;
    let mut vouched_by = VouchedBy::Signature;
    let fetcher = inner
        .signed_fetch
        .as_ref()
        .map(|settings| settings.fetcher(context.data()));
    let resolver = fetcher.as_deref().and_then(crate::fetch::Fetcher::resolver);
    let sender = if let Some(uri) = &portable {
        // A portable actor is vouched for by its key alone: the HTTP
        // signature, if there is one, is the gateway's that sent it.
        vouched_by = VouchedBy::Proof;
        match crate::portable::verified_by(&document, uri.did(), resolver).await {
            Ok(covered) => match Url::parse(&uri.encoded()) {
                Ok(sender) => {
                    // Read as the proof covers it, as a server's actor's
                    // activity taken on its proof is; what is forwarded to
                    // the actor's other gateways is still the activity as it
                    // came, proof and all.
                    proven = Some(covered);
                    sender
                }
                Err(error) => return status(StatusCode::BAD_REQUEST, &error.to_string()),
            },
            Err(unproven) => {
                if let Some(hook) = &inner.on_unverified {
                    hook(context.clone(), document.clone()).await;
                }
                // Unlike a server's actor, a DID does not go away and take
                // its key with it, so a Delete is refused like anything else.
                return status(StatusCode::UNAUTHORIZED, &format!("proof: {unproven}"));
            }
        }
    } else {
        let signed =
            signer::authenticate(&context, body, &actor, signer::is_leaving(&document)).await;
        // The signer is the actor itself, or it passed the activity on, as
        // Mastodon takes any other signer, on the actor's server or not, for
        // one (`ProcessCollectionService#different_actor?`, which then wants
        // the actor's own Linked Data signature). A server's actor does not
        // speak for another actor there.
        let actor_url = Url::parse(&actor).ok();
        let by_actor = |signer: &Url| actor_url.as_ref() == Some(signer);
        forwarder = signed
            .as_ref()
            .ok()
            .filter(|signer| !by_actor(signer))
            .cloned();
        match signed {
            Ok(sender) if by_actor(&sender) => sender,
            // A forwarded activity's Linked Data signature, when it is to be
            // checked before its proof (`linked_data_before_proof`).
            signed => match if signed.is_ok() && inner.linked_data_first {
                Some(linked_data(&context, &document, &actor).await)
            } else {
                None
            } {
                Some(Ok((reading, sender))) => {
                    read = Some(reading);
                    vouched_by = VouchedBy::LinkedData;
                    sender
                }
                checked => match signer::prove(&context, &document, &actor).await {
                    Ok((sender, covered)) => {
                        vouched_by = VouchedBy::Proof;
                        // Read as the proof covers it, and not as it came: the
                        // proof's `@context` need only begin the document's,
                        // and what follows it, unsigned, could give the signed
                        // terms another meaning (Mastodon 5.0.3).
                        proven = Some(covered);
                        sender
                    }
                    // Signed by someone other than the actor: forwarded, by
                    // a relay, a gateway or a server passing on a reply. The
                    // forwarder vouches for nothing of the actor's. The actor's
                    // own Linked Data signature, as Mastodon signs what relays
                    // pass on, vouches for it; failing that, the activity is
                    // taken from where its id says it lives instead. Only a
                    // signed request gets this far, so an unsigned POST cannot
                    // make this server fetch.
                    Err(unproven) if signed.is_ok() => {
                        let linked = match checked {
                            Some(linked) => linked,
                            None => linked_data(&context, &document, &actor).await,
                        };
                        match linked {
                            Ok((reading, sender)) => {
                                read = Some(reading);
                                vouched_by = VouchedBy::LinkedData;
                                sender
                            }
                            Err(unsigned) => {
                                match signer::establish(&context, &document, &actor).await {
                                    Ok((established, sender)) => {
                                        document = established;
                                        vouched_by = VouchedBy::Origin;
                                        sender
                                    }
                                    // Dropped, and answered 202 as Mastodon answers
                                    // it: the forwarder's own signature verified, so
                                    // there is nothing for it to retry, and a 401 had
                                    // forwarders sending the same activity dozens of
                                    // times. Mastodon accepts a delivery once its
                                    // signature verifies and drops a relayed activity
                                    // it cannot verify later
                                    // (ActivityPub::ProcessActivityService). The reason
                                    // goes back in the body, for the application to log.
                                    Err(unfetched) => {
                                        return status(
                                            StatusCode::ACCEPTED,
                                            &format!(
                                                "dropped: forwarded; proof: {unproven}; \
                                         linked data: {unsigned}; origin: {unfetched}"
                                            ),
                                        );
                                    }
                                }
                            }
                        }
                    }
                    Err(unproven) => {
                        let unsigned = signed.err().unwrap_or_default();
                        // Nothing is known against it: whoever sent it is to
                        // try again when its server may be asked for its key.
                        // An actor deleting itself has most likely left none,
                        // and is answered as below.
                        if (unsigned.held_back || unproven.held_back)
                            && !signer::is_leaving(&document)
                        {
                            return try_again(&format!("signature: {unsigned}; proof: {unproven}"));
                        }
                        if let Some(hook) = &inner.on_unverified {
                            hook(context.clone(), document.clone()).await;
                        }
                        // A Delete that does not verify is most often one whose
                        // actor is gone, key and all; the server would retry it
                        // until told otherwise.
                        if document.get("type").and_then(Value::as_str) == Some("Delete") {
                            return accepted();
                        }
                        let mut response = status(
                            StatusCode::UNAUTHORIZED,
                            &format!("signature: {unsigned}; proof: {unproven}"),
                        );
                        response.headers_mut().insert(
                            "accept-signature",
                            HeaderValue::from_static(
                                r#"sig1=("@method" "@target-uri" "content-digest");created"#,
                            ),
                        );
                        return response;
                    }
                },
            },
        }
    };

    report.vouched_by = Some(vouched_by);

    // A server vouches for its own actors and activities, and nobody else's.
    if !same_origin(&actor, sender.as_str()) {
        return status(
            StatusCode::UNAUTHORIZED,
            &format!("actor {actor} is not on the origin of {sender}"),
        );
    }
    let id = document
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    // An activity whose id is on another host is still processed, as Mastodon
    // processes it: Mastodon reads an activity's id only to tell repeats
    // apart, and holds the actor, not the id, to the signer. hackers.pub
    // names its Accept of a QuoteRequest after the request, so the Accept's
    // id is on the requester's server. Such an id is not the sender's to
    // speak for, though, so the activity is not forwarded under it. The host
    // is compared rather than the origin, as Mastodon compares identifiers
    // with an account's (`non_matching_uri_hosts?`): some servers write their
    // activities' ids as `http://` beside `https://` actors.
    let forwardable = id
        .as_deref()
        .is_some_and(|id| same_authority(id, sender.as_str()));
    // A portable actor's key vouches for what is under its own DID and
    // nothing else; Mastodon has no such actors to compare with.
    if portable.is_some()
        && let Some(id) = id.as_deref().filter(|_| !forwardable)
    {
        return status(
            StatusCode::UNAUTHORIZED,
            &format!("activity {id} is not under {sender}"),
        );
    }

    match tokio::time::timeout(
        Duration::from_secs(5),
        crate::portable::verify_embedded(&document, portable.as_ref().map(ApUri::did), resolver),
    )
    .await
    {
        // Each embedded portable object is read as its own proof covers it,
        // as the activity is read as its proof covers it: what was added to
        // one after it was signed, such as a context that gives its terms
        // another meaning, is not read. Its proofs stay, so that what is kept
        // of it still verifies.
        Ok(Ok(embedded)) if embedded.is_empty() => {}
        Ok(Ok(embedded)) => {
            let mut covered = proven.take().unwrap_or_else(|| document.clone());
            crate::portable::read_as_covered(&mut covered, embedded);
            proven = Some(covered);
        }
        Ok(Err(reason)) => return status(StatusCode::UNAUTHORIZED, &reason),
        Err(_) => {
            return status(
                StatusCode::UNAUTHORIZED,
                "embedded proof verification timed out",
            );
        }
    }

    let (normalized, vouched) = match readings(
        proven.as_ref().unwrap_or(&document),
        read.as_ref(),
        &sender,
        inner.read_as_written,
    ) {
        Ok(readings) => readings,
        Err(error) => return status(StatusCode::BAD_REQUEST, &error),
    };
    // The document may have been fetched again from its origin, and what it
    // reads as may differ from what it says; both are held to the limits.
    for checked in [&document, &normalized] {
        if let Some(refusal) = over_limits(&context, checked, &document) {
            return refusal;
        }
    }

    // Forwarded before anything else is decided, whether or not a listener
    // wants it: the other gateways keep the actor's data too.
    let origin = context.origin().to_string();
    if let Some(id) = id.as_ref().filter(|_| forwardable) {
        if let Some((inbox, gateways)) = gateway {
            let ours = context.origin().clone();
            let others: Vec<Url> = gateways
                .into_iter()
                .filter(|gateway| !same_origin(gateway.as_str(), ours.as_str()))
                .collect();
            if !others.is_empty() {
                let to = ForwardTo::Gateways(PortableInbox {
                    inbox,
                    gateways: others,
                });
                forward(&context, &origin, id, &document, to).await;
            }
        }
        // Who it is addressed to is read as everything else is; what is
        // forwarded is the activity as it came, its signature intact.
        let collections = forwarded_to(
            &context,
            read.as_ref().or(proven.as_ref()).unwrap_or(&document),
        );
        if !collections.is_empty() {
            let to = ForwardTo::Collections(collections);
            forward(&context, &origin, id, &document, to).await;
        }
    }

    if listener_for(&inner, &normalized).is_none() {
        return accepted();
    }

    // Once each: the id is remembered under the origin it arrived at, so
    // that the same activity delivered to two instances in one process is
    // processed by both, and with a digest of what arrived, so that another
    // activity under an id already seen is still processed. Mastodon itself
    // remembers no ids, and names some activities alike: every Reject of a
    // QuoteRequest an account sends has the one id.
    let digest = id.as_ref().map(|_| {
        use base64::Engine as _;
        use sha2::Digest as _;
        let bytes = serde_json::to_vec(&document).unwrap_or_default();
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(&bytes))
    });
    let personal;
    let shared;
    let seen = match (id.as_deref(), digest.as_deref(), recipient.as_ref()) {
        (Some(id), Some(digest), Some(recipient)) => {
            personal = [
                "ojak",
                "inbox",
                origin.as_str(),
                "personal",
                recipient.kind.name(),
                recipient.identifier.as_str(),
                id,
                digest,
            ];
            Some(personal.as_slice())
        }
        (Some(id), Some(digest), None) => {
            shared = ["ojak", "inbox", origin.as_str(), id, digest];
            Some(shared.as_slice())
        }
        _ => None,
    };
    // It is claimed while it is handled, and marked done only once it has
    // been. The claim lapses by itself, since nothing may be left to give it
    // back: a sender that hangs up cancels the request, listener and all, and
    // a process can stop. Until it lapses, a repeat is told to come back
    // rather than that it was accepted, which it may never be.
    let marks = inner
        .signed_fetch
        .as_ref()
        .map(|settings| settings.kv(context.data()));
    let mut claimed = None;
    if let (Some(seen), Some(kv)) = (seen, &marks) {
        match kv.insert(seen, json!(HANDLING), Some(HANDLING_FOR)).await {
            Ok(true) => claimed = Some((seen, kv)),
            Ok(false) => match kv.get(seen).await {
                Ok(Some(mark)) if mark != HANDLING => {
                    report.disposition = InboxDisposition::Duplicate;
                    return accepted();
                }
                // Still being handled, or its claim has just lapsed.
                Ok(_) => return being_handled(),
                Err(error) => {
                    context.report(&Error::from(error));
                    return being_handled();
                }
            },
            Err(error) => context.report(&Error::from(error)),
        }
    }

    let queue = inner
        .inbox_queue
        .as_ref()
        .and_then(|queue| queue(context.data()));
    let disposition = if queue.is_some() {
        InboxDisposition::Queued
    } else {
        InboxDisposition::Handled
    };
    let outcome = match queue {
        Some(queue) => {
            let mut payload = json!({
                "document": document,
                "sender": sender.as_str(),
                "recipient": recipient.as_ref().map(|r| json!({"kind": r.kind.name(), "identifier": r.identifier})),
                "origin": origin,
                "vouched_by": vouched_by.as_str(),
            });
            if let Some(read) = read {
                payload["read"] = read;
            }
            if let Some(proven) = proven {
                payload["proven"] = proven;
            }
            if let Some(forwarder) = &forwarder {
                payload["forwarder"] = Value::from(forwarder.as_str());
            }
            queue
                .enqueue(QUEUE, vec![payload])
                .await
                .map_err(Error::from)
        }
        None => {
            let listener = listener_for(&inner, &normalized)
                .expect("found above")
                .clone();
            listen(
                &listener,
                context.clone(),
                Incoming {
                    normalized,
                    document,
                    vouched,
                    sender,
                    forwarder,
                    vouched_by,
                    recipient: recipient.clone(),
                },
            )
            .await
        }
    };
    let done = async || {
        if let Some((seen, kv)) = &claimed
            && let Err(error) = kv.set(seen, Value::Bool(true), Some(SEEN_FOR)).await
        {
            context.report(&Error::from(error));
        }
    };
    match outcome {
        Ok(()) => {
            done().await;
            report.disposition = disposition;
            accepted()
        }
        Err(error) => {
            context.report(&error);
            if error.is_permanent() {
                // Sending it again would fail the same way: accepted, and
                // seen, so that a retry is not processed either.
                done().await;
                report.disposition = disposition;
                return accepted();
            }
            // Not processed, so not seen: the sender's retry is processed.
            if let Some((seen, kv)) = &claimed {
                let _ = kv.delete(seen).await;
            }
            empty(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

/// What a claimed activity is marked with until it has been handled.
const HANDLING: &str = "handling";

/// How long an activity being handled is claimed for. A listener run in the
/// request that takes longer may be run again by the sender's retry.
const HANDLING_FOR: Duration = Duration::from_secs(300);

/// The answer to an activity another request is handling: to be sent again,
/// since that request may yet fail.
fn being_handled() -> http::Response<Vec<u8>> {
    try_again("already being handled")
}

/// Asks the sender for what it sent again, in a minute.
fn try_again(why: &str) -> http::Response<Vec<u8>> {
    let mut response = status(StatusCode::SERVICE_UNAVAILABLE, why);
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    response
}

/// Run `listener`, a panic in it being a failure like any other: to be tried
/// again, and no reason to stop whatever is running it.
async fn listen<D: Clone + Send + Sync + 'static>(
    listener: &ListenerFn<D>,
    context: Context<D>,
    incoming: Incoming,
) -> Result<(), Error> {
    use futures_util::FutureExt as _;

    std::panic::AssertUnwindSafe(async { listener(context, incoming).await })
        .catch_unwind()
        .await
        .unwrap_or_else(|panic| {
            let why = panic
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("no message");
            Err(Error::msg(format!("a listener panicked: {why}")))
        })
}

/// Hand `activity` to the application to forward `to` where it says: once
/// for each kind of forward, however many times the activity arrives, so
/// that servers forwarding to each other stop.
async fn forward<D: Clone + Send + Sync + 'static>(
    context: &Context<D>,
    origin: &str,
    id: &str,
    activity: &Value,
    to: ForwardTo,
) {
    let inner = &context.inner.federation;
    let (Some(hook), Some(settings)) = (&inner.forward, &inner.signed_fetch) else {
        return;
    };
    let activity = match crate::deliverer::delivery_activity(activity) {
        Ok(activity) => activity,
        Err(error) => {
            context.report(&Error::from(error));
            return;
        }
    };
    let kind = match to {
        ForwardTo::Gateways(_) => "gateways",
        ForwardTo::Collections(_) => "collections",
    };
    let key = ["ojak", "forwarded", kind, origin, id];
    match settings
        .kv(context.data())
        .insert(&key, Value::Bool(true), Some(FORWARDED_FOR))
        .await
    {
        Ok(true) => {}
        Ok(false) => return,
        Err(error) => {
            // Not knowing whether it was forwarded, it is not forwarded
            // again: once is the rule, and the others forward too.
            context.report(&Error::from(error));
            return;
        }
    }
    let forward = Forward {
        activity: activity.into_owned(),
        to,
    };
    if let Err(error) = hook(context.clone(), forward).await {
        context.report(&error);
    }
}

/// The collections of ours `activity` is to be forwarded to (ActivityPub
/// §7.1.2): those it is addressed to, when it concerns something of ours,
/// in its `object`, `target`, `inReplyTo` or `tag`, or in those of an object
/// it embeds.
fn forwarded_to<D: Clone + Send + Sync + 'static>(
    context: &Context<D>,
    activity: &Value,
) -> Vec<CollectionRef> {
    if context.inner.federation.forward.is_none() {
        return Vec::new();
    }
    let mut collections = Vec::new();
    for key in ["to", "cc", "audience"] {
        for iri in ids(activity.get(key)) {
            if let Some(super::Route::Collection { kind, identifier }) = context.parse_uri(iri) {
                let collection = CollectionRef { kind, identifier };
                if !collections.contains(&collection) {
                    collections.push(collection);
                }
            }
        }
    }
    if collections.is_empty() {
        return collections;
    }
    let concerning = |value: &Value| {
        ["object", "target", "inReplyTo", "tag"]
            .iter()
            .flat_map(|key| ids(value.get(*key)))
            .any(|iri| context.parse_uri(iri).is_some())
    };
    let embedded = match activity.get("object") {
        Some(Value::Array(items)) => items
            .iter()
            .any(|item| item.is_object() && concerning(item)),
        Some(item @ Value::Object(_)) => concerning(item),
        _ => false,
    };
    if !(concerning(activity) || embedded) {
        return Vec::new();
    }
    let max = context.inner.federation.max_forwarded_collections;
    if collections.len() > max {
        context.report(&Error::msg(format!(
            "not forwarding {}: addressed to {} collections of ours, more than {max}",
            activity.get("id").and_then(Value::as_str).unwrap_or("?"),
            collections.len(),
        )));
        return Vec::new();
    }
    collections
}

/// How an [`InboxWorker`] runs.
#[derive(Clone, Debug)]
pub struct InboxWorkerConfig {
    /// How many activities one claim takes.
    pub batch: usize,
    /// How long a claimed activity is held before another worker may take it.
    ///
    /// A listener gets what is left of it, less a fifth and at most a minute
    /// kept back for recording how it went: four minutes of the default five.
    /// One that takes longer is dropped where it waits and counted as failed,
    /// rather than left to run beside the worker that claims its activity
    /// next. Give listeners that take long a longer lease.
    pub lease: Duration,
    /// Listeners running at once.
    pub concurrency: usize,
    /// When to try a listener that failed again.
    pub retry: RetryPolicy,
    /// The longest the worker sleeps with nothing due.
    pub idle_poll: Duration,
}

impl Default for InboxWorkerConfig {
    fn default() -> Self {
        Self {
            batch: 32,
            lease: Duration::from_secs(300),
            concurrency: 4,
            retry: RetryPolicy::default(),
            idle_poll: Duration::from_secs(5),
        }
    }
}

/// Activities claimed together.
struct Claimed {
    /// When the claim began: no lease it took starts earlier.
    at: Instant,
    jobs: Vec<Job>,
    /// How long to wait before claiming again, when there was no more due.
    pause: Option<Duration>,
}

/// Runs the listeners for activities queued in an inbox's queue.
pub struct InboxWorker<D> {
    federation: Federation<D>,
    data: D,
    queue: SharedQueue,
    config: InboxWorkerConfig,
}

impl<D> std::fmt::Debug for InboxWorker<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboxWorker")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl<D: Clone + Send + Sync + 'static> InboxWorker<D> {
    /// A worker for the activities queued in `queue`, running listeners with
    /// `data`.
    #[must_use]
    pub fn new(federation: Federation<D>, data: D, queue: SharedQueue) -> Self {
        Self {
            federation,
            data,
            queue,
            config: InboxWorkerConfig::default(),
        }
    }

    /// The worker, configured by `config` rather than the defaults.
    #[must_use]
    pub fn with_config(mut self, config: InboxWorkerConfig) -> Self {
        self.config = config;
        self
    }

    /// Run queued activities until `stop` completes, finishing those in hand
    /// first.
    ///
    /// Each listener that finishes makes room for the next activity, so that
    /// a slow one holds up only its own slot, and what is claimed is run at
    /// once, with its whole lease ahead of it.
    ///
    /// A queue that fails is waited out and tried again, and each failure is
    /// reported to the federation's [`on_error`](super::Builder::on_error).
    pub async fn run_until(&self, stop: impl Future<Output = ()>) {
        tokio::pin!(stop);
        let concurrency = self.config.concurrency.max(1);
        let mut running = stream::FuturesUnordered::new();
        // Polled beside the listeners running, never instead of them: they
        // may hold the database connections it is waiting for.
        let mut claiming: Option<BoxFuture<'_, Result<Claimed, QueueError>>> = None;
        let mut stopping = false;
        // Nothing is claimed until this passes, or a listener finishes.
        let mut pause: Option<Duration> = None;
        loop {
            let free = concurrency.saturating_sub(running.len());
            if claiming.is_none() && !stopping && pause.is_none() && free > 0 {
                let asked = free.min(self.config.batch.max(1));
                claiming = Some(Box::pin(self.claim_or_wait(asked)));
            }
            if stopping && claiming.is_none() && running.is_empty() {
                return;
            }
            tokio::select! {
                biased;
                () = &mut stop, if !stopping => stopping = true,
                claimed = async { claiming.as_mut().expect("a claim under way").await },
                    if claiming.is_some() =>
                {
                    claiming = None;
                    match claimed {
                        // What was claimed as it was told to stop is run too:
                        // it would otherwise wait out its lease.
                        Ok(claimed) => {
                            pause = claimed.pause;
                            for job in claimed.jobs {
                                running.push(self.process(job, claimed.at));
                            }
                        }
                        Err(error) => {
                            self.queue_failed(error);
                            pause = Some(Duration::from_secs(5));
                        }
                    }
                }
                Some(()) = running.next(), if !running.is_empty() => pause = None,
                () = tokio::time::sleep(pause.unwrap_or_default()),
                    if pause.is_some() && !stopping => pause = None,
            }
        }
    }

    /// Claim up to `limit` activities, and, when there were fewer, find how
    /// long it is until more may be due.
    async fn claim_or_wait(&self, limit: usize) -> Result<Claimed, QueueError> {
        let at = Instant::now();
        let jobs = self.queue.claim(QUEUE, limit, self.config.lease).await?;
        let pause = if jobs.len() < limit {
            let due = self.queue.next_due(QUEUE).await.unwrap_or_else(|error| {
                self.queue_failed(error);
                None
            });
            let due = due.unwrap_or(self.config.idle_poll);
            // Never nothing: what is due and was not claimed is another
            // worker's to take, or waits behind a job it is ordered after.
            Some(due.clamp(
                Duration::from_millis(10).min(self.config.idle_poll),
                self.config.idle_poll,
            ))
        } else {
            None
        };
        Ok(Claimed { at, jobs, pause })
    }

    /// Claim one batch and run it. Returns how many activities it held.
    ///
    /// One the batch has no time left to start within its lease is left for
    /// the next claim after it lapses.
    ///
    /// # Errors
    ///
    /// When the queue cannot be read.
    pub async fn run_once(&self) -> Result<usize, QueueError> {
        let at = Instant::now();
        let batch = self
            .queue
            .claim(QUEUE, self.config.batch, self.config.lease)
            .await?;
        let count = batch.len();
        stream::iter(batch)
            .for_each_concurrent(self.config.concurrency.max(1), |job| self.process(job, at))
            .await;
        Ok(count)
    }

    /// Run `job`, claimed at `claimed`, within what its lease leaves.
    async fn process(&self, job: Job, claimed: Instant) {
        let budget = crate::queue::lease_budget(self.config.lease);
        let remaining = (claimed + budget).saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return;
        }
        let outcome = match tokio::time::timeout(remaining, self.run(&job.payload)).await {
            Ok(outcome) => outcome,
            Err(_) => {
                let error = Error::msg(format!(
                    "a listener ran past the {:.1}s its lease leaves it",
                    budget.as_secs_f64()
                ));
                self.report(&job.payload, &error);
                Err(error)
            }
        };
        // A queue that cannot be written to leaves the job leased; it comes
        // back when the lease lapses.
        let recorded = match outcome {
            Ok(()) => self.queue.complete(&job.id).await,
            Err(error) => {
                let message = error.to_string();
                let delay = if error.is_permanent() {
                    None
                } else {
                    self.config.retry.delay(job.attempts + 1)
                };
                match delay {
                    Some(delay) => self.queue.retry(&job.id, delay, &message).await,
                    None => self.queue.fail(&job.id, &message).await,
                }
            }
        };
        if let Err(error) = recorded {
            self.queue_failed(error);
        }
    }

    /// Tell the application that the queue failed, which the worker only
    /// waits out.
    fn queue_failed(&self, error: QueueError) {
        if let Some(report) = &self.federation.inner.on_error {
            report(&Error::new(error));
        }
    }

    /// Tell the application of a failure no listener was left to report.
    fn report(&self, payload: &Value, error: &Error) {
        let origin = payload
            .get("origin")
            .and_then(Value::as_str)
            .and_then(|origin| Url::parse(origin).ok());
        if let Some(origin) = origin {
            Context::new(
                self.federation.inner.clone(),
                self.data.clone(),
                origin,
                None::<RequestInfo>,
            )
            .report(error);
        }
    }

    async fn run(&self, payload: &Value) -> Result<(), Error> {
        let malformed = |what: &str| Error::msg(format!("queued without {what}")).permanent();
        let document = payload
            .get("document")
            .cloned()
            .ok_or_else(|| malformed("a document"))?;
        let sender = Url::parse(
            payload
                .get("sender")
                .and_then(Value::as_str)
                .ok_or_else(|| malformed("a sender"))?,
        )
        .map_err(|error| Error::from(error).permanent())?;
        let origin = Url::parse(
            payload
                .get("origin")
                .and_then(Value::as_str)
                .ok_or_else(|| malformed("an origin"))?,
        )
        .map_err(|error| Error::from(error).permanent())?;
        let recipient = payload.get("recipient").and_then(|r| {
            Some(ActorRef::new(
                self.federation.inner.actor_kind(r.get("kind")?.as_str()?)?,
                r.get("identifier")?.as_str()?,
            ))
        });
        let forwarder = payload
            .get("forwarder")
            .and_then(Value::as_str)
            .and_then(|forwarder| Url::parse(forwarder).ok());
        // Queued before it was noted: a reading is a Linked Data signature's.
        let vouched_by = payload
            .get("vouched_by")
            .and_then(Value::as_str)
            .and_then(VouchedBy::parse)
            .unwrap_or(if payload.get("read").is_some() {
                VouchedBy::LinkedData
            } else {
                VouchedBy::Signature
            });
        let (normalized, vouched) = readings(
            payload.get("proven").unwrap_or(&document),
            payload.get("read"),
            &sender,
            self.federation.inner.read_as_written,
        )
        .map_err(|error| Error::msg(error).permanent())?;
        let inner = &self.federation.inner;
        let Some(listener) = listener_for(inner, &normalized) else {
            return Ok(());
        };
        let context = Context::new(
            inner.clone(),
            self.data.clone(),
            origin,
            None::<RequestInfo>,
        );
        // Queued before the limits were what they are now, perhaps.
        for checked in [&document, &normalized] {
            if let Some(exceeded) = refused(&context, checked, &document) {
                return Err(Error::msg(format!("refused: {exceeded}")).permanent());
            }
        }
        let outcome = listen(
            listener,
            context.clone(),
            Incoming {
                normalized,
                document,
                vouched,
                sender,
                forwarder,
                vouched_by,
                recipient,
            },
        )
        .await;
        if let Err(error) = &outcome {
            context.report(error);
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signed_activity_keeps_to_the_jsonld_limits() {
        let plain = serde_json::json!({"type": "Create", "object": {"type": "Note"}});
        assert!(check_jsonld_limits(&plain).is_ok());
        for keyword in UNSUPPORTED_JSONLD_KEYWORDS {
            let nested = serde_json::json!({"object": [{ keyword: [] }]});
            assert!(check_jsonld_limits(&nested).is_err(), "{keyword}");
        }
        let large: Vec<u8> = vec![0; 1_000];
        assert!(check_jsonld_limits(&serde_json::json!({"to": large})).is_err());
        let fits: Vec<u8> = vec![0; 990];
        assert!(check_jsonld_limits(&serde_json::json!({"to": fits})).is_ok());
    }

    fn sender() -> Url {
        Url::parse("https://a.example/users/alice").unwrap()
    }

    #[test]
    fn what_the_sender_cannot_vouch_for_is_reduced_to_a_reference() {
        let mut activity = json!({
            "type": "Create",
            "actor": "https://a.example/users/alice",
            "object": {
                "id": "https://b.example/notes/1",
                "type": "Note",
                "attributedTo": "https://b.example/users/bob",
                "content": "words put in bob's mouth"
            }
        });
        reduce(&mut activity, &sender());
        assert_eq!(activity["object"], "https://b.example/notes/1");

        // On the sender's origin, but naming an author elsewhere.
        let mut activity = json!({
            "type": "Create",
            "object": {
                "id": "https://a.example/notes/2",
                "type": "Note",
                "attributedTo": ["https://a.example/users/alice", "https://b.example/users/bob"]
            }
        });
        reduce(&mut activity, &sender());
        assert_eq!(activity["object"], "https://a.example/notes/2");

        // Anonymous, and naming someone else as its actor: dropped.
        let mut activity = json!({
            "type": "Undo",
            "object": [{"type": "Follow", "actor": "https://b.example/users/bob"}]
        });
        reduce(&mut activity, &sender());
        assert_eq!(activity["object"], json!([]));
    }

    #[test]
    fn what_the_sender_vouches_for_is_kept() {
        let object = json!({
            "id": "https://a.example/notes/3",
            "type": "Note",
            "attributedTo": {"id": "https://a.example/users/alice"},
            "content": "mine"
        });
        let mut activity = json!({"type": "Create", "object": object.clone()});
        reduce(&mut activity, &sender());
        assert_eq!(activity["object"], object);
    }

    /// An object the sender vouches for cannot carry one it does not: what
    /// it embeds is reduced in turn (Fedify's GHSA-r388-57j3-5fgp).
    #[test]
    fn what_a_kept_object_embeds_is_held_to_the_same_rule() {
        // An `Announce` of a `Create` with no id, by the sender, embedding
        // a post on another origin.
        let mut activity = json!({
            "type": "Announce",
            "actor": "https://a.example/users/alice",
            "object": {
                "type": "Create",
                "actor": "https://a.example/users/alice",
                "object": {
                    "id": "https://victim.example/notes/1",
                    "type": "Note",
                    "content": "forged"
                }
            }
        });
        reduce(&mut activity, &sender());
        assert_eq!(
            activity["object"]["object"],
            json!({"id": "https://victim.example/notes/1", "type": "Note"})
        );

        // The same, with an id on the sender's origin, and deeper, in an
        // array, and spelt `@id`.
        let mut activity = json!({
            "type": "Create",
            "object": {
                "id": "https://a.example/notes/1",
                "type": "Note",
                "attributedTo": "https://a.example/users/alice",
                "attachment": [{
                    "type": "Document",
                    "inReplyTo": {"@id": "https://victim.example/notes/2", "content": "forged"}
                }],
                "quote": {
                    "id": "https://a.example/notes/0",
                    "attributedTo": "https://a.example/users/alice",
                    "quote": {
                        "id": "https://victim.example/notes/3",
                        "attributedTo": "https://a.example/users/alice",
                        "content": "forged"
                    }
                }
            }
        });
        reduce(&mut activity, &sender());
        let object = &activity["object"];
        assert_eq!(
            object["attachment"][0]["inReplyTo"],
            json!({"@id": "https://victim.example/notes/2"})
        );
        assert_eq!(object["quote"]["id"], "https://a.example/notes/0");
        assert_eq!(
            object["quote"]["quote"],
            json!({"id": "https://victim.example/notes/3"})
        );

        // An embedded object with no id that names an author elsewhere is
        // dropped, key and all, or from its array.
        let mut activity = json!({
            "type": "Create",
            "object": {
                "id": "https://a.example/notes/4",
                "attributedTo": "https://a.example/users/alice",
                "preview": {"type": "Note", "attributedTo": "https://victim.example/users/eve"},
                "attachment": [
                    {"type": "Note", "actor": "https://victim.example/users/eve"},
                    {"type": "Image", "url": "https://a.example/media/1.png"}
                ]
            }
        });
        reduce(&mut activity, &sender());
        assert!(activity["object"].get("preview").is_none());
        assert_eq!(
            activity["object"]["attachment"],
            json!([{"type": "Image", "url": "https://a.example/media/1.png"}])
        );
    }

    /// What a sender's own post embeds of its own is kept as it is: tags,
    /// attachments, emoji and a collection of its replies.
    #[test]
    fn what_the_sender_vouches_for_is_kept_at_every_level() {
        let object = json!({
            "@context": ["https://www.w3.org/ns/activitystreams", {"Hashtag": "as:Hashtag"}],
            "id": "https://a.example/notes/5",
            "type": "Note",
            "attributedTo": "https://a.example/users/alice",
            "contentMap": {"en": "mine"},
            "tag": [
                {"type": "Mention", "href": "https://b.example/users/bob", "name": "@bob@b.example"},
                {"type": "Hashtag", "href": "https://a.example/tags/x", "name": "#x"},
                {
                    "id": "https://a.example/emojis/1",
                    "type": "Emoji",
                    "name": ":blob:",
                    "icon": {"type": "Image", "url": "https://a.example/emoji.png"}
                }
            ],
            "attachment": [{"type": "Document", "mediaType": "image/png", "url": "https://a.example/1.png"}],
            "replies": {
                "id": "https://a.example/notes/5/replies",
                "type": "Collection",
                "first": {
                    "type": "CollectionPage",
                    "partOf": "https://a.example/notes/5/replies",
                    "items": ["https://b.example/notes/6"]
                }
            }
        });
        let mut activity = json!({"type": "Create", "object": object.clone()});
        reduce(&mut activity, &sender());
        assert_eq!(activity["object"], object);
    }

    #[test]
    fn embedding_is_bounded() {
        let mut nested = json!({"id": "https://a.example/notes/deepest"});
        for n in 0..MAX_EMBEDDED_DEPTH + 2 {
            nested = json!({"id": format!("https://a.example/notes/{n}"), "inReplyTo": nested});
        }
        let mut activity = json!({"type": "Create", "object": nested});
        reduce(&mut activity, &sender());
        let mut level = &activity["object"];
        let mut depth = 1;
        while let Some(next) = level.get("inReplyTo") {
            level = next;
            depth += 1;
        }
        // The level past the bound is a reference, with nothing it embeds.
        assert_eq!(
            level.as_object().map(|level| level.len()),
            Some(1),
            "{level}"
        );
        assert_eq!(depth, MAX_EMBEDDED_DEPTH + 1);
    }

    /// Below the activity's `object`, what the sender cannot vouch for stays
    /// a typed reference, its `id` and `type`, since its `type` says what
    /// the reference means: a collection a post is tagged with, an emoji, a
    /// mention.
    #[test]
    fn a_reference_below_the_object_keeps_its_type() {
        let mut activity = json!({
            "type": "Create",
            "actor": "https://a.example/users/alice",
            "object": {
                "id": "https://a.example/notes/7",
                "type": "Note",
                "attributedTo": "https://a.example/users/alice",
                "tag": [
                    {
                        "type": "FeaturedCollection",
                        "id": "https://b.example/users/bob/collections/7",
                        "name": "forged",
                        "totalItems": 99
                    },
                    {
                        "id": "https://b.example/emojis/2",
                        "type": "Emoji",
                        "name": ":blob:",
                        "icon": {"type": "Image", "url": "https://b.example/blob.png"}
                    },
                    {
                        "@id": "https://b.example/users/bob",
                        "@type": ["Mention"],
                        "name": "@bob@b.example"
                    }
                ]
            }
        });
        reduce(&mut activity, &sender());
        assert_eq!(
            activity["object"]["tag"],
            json!([
                {"type": "FeaturedCollection", "id": "https://b.example/users/bob/collections/7"},
                {
                    "id": "https://b.example/emojis/2",
                    "type": "Emoji",
                    "name": ":blob:",
                    "icon": {"type": "Image", "url": "https://b.example/blob.png"}
                },
                {"@id": "https://b.example/users/bob", "@type": ["Mention"]}
            ])
        );
        // The activity's own `object` is still reduced to its bare id.
        let mut activity = json!({
            "type": "Announce",
            "object": {"id": "https://b.example/notes/8", "type": "Note", "content": "forged"}
        });
        reduce(&mut activity, &sender());
        assert_eq!(activity["object"], "https://b.example/notes/8");
    }

    /// A custom emoji is kept whole whatever host its `id` is on, in a
    /// post's `tag` and in a reaction's, since Mastodon files it under the
    /// sender's domain and Akkoma names it by its image's URL; what it embeds
    /// is still held to the rule.
    #[test]
    fn an_emoji_from_elsewhere_keeps_its_icon() {
        let emoji = |kind: &str| {
            json!({
                "id": "https://c.example/emoji/blob.png",
                "type": kind,
                "name": ":blob:",
                "updated": "2026-01-01T00:00:00Z",
                "icon": {"type": "Image", "url": "https://c.example/emoji/blob.png"}
            })
        };
        for kind in ["Emoji", "toot:Emoji", "http://joinmastodon.org/ns#Emoji"] {
            // In a post's tag.
            let mut activity = json!({
                "type": "Create",
                "actor": "https://a.example/users/alice",
                "object": {
                    "id": "https://a.example/notes/13",
                    "type": "Note",
                    "attributedTo": "https://a.example/users/alice",
                    "content": ":blob:",
                    "tag": [emoji(kind)]
                }
            });
            reduce(&mut activity, &sender());
            assert_eq!(activity["object"]["tag"], json!([emoji(kind)]), "{kind}");

            // In a reaction's, as Akkoma and Misskey send one.
            for reaction in ["EmojiReact", "Like"] {
                let mut activity = json!({
                    "id": "https://a.example/reactions/1",
                    "type": reaction,
                    "actor": "https://a.example/users/alice",
                    "object": "https://b.example/notes/1",
                    "content": ":blob:",
                    "tag": [emoji(kind)]
                });
                reduce(&mut activity, &sender());
                assert_eq!(activity["tag"], json!([emoji(kind)]), "{reaction} {kind}");
            }
        }

        // What it embeds is still held to the rule.
        let mut forged = emoji("Emoji");
        forged["icon"] = json!({
            "id": "https://victim.example/media/1",
            "type": "Image",
            "url": "https://victim.example/media/1.png"
        });
        let mut activity = json!({"type": "EmojiReact", "tag": forged});
        reduce(&mut activity, &sender());
        assert_eq!(
            activity["tag"]["icon"],
            json!({"id": "https://victim.example/media/1", "type": "Image"})
        );
    }

    /// Every member of the activity is held to the rule, not only its
    /// `object`: `target`, `origin`, `instrument`, `result`, `inReplyTo`,
    /// `context`, and what the `actor` embeds.
    #[test]
    fn every_member_of_the_activity_is_reduced() {
        let forged = |id: &str| json!({"id": id, "type": "Note", "content": "forged"});
        let mut activity = json!({
            "@context": ["https://www.w3.org/ns/activitystreams", {"x": "https://victim.example/ns#x"}],
            "type": "Add",
            "actor": {
                "id": "https://a.example/users/alice",
                "type": "Person",
                "featured": forged("https://victim.example/notes/9")
            },
            "object": "https://a.example/notes/1",
            "target": forged("https://victim.example/collections/1"),
            "origin": forged("https://victim.example/notes/10"),
            "instrument": [forged("https://victim.example/notes/11")],
            "result": {"type": "Note", "attributedTo": "https://victim.example/users/eve"},
            "inReplyTo": forged("https://victim.example/notes/12"),
            "context": forged("https://victim.example/contexts/1"),
            "proof": {"type": "DataIntegrityProof", "verificationMethod": "https://victim.example/k"},
            "signature": {"type": "RsaSignature2017", "creator": "https://victim.example/k"}
        });
        let untouched =
            ["@context", "proof", "signature", "object"].map(|key| (key, activity[key].clone()));
        reduce(&mut activity, &sender());
        assert_eq!(
            activity["actor"],
            json!({
                "id": "https://a.example/users/alice",
                "type": "Person",
                "featured": {"id": "https://victim.example/notes/9", "type": "Note"}
            })
        );
        for (key, id) in [
            ("target", "https://victim.example/collections/1"),
            ("origin", "https://victim.example/notes/10"),
            ("inReplyTo", "https://victim.example/notes/12"),
            ("context", "https://victim.example/contexts/1"),
        ] {
            assert_eq!(activity[key], json!({"id": id, "type": "Note"}), "{key}");
        }
        assert_eq!(
            activity["instrument"],
            json!([{"id": "https://victim.example/notes/11", "type": "Note"}])
        );
        assert!(activity.get("result").is_none());
        for (key, value) in untouched {
            assert_eq!(activity[key], value, "{key}");
        }
    }

    /// What every member is held to leaves the sender's own alone: an `Add`
    /// to its featured collection, a `Move` to an account elsewhere named by
    /// its IRI, a `QuoteRequest`'s own post and an `Accept`'s own stamp.
    #[test]
    fn what_the_sender_names_of_its_own_is_kept_in_every_member() {
        for activity in [
            json!({
                "type": "Add",
                "actor": "https://a.example/users/alice",
                "object": "https://a.example/notes/1",
                "target": {
                    "id": "https://a.example/users/alice/collections/featured",
                    "type": "OrderedCollection"
                }
            }),
            json!({
                "type": "Move",
                "actor": "https://a.example/users/alice",
                "object": "https://a.example/users/alice",
                "target": "https://b.example/users/alice"
            }),
            json!({
                "type": "QuoteRequest",
                "actor": "https://a.example/users/alice",
                "object": "https://b.example/notes/1",
                "instrument": {
                    "id": "https://a.example/notes/2",
                    "type": "Note",
                    "attributedTo": "https://a.example/users/alice",
                    "quote": "https://b.example/notes/1"
                }
            }),
            json!({
                "type": "Accept",
                "actor": "https://a.example/users/alice",
                "object": "https://b.example/requests/1",
                "result": {
                    "id": "https://a.example/stamps/1",
                    "type": "QuoteAuthorization",
                    "attributedTo": "https://a.example/users/alice",
                    "interactingObject": "https://b.example/notes/2",
                    "interactionTarget": "https://a.example/notes/1"
                }
            }),
        ] {
            let mut reduced = activity.clone();
            reduce(&mut reduced, &sender());
            assert_eq!(reduced, activity);
        }
    }
}
