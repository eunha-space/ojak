//! Fetching documents from other servers.
//!
//! A fetch is a GET through the guarded [`Client`], signed when the caller
//! gives a key so that a server requiring authorized fetch answers it. The
//! fetcher follows redirects itself: a signature covers the URL it was made
//! for, so each hop is checked and signed again for where it goes, and a
//! redirect from `https` to `http` is refused. A signed GET that is refused
//! is tried once in the other scheme, as a delivery is, and the fetcher
//! remembers which scheme each host accepted.
//!
//! [`Fetcher::document`] returns a document only when it may be trusted as
//! what it says it is: it came as ActivityPub, it is a JSON object with an
//! `id`, and that `id` has the origin of the URL it was finally served from.
//! Anyone can serve a document naming any `id`, and the only thing that
//! vouches for an unsigned one is where it came from. [`Fetcher::lookup`]
//! goes one step further, as Mastodon does: a document whose `id` is on
//! another origin is fetched again from its `id`, once, and trusted only if
//! the owner of the `id` serves it.
//!
//! A portable object, whose `id` is an `ap://` IRI, is never trusted from a
//! fetch alone: its origin is a key, and only its proof vouches for it.
//! [`Fetcher::portable`] asks its gateways for it and keeps the first copy
//! whose proof holds; [`Fetcher::lookup`] sends a portable URL there.
//!
//! [`Fetcher::walk`] goes through a collection's items, a page at a time.
//!
//! A web page that is not itself a document may name the document it shows
//! in an alternate link: [`link_header_alternate`] and [`html_alternate`]
//! find it, for an application resolving a URL someone pasted, as Mastodon's
//! `FetchResourceService` does.

mod alternate;
mod walk;

#[cfg(feature = "html")]
pub use alternate::html_alternate;
pub use alternate::{ACTIVITY_LINK_TYPES, WebLink, link_header_alternate, parse_link_header};
pub use walk::{Walk, WalkLimits};

use crate::client::{Client, RequestError, Response};
use crate::federation::NodeInfo;
use crate::limits::{LimitExceeded, PayloadLimits};
use crate::origin::Origin;
use crate::portable::{self, DidResolver};
use crate::portable::{ApUri, Hashlink, Media, PortableError};
use crate::sig::{Scheme, SenderKey};
use crate::sig::{rfc9421, signature};
use http::header::{HeaderMap, HeaderValue};
use ojak_vocab::json::{FromJson, ToJson};
use ojak_vocab::{Read, ReadError, Registry, read_reporting};
use serde_json::Value;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use url::Url;

/// What a fetch asks for: ActivityStreams, in either of its media types.
pub const ACTIVITY_ACCEPT: &str = "application/activity+json, application/ld+json; profile=\"https://www.w3.org/ns/activitystreams\"";

/// How long one call to a [`Fetcher`] may take by default, redirects,
/// retries in the other signature scheme, fallbacks and response bodies
/// included: ten seconds, as Fedify gives each of its document loader,
/// WebFinger and NodeInfo calls.
pub const DEFAULT_DEADLINE: Duration = Duration::from_secs(10);

/// What a gateway is asked for, as FEP-ef61 has it.
pub const PORTABLE_ACCEPT: &str =
    "application/ld+json; profile=\"https://www.w3.org/ns/activitystreams\"";

/// Why a fetch did not produce a document.
#[derive(Debug)]
#[non_exhaustive]
pub enum FetchError {
    /// The request was not answered, or was refused before it was sent.
    Request(RequestError),
    /// The request could not be signed.
    Signing(crate::sig::Error),
    /// A header it is to be sent with cannot be one.
    InvalidHeader {
        /// The header's name.
        name: String,
        /// Why it cannot be sent.
        error: http::Error,
    },
    /// A redirect could not be followed.
    Redirect(RedirectError),
    /// The server answered with a status other than success.
    Status(u16),
    /// The response is not ActivityPub; the content type it had.
    NotActivityPub(String),
    /// The response is not JSON.
    Json(serde_json::Error),
    /// The response is JSON, or a host-meta document, but not what it has to
    /// be; how it is not.
    Invalid(String),
    /// The owner given for a portable collection is not authentic.
    Owner(PortableError),
    /// The document has no `id`.
    NoId,
    /// The document's `id` is not on the origin it was served from, and
    /// nothing else vouches for it.
    CrossOrigin {
        /// The `id` the document gives itself.
        id: String,
        /// Where it was served from, after any redirects.
        url: Url,
    },
    /// The document names an author, in `attributedTo` or `actor`, on
    /// another origin than its own `id`: its server cannot vouch that the
    /// author wrote it.
    ForeignAuthor {
        /// The document's `id`.
        id: String,
        /// The author it names.
        author: String,
    },
    /// The document was established but is not a value of the type asked
    /// for.
    Read(ReadError),
    /// No gateway served a portable object whose proof holds; why, for each
    /// gateway tried.
    Portable(Vec<GatewayError>),
    /// The document has an object over one of the fetcher's
    /// [`PayloadLimits`]: refused, as an inbox refuses it.
    Oversized(LimitExceeded),
    /// The call took longer than the fetcher's
    /// [deadline](Fetcher::with_deadline), all its requests together.
    Timeout(Duration),
}

impl FetchError {
    /// The status the server answered with, if it answered with one other
    /// than success. A 404 or 410 says the object is gone.
    #[must_use]
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Status(status) => Some(*status),
            _ => None,
        }
    }

    /// Whether trying again later cannot help.
    ///
    /// A 4xx says that what was asked for is not there, except 401 and 403,
    /// which a server also answers while it cannot fetch the key a request
    /// is signed with, and 408 and 429, which say it came at a bad time. A
    /// refused address stays refused, and a document that is not what was
    /// asked for is taken to stay so. Anything else — 5xx, a timeout, a
    /// broken connection — may pass, and so may a portable object that one
    /// of its gateways may yet serve.
    ///
    /// [`crate::Error`] takes it over, so that a listener returning a
    /// `FetchError` with `?` is not run again for a post that is gone.
    #[must_use]
    pub fn is_permanent(&self) -> bool {
        match self {
            Self::Status(status) => {
                (400..500).contains(status) && !matches!(status, 401 | 403 | 408 | 429)
            }
            Self::Request(error) => match error {
                RequestError::InvalidUrl(_) | RequestError::Refused(_) | RequestError::TooLarge => {
                    true
                }
                RequestError::Network(_) => false,
            },
            Self::Portable(tried) => tried.iter().all(GatewayError::is_permanent),
            Self::Owner(error) => error.is_permanent(),
            Self::Timeout(_) => false,
            Self::Signing(_)
            | Self::InvalidHeader { .. }
            | Self::Redirect(_)
            | Self::NotActivityPub(_)
            | Self::Json(_)
            | Self::Invalid(_)
            | Self::NoId
            | Self::CrossOrigin { .. }
            | Self::ForeignAuthor { .. }
            | Self::Read(_)
            | Self::Oversized(_) => true,
        }
    }
}

/// Why a redirect was not followed.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RedirectError {
    /// There were more than the client's
    /// [`max_redirects`](crate::client::ClientConfig::max_redirects).
    TooMany,
    /// The response named no `Location`.
    NoLocation,
    /// The `Location` is not a URL.
    InvalidLocation {
        /// What it was.
        location: String,
        /// Why it is not one.
        error: url::ParseError,
    },
    /// It led from `https` to something else.
    Insecure {
        /// The URL that redirected.
        from: String,
        /// Where it led.
        to: String,
    },
}

impl fmt::Display for RedirectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooMany => f.write_str("too many redirects"),
            Self::NoLocation => f.write_str("no Location"),
            Self::InvalidLocation { location, error } => write!(f, "{location:?}: {error}"),
            Self::Insecure { from, to } => write!(f, "{from} to {to}"),
        }
    }
}

impl std::error::Error for RedirectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidLocation { error, .. } => Some(error),
            _ => None,
        }
    }
}

/// Why one gateway, or one place media was looked for, was passed over:
/// [`FetchError::Portable`] has one for each.
#[derive(Debug)]
#[non_exhaustive]
pub struct GatewayError {
    /// The gateway, or the URL media was looked for at.
    pub gateway: String,
    /// Why it was passed over.
    pub reason: GatewayFailure,
}

impl GatewayError {
    fn new(gateway: impl Into<String>, reason: impl Into<GatewayFailure>) -> Self {
        Self {
            gateway: gateway.into(),
            reason: reason.into(),
        }
    }

    fn is_permanent(&self) -> bool {
        match &self.reason {
            GatewayFailure::NotAGateway | GatewayFailure::Mismatch(_) => true,
            GatewayFailure::TooMany => false,
            GatewayFailure::Fetch(error) => error.is_permanent(),
            GatewayFailure::Proof(error) => error.is_permanent(),
        }
    }
}

impl fmt::Display for GatewayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.gateway, self.reason)
    }
}

impl std::error::Error for GatewayError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.reason)
    }
}

/// What was wrong with a gateway, or with what it served.
#[derive(Debug)]
#[non_exhaustive]
pub enum GatewayFailure {
    /// It is not an `http` or `https` origin.
    NotAGateway,
    /// It was not asked: [`portable::MAX_GATEWAYS`] had been.
    TooMany,
    /// It could not be asked, or did not serve the document.
    Fetch(Box<FetchError>),
    /// The proof of what it served does not hold.
    Proof(PortableError),
    /// What it served is not what was asked for; how it is not.
    Mismatch(String),
}

impl fmt::Display for GatewayFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAGateway => f.write_str("not a gateway"),
            Self::TooMany => f.write_str("not asked: too many gateways"),
            Self::Fetch(error) => error.fmt(f),
            Self::Proof(error) => error.fmt(f),
            Self::Mismatch(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for GatewayFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Fetch(error) => Some(&**error),
            Self::Proof(error) => Some(error),
            Self::NotAGateway | Self::TooMany | Self::Mismatch(_) => None,
        }
    }
}

impl From<FetchError> for GatewayFailure {
    fn from(error: FetchError) -> Self {
        Self::Fetch(Box::new(error))
    }
}

impl From<PortableError> for GatewayFailure {
    fn from(error: PortableError) -> Self {
        Self::Proof(error)
    }
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Request(error) => error.fmt(f),
            Self::Signing(error) => write!(f, "signing: {error}"),
            Self::InvalidHeader { name, error } => write!(f, "signing: {name}: {error}"),
            Self::Redirect(error) => write!(f, "redirect: {error}"),
            Self::Status(status) => write!(f, "HTTP {status}"),
            Self::NotActivityPub(content_type) => {
                write!(f, "not ActivityPub: {content_type:?}")
            }
            Self::Json(error) => write!(f, "not a JSON object: {error}"),
            Self::Invalid(why) => write!(f, "not a JSON object: {why}"),
            Self::Owner(error) => write!(f, "owner: {error}"),
            Self::NoId => f.write_str("document has no id"),
            Self::CrossOrigin { id, url } => {
                write!(f, "document served from {url} claims id {id}")
            }
            Self::ForeignAuthor { id, author } => {
                write!(f, "{id} claims to be by {author}, on another origin")
            }
            Self::Read(error) => error.fmt(f),
            Self::Oversized(exceeded) => write!(f, "refused: {exceeded}"),
            Self::Timeout(deadline) => {
                write!(f, "timed out after {:.1}s", deadline.as_secs_f64())
            }
            Self::Portable(tried) if tried.is_empty() => {
                f.write_str("portable object with no gateway to ask")
            }
            Self::Portable(tried) => {
                f.write_str("no gateway served it:")?;
                for error in tried {
                    write!(f, " {error};")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for FetchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Request(error) => Some(error),
            Self::Signing(error) => Some(error),
            Self::InvalidHeader { error, .. } => Some(error),
            Self::Redirect(error) => Some(error),
            Self::Json(error) => Some(error),
            Self::Owner(error) => Some(error),
            Self::Read(error) => Some(error),
            Self::Portable(tried) => tried.last().map(|error| error as _),
            Self::Status(_)
            | Self::NotActivityPub(_)
            | Self::Invalid(_)
            | Self::NoId
            | Self::CrossOrigin { .. }
            | Self::ForeignAuthor { .. }
            | Self::Oversized(_)
            | Self::Timeout(_) => None,
        }
    }
}

impl From<RequestError> for FetchError {
    fn from(error: RequestError) -> Self {
        Self::Request(error)
    }
}

/// A document, fetched and established as what it says it is.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct Document {
    /// Its `id`.
    pub id: String,
    /// The URL it was finally served from, after any redirects.
    pub url: Url,
    /// The document as it came, not yet normalised. A portable object's is
    /// as its proof covers it, with its proofs: what it came with that no
    /// proof signs, such as a `@context` after the one the proof restates,
    /// is left out.
    pub json: Value,
}

impl Document {
    /// An actor's `inbox`, when it is an `http` or `https` URL. A portable
    /// actor's is not one: it is delivered to at the actor's gateways
    /// ([`Deliverer::send_portable`](crate::deliverer::Deliverer::send_portable)).
    #[must_use]
    pub fn inbox(&self) -> Option<Url> {
        web_url(self.json.get("inbox"))
    }

    /// The inbox an actor's server shares between everyone on it, its
    /// `endpoints.sharedInbox`, if it has one.
    #[must_use]
    pub fn shared_inbox(&self) -> Option<Url> {
        web_url(
            self.json
                .get("endpoints")
                .and_then(|endpoints| endpoints.get("sharedInbox")),
        )
    }

    /// Where to deliver an activity addressed to an actor: its server's
    /// [shared inbox](Self::shared_inbox), so that an activity for many
    /// people there is sent once, or its own [inbox](Self::inbox) when there
    /// is none. `None` when the document names neither: it is not an actor,
    /// or it is a portable one.
    #[must_use]
    pub fn delivery_inbox(&self) -> Option<Url> {
        self.shared_inbox().or_else(|| self.inbox())
    }
}

/// `value`, when it is an `http` or `https` URL.
fn web_url(value: Option<&Value>) -> Option<Url> {
    Url::parse(value?.as_str()?)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https"))
}

/// A document fetched, established and read into a vocabulary type.
#[derive(Debug)]
#[non_exhaustive]
pub struct Typed<T> {
    /// The document as it came, with where it came from.
    pub document: Document,
    /// What it read as, and what reading lost.
    pub read: Read<T>,
}

/// The contexts documents are read over, parsed once.
pub(crate) static REGISTRY: LazyLock<Registry> = LazyLock::new(Registry::bundled);

/// Contexts processed over [`REGISTRY`], kept for the next document naming
/// them. Processing a context costs ten times what reading the document
/// with it does, and the fediverse sends a few dozen distinct ones.
pub(crate) static CONTEXTS: LazyLock<ContextCache> = LazyLock::new(ContextCache::default);

/// A bounded [`ojak_jsonld::ContextCache`].
///
/// Inline contexts are the sender's to write, so a sender could name a new
/// one with every activity, each as large as an activity may be. Rather than
/// grow with them, the cache starts over when full; that costs only the
/// processing it was saving. It is bounded by what it holds and not only by
/// how many, and one context large enough to fill much of it is not kept.
#[derive(Default)]
pub(crate) struct ContextCache(Mutex<Contexts>);

#[derive(Default)]
struct Contexts {
    map: HashMap<String, Arc<ojak_jsonld::ProcessedContext>>,
    bytes: usize,
}

impl ContextCache {
    const CAPACITY: usize = 1_024;
    /// Room for a hundred contexts of ActivityStreams' size, and more.
    const MAX_BYTES: usize = 32 * 1024 * 1024;
    /// The largest context kept: ActivityStreams' with every extension the
    /// fediverse writes is a fraction of it.
    const MAX_CONTEXT_BYTES: usize = 1024 * 1024;
}

impl ojak_jsonld::ContextCache for ContextCache {
    fn get(&self, key: &str) -> Option<Arc<ojak_jsonld::ProcessedContext>> {
        self.0.lock().ok()?.map.get(key).cloned()
    }

    fn put(&self, key: String, context: Arc<ojak_jsonld::ProcessedContext>) {
        let size = |key: &str, context: &ojak_jsonld::ProcessedContext| key.len() + context.size();
        let bytes = size(&key, &context);
        if bytes > Self::MAX_CONTEXT_BYTES {
            return;
        }
        if let Ok(mut contexts) = self.0.lock() {
            if contexts.map.len() >= Self::CAPACITY || contexts.bytes + bytes > Self::MAX_BYTES {
                *contexts = Contexts::default();
            }
            // Two documents may have processed one context at once.
            if let Some(replaced) = contexts.map.insert(key.clone(), context) {
                contexts.bytes -= size(&key, &replaced);
            }
            contexts.bytes += bytes;
        }
    }
}

/// The scheme each host last accepted, for no more hosts than
/// [`Schemes::CAPACITY`]: anyone can name a host to fetch from. A host
/// forgotten costs one request more, if it does not take the first scheme.
#[derive(Default)]
pub(crate) struct Schemes(Mutex<HashMap<String, Scheme>>);

impl Schemes {
    const CAPACITY: usize = 16_384;

    pub(crate) fn get(&self, host: &str) -> Option<Scheme> {
        self.0.lock().ok()?.get(host).copied()
    }

    pub(crate) fn set(&self, host: &str, scheme: Scheme) {
        if let Ok(mut schemes) = self.0.lock() {
            match schemes.get_mut(host) {
                Some(known) => *known = scheme,
                None => {
                    if schemes.len() >= Self::CAPACITY {
                        schemes.clear();
                    }
                    schemes.insert(host.to_owned(), scheme);
                }
            }
        }
    }
}

/// Fetches from other servers. Cheap to share; one per process is enough.
pub struct Fetcher {
    client: Client,
    first_scheme: Scheme,
    /// The scheme each host last accepted.
    schemes: Schemes,
    resolver: Option<Arc<dyn DidResolver>>,
    /// Whether WebFinger is asked over plain `http`.
    plain_http_webfinger: bool,
    /// What a document fetched may hold.
    limits: PayloadLimits,
    /// How long one call may take, all its requests together.
    deadline: Option<Duration>,
}

impl fmt::Debug for Fetcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fetcher")
            .field("client", &self.client)
            .field("first_scheme", &self.first_scheme)
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

impl Fetcher {
    /// A fetcher that signs in `first_scheme` until a host has accepted one.
    #[must_use]
    pub fn new(client: Client, first_scheme: Scheme) -> Self {
        Self {
            client,
            first_scheme,
            schemes: Schemes::default(),
            resolver: None,
            plain_http_webfinger: false,
            limits: PayloadLimits::default(),
            deadline: Some(DEFAULT_DEADLINE),
        }
    }

    /// Give each call up to `deadline`, rather than [`DEFAULT_DEADLINE`], to
    /// finish: every request it makes, the redirects it follows, the other
    /// signature scheme it tries, WebFinger's host-meta fallback, the
    /// gateways it asks and the response bodies it reads, together. A call
    /// that takes longer is [`FetchError::Timeout`]. `None` leaves each
    /// request to the client's own
    /// [`timeout`](crate::client::ClientConfig::timeout) alone, which a
    /// server sending a slow redirect chain can make a call take several
    /// times over.
    #[must_use]
    pub fn with_deadline(mut self, deadline: Option<Duration>) -> Self {
        self.deadline = deadline;
        self
    }

    /// How long one call may take, if it is bounded.
    #[must_use]
    pub fn deadline(&self) -> Option<Duration> {
        self.deadline
    }

    /// `call`, unless it outlasts the deadline.
    pub(crate) async fn within<T>(
        &self,
        call: impl Future<Output = Result<T, FetchError>>,
    ) -> Result<T, FetchError> {
        match self.deadline {
            Some(deadline) => tokio::time::timeout(deadline, call)
                .await
                .map_err(|_| FetchError::Timeout(deadline))?,
            None => call.await,
        }
    }

    /// Hold every ActivityPub document fetched to `limits` rather than to
    /// [`PayloadLimits::default`]: one with an object over any of them is
    /// [`FetchError::Oversized`]. [`PayloadLimits::UNLIMITED`] turns the
    /// checks off. The size of the response itself is bounded by the
    /// client's [`ClientConfig::max_response_bytes`](crate::client::ClientConfig::max_response_bytes).
    #[must_use]
    pub fn with_payload_limits(mut self, limits: PayloadLimits) -> Self {
        self.limits = limits;
        self
    }

    /// What a document fetched may hold.
    #[must_use]
    pub fn payload_limits(&self) -> &PayloadLimits {
        &self.limits
    }

    /// `json`, unless it is over the fetcher's limits.
    fn within_limits(&self, json: &Value) -> Result<(), FetchError> {
        self.limits.check(json).map_err(|exceeded| {
            crate::limits::count_refusal("fetch", &exceeded);
            FetchError::Oversized(exceeded)
        })
    }

    /// Ask every WebFinger query over plain `http` rather than `https`, for
    /// tests whose servers cannot serve `https`. Off unless turned on.
    #[must_use]
    pub fn with_plain_http_webfinger(mut self, plain: bool) -> Self {
        self.plain_http_webfinger = plain;
        self
    }

    /// Whether WebFinger is asked over plain `http`.
    #[must_use]
    pub fn plain_http_webfinger(&self) -> bool {
        self.plain_http_webfinger
    }

    /// Resolve DID methods other than `did:key` with `resolver`, when
    /// verifying portable objects.
    #[must_use]
    pub fn did_resolver(mut self, resolver: Arc<dyn DidResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// The resolver portable objects are verified with, if any.
    #[must_use]
    pub fn resolver(&self) -> Option<&dyn DidResolver> {
        self.resolver.as_deref()
    }

    /// The client the fetcher sends through.
    #[must_use]
    pub fn client(&self) -> &Client {
        &self.client
    }

    /// GET `url`, signed with `key` when given, following redirects.
    ///
    /// The response's `url` is where it was finally served from.
    ///
    /// # Errors
    ///
    /// When a URL is refused, a redirect cannot be followed, the request
    /// cannot be signed, or it fails, and [`FetchError::Timeout`] past the
    /// [deadline](Fetcher::with_deadline). A response with any other status
    /// is `Ok`.
    pub async fn get(
        &self,
        url: &Url,
        accept: &str,
        key: Option<&SenderKey>,
    ) -> Result<Response, FetchError> {
        self.within(self.follow(url, accept, key)).await
    }

    /// [`Fetcher::get`], with no deadline of its own: for a call that has
    /// one.
    pub(crate) async fn follow(
        &self,
        url: &Url,
        accept: &str,
        key: Option<&SenderKey>,
    ) -> Result<Response, FetchError> {
        let mut url = url.clone();
        let mut redirects = 0;
        loop {
            let response = self.get_once(&url, accept, key).await?;
            if !matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                return Ok(response);
            }
            redirects += 1;
            if redirects > self.client.config().max_redirects {
                return Err(FetchError::Redirect(RedirectError::TooMany));
            }
            let location = response
                .headers
                .get("location")
                .and_then(|value| value.to_str().ok())
                .ok_or_else(|| FetchError::Redirect(RedirectError::NoLocation))?;
            let next = url.join(location).map_err(|error| {
                FetchError::Redirect(RedirectError::InvalidLocation {
                    location: location.to_owned(),
                    error,
                })
            })?;
            if url.scheme() == "https" && next.scheme() != "https" {
                return Err(FetchError::Redirect(RedirectError::Insecure {
                    from: url.into(),
                    to: next.into(),
                }));
            }
            url = next;
        }
    }

    /// GET `url`, signed with `key` when given, without following a redirect,
    /// for a caller that knows the object's `id` and has no reason to ask
    /// anywhere else: a redirect is answered as the response it is.
    ///
    /// # Errors
    ///
    /// When the URL is refused, the request cannot be signed, or it fails,
    /// and [`FetchError::Timeout`] past the
    /// [deadline](Fetcher::with_deadline). A response with any other status
    /// is `Ok`.
    pub async fn get_exact(
        &self,
        url: &Url,
        accept: &str,
        key: Option<&SenderKey>,
    ) -> Result<Response, FetchError> {
        self.within(self.get_once(url, accept, key)).await
    }

    /// One request, with no redirect followed; a signed one refused in its
    /// first scheme is tried in the other.
    async fn get_once(
        &self,
        url: &Url,
        accept: &str,
        key: Option<&SenderKey>,
    ) -> Result<Response, FetchError> {
        let Some(key) = key else {
            return Ok(self.client.get_direct(url, headers(accept)?).await?);
        };
        let host = url.host_str().unwrap_or_default().to_owned();
        let first = key
            .private_key
            .scheme(self.schemes.get(&host).unwrap_or(self.first_scheme));
        let mut response = self.signed(url, accept, key, first).await?;
        let mut scheme = first;
        if matches!(response.status, 400 | 401) && key.private_key.scheme(first.other()) != first {
            scheme = first.other();
            response = self.signed(url, accept, key, scheme).await?;
        }
        if (200..400).contains(&response.status) {
            self.schemes.set(&host, scheme);
        }
        Ok(response)
    }

    async fn signed(
        &self,
        url: &Url,
        accept: &str,
        key: &SenderKey,
        scheme: Scheme,
    ) -> Result<Response, FetchError> {
        let mut headers = headers(accept)?;
        match scheme {
            Scheme::DraftCavage => {
                let signed = signature::sign_get_with_key(
                    url.as_str(),
                    &key.key_id,
                    &key.private_key,
                    chrono::Utc::now().timestamp(),
                )
                .map_err(FetchError::Signing)?;
                insert(&mut headers, "date", &signed.date)?;
                insert(&mut headers, "signature", &signed.signature)?;
            }
            Scheme::Rfc9421 => {
                let signed = rfc9421::sign_request(
                    "get",
                    url.as_str(),
                    None,
                    &key.key_id,
                    &rfc9421::SigningKey::Key(&key.private_key),
                    chrono::Utc::now().timestamp(),
                )
                .map_err(FetchError::Signing)?;
                insert(&mut headers, "signature-input", &signed.signature_input)?;
                insert(&mut headers, "signature", &signed.signature)?;
            }
        }
        Ok(self.client.get_direct(url, headers).await?)
    }

    /// Fetch the ActivityPub document at `url` and establish it: served as
    /// ActivityPub with success, a JSON object, with an `id` on the origin
    /// it was finally served from, and naming no author on another origin.
    ///
    /// # Errors
    ///
    /// As [`Fetcher::get`], and when the document is not established; a
    /// document whose `id` is elsewhere is [`FetchError::CrossOrigin`], and
    /// one by an author elsewhere [`FetchError::ForeignAuthor`]. One with an
    /// object over the fetcher's [`PayloadLimits`] is
    /// [`FetchError::Oversized`].
    pub async fn document(
        &self,
        url: &Url,
        key: Option<&SenderKey>,
    ) -> Result<Document, FetchError> {
        self.within(self.fetch_document(url, key)).await
    }

    /// [`Fetcher::document`], with no deadline of its own.
    async fn fetch_document(
        &self,
        url: &Url,
        key: Option<&SenderKey>,
    ) -> Result<Document, FetchError> {
        let response = self.follow(url, ACTIVITY_ACCEPT, key).await?;
        let document = establish(response)?;
        self.within_limits(&document.json)?;
        Ok(document)
    }

    /// [`Fetcher::document`] for a caller that knows the document's `id`:
    /// no redirect is followed, and the document has to name `url` as its
    /// `id`, so a server cannot hand over someone else's object from where
    /// it happens to be able to redirect.
    ///
    /// # Errors
    ///
    /// As [`Fetcher::document`]; a redirect is [`FetchError::Status`], and a
    /// document naming another `id` is [`FetchError::CrossOrigin`].
    pub async fn document_at(
        &self,
        url: &Url,
        key: Option<&SenderKey>,
    ) -> Result<Document, FetchError> {
        let response = self.get_exact(url, ACTIVITY_ACCEPT, key).await?;
        let document = establish(response)?;
        self.within_limits(&document.json)?;
        if document.id != url.as_str() {
            return Err(FetchError::CrossOrigin {
                id: document.id,
                url: document.url,
            });
        }
        Ok(document)
    }

    /// Fetch the JSON at `url` without establishing it, as Mastodon's
    /// `fetch_resource_without_id_validation` does: asked for as
    /// ActivityPub, and taken only from a `200` served as ActivityPub. What
    /// it says about itself is not checked, so it is only as trustworthy as
    /// the server it came from, whatever its `id` says: a caller that
    /// trusts it for anything more checks that itself.
    ///
    /// `None` for a `2xx` other than `200`, for another content type, and
    /// for a body that is not JSON.
    ///
    /// # Errors
    ///
    /// As [`Fetcher::get`], and [`FetchError::Status`] for a status other
    /// than success, so that the caller can tell a temporary failure from a
    /// permanent one.
    pub async fn unverified_json(
        &self,
        url: &Url,
        key: Option<&SenderKey>,
    ) -> Result<Option<Value>, FetchError> {
        let response = self
            .get(url, "application/activity+json, application/ld+json", key)
            .await?;
        self.unverified(&response)
    }

    /// [`Fetcher::unverified_json`] without following a redirect, which is
    /// answered with [`FetchError::Status`].
    ///
    /// # Errors
    ///
    /// As [`Fetcher::get_exact`], and [`FetchError::Status`] for a status
    /// other than success.
    pub async fn unverified_json_at(
        &self,
        url: &Url,
        key: Option<&SenderKey>,
    ) -> Result<Option<Value>, FetchError> {
        let response = self
            .get_exact(url, "application/activity+json, application/ld+json", key)
            .await?;
        self.unverified(&response)
    }

    /// [`Fetcher::document`], and when the document's `id` is on another
    /// origin, fetch that `id` instead, once: what comes back is trusted only
    /// if the owner of the `id` serves it.
    ///
    /// # Errors
    ///
    /// As [`Fetcher::document`], for the second fetch when there is one.
    ///
    /// A portable URL, `ap` or at a gateway, is fetched with
    /// [`Fetcher::portable`] instead.
    pub async fn lookup(&self, url: &Url, key: Option<&SenderKey>) -> Result<Document, FetchError> {
        self.within(self.look_up(url, key)).await
    }

    /// [`Fetcher::lookup`], with no deadline of its own.
    async fn look_up(&self, url: &Url, key: Option<&SenderKey>) -> Result<Document, FetchError> {
        if let Some(uri) = ApUri::parse(url.as_str()) {
            return self.ask_gateways(&uri, &[], key).await;
        }
        match self.fetch_document(url, key).await {
            Err(FetchError::CrossOrigin { id, url: served }) => {
                // An id with no origin names no owner to ask.
                let Some(Origin::Web { .. }) = Origin::of(&id) else {
                    return Err(FetchError::CrossOrigin { id, url: served });
                };
                let Ok(own) = Url::parse(&id) else {
                    return Err(FetchError::CrossOrigin { id, url: served });
                };
                if !matches!(own.scheme(), "http" | "https") {
                    return Err(FetchError::CrossOrigin { id, url: served });
                }
                self.fetch_document(&own, key).await
            }
            other => other,
        }
    }
}

impl Fetcher {
    /// Fetch the portable object `uri` names from its gateways: the hints it
    /// carries, then `gateways`, in order, and no more than
    /// [`portable::MAX_GATEWAYS`] of them. The first document served as
    /// ActivityPub whose `id` is `uri` and whose proof by `uri`'s DID holds
    /// is returned; a gateway that fails any of that is passed over.
    ///
    /// # Errors
    ///
    /// [`FetchError::Portable`], with why each gateway was passed over.
    pub async fn portable(
        &self,
        uri: &ApUri,
        gateways: &[&str],
        key: Option<&SenderKey>,
    ) -> Result<Document, FetchError> {
        self.within(self.ask_gateways(uri, gateways, key)).await
    }

    /// [`Fetcher::portable`], with no deadline of its own.
    async fn ask_gateways(
        &self,
        uri: &ApUri,
        gateways: &[&str],
        key: Option<&SenderKey>,
    ) -> Result<Document, FetchError> {
        let mut tried = Vec::new();
        let mut asked: Vec<&str> = Vec::new();
        for gateway in uri
            .gateways()
            .iter()
            .map(String::as_str)
            .chain(gateways.iter().copied())
        {
            if asked.contains(&gateway) {
                continue;
            }
            if !portable::is_gateway(gateway) {
                tried.push(GatewayError::new(gateway, GatewayFailure::NotAGateway));
                continue;
            }
            if asked.len() == portable::MAX_GATEWAYS {
                tried.push(GatewayError::new(gateway, GatewayFailure::TooMany));
                break;
            }
            asked.push(gateway);
            match self.ask_gateway(uri, gateway, key).await {
                Ok(document) => return Ok(document),
                Err(why) => tried.push(GatewayError::new(gateway, why)),
            }
        }
        Err(FetchError::Portable(tried))
    }

    async fn ask_gateway(
        &self,
        uri: &ApUri,
        gateway: &str,
        key: Option<&SenderKey>,
    ) -> Result<Document, GatewayFailure> {
        let document = self.served_by_gateway(uri, gateway, key).await?;
        let verified = portable::verified(&document.json, self.resolver()).await?;
        Ok(proven(document, &verified))
    }

    /// What `gateway` serves as `uri`, when it is ActivityPub and its `id` is
    /// `uri`; not yet verified.
    async fn served_by_gateway(
        &self,
        uri: &ApUri,
        gateway: &str,
        key: Option<&SenderKey>,
    ) -> Result<Document, GatewayFailure> {
        let url = Url::parse(&uri.at_gateway(gateway)).map_err(|_| GatewayFailure::NotAGateway)?;
        let response = self.follow(&url, PORTABLE_ACCEPT, key).await?;
        if !(200..300).contains(&response.status) {
            return Err(FetchError::Status(response.status).into());
        }
        let content_type = response
            .headers
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        if !is_activity_content_type(content_type) {
            return Err(FetchError::NotActivityPub(content_type.to_owned()).into());
        }
        let json: Value = serde_json::from_slice(&response.body).map_err(FetchError::Json)?;
        self.within_limits(&json)?;
        let id = json.get("id").and_then(Value::as_str).unwrap_or_default();
        match ApUri::parse(id) {
            Some(served) if served == *uri => {}
            Some(served) => {
                return Err(GatewayFailure::Mismatch(format!(
                    "served {served} for {uri}"
                )));
            }
            None => return Err(GatewayFailure::Mismatch(format!("served {id:?} for {uri}"))),
        }
        Ok(Document {
            id: id.to_owned(),
            url: response.url,
            json,
        })
    }

    /// Fetch a portable actor's collection, its `inbox`, `outbox`,
    /// `followers`, `following` or `liked`, or a page of one, which FEP-ef61
    /// lets a gateway serve without a proof. `owner` is the actor's document,
    /// verified again here, which for `did:key` fetches nothing.
    ///
    /// The collection is asked of the owner's own gateways in turn, and no
    /// more than [`portable::MAX_GATEWAYS`] of them: one with no proof is
    /// taken because a gateway the owner lists served it, and from nowhere
    /// else, as FEP-ef61 asks. One with a proof is held to it, as any
    /// portable object is. A page with no proof has to name one of the
    /// owner's collections as its `partOf`.
    ///
    /// # Errors
    ///
    /// [`FetchError::Owner`] when `owner` is not an authentic portable
    /// actor, [`FetchError::Invalid`] when `iri` is not under its DID, and
    /// [`FetchError::Portable`],
    /// with why each gateway was passed over, when none served it.
    pub async fn portable_collection(
        &self,
        owner: &Value,
        iri: &str,
        key: Option<&SenderKey>,
    ) -> Result<Document, FetchError> {
        self.within(self.ask_for_collection(owner, iri, key)).await
    }

    /// [`Fetcher::portable_collection`], with no deadline of its own.
    async fn ask_for_collection(
        &self,
        owner: &Value,
        iri: &str,
        key: Option<&SenderKey>,
    ) -> Result<Document, FetchError> {
        let actor = portable::verify(owner, self.resolver())
            .await
            .map_err(FetchError::Owner)?;
        let uri = ApUri::parse(iri)
            .filter(|uri| uri.did() == actor.did())
            .ok_or_else(|| FetchError::Invalid(format!("{iri} is not {actor}'s")))?;
        let listed: Vec<ApUri> = ["inbox", "outbox", "followers", "following", "liked"]
            .iter()
            .filter_map(|property| owner.get(*property))
            .filter_map(|value| match value {
                Value::String(id) => Some(id.as_str()),
                Value::Object(object) => object.get("id").and_then(Value::as_str),
                _ => None,
            })
            .filter_map(ApUri::parse)
            .collect();
        let mut tried = Vec::new();
        for gateway in portable::gateways(owner)
            .iter()
            .take(portable::MAX_GATEWAYS)
        {
            let document = match self.served_by_gateway(&uri, gateway, key).await {
                Ok(document) => document,
                Err(why) => {
                    tried.push(GatewayError::new(gateway, why));
                    continue;
                }
            };
            let taken = if document.json.get("proof").is_some() {
                portable::verified(&document.json, self.resolver())
                    .await
                    .map(|verified| proven(document, &verified))
                    .map_err(GatewayFailure::from)
            } else {
                unsecured_collection(&document, gateway, &uri, &listed).map(|()| document)
            };
            match taken {
                Ok(document) => return Ok(document),
                Err(why) => tried.push(GatewayError::new(gateway, why)),
            }
        }
        Err(FetchError::Portable(tried))
    }

    /// Fetch the media a portable object refers to, and check it against
    /// `digest`, the `digestMultibase` the object gives it: FEP-ef61 asks
    /// for this whoever serves it. `url` is the object's `url` for it: a
    /// hashlink is asked of `gateways` in turn, the gateways of the object's
    /// owner, and no more than [`portable::MAX_GATEWAYS`] of them; any other
    /// URL is fetched as it is. What a response may hold is bounded by the
    /// client's `max_response_bytes`.
    ///
    /// # Errors
    ///
    /// [`FetchError::Invalid`] when `digest` is not a SHA-256 multihash or
    /// `url` is a hashlink of another digest, and [`FetchError::Portable`],
    /// with why each place asked was passed over, when none served it.
    pub async fn portable_media(
        &self,
        url: &str,
        digest: &str,
        gateways: &[&str],
        key: Option<&SenderKey>,
    ) -> Result<Media, FetchError> {
        self.within(self.ask_for_media(url, digest, gateways, key))
            .await
    }

    /// [`Fetcher::portable_media`], with no deadline of its own.
    async fn ask_for_media(
        &self,
        url: &str,
        digest: &str,
        gateways: &[&str],
        key: Option<&SenderKey>,
    ) -> Result<Media, FetchError> {
        let expected = Hashlink::from_multibase(digest)
            .ok_or_else(|| FetchError::Invalid(format!("digest {digest:?} is not SHA-256")))?;
        let mut tried = Vec::new();
        let mut asked: Vec<&str> = Vec::new();
        let places: Vec<String> = if url.starts_with("hl:") {
            if Hashlink::parse(url).as_ref() != Some(&expected) {
                return Err(FetchError::Invalid(format!("{url} is not {digest}")));
            }
            let mut places = Vec::new();
            for gateway in gateways {
                if asked.contains(gateway) {
                    continue;
                }
                if !portable::is_gateway(gateway) {
                    tried.push(GatewayError::new(*gateway, GatewayFailure::NotAGateway));
                    continue;
                }
                if asked.len() == portable::MAX_GATEWAYS {
                    tried.push(GatewayError::new(*gateway, GatewayFailure::TooMany));
                    break;
                }
                asked.push(gateway);
                places.push(format!(
                    "{}{}{expected}",
                    gateway.trim_end_matches('/'),
                    portable::GATEWAY_PATH
                ));
            }
            places
        } else {
            vec![url.to_owned()]
        };
        for place in places {
            match self.media_at(&place, &expected, key).await {
                Ok(media) => return Ok(media),
                Err(why) => tried.push(GatewayError::new(place, why)),
            }
        }
        Err(FetchError::Portable(tried))
    }

    async fn media_at(
        &self,
        place: &str,
        expected: &Hashlink,
        key: Option<&SenderKey>,
    ) -> Result<Media, GatewayFailure> {
        let url = Url::parse(place)
            .map_err(|_| FetchError::Request(RequestError::InvalidUrl(place.to_owned())))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(GatewayFailure::Mismatch(format!(
                "not fetched: {}",
                url.scheme()
            )));
        }
        let response = self.follow(&url, "*/*", key).await?;
        if !(200..300).contains(&response.status) {
            return Err(FetchError::Status(response.status).into());
        }
        if !expected.matches(&response.body) {
            return Err(GatewayFailure::Mismatch(format!(
                "not what {expected} names"
            )));
        }
        let content_type = response
            .headers
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_owned();
        Ok(Media {
            content_type,
            bytes: response.body,
        })
    }

    /// Find what software the server at `origin` runs, and how it is used,
    /// from its NodeInfo: the links at `/.well-known/nodeinfo`, and the
    /// document of the newest schema they name. A link to another host is
    /// not followed, since a server answers only for itself.
    ///
    /// # Errors
    ///
    /// As [`Fetcher::get`], [`FetchError::Status`] when either is not
    /// served, and [`FetchError::Invalid`] when either is not what NodeInfo
    /// says it is.
    pub async fn nodeinfo(&self, origin: &Url) -> Result<NodeInfo, FetchError> {
        self.within(self.ask_nodeinfo(origin)).await
    }

    /// [`Fetcher::nodeinfo`], with no deadline of its own.
    async fn ask_nodeinfo(&self, origin: &Url) -> Result<NodeInfo, FetchError> {
        let links = origin
            .join("/.well-known/nodeinfo")
            .map_err(|error| FetchError::Invalid(error.to_string()))?;
        let links = self.json(&links).await?;
        let mut best: Option<(&str, &str)> = None;
        for link in links
            .get("links")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let (Some(rel), Some(href)) = (
                link.get("rel").and_then(Value::as_str),
                link.get("href").and_then(Value::as_str),
            ) else {
                continue;
            };
            let Some(version) = rel.strip_prefix("http://nodeinfo.diaspora.software/ns/schema/")
            else {
                continue;
            };
            if best.is_none_or(|(newest, _)| newer(version, newest)) {
                best = Some((version, href));
            }
        }
        let (_, href) =
            best.ok_or_else(|| FetchError::Invalid("no NodeInfo schema linked".into()))?;
        let document = origin
            .join(href)
            .map_err(|error| FetchError::Invalid(format!("{href}: {error}")))?;
        if document.host_str() != origin.host_str() {
            return Err(FetchError::Invalid(format!(
                "NodeInfo at {document}, not on {origin}"
            )));
        }
        let document = self.json(&document).await?;
        NodeInfo::from_document(&document)
            .ok_or_else(|| FetchError::Invalid("NodeInfo names no software".into()))
    }

    /// The JSON object at `url`, unsigned: what servers serve to anyone.
    async fn json(&self, url: &Url) -> Result<Value, FetchError> {
        let response = self.follow(url, "application/json", None).await?;
        if !(200..300).contains(&response.status) {
            return Err(FetchError::Status(response.status));
        }
        match serde_json::from_slice(&response.body) {
            Ok(document @ Value::Object(_)) => Ok(document),
            Ok(_) => Err(FetchError::Invalid(format!("{url} is not a JSON object"))),
            Err(error) => Err(FetchError::Json(error)),
        }
    }

    /// [`Fetcher::lookup`], and read what it found into `T`: an actor, a
    /// note, `AnyObject` for whatever it turns out to be. What reading lost
    /// is in [`Read::lost`].
    ///
    /// # Errors
    ///
    /// As [`Fetcher::lookup`], and [`FetchError::Read`] when the document is
    /// not a `T`. What was read is held to the fetcher's [`PayloadLimits`]
    /// too, as [`FetchError::Oversized`]: a context can name `tag` or
    /// `content` anything, so the document as written can be within them
    /// and what it reads as not.
    pub async fn lookup_as<T: FromJson + ToJson>(
        &self,
        url: &Url,
        key: Option<&SenderKey>,
    ) -> Result<Typed<T>, FetchError> {
        let document = self.lookup(url, key).await?;
        let read: Read<T> = read_reporting(&REGISTRY, &document.json).map_err(FetchError::Read)?;
        self.within_limits(&read.value().to_json())?;
        Ok(Typed { document, read })
    }
}

/// Whether NodeInfo schema `version`, such as `2.1`, is newer than `than`.
fn newer(version: &str, than: &str) -> bool {
    let parse = |version: &str| -> Vec<u32> {
        version
            .split('.')
            .map(|part| part.parse().unwrap_or(0))
            .collect()
    };
    parse(version) > parse(than)
}

/// A portable document whose proof held, as the proof covers it: what the
/// document added that no proof signs, such as a `@context` after the one
/// an `eddsa-jcs-2022` proof restates, is not handed on, and its proofs are
/// kept so that it can be verified, and served, again.
fn proven(document: Document, verified: &portable::Verified) -> Document {
    Document {
        json: verified.with_proofs_of(&document.json),
        ..document
    }
}

/// What [`Fetcher::document`] and [`Fetcher::document_at`] ask of a response.
fn establish(response: Response) -> Result<Document, FetchError> {
    if !(200..300).contains(&response.status) {
        return Err(FetchError::Status(response.status));
    }
    let content_type = response
        .headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if !is_activity_content_type(content_type) {
        return Err(FetchError::NotActivityPub(content_type.to_owned()));
    }
    let json: Value = serde_json::from_slice(&response.body).map_err(FetchError::Json)?;
    if !json.is_object() {
        return Err(FetchError::Invalid("not an object".into()));
    }
    let id = json
        .get("id")
        .and_then(Value::as_str)
        .ok_or(FetchError::NoId)?
        .to_owned();
    if !served_by_its_origin(&id, &response.url) {
        return Err(FetchError::CrossOrigin {
            id,
            url: response.url,
        });
    }
    if let Some(author) = foreign_author(&json, &id) {
        return Err(FetchError::ForeignAuthor { id, author });
    }
    Ok(Document {
        id,
        url: response.url,
        json,
    })
}

impl Fetcher {
    /// What [`Fetcher::unverified_json`] and [`Fetcher::unverified_json_at`]
    /// take of a response.
    fn unverified(&self, response: &Response) -> Result<Option<Value>, FetchError> {
        let json = unverified(response)?;
        if let Some(json) = &json {
            self.within_limits(json)?;
        }
        Ok(json)
    }
}

fn unverified(response: &Response) -> Result<Option<Value>, FetchError> {
    if !(200..300).contains(&response.status) {
        return Err(FetchError::Status(response.status));
    }
    let content_type = response
        .headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if response.status != 200 || !is_activity_content_type(content_type) {
        return Ok(None);
    }
    Ok(serde_json::from_slice(&response.body).ok())
}

/// Whether `document`, served by `gateway` without a proof, may be taken
/// as `uri`: it was served from the gateway, not redirected elsewhere, and
/// is one of the collections in `listed` or a page of one.
fn unsecured_collection(
    document: &Document,
    gateway: &str,
    uri: &ApUri,
    listed: &[ApUri],
) -> Result<(), GatewayFailure> {
    if !same_origin(document.url.as_str(), gateway) {
        return Err(GatewayFailure::Mismatch(format!(
            "served from {}, not the gateway",
            document.url
        )));
    }
    let kinds = ["Collection", "OrderedCollection"];
    let pages = ["CollectionPage", "OrderedCollectionPage"];
    if listed.contains(uri) && portable::has_type(&document.json, &kinds) {
        return Ok(());
    }
    if portable::has_type(&document.json, &pages) {
        let part_of = match document.json.get("partOf") {
            Some(Value::String(id)) => Some(id.as_str()),
            Some(Value::Object(object)) => object.get("id").and_then(Value::as_str),
            _ => None,
        };
        if part_of
            .and_then(ApUri::parse)
            .is_some_and(|collection| listed.contains(&collection))
        {
            return Ok(());
        }
        return Err(GatewayFailure::Mismatch(format!(
            "page of {part_of:?}, not of its owner's collection"
        )));
    }
    Err(GatewayFailure::Mismatch(format!(
        "no proof, and not a collection of its owner: {}",
        document.json.get("type").unwrap_or(&Value::Null)
    )))
}

fn same_origin(a: &str, b: &str) -> bool {
    match (Url::parse(a), Url::parse(b)) {
        (Ok(a), Ok(b)) => a.origin() == b.origin(),
        _ => false,
    }
}

/// Whether `id` has the origin of `url`, where it was served from. A
/// portable `id` has a key for its origin, never a host, so it is never
/// vouched for by where it was served.
fn served_by_its_origin(id: &str, url: &Url) -> bool {
    match (Origin::of(id), Origin::of(url.as_str())) {
        (Some(id @ Origin::Web { .. }), Some(served)) => id == served,
        _ => false,
    }
}

/// The first author `document` names, in `attributedTo` or `actor`, that is
/// not on the origin of `id`. A server vouches for what it serves under its
/// own origin, and a note it serves that is attributed to someone elsewhere
/// is its claim, not that someone's.
fn foreign_author(document: &Value, id: &str) -> Option<String> {
    fn ids(value: &Value) -> Vec<&str> {
        match value {
            Value::String(id) => vec![id.as_str()],
            Value::Object(object) => object
                .get("id")
                .and_then(Value::as_str)
                .into_iter()
                .collect(),
            Value::Array(items) => items.iter().flat_map(ids).collect(),
            _ => Vec::new(),
        }
    }
    ["attributedTo", "actor"]
        .iter()
        .filter_map(|key| document.get(*key))
        .flat_map(ids)
        .find(|author| !crate::origin::same_origin(author, id))
        .map(str::to_owned)
}

/// Whether `content_type` is ActivityStreams: `application/activity+json`,
/// or `application/ld+json` with the ActivityStreams profile. Plain JSON is
/// not enough; a server that lets its users upload files would otherwise
/// serve documents in its own name that none of its actors wrote.
#[must_use]
pub fn is_activity_content_type(content_type: &str) -> bool {
    let mut parts = content_type.split(';').map(str::trim);
    let essence = parts.next().unwrap_or_default().to_ascii_lowercase();
    match essence.as_str() {
        "application/activity+json" => true,
        "application/ld+json" => parts.any(|parameter| {
            parameter.split_once('=').is_some_and(|(name, value)| {
                name.trim().eq_ignore_ascii_case("profile")
                    && value
                        .trim()
                        .trim_matches('"')
                        .split_whitespace()
                        .any(|profile| profile == "https://www.w3.org/ns/activitystreams")
            })
        }),
        _ => false,
    }
}

fn headers(accept: &str) -> Result<HeaderMap, FetchError> {
    let mut headers = HeaderMap::new();
    insert(&mut headers, "accept", accept)?;
    Ok(headers)
}

fn insert(headers: &mut HeaderMap, name: &'static str, value: &str) -> Result<(), FetchError> {
    let value = HeaderValue::from_str(value).map_err(|error| FetchError::InvalidHeader {
        name: name.to_owned(),
        error: error.into(),
    })?;
    headers.insert(name, value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn actor(json: Value) -> Document {
        Document {
            id: "https://a.example/alice".into(),
            url: Url::parse("https://a.example/alice").unwrap(),
            json,
        }
    }

    #[test]
    fn an_actor_is_delivered_to_at_its_shared_inbox_if_it_has_one() {
        let inbox = "https://a.example/alice/inbox";
        let shared = "https://a.example/inbox";
        let with = |endpoints: Value| actor(json!({"inbox": inbox, "endpoints": endpoints}));
        let both = with(json!({"sharedInbox": shared}));
        assert_eq!(both.delivery_inbox().unwrap().as_str(), shared);
        assert_eq!(both.inbox().unwrap().as_str(), inbox);
        for endpoints in [
            json!({}),
            Value::Null,
            json!({"sharedInbox": "ap://did:key:z6/inbox"}),
        ] {
            let own = with(endpoints);
            assert_eq!(own.shared_inbox(), None);
            assert_eq!(own.delivery_inbox().unwrap().as_str(), inbox);
        }
        assert_eq!(actor(json!({"type": "Note"})).delivery_inbox(), None);
    }

    #[test]
    fn errors_say_whether_to_try_again_and_keep_their_cause() {
        use std::error::Error as _;

        for status in [400, 404, 410, 451] {
            assert!(FetchError::Status(status).is_permanent(), "{status}");
        }
        for status in [401, 403, 408, 429, 500, 501, 503] {
            assert!(!FetchError::Status(status).is_permanent(), "{status}");
        }
        assert!(!FetchError::Timeout(DEFAULT_DEADLINE).is_permanent());
        let refused = FetchError::Request(RequestError::Refused("10.0.0.1".into()));
        assert!(refused.is_permanent());
        assert!(refused.source().unwrap().is::<RequestError>());

        let tried = |statuses: &[u16]| {
            FetchError::Portable(
                statuses
                    .iter()
                    .map(|status| GatewayError::new("https://g", FetchError::Status(*status)))
                    .collect(),
            )
        };
        assert!(tried(&[404, 410]).is_permanent());
        assert!(!tried(&[404, 503]).is_permanent());
    }

    #[test]
    fn activitystreams_is_recognised_in_either_media_type() {
        for content_type in [
            "application/activity+json",
            "application/activity+json; charset=utf-8",
            "Application/Activity+JSON",
            "application/ld+json; profile=\"https://www.w3.org/ns/activitystreams\"",
            "application/ld+json;profile=https://www.w3.org/ns/activitystreams",
            "application/ld+json; profile=\"https://www.w3.org/ns/activitystreams https://example.com/other\"",
        ] {
            assert!(is_activity_content_type(content_type), "{content_type}");
        }
        for content_type in [
            "",
            "application/json",
            "application/ld+json",
            "application/ld+json; profile=\"https://example.com/other\"",
            "text/html",
        ] {
            assert!(!is_activity_content_type(content_type), "{content_type}");
        }
    }

    /// A sender chooses how large its contexts are, and how many.
    #[test]
    fn the_context_cache_is_bounded_by_what_its_contexts_hold() {
        let cache = ContextCache::default();
        let read = |n: usize, terms: usize| {
            let context: serde_json::Map<String, Value> = (0..terms)
                .map(|term| {
                    let iri = format!("https://a.example/{n}/{term}");
                    (format!("term{term}"), Value::from(iri))
                })
                .collect();
            let document = serde_json::json!({"@context": context, "term0": "x"});
            ojak_jsonld::normalize_with_cache(
                &ojak_jsonld::Registry::default(),
                &document,
                ojak_jsonld::Limits::default(),
                &cache,
            )
        };
        for n in 0..200 {
            read(n, 2_000).unwrap();
        }
        let contexts = cache.0.lock().unwrap();
        assert!(!contexts.map.is_empty());
        assert!(contexts.map.len() < 200);
        assert!(contexts.bytes <= ContextCache::MAX_BYTES);
        let held: usize = contexts
            .map
            .iter()
            .map(|(key, context)| key.len() + context.size())
            .sum();
        assert_eq!(contexts.bytes, held);
    }

    #[test]
    fn an_id_is_vouched_for_only_by_its_own_origin() {
        let url = Url::parse("https://a.example/users/bob").unwrap();
        assert!(served_by_its_origin("https://a.example/users/bob", &url));
        assert!(served_by_its_origin("https://A.example:443/other", &url));
        assert!(!served_by_its_origin("https://b.example/users/bob", &url));
        assert!(!served_by_its_origin("http://a.example/users/bob", &url));
        assert!(!served_by_its_origin(
            "ap://did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2/actor",
            &url
        ));
        assert!(!served_by_its_origin("not an iri", &url));
    }
}
