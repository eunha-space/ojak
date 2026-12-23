//! Who signed a GET: verified only when a dispatcher asks.
//!
//! The checks are the inbox's, for a request without a body: the signature's
//! shape, that it was made for this host and recently, that the key is one its
//! actor publishes, and the signature against the key. Keys are kept in the
//! key-value store, the cache the inbox will share, and a key that no longer
//! verifies is fetched again, since its actor may have rotated it, but no
//! more than once a minute: a request costs its sender nothing to forge.

use super::{BoxFuture, Context, DynKv, Error, OriginRule, authority};
use crate::fetch::{FetchError, Fetcher};
use crate::kv::KvStore;
use crate::sig::SenderKey;
use crate::sig::verification::{self, Policy, PublishedKey, Request};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use url::Url;

type KeyFn<D> =
    Arc<dyn Fn(Context<D>) -> BoxFuture<'static, Result<Option<SenderKey>, Error>> + Send + Sync>;

pub(super) type FetcherFn<D> = Arc<dyn Fn(&D) -> Arc<Fetcher> + Send + Sync>;
pub(super) type KvFn<D> = Arc<dyn Fn(&D) -> Arc<dyn DynKv> + Send + Sync>;
pub(super) type KeyFetchedFn<D> =
    Arc<dyn Fn(Context<D>, Value) -> BoxFuture<'static, ()> + Send + Sync>;
pub(super) type KnownKeyFn<D> = Arc<
    dyn Fn(Context<D>, String) -> BoxFuture<'static, Result<Option<KnownKey>, Error>> + Send + Sync,
>;

/// How long a sender's key is kept once fetched, unless
/// [`SignedFetch::key_ttl`] says otherwise.
pub const DEFAULT_KEY_TTL: Duration = Duration::from_secs(60 * 60);

/// How a federation verifies who signed a request: what it fetches senders'
/// keys with, and where it keeps them. Given to
/// [`Builder::signed_fetch`](super::Builder::signed_fetch).
///
/// ~~~~ rust
/// # use ojak::{client::Client, federation::{Context, SignedFetch}, fetch::Fetcher};
/// # use ojak::{kv::MemoryKvStore, sig::{Scheme, SenderKey}};
/// # use std::{sync::Arc, time::Duration};
/// # #[derive(Clone)]
/// # struct App { key: SenderKey }
/// # let client = Client::new(Default::default()).unwrap();
/// let fetcher = Arc::new(Fetcher::new(client, Scheme::DraftCavage));
/// let keys = SignedFetch::new(fetcher, MemoryKvStore::new())
///     .key_ttl(Duration::from_secs(600))
///     .key(|ctx: Context<App>| async move { Ok(Some(ctx.data().key.clone())) });
/// ~~~~
pub struct SignedFetch<D> {
    pub(super) fetcher: Arc<Fetcher>,
    pub(super) kv: Arc<dyn DynKv>,
    pub(super) key_ttl: Duration,
    pub(super) key_fetches: KeyFetches,
    pub(super) key: Option<KeyFn<D>>,
    pub(super) fetcher_for: Option<FetcherFn<D>>,
    pub(super) kv_for: Option<KvFn<D>>,
    pub(super) known_key: Option<KnownKeyFn<D>>,
    pub(super) key_fetched: Option<KeyFetchedFn<D>>,
}

impl<D> std::fmt::Debug for SignedFetch<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedFetch")
            .field("fetcher", &self.fetcher)
            .field("key_ttl", &self.key_ttl)
            .field("max_fruitless_key_fetches", &self.key_fetches.max)
            .finish_non_exhaustive()
    }
}

impl<D: 'static> SignedFetch<D> {
    /// Fetch senders' keys with `fetcher`, unsigned, and keep them in `kv`
    /// for [`DEFAULT_KEY_TTL`].
    #[must_use]
    pub fn new(fetcher: Arc<Fetcher>, kv: impl KvStore) -> Self {
        Self {
            fetcher,
            kv: Arc::new(kv),
            key_ttl: DEFAULT_KEY_TTL,
            key_fetches: KeyFetches::new(MAX_FRUITLESS_KEY_FETCHES),
            key: None,
            fetcher_for: None,
            kv_for: None,
            known_key: None,
            key_fetched: None,
        }
    }

    /// Keep a key for `ttl` once fetched. One that no longer verifies is
    /// fetched again before then.
    #[must_use]
    pub fn key_ttl(mut self, ttl: Duration) -> Self {
        self.key_ttl = ttl;
        self
    }

    /// Sign what is fetched with the key `key` returns, when there is one:
    /// servers that serve actors only to signed requests, as Mastodon's
    /// authorized-fetch mode does, answer nothing else. Typically an instance
    /// actor's, which such a server can fetch without signing in its turn.
    #[must_use]
    pub fn key<F, Fut>(mut self, key: F) -> Self
    where
        F: Fn(Context<D>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Option<SenderKey>, Error>> + Send + 'static,
    {
        self.key = Some(super::boxed(key));
        self
    }

    /// Let `max` fetches a minute from one host for a sender's key come to
    /// nothing, rather than [`MAX_FRUITLESS_KEY_FETCHES`]. A sender on it
    /// whose key is not held is then answered 503, to try again, until the
    /// minute is over: anyone can name any number of keys on a server, and
    /// each is a fetch from it. A fetch that finds the key a request was
    /// signed with does not count.
    ///
    /// The count is this process's, for this federation, whichever instance
    /// it serves.
    #[must_use]
    pub fn max_fruitless_key_fetches(mut self, max: u32) -> Self {
        self.key_fetches.max = max;
        self
    }

    /// The fetcher for a request's data, in place of the one given to
    /// [`SignedFetch::new`]: an application serving several instances
    /// fetches with each one's own.
    #[must_use]
    pub fn fetcher_for(
        mut self,
        fetcher: impl Fn(&D) -> Arc<Fetcher> + Send + Sync + 'static,
    ) -> Self {
        self.fetcher_for = Some(Arc::new(fetcher));
        self
    }

    /// The key-value store for a request's data, in place of the one given
    /// to [`SignedFetch::new`]: an application serving several instances
    /// keeps each one's cached keys and the activities it has seen in that
    /// instance's own store, such as its own namespace of a shared Redis.
    #[must_use]
    pub fn kv_for<K: KvStore>(mut self, kv: impl Fn(&D) -> Arc<K> + Send + Sync + 'static) -> Self {
        self.kv_for = Some(Arc::new(move |data: &D| -> Arc<dyn DynKv> { kv(data) }));
        self
    }

    /// A key the application already holds for a key ID, tried before the
    /// key-value store and a fetch: an application that stores remote
    /// actors' keys, as Mastodon's schema does, need not fetch them again. A
    /// key that does not verify is fetched fresh.
    #[must_use]
    pub fn known_key<F, Fut>(mut self, known: F) -> Self
    where
        F: Fn(Context<D>, String) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Option<KnownKey>, Error>> + Send + 'static,
    {
        self.known_key = Some(Arc::new(move |context, key_id| {
            Box::pin(known(context, key_id))
        }));
        self
    }

    /// See the document of an actor Ojak fetched for its key, once the key
    /// has verified a request: an application that stores actors stores this
    /// one, so a new actor's first activity does not fetch it twice.
    #[must_use]
    pub fn key_fetched<F, Fut>(mut self, hook: F) -> Self
    where
        F: Fn(Context<D>, Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.key_fetched = Some(Arc::new(move |context, document| {
            Box::pin(hook(context, document))
        }));
        self
    }

    /// The key to sign a fetch with, for a request.
    pub(super) async fn signing_key(
        &self,
        context: Context<D>,
    ) -> Result<Option<SenderKey>, Error> {
        match &self.key {
            Some(key) => key(context).await,
            None => Ok(None),
        }
    }

    /// The fetcher for a request's data.
    pub(super) fn fetcher(&self, data: &D) -> Arc<Fetcher> {
        match &self.fetcher_for {
            Some(fetcher) => fetcher(data),
            None => self.fetcher.clone(),
        }
    }

    /// The key-value store for a request's data.
    pub(super) fn kv(&self, data: &D) -> Arc<dyn DynKv> {
        match &self.kv_for {
            Some(kv) => kv(data),
            None => self.kv.clone(),
        }
    }
}

/// A key the application already holds for a key ID, and the actor that
/// published it.
#[derive(Clone, Debug)]
pub struct KnownKey {
    /// The public key: an RSA key from the actor's `publicKey`, or an Ed25519
    /// one from its `assertionMethod`, which verifies integrity proofs too.
    pub key: PublishedKey,
    /// The actor that published it.
    pub actor: Url,
}

impl KnownKey {
    /// An RSA key, PEM-encoded, as `publicKeyPem` has it.
    #[must_use]
    pub fn rsa(pem: impl Into<String>, actor: Url) -> Self {
        Self {
            key: PublishedKey::RsaPem(pem.into()),
            actor,
        }
    }

    /// An Ed25519 key, as its 32 raw bytes.
    #[must_use]
    pub fn ed25519(key: [u8; 32], actor: Url) -> Self {
        Self {
            key: PublishedKey::Ed25519(key),
            actor,
        }
    }
}

/// How long a key that its actor does not publish, or whose actor is gone,
/// is not looked for again.
const NO_KEY_FOR: Duration = Duration::from_secs(5 * 60);

/// How long a key whose actor could not be reached is not looked for again:
/// short, since the server may be back, and its activities are refused until
/// this passes.
const UNREACHABLE_FOR: Duration = Duration::from_secs(60);

/// How often a key held, or an actor's list of keys, is fetched again because
/// something does not verify with it. The key may have been rotated, which
/// one fetch finds out; without a limit, each forged request would be another
/// fetch from whoever it claims to be from.
const REFRESH_EVERY: Duration = Duration::from_secs(60);

/// Whether what is held for `what`, a key or an actor, may be fetched again
/// now: once in [`REFRESH_EVERY`], of all who ask.
async fn may_refresh<D: Clone + Send + Sync + 'static>(
    context: &Context<D>,
    kv: &Arc<dyn DynKv>,
    what: &str,
) -> bool {
    kv.insert(
        &["ojak", "refreshed", what],
        Value::Bool(true),
        Some(REFRESH_EVERY),
    )
    .await
    .unwrap_or_else(|error| {
        context.report(&Error::from(error));
        true
    })
}

/// A key, as it is cached: the key and the actor that publishes it, and
/// the actor's document when it was just fetched.
struct Published {
    key: PublishedKey,
    actor: Url,
    document: Option<Value>,
}

impl Published {
    fn to_json(&self) -> Value {
        match &self.key {
            PublishedKey::RsaPem(pem) => json!({"pem": pem, "actor": self.actor.as_str()}),
            PublishedKey::Ed25519(bytes) => json!({
                "ed25519": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes),
                "actor": self.actor.as_str(),
            }),
            // A key of a kind this version does not cache reads back as
            // nothing, and is fetched again.
            _ => Value::Null,
        }
    }

    fn from_json(value: &Value) -> Option<Self> {
        let key = match (value.get("pem"), value.get("ed25519")) {
            (Some(pem), _) => PublishedKey::RsaPem(pem.as_str()?.to_owned()),
            (None, Some(bytes)) => PublishedKey::Ed25519(
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, bytes.as_str()?)
                    .ok()?
                    .try_into()
                    .ok()?,
            ),
            (None, None) => return None,
        };
        Some(Self {
            key,
            actor: Url::parse(value.get("actor")?.as_str()?).ok()?,
            document: None,
        })
    }
}

/// How a GET was signed, as [`Context::signing`] tells it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Signing {
    /// Not signed.
    Unsigned,
    /// Signed by this actor, whose published key verifies the signature.
    Verified(Url),
    /// Signed with a key on this host, which [`super::Builder::blocked`]
    /// refuses: nothing was fetched from it, and nothing verified.
    Blocked(String),
    /// Signed, but the signature does not hold, for this reason.
    Invalid(String),
}

pub(super) async fn verify<D: Clone + Send + Sync + 'static>(context: &Context<D>) -> Signing {
    let signed = context.inner.request.as_ref().is_some_and(|info| {
        info.headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("signature"))
    });
    if !signed {
        return Signing::Unsigned;
    }
    match authenticate_signed(context, b"", None, false).await {
        Ok(signer) => Signing::Verified(signer),
        Err(Refusal::Blocked(host)) => Signing::Blocked(host),
        Err(Refusal::Invalid(why)) => Signing::Invalid(why.to_string()),
    }
}

/// Why a signature or a proof was not taken.
#[derive(Debug, Default)]
pub(super) struct Unverified {
    why: String,
    /// Whether that is only for now: its key was not looked for, since
    /// [`KeyFetches`] has no more fetches from its host to give.
    pub(super) held_back: bool,
}

impl std::fmt::Display for Unverified {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

impl From<String> for Unverified {
    fn from(why: String) -> Self {
        Self {
            why,
            held_back: false,
        }
    }
}

impl From<&str> for Unverified {
    fn from(why: &str) -> Self {
        why.to_owned().into()
    }
}

/// Why a signature was not taken, or its key not looked for.
enum Refusal {
    /// Its key is on a blocked host.
    Blocked(String),
    Invalid(Unverified),
}

impl<T: Into<Unverified>> From<T> for Refusal {
    fn from(why: T) -> Self {
        Self::Invalid(why.into())
    }
}

/// How many fetches for keys one host is asked for that come to nothing, in
/// a minute, unless [`SignedFetch::max_fruitless_key_fetches`]
/// says otherwise.
pub const MAX_FRUITLESS_KEY_FETCHES: u32 = 100;

/// How long fetches that came to nothing count against their host.
const FRUITLESS_FOR: Duration = Duration::from_secs(60);

/// Fetches for keys that came to nothing, by the host they were from.
///
/// Anyone can sign a request with a key ID they made up, or with a real
/// actor's and no right to it, and each new one is a fetch from the server it
/// names: enough of them, sent to enough servers, are an attack on that one.
/// What is remembered of each key does not help when no two are the same, so
/// the host's are counted. One that finds the key that was looked for is not,
/// so however many people a large server has, meeting them is not limited.
///
/// The one kind of genuine request whose key is often not there to be found is
/// an actor's own `Delete`, sent when it is already gone, and a server that
/// clears out its accounts sends one for each. Those have a count to
/// themselves, as large, so that they do not hold back anyone else there.
///
/// Counted in this process, for each federation.
pub(super) struct KeyFetches {
    pub(super) max: u32,
    hosts: Mutex<HashMap<Counted, (Instant, u32)>>,
}

/// A host, and whether what is counted is for actors deleting themselves.
type Counted = (String, bool);

/// Whether `document` is an actor's `Delete` of itself.
pub(super) fn is_leaving(document: &Value) -> bool {
    let id = |value: &Value| {
        value
            .as_str()
            .or_else(|| value.get("id").and_then(Value::as_str))
            .map(str::to_owned)
    };
    document.get("type").and_then(Value::as_str) == Some("Delete")
        && document.get("object").and_then(id).is_some()
        && document.get("object").and_then(id) == document.get("actor").and_then(id)
}

/// One fetch from a host, counted as having come to nothing until it is said
/// not to have.
struct KeyFetch<'a> {
    fetches: &'a KeyFetches,
    counted: Counted,
    began: Instant,
}

impl KeyFetches {
    /// How many hosts are counted for at most: anyone can name another.
    const HOSTS: usize = 16_384;

    pub(super) fn new(max: u32) -> Self {
        Self {
            max,
            hosts: Mutex::default(),
        }
    }

    /// Fetch from `host` once more, if it is to be asked again now.
    /// `leaving` when it is for an actor deleting itself.
    fn begin(&self, host: &str, leaving: bool, now: Instant) -> Option<KeyFetch<'_>> {
        let counted = (host.to_owned(), leaving);
        let mut hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        if hosts.len() >= Self::HOSTS && !hosts.contains_key(&counted) {
            hosts.retain(|_, (began, _)| now.duration_since(*began) < FRUITLESS_FOR);
            if hosts.len() >= Self::HOSTS {
                hosts.clear();
            }
        }
        let (began, count) = hosts.entry(counted.clone()).or_insert((now, 0));
        if now.duration_since(*began) >= FRUITLESS_FOR {
            (*began, *count) = (now, 0);
        }
        if *count >= self.max {
            return None;
        }
        *count += 1;
        Some(KeyFetch {
            fetches: self,
            counted,
            began: *began,
        })
    }

    /// [`KeyFetches::begin`] from the host of `url`, or why not.
    fn begin_at(&self, url: &Url, leaving: bool) -> Result<KeyFetch<'_>, Unverified> {
        let host = url.host_str().unwrap_or_default();
        self.begin(host, leaving, Instant::now())
            .ok_or_else(|| Unverified {
                why: format!("too many keys looked for on {host} were not there"),
                held_back: true,
            })
    }
}

impl KeyFetch<'_> {
    /// It found the key it was for.
    fn bore_fruit(self) {
        let mut hosts = self
            .fetches
            .hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some((began, count)) = hosts.get_mut(&self.counted)
            && *began == self.began
        {
            *count = count.saturating_sub(1);
        }
    }
}

/// Who signed the request `context` was made for, carrying `body`: the actor
/// whose published key the signature verifies with, after the signature has
/// been held to the policy. Why not, when it is not.
pub(super) async fn authenticate<D: Clone + Send + Sync + 'static>(
    context: &Context<D>,
    body: &[u8],
    actor: &str,
    leaving: bool,
) -> Result<Url, Unverified> {
    authenticate_signed(context, body, Some(actor), leaving)
        .await
        .map_err(|refusal| match refusal {
            Refusal::Blocked(host) => {
                format!("signed with a key on {host}, which is blocked").into()
            }
            Refusal::Invalid(why) => why,
        })
}

/// The key id the request `context` was made for is signed with, when its key
/// is on a host [`super::Builder::blocked`] refuses: `Ok(None)` for a request
/// that is unsigned, malformed or signed from elsewhere, which the rest of
/// the checks then take up.
///
/// Mastodon's `SignatureVerification#keypair_from_key_id` asks this first of
/// any signed request, and refuses one from such a host with 403 before it
/// looks for the key.
pub(super) async fn blocked_key_id<D: Clone + Send + Sync + 'static>(
    context: &Context<D>,
    body: &[u8],
) -> Result<Option<String>, Error> {
    let Some(blocked) = &context.inner.federation.blocked else {
        return Ok(None);
    };
    let Some(info) = context.inner.request.as_ref() else {
        return Ok(None);
    };
    let headers: Vec<(&str, &str)> = info
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let request = Request {
        method: &info.method,
        path_and_query: &info.path_and_query,
        headers: &headers,
        body,
    };
    let mut refused = None;
    for signature in verification::candidates(&request) {
        let Some(host) = Url::parse(&signature.key_id)
            .ok()
            .and_then(|key| key.host_str().map(str::to_owned))
        else {
            return Ok(None);
        };
        if !blocked(context.clone(), host).await? {
            return Ok(None);
        }
        refused = Some(signature.key_id);
    }
    Ok(refused)
}

async fn authenticate_signed<D: Clone + Send + Sync + 'static>(
    context: &Context<D>,
    body: &[u8],
    actor: Option<&str>,
    leaving: bool,
) -> Result<Url, Refusal> {
    let settings = context
        .inner
        .federation
        .signed_fetch
        .as_ref()
        .ok_or("signed fetches are not configured")?;
    let info = context.inner.request.as_ref().ok_or("no request")?;
    let headers: Vec<(&str, &str)> = info
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let request = Request {
        method: &info.method,
        path_and_query: &info.path_and_query,
        headers: &headers,
        body,
    };
    let candidates = verification::candidates(&request);
    if candidates.is_empty() {
        return Err(verification::parse(&request).err().map_or_else(
            || "no usable signature".into(),
            |error| error.to_string().into(),
        ));
    }
    let canonical = authority(context.origin());
    // An application that maps hosts to origins has said that this one is
    // its. One with a fixed origin answers whatever host it is asked for, so
    // the host asked for says nothing: a request signed for another server
    // and replayed here names that server, and only our own name will do.
    let hosts = match &context.inner.federation.origin {
        OriginRule::PerHost(_) => vec![info.host.as_str(), canonical.as_str()],
        OriginRule::Fixed(_) => vec![canonical.as_str()],
    };
    let policy = Policy::new(&hosts);
    let scheme = context.origin().scheme();
    let now = chrono::Utc::now().timestamp();
    let mut last = Refusal::from("no usable signature");
    let mut forwarder = None;
    let mut checked = Vec::new();
    for signature in &candidates {
        match verification::check(signature, &request, &policy, now) {
            Ok(()) => checked.push(signature),
            Err(error) => last = error.to_string().into(),
        }
    }
    let mut tried = Vec::new();
    for signature in &checked {
        if tried.contains(&signature.key_id.as_str()) {
            continue;
        }
        tried.push(signature.key_id.as_str());
        if let (Some(blocked), Some(host)) = (
            &context.inner.federation.blocked,
            Url::parse(&signature.key_id)
                .ok()
                .and_then(|key| key.host_str().map(str::to_owned)),
        ) {
            match blocked(context.clone(), host.clone()).await {
                Ok(true) => {
                    last = Refusal::Blocked(host);
                    continue;
                }
                Ok(false) => {}
                Err(error) => {
                    context.report(&error);
                    return Err(format!("could not tell whether {host} is blocked").into());
                }
            }
        }
        match find_key(context, settings, &signature.key_id, leaving, |key| {
            checked.iter().any(|candidate| {
                candidate.key_id == signature.key_id
                    && verification::verify_at(candidate, &request, key.as_key(), scheme).is_ok()
            })
        })
        .await
        {
            Ok(signer)
                if actor
                    .is_none_or(|actor| Url::parse(actor).is_ok_and(|actor| actor == signer)) =>
            {
                return Ok(signer);
            }
            Ok(signer) => {
                forwarder.get_or_insert(signer);
            }
            // One held back may yet verify, which is what is to be said of
            // the request, whatever its other signatures came to.
            Err(_) if matches!(&last, Refusal::Invalid(last) if last.held_back) => {}
            Err(error) => last = error.into(),
        }
    }
    forwarder.ok_or(last)
}

/// The actor publishing `key_id`, when the key passes `check`: the copy the
/// application holds first, then a cached one, then one fetched from its
/// actor, since a key that no longer passes may have been rotated.
async fn find_key<D: Clone + Send + Sync + 'static>(
    context: &Context<D>,
    settings: &SignedFetch<D>,
    key_id: &str,
    leaving: bool,
    check: impl Fn(&PublishedKey) -> bool,
) -> Result<Url, Unverified> {
    // A key the application holds is tried first; one that does not verify
    // is fetched fresh below.
    let mut held = false;
    if let Some(known) = &settings.known_key {
        match known(context.clone(), key_id.to_owned()).await {
            Ok(Some(known)) => {
                if check(&known.key) {
                    return Ok(known.actor);
                }
                held = true;
            }
            Ok(None) => {}
            Err(error) => context.report(&error),
        }
    }

    let kv = settings.kv(context.data());
    let cache_key = ["ojak", "key", key_id];
    match kv.get(&cache_key).await {
        Ok(Some(cached)) => match Published::from_json(&cached) {
            Some(published) => {
                if check(&published.key) {
                    return Ok(published.actor);
                }
                held = true;
            }
            None if cached == NO_KEY => {
                return Err(format!("no key {key_id} when last looked for").into());
            }
            None => {}
        },
        Ok(None) => {}
        Err(error) => context.report(&Error::from(error)),
    }
    if held && !may_refresh(context, &kv, key_id).await {
        return Err("the signature does not verify".into());
    }

    let url = Url::parse(key_id).map_err(|error| format!("{key_id}: {error}"))?;
    let fetch = settings.key_fetches.begin_at(&url, leaving)?;
    let published = match fetch_key(context, settings, key_id).await {
        Ok(published) => published,
        Err(NoKey { why, lasting }) => {
            // A key held stays, for its actor may only be out of reach.
            if !held {
                let ttl = if lasting { NO_KEY_FOR } else { UNREACHABLE_FOR };
                if let Err(error) = kv.set(&cache_key, NO_KEY.into(), Some(ttl)).await {
                    context.report(&Error::from(error));
                }
            }
            return Err(why.into());
        }
    };
    let verified = check(&published.key);
    if verified {
        fetch.bore_fruit();
    }
    // A verified key that came with its actor's document, handed to an
    // application that stores actors and gives their keys back through
    // `known_key`, is the application's to keep. Caching it here as well held
    // every new actor's key twice, and in memory for `key_ttl`. A key that
    // does not verify is still cached, so that a run of forged requests does
    // not fetch it again for each one; so is an Ed25519 key, which an
    // application may have nowhere to keep.
    let kept_by_application = verified
        && matches!(published.key, PublishedKey::RsaPem(_))
        && settings.known_key.is_some()
        && settings.key_fetched.is_some()
        && published.document.is_some();
    let cached = if !kept_by_application {
        kv.set(&cache_key, published.to_json(), Some(settings.key_ttl))
            .await
    } else if held {
        // Nor is the key this one replaces to verify anything more.
        kv.delete(&cache_key).await
    } else {
        Ok(())
    };
    if let Err(error) = cached {
        context.report(&Error::from(error));
    }
    if verified {
        // The actor's document, fetched for its key and established as served
        // from its own origin: an application that stores actors stores this
        // one now rather than fetching it again.
        if let (Some(hook), Some(document)) = (&settings.key_fetched, published.document) {
            hook(context.clone(), document).await;
        }
        Ok(published.actor)
    } else {
        Err("the signature does not verify".into())
    }
}

/// Who the Linked Data Signature (`RsaSignature2017`) on `document` says
/// made it: the actor `actor`, when the signature verifies with a key `actor`
/// publishes. Mastodon's `actor_from_verified_ld_signature`, for an activity
/// passed on by a server other than its actor's.
///
/// With it comes the registry the signature was checked over when that is
/// not ojak's own: one holding the contexts the application loaded for it
/// ([`super::Builder::remote_contexts`]).
pub(super) async fn verify_linked_data<D: Clone + Send + Sync + 'static>(
    context: &Context<D>,
    document: &Value,
    actor: &str,
) -> Result<(Url, Option<ojak_jsonld::Registry>), String> {
    use crate::sig::linked_data::Signed;

    let settings = context
        .inner
        .federation
        .signed_fetch
        .as_ref()
        .ok_or("signed fetches are not configured")?;
    let Some(creator) = crate::sig::linked_data::creator(document) else {
        return Err("no RsaSignature2017".into());
    };
    // A key on a blocked server is neither looked for nor fetched, as
    // Mastodon checks `domain_not_allowed?` on the signature's creator.
    if let (Some(blocked), Some(host)) = (
        &context.inner.federation.blocked,
        Url::parse(creator)
            .ok()
            .and_then(|key| key.host_str().map(str::to_owned)),
    ) {
        match blocked(context.clone(), host.clone()).await {
            Ok(true) => return Err(format!("signed with a key on {host}, which is blocked")),
            Ok(false) => {}
            Err(error) => {
                context.report(&error);
                return Err(format!("could not tell whether {host} is blocked"));
            }
        }
    }
    // Contexts ojak does not ship are loaded, as Mastodon's document loader
    // fetches them, only for a creator on a server that is not blocked.
    let registry = match &context.inner.federation.remote_contexts {
        Some(remote) => {
            crate::contexts::resolve(&crate::fetch::REGISTRY, document, remote.limits, |iri| {
                (remote.load)(context.clone(), iri)
            })
            .await
            .map_err(|error| error.to_string())?
        }
        None => None,
    };
    let signed = Signed::read(
        registry.as_ref().unwrap_or(&crate::fetch::REGISTRY),
        document,
        chrono::Utc::now().timestamp(),
    )
    .map_err(|error| error.to_string())?;
    let signer = find_key(
        context,
        settings,
        signed.creator(),
        is_leaving(document),
        |key| match key {
            PublishedKey::RsaPem(pem) => signed.verify(pem).is_ok(),
            _ => false,
        },
    )
    .await
    .map_err(|unverified| unverified.to_string())?;
    if signer.as_str() != actor {
        return Err(format!("signed by {signer}, not {actor}"));
    }
    Ok((signer, registry))
}

/// Who an FEP-8b32 integrity proof on `document` says made it: the actor
/// `actor`, when the proof verifies with a key the actor lists as an
/// `assertionMethod` and that key is on the actor's origin. With it comes
/// what the proof covers, which is what is to be read of `document`
/// ([`integrity::verified_by_integrity_proof`](crate::sig::integrity::verified_by_integrity_proof)).
pub(super) async fn prove<D: Clone + Send + Sync + 'static>(
    context: &Context<D>,
    document: &Value,
    actor: &str,
) -> Result<(Url, Value), Unverified> {
    use crate::sig::integrity;

    let settings = context
        .inner
        .federation
        .signed_fetch
        .as_ref()
        .ok_or("signed fetches are not configured")?;
    // The proofs by keys on the actor's origin are tried, in order; a
    // document may carry one per suite, or one by a key its actor no longer
    // lists beside one by the key it does. Each costs a canonicalization and
    // a hash of the whole document, so no more are tried than of a portable
    // document's, however many it carries.
    let now = chrono::Utc::now().timestamp();
    let proofs: Vec<_> = integrity::integrity_proofs(document, now)
        .into_iter()
        .filter(|(_, _, method)| crate::origin::same_origin(method, actor))
        .take(crate::portable::MAX_PROOFS)
        .collect();
    if proofs.is_empty() {
        return Err(format!("no usable integrity proof by a key on {actor}'s origin").into());
    }
    let sender = Url::parse(actor).map_err(|error| error.to_string())?;
    // A key the application holds first, as for a signature.
    let mut held = false;
    if let Some(known) = &settings.known_key {
        for (proof, _, method) in &proofs {
            let known = match known(context.clone(), method.clone()).await {
                Ok(Some(known)) if known.actor == sender => known,
                Ok(_) => continue,
                Err(error) => {
                    context.report(&error);
                    continue;
                }
            };
            let PublishedKey::Ed25519(bytes) = known.key else {
                continue;
            };
            held = true;
            let key = integrity::PublicKey::Ed25519(Box::new(bytes));
            if let Ok(covered) = integrity::verified_by_integrity_proof(document, proof, &key) {
                return Ok((sender, covered));
            }
        }
    }
    // Then the keys the actor listed when it was last fetched, kept as it
    // lists them, so that one that has expired since is not used.
    let check = |listed: &Value| {
        let mut why = String::new();
        for (proof, _, method) in &proofs {
            let Some(multibase) = assertion_method(listed, method, now) else {
                why = format!("{actor} does not list {method} as a usable assertionMethod");
                continue;
            };
            let verified = integrity::decode_multikey(&multibase).and_then(|public_key| {
                integrity::verified_by_integrity_proof(document, proof, &public_key)
            });
            match verified {
                Ok(covered) => return Ok(covered),
                Err(error) => why = error.to_string(),
            }
        }
        Err(why)
    };
    let kv = settings.kv(context.data());
    let cache_key = ["ojak", "assertion", actor];
    let mut why = format!("{actor}'s keys were just fetched, and the proof is by none of them");
    match kv.get(&cache_key).await {
        Ok(Some(cached)) if cached == NO_KEY => {
            return Err(format!("{actor} could not be fetched when last tried").into());
        }
        Ok(Some(listed)) => {
            match check(&listed) {
                Ok(covered) => return Ok((sender, covered)),
                Err(error) => why = error,
            }
            held = true;
        }
        Ok(None) => {}
        Err(error) => context.report(&Error::from(error)),
    }
    if held && !may_refresh(context, &kv, actor).await {
        return Err(why.into());
    }
    let fetch = settings
        .key_fetches
        .begin_at(&sender, is_leaving(document))?;

    let key = match settings.signing_key(context.clone()).await {
        Ok(key) => key,
        Err(error) => {
            context.report(&error);
            None
        }
    };
    let fetched = settings
        .fetcher(context.data())
        .document_at(&sender, key.as_ref())
        .await;
    // Whether or not it lists the key: the next proof by one it does not is
    // not another fetch.
    let (cached, ttl) = match &fetched {
        Ok(fetched) => (
            Some(json!({
                "assertionMethod": fetched.json.get("assertionMethod").unwrap_or(&Value::Null),
            })),
            settings.key_ttl,
        ),
        Err(_) if held => (None, UNREACHABLE_FOR),
        Err(error) if is_lasting(error) => (Some(NO_KEY.into()), NO_KEY_FOR),
        Err(_) => (Some(NO_KEY.into()), UNREACHABLE_FOR),
    };
    if let Some(cached) = cached
        && let Err(error) = kv.set(&cache_key, cached, Some(ttl)).await
    {
        context.report(&Error::from(error));
    }
    let fetched = fetched.map_err(|error| error.to_string())?;
    let covered = check(&fetched.json)?;
    fetch.bore_fruit();
    Ok((sender, covered))
}

/// Fetch an activity forwarded by a server other than its actor's from
/// where its `id` says it lives, and establish it there: served from its own
/// origin, by the actor the forwarded copy named. What comes back is the
/// activity to process, and its actor; the forwarded copy was only a claim.
pub(super) async fn establish<D: Clone + Send + Sync + 'static>(
    context: &Context<D>,
    document: &Value,
    actor: &str,
) -> Result<(Value, Url), String> {
    let settings = context
        .inner
        .federation
        .signed_fetch
        .as_ref()
        .ok_or("signed fetches are not configured")?;
    let id = document
        .get("id")
        .and_then(Value::as_str)
        .ok_or("a forwarded activity with no id cannot be fetched")?;
    let url = Url::parse(id).map_err(|error| format!("{id}: {error}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!("{id} cannot be fetched from its origin"));
    }
    let key = match settings.signing_key(context.clone()).await {
        Ok(key) => key,
        Err(error) => {
            context.report(&error);
            None
        }
    };
    let fetched = settings
        .fetcher(context.data())
        .document_at(&url, key.as_ref())
        .await
        .map_err(|error| format!("{id}: {error}"))?;
    if super::inbox::actor_of(&fetched.json) != Some(actor) {
        return Err(format!("{id} as its origin serves it is not by {actor}"));
    }
    let actor = Url::parse(actor).map_err(|error| error.to_string())?;
    Ok((fetched.json, actor))
}

/// The `publicKeyMultibase` of the `assertionMethod` `method` an actor lists,
/// unless it is revoked or expired at `now`.
fn assertion_method(actor: &Value, method: &str, now: i64) -> Option<String> {
    let methods = match actor.get("assertionMethod")? {
        Value::Array(items) => items.iter().collect(),
        item => vec![item],
    };
    methods.into_iter().find_map(|item| {
        (item.get("id").and_then(Value::as_str) == Some(method)
            && verification::multikey_is_usable(item, Some(now)))
        .then(|| item.get("publicKeyMultibase")?.as_str().map(str::to_owned))
        .flatten()
    })
}

/// What is cached for a key looked for and not found, or an actor whose keys
/// could not be read, for as long as it is not looked for again.
const NO_KEY: &str = "none";

/// Why a key was not found.
struct NoKey {
    why: String,
    /// Whether looking again soon would find the same.
    lasting: bool,
}

/// Whether fetching again soon would fail the same way: what was served is
/// not what was asked for, or the server says there is nothing there.
fn is_lasting(error: &FetchError) -> bool {
    match error {
        FetchError::Status(status) => {
            (400..500).contains(status) && !matches!(status, 401 | 403 | 408 | 429)
        }
        FetchError::Request(_) | FetchError::Timeout(_) | FetchError::Signing(_) => false,
        _ => true,
    }
}

/// Fetch the actor the key ID points at, and read the key from it if the
/// actor publishes it as its own.
async fn fetch_key<D: Clone + Send + Sync + 'static>(
    context: &Context<D>,
    settings: &SignedFetch<D>,
    key_id: &str,
) -> Result<Published, NoKey> {
    let lasting = |why: String| NoKey { why, lasting: true };
    let unpublished = || lasting(format!("no key {key_id} published by its actor"));
    let owner = Url::parse(verification::key_owner(key_id))
        .map_err(|error| lasting(format!("{key_id}: {error}")))?;
    let key = match settings.signing_key(context.clone()).await {
        Ok(key) => key,
        Err(error) => {
            context.report(&error);
            None
        }
    };
    let document = settings
        .fetcher(context.data())
        .document(&owner, key.as_ref())
        .await
        .map_err(|error| NoKey {
            lasting: is_lasting(&error),
            why: format!("no key {key_id}: {error}"),
        })?;
    // A redirect may lead from a key's id to its actor, but not to another
    // server's: an actor answers only for the keys on its own host.
    if !crate::origin::same_host(&document.id, key_id) {
        return Err(unpublished());
    }
    let key =
        verification::published_key_at(&document.json, key_id, chrono::Utc::now().timestamp())
            .ok_or_else(unpublished)?;
    Ok(Published {
        key,
        actor: Url::parse(&document.id).map_err(|_| unpublished())?,
        document: Some(document.json),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_is_asked_again_when_its_minute_is_over() {
        let fetches = KeyFetches::new(2);
        let start = Instant::now();
        assert!(fetches.begin("a.example", false, start).is_some());
        assert!(fetches.begin("a.example", false, start).is_some());
        assert!(fetches.begin("a.example", false, start).is_none());
        assert!(fetches.begin("b.example", false, start).is_some());
        let later = start + FRUITLESS_FOR;
        assert!(fetches.begin("a.example", false, later).is_some());
    }

    #[test]
    fn a_fetch_that_found_its_key_is_not_counted() {
        let fetches = KeyFetches::new(1);
        let start = Instant::now();
        for _ in 0..10 {
            fetches
                .begin("a.example", false, start)
                .unwrap()
                .bore_fruit();
        }
        // One from the minute before takes nothing from this one's count.
        let old = fetches.begin("a.example", false, start).unwrap();
        let later = start + FRUITLESS_FOR;
        assert!(fetches.begin("a.example", false, later).is_some());
        old.bore_fruit();
        assert!(fetches.begin("a.example", false, later).is_none());
    }

    #[test]
    fn hosts_made_up_do_not_fill_the_memory() {
        let fetches = KeyFetches::new(1);
        let start = Instant::now();
        for n in 0..KeyFetches::HOSTS + 10 {
            assert!(
                fetches
                    .begin(&format!("{n}.example"), false, start)
                    .is_some()
            );
        }
        assert!(fetches.hosts.lock().unwrap().len() <= KeyFetches::HOSTS);
    }
}
