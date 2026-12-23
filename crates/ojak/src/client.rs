//! The HTTP client every request Ojak sends goes through.
//!
//! An ActivityPub server fetches and posts to URLs other servers name, so
//! anything that reaches its network is reachable by anyone who can name a
//! URL. This client refuses the addresses a public server has no business
//! contacting — loopback, private, link-local, shared and reserved ranges —
//! and it decides on the addresses DNS returns, after resolution, so that a
//! name that passed a check cannot be pointed somewhere else before the
//! connection is made. Literal IP addresses in a URL, and every hop of a
//! redirect, are checked the same way.
//!
//! An application running against a peer on its own network, in development
//! or tests, allows that network explicitly with
//! [`ClientConfig::allow_private`].
//!
//! The client ignores the `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY`
//! environment variables: a proxy resolves the names it is given itself, so
//! one picked up from the environment would take every name past the check
//! on its addresses. An application that has to send through a proxy names
//! it with [`ClientConfig::proxy`], knowing what that gives up.

use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Method, StatusCode};
use ipnet::IpNet;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use url::Url;

/// How the client behaves.
#[derive(Clone, Debug)]
pub struct ClientConfig {
    /// Networks the client may reach although they are not public.
    pub allow_private: Vec<IpNet>,
    /// The `User-Agent` sent with every request.
    pub user_agent: String,
    /// How long a connection may take to open.
    pub connect_timeout: Duration,
    /// How long a whole request may take, response included.
    pub timeout: Duration,
    /// The largest response body read; a longer one is an error.
    pub max_response_bytes: usize,
    /// How many redirects a GET follows.
    pub max_redirects: usize,
    /// How long a connection is kept open, unused, for another request to
    /// the same host.
    pub pool_idle_timeout: Duration,
    /// How many unused connections are kept open to one host.
    ///
    /// A fan-out sends to thousands of hosts once each, and every connection
    /// kept for reuse is a socket and its buffers: left unbounded, as the
    /// HTTP client's defaults leave it, a post to 9,258 servers held 3,900
    /// sockets and 370 MiB. Mastodon closes a connection after 30 seconds
    /// idle and keeps 512 at most.
    pub pool_max_idle_per_host: usize,
    /// A proxy every request goes through, such as `http://10.0.0.5:3128`:
    /// none unless given, and never one from the environment.
    ///
    /// A proxy resolves the names it is asked for itself, so the check on
    /// the addresses a name resolves to is not made for a request sent
    /// through one: only a literal address in a URL, and each redirect's
    /// URL, are still checked. Refusing private addresses is then the
    /// proxy's to do. The proxy's own address is checked as any other, so
    /// one on a private network is allowed with
    /// [`ClientConfig::allow_private`] or named by its literal address.
    pub proxy: Option<Url>,
    /// How long the addresses a name resolved to are reused before it is
    /// resolved again; zero resolves every connection's name afresh.
    ///
    /// The cache is the process's, shared by every client in it: a process
    /// serving several instances sends them to the same servers, and a
    /// fan-out to thousands of hosts otherwise resolves each one again for
    /// every connection it opens. Each client still refuses the addresses
    /// its own [`allow_private`](Self::allow_private) does not allow, as
    /// they are taken from the cache. A failed lookup is not kept.
    pub dns_cache_ttl: Duration,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            allow_private: Vec::new(),
            user_agent: concat!("ojak/", env!("CARGO_PKG_VERSION")).to_owned(),
            connect_timeout: Duration::from_secs(10),
            timeout: Duration::from_secs(30),
            max_response_bytes: 1024 * 1024,
            max_redirects: 3,
            pool_idle_timeout: Duration::from_secs(10),
            pool_max_idle_per_host: 2,
            proxy: None,
            dns_cache_ttl: Duration::from_secs(30),
        }
    }
}

/// Why a request was not answered.
#[derive(Debug)]
#[non_exhaustive]
pub enum RequestError {
    /// The URL is not an `http` or `https` URL with a host, or it carries
    /// a username or a password, which are left out of what this carries.
    InvalidUrl(String),
    /// The URL's host is, or resolves only to, an address the client
    /// refuses.
    Refused(String),
    /// The response was larger than [`ClientConfig::max_response_bytes`].
    TooLarge,
    /// The connection failed, timed out, or broke.
    Network(NetworkError),
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(url) => write!(f, "not a URL Ojak will request: {url}"),
            Self::Refused(why) => write!(f, "refused: {why}"),
            Self::TooLarge => f.write_str("response too large"),
            Self::Network(error) => write!(f, "network: {error}"),
        }
    }
}

impl std::error::Error for RequestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Network(error) => Some(error),
            _ => None,
        }
    }
}

/// A connection that failed, timed out, or broke: what
/// [`RequestError::Network`] carries. What the HTTP library said is its
/// [`source`](std::error::Error::source).
#[derive(Debug)]
pub struct NetworkError(reqwest::Error);

impl NetworkError {
    /// Whether the request timed out.
    #[must_use]
    pub fn is_timeout(&self) -> bool {
        self.0.is_timeout()
    }

    /// Whether no connection could be made.
    #[must_use]
    pub fn is_connect(&self) -> bool {
        self.0.is_connect()
    }
}

impl fmt::Display for NetworkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for NetworkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// A response, read in full.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// The response's headers.
    pub headers: HeaderMap,
    /// Where the response came from, after any redirects.
    pub url: Url,
    /// The body, no larger than [`ClientConfig::max_response_bytes`].
    pub body: Vec<u8>,
}

/// The guarded client. Cheap to clone; clones share a connection pool.
#[derive(Clone, Debug)]
pub struct Client {
    get: reqwest::Client,
    /// Follows no redirect.
    direct: reqwest::Client,
    config: Arc<ClientConfig>,
}

impl Client {
    /// Build a client.
    ///
    /// # Errors
    ///
    /// When the TLS backend cannot be initialised.
    pub fn new(config: ClientConfig) -> Result<Self, RequestError> {
        let config = Arc::new(config);
        let resolver = Arc::new(GuardedResolver {
            allow: config.allow_private.clone(),
            ttl: config.dns_cache_ttl,
        });
        let proxy = config
            .proxy
            .as_ref()
            .map(|url| reqwest::Proxy::all(url.as_str()))
            .transpose()
            .map_err(|error| RequestError::Network(NetworkError(error)))?;
        let builder = || {
            let builder = reqwest::Client::builder()
                .user_agent(config.user_agent.clone())
                .connect_timeout(config.connect_timeout)
                .timeout(config.timeout)
                .pool_idle_timeout(config.pool_idle_timeout)
                .pool_max_idle_per_host(config.pool_max_idle_per_host)
                .dns_resolver(resolver.clone());
            // Never a proxy from the environment: it would resolve names
            // past the guarded resolver.
            match &proxy {
                Some(proxy) => builder.proxy(proxy.clone()),
                None => builder.no_proxy(),
            }
        };
        let redirect_config = config.clone();
        let get = builder()
            .redirect(reqwest::redirect::Policy::custom(move |attempt| {
                if attempt.previous().len() > redirect_config.max_redirects {
                    return attempt.error("too many redirects");
                }
                // Not from `https` to plain `http`, as `Fetcher::get` refuses
                // it: what was asked for over TLS is not taken without it.
                if attempt
                    .previous()
                    .last()
                    .is_some_and(|previous| previous.scheme() == "https")
                    && attempt.url().scheme() != "https"
                {
                    let why = format!("redirect from https to {}", attempt.url());
                    return attempt.error(Refused(why));
                }
                match validate_url(attempt.url(), &redirect_config.allow_private) {
                    Ok(()) => attempt.follow(),
                    Err(RequestError::Refused(why)) => attempt.error(Refused(why)),
                    // Being sent somewhere Ojak will not go is a refusal: no
                    // retry would be redirected anywhere else.
                    Err(RequestError::InvalidUrl(url)) => {
                        attempt.error(Refused(format!("redirect to {url}")))
                    }
                    Err(error) => attempt.error(error.to_string()),
                }
            }))
            .build()
            .map_err(|error| RequestError::Network(NetworkError(error)))?;
        // A delivery is not redirected: the inbox is where the signature says
        // it is going, and a redirected POST would carry the body elsewhere.
        // A signed GET follows its redirects itself, signing each hop for
        // where it goes.
        let direct = builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| RequestError::Network(NetworkError(error)))?;
        Ok(Self {
            get,
            direct,
            config,
        })
    }

    /// The configuration the client was built with.
    #[must_use]
    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    /// GET `url`, following redirects.
    ///
    /// # Errors
    ///
    /// When the URL or an address is refused, the response is too large, or
    /// the request fails. A response with any status is `Ok`.
    pub async fn get(&self, url: &Url, headers: HeaderMap) -> Result<Response, RequestError> {
        validate_url(url, &self.config.allow_private)?;
        let response = self
            .get
            .get(url.clone())
            .headers(headers)
            .send()
            .await
            .map_err(classify)?;
        self.read(response).await
    }

    /// GET `url` without following a redirect: a 3xx is the response.
    ///
    /// # Errors
    ///
    /// As [`Client::get`].
    pub async fn get_direct(
        &self,
        url: &Url,
        headers: HeaderMap,
    ) -> Result<Response, RequestError> {
        validate_url(url, &self.config.allow_private)?;
        let response = self
            .direct
            .get(url.clone())
            .headers(headers)
            .send()
            .await
            .map_err(classify)?;
        self.read(response).await
    }

    /// POST `body` to `url`, without following redirects.
    ///
    /// # Errors
    ///
    /// As [`Client::get`].
    pub async fn post(
        &self,
        url: &Url,
        headers: HeaderMap,
        body: Vec<u8>,
    ) -> Result<Response, RequestError> {
        validate_url(url, &self.config.allow_private)?;
        let response = self
            .direct
            .post(url.clone())
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(classify)?;
        self.read(response).await
    }

    /// [`Client::post`], for a sender that wants to know what the server made
    /// of the request more than what it said of it: the status is what counts,
    /// so a body that is too large, cut short or slow to come does not turn a
    /// request the server accepted into one that failed. A success's body is
    /// not returned; it is read, for a moment, only for the connection to be
    /// used again.
    pub(crate) async fn post_for_status(
        &self,
        url: &Url,
        headers: HeaderMap,
        body: Vec<u8>,
    ) -> Result<Response, RequestError> {
        validate_url(url, &self.config.allow_private)?;
        let response = self
            .direct
            .post(url.clone())
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(classify)?;
        let mut answered = Response {
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            url: response.url().clone(),
            body: Vec::new(),
        };
        let read = tokio::time::timeout(Duration::from_secs(2), self.read(response)).await;
        if let Ok(Ok(read)) = read
            && !(200..300).contains(&answered.status)
        {
            answered.body = read.body;
        }
        Ok(answered)
    }

    /// A request to `url`, following redirects, for the application to add
    /// to, send and read itself: a GET of something that is not a document,
    /// such as a link's preview or a media file, whose body may be large and
    /// is better read as a stream than all at once.
    ///
    /// The request goes through the same guard as every other, `url` here
    /// and each address and redirect when it is sent, with the client's
    /// connect and overall timeouts, either of which the builder may
    /// shorten. Nothing bounds the body but how the caller reads it:
    /// [`ClientConfig::max_response_bytes`] applies only to what the client
    /// reads in full. An error from sending it converts into a
    /// [`RequestError`], a refusal included.
    ///
    /// # Errors
    ///
    /// When `url` is refused, as [`validate_url`].
    pub fn request(&self, method: Method, url: &Url) -> Result<RequestBuilder, RequestError> {
        validate_url(url, &self.config.allow_private)?;
        Ok(RequestBuilder(self.get.request(method, url.clone())))
    }

    async fn read(&self, mut response: reqwest::Response) -> Result<Response, RequestError> {
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let url = response.url().clone();
        let limit = self.config.max_response_bytes;
        if response
            .content_length()
            .is_some_and(|length| length > limit as u64)
        {
            return Err(RequestError::TooLarge);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(classify)? {
            if body.len() + chunk.len() > limit {
                return Err(RequestError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Response {
            status,
            headers,
            url,
            body,
        })
    }
}

/// A request [`Client::request`] made, for the caller to add headers, a
/// body or a shorter timeout to before it [sends](RequestBuilder::send) it.
#[derive(Debug)]
#[must_use = "a request does nothing until it is sent"]
pub struct RequestBuilder(reqwest::RequestBuilder);

impl RequestBuilder {
    /// Add a header. A name or value that is not a valid header makes
    /// [`send`](Self::send) fail.
    pub fn header<K, V>(self, name: K, value: V) -> Self
    where
        HeaderName: TryFrom<K>,
        <HeaderName as TryFrom<K>>::Error: Into<http::Error>,
        HeaderValue: TryFrom<V>,
        <HeaderValue as TryFrom<V>>::Error: Into<http::Error>,
    {
        Self(self.0.header(name, value))
    }

    /// Add every header in `headers`.
    pub fn headers(self, headers: HeaderMap) -> Self {
        Self(self.0.headers(headers))
    }

    /// Send `body` with the request.
    pub fn body(self, body: impl Into<Vec<u8>>) -> Self {
        Self(self.0.body(body.into()))
    }

    /// Give up on the whole request after `timeout`, if that is sooner than
    /// the client's own [`ClientConfig::timeout`].
    pub fn timeout(self, timeout: Duration) -> Self {
        Self(self.0.timeout(timeout))
    }

    /// Send the request, and wait for the response's head; the body is read
    /// from the [`StreamingResponse`].
    ///
    /// # Errors
    ///
    /// [`RequestError::Refused`] when an address or a redirect is refused,
    /// and [`RequestError::Network`] when the request fails otherwise.
    pub async fn send(self) -> Result<StreamingResponse, RequestError> {
        self.0.send().await.map(StreamingResponse).map_err(classify)
    }
}

/// A response whose body has not been read yet: what
/// [`RequestBuilder::send`] answers with. Nothing bounds the body but how
/// the caller reads it.
#[derive(Debug)]
pub struct StreamingResponse(reqwest::Response);

impl StreamingResponse {
    /// The status code.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        self.0.status()
    }

    /// The response's headers.
    #[must_use]
    pub fn headers(&self) -> &HeaderMap {
        self.0.headers()
    }

    /// Where the response came from, after any redirects.
    #[must_use]
    pub fn url(&self) -> &Url {
        self.0.url()
    }

    /// The body's length, when the response says it.
    #[must_use]
    pub fn content_length(&self) -> Option<u64> {
        self.0.content_length()
    }

    /// The body's next chunk, or `None` at its end.
    ///
    /// # Errors
    ///
    /// [`RequestError::Network`] when the connection breaks or times out.
    pub async fn chunk(&mut self) -> Result<Option<Vec<u8>>, RequestError> {
        match self.0.chunk().await {
            Ok(chunk) => Ok(chunk.map(Vec::from)),
            Err(error) => Err(classify(error)),
        }
    }

    /// The whole body, if it is no larger than `limit` bytes.
    ///
    /// # Errors
    ///
    /// [`RequestError::TooLarge`] past `limit`, and
    /// [`RequestError::Network`] when the connection breaks or times out.
    pub async fn bytes(mut self, limit: usize) -> Result<Vec<u8>, RequestError> {
        if self
            .content_length()
            .is_some_and(|length| length > limit as u64)
        {
            return Err(RequestError::TooLarge);
        }
        let mut body = Vec::new();
        while let Some(chunk) = self.chunk().await? {
            if body.len() + chunk.len() > limit {
                return Err(RequestError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}

/// A refusal from the resolver or a redirect surfaces inside reqwest's error;
/// bring it back out as what it is.
fn classify(error: reqwest::Error) -> RequestError {
    let mut source: Option<&dyn std::error::Error> = Some(&error);
    while let Some(current) = source {
        if let Some(refused) = current.downcast_ref::<Refused>() {
            return RequestError::Refused(refused.0.clone());
        }
        source = current.source();
    }
    RequestError::Network(NetworkError(error))
}

/// A refusal, carried through reqwest's error types from the resolver or the
/// redirect policy.
#[derive(Debug)]
struct Refused(String);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "refused: {}", self.0)
    }
}

impl std::error::Error for Refused {}

/// Check a URL before requesting it: its scheme, and its host when the host
/// is a literal address, which DNS never sees.
///
/// Every request [`Client`] sends is checked with this first, and a name is
/// checked on the addresses it resolves to when the connection is made; an
/// application that sends a request some other way, or wants to refuse a URL
/// before it gets that far, checks it here against the same `allow` list.
///
/// # Errors
///
/// [`RequestError::InvalidUrl`] when the URL is not `http` or `https` with a
/// host, or carries a username or a password, and [`RequestError::Refused`]
/// when its host is an address neither public nor in `allow`.
pub fn validate_url(url: &Url, allow: &[IpNet]) -> Result<(), RequestError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(RequestError::InvalidUrl(url.to_string()));
    }
    // Credentials in a URL another server named would be sent to it as
    // Basic authentication, and kept in every log line the URL is written
    // to; Fedify refuses them too. The error leaves them out.
    if !url.username().is_empty() || url.password().is_some() {
        let mut redacted = url.clone();
        let _ = redacted.set_username("");
        let _ = redacted.set_password(None);
        return Err(RequestError::InvalidUrl(format!(
            "{redacted} (with credentials)"
        )));
    }
    match url.host() {
        None => Err(RequestError::InvalidUrl(url.to_string())),
        Some(url::Host::Ipv4(address)) => check_address(IpAddr::V4(address), allow),
        Some(url::Host::Ipv6(address)) => check_address(IpAddr::V6(address), allow),
        Some(url::Host::Domain(_)) => Ok(()),
    }
}

fn check_address(address: IpAddr, allow: &[IpNet]) -> Result<(), RequestError> {
    if permitted(address, allow) {
        Ok(())
    } else {
        Err(RequestError::Refused(format!(
            "{address} is not a public address"
        )))
    }
}

fn permitted(address: IpAddr, allow: &[IpNet]) -> bool {
    is_public(address) || allow.iter().any(|network| network.contains(&address))
}

/// Resolves names and drops every address the client refuses, so the
/// connection is made only to an address that passed the check.
struct GuardedResolver {
    allow: Vec<IpNet>,
    ttl: Duration,
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let allow = self.allow.clone();
        let ttl = self.ttl;
        Box::pin(async move {
            let host = name.as_str().to_owned();
            let resolved = DNS
                .lookup(&host, ttl, |host| async move {
                    tokio::net::lookup_host((host.as_str(), 0))
                        .await
                        .map(Iterator::collect)
                })
                .await?;
            let addresses: Vec<SocketAddr> = resolved
                .iter()
                .copied()
                .filter(|address| permitted(address.ip(), &allow))
                .collect();
            if addresses.is_empty() {
                return Err(
                    Box::new(Refused(format!("{host} resolves to no public address")))
                        as Box<dyn std::error::Error + Send + Sync>,
                );
            }
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

/// The most names [`DNS`] keeps; past it, the stale entries go, and if every
/// entry is fresh, all of them.
const DNS_CACHE_ENTRIES: usize = 8192;

/// What names resolved to, before any client's check, for every client in
/// the process ([`ClientConfig::dns_cache_ttl`]).
static DNS: std::sync::LazyLock<DnsCache> = std::sync::LazyLock::new(DnsCache::default);

type DnsEntries = std::collections::HashMap<String, (std::time::Instant, Arc<[SocketAddr]>)>;

#[derive(Default)]
struct DnsCache {
    entries: std::sync::Mutex<DnsEntries>,
}

impl DnsCache {
    /// `host`'s addresses: kept ones younger than `ttl`, or else what
    /// `resolve` finds, kept when it found any.
    async fn lookup<F, Fut>(
        &self,
        host: &str,
        ttl: Duration,
        resolve: F,
    ) -> std::io::Result<Arc<[SocketAddr]>>
    where
        F: FnOnce(String) -> Fut,
        Fut: std::future::Future<Output = std::io::Result<Vec<SocketAddr>>>,
    {
        if !ttl.is_zero()
            && let Some(addresses) = self.fresh(host, ttl)
        {
            return Ok(addresses);
        }
        let addresses: Arc<[SocketAddr]> = resolve(host.to_owned()).await?.into();
        if !ttl.is_zero() && !addresses.is_empty() {
            self.keep(host, Arc::clone(&addresses), ttl);
        }
        Ok(addresses)
    }

    fn fresh(&self, host: &str, ttl: Duration) -> Option<Arc<[SocketAddr]>> {
        let entries = self.entries.lock().ok()?;
        entries
            .get(host)
            .filter(|(at, _)| at.elapsed() < ttl)
            .map(|(_, addresses)| Arc::clone(addresses))
    }

    fn keep(&self, host: &str, addresses: Arc<[SocketAddr]>, ttl: Duration) {
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        if entries.len() >= DNS_CACHE_ENTRIES && !entries.contains_key(host) {
            entries.retain(|_, (at, _)| at.elapsed() < ttl);
            if entries.len() >= DNS_CACHE_ENTRIES {
                entries.clear();
            }
        }
        entries.insert(host.to_owned(), (std::time::Instant::now(), addresses));
    }
}

/// Whether `address` is on the public internet.
///
/// Everything the IANA special-purpose registries set aside is refused, as
/// Mastodon's `PrivateAddressCheck` refuses it. An IPv4-mapped IPv6 address
/// is judged by the IPv4 address inside it, since that is where a packet to
/// it ends up. The translation prefixes, NAT64 (`64:ff9b::/96`,
/// `64:ff9b:1::/48`) and 6to4 (`2002::/16`), are refused whatever they
/// carry, as Mastodon refuses them: a server behind NAT64 allows the prefix
/// with [`ClientConfig::allow_private`], as a Mastodon server names it in
/// `ALLOWED_PRIVATE_ADDRESSES`.
#[must_use]
pub fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    !(a == 0                                   // "this network"
        || a == 10                             // private
        || a == 127                            // loopback
        || (a == 100 && (64..128).contains(&b)) // shared address space (CGNAT)
        || (a == 169 && b == 254)              // link-local
        || (a == 172 && (16..32).contains(&b)) // private
        || (a == 192 && b == 0 && c == 0)      // IETF protocol assignments
        || (a == 192 && b == 0 && c == 2)      // documentation
        || (a == 192 && b == 88 && c == 99)    // 6to4 relay anycast
        || (a == 192 && b == 168)              // private
        || (a == 198 && (18..20).contains(&b)) // benchmarking
        || (a == 198 && b == 51 && c == 100)   // documentation
        || (a == 203 && b == 0 && c == 113)    // documentation
        || a >= 224) // multicast, reserved, broadcast
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    let segments = address.segments();
    if let Some(v4) = address.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    !(address.is_unspecified()
        || address.is_loopback()
        || segments[0] & 0xfe00 == 0xfc00 // unique local
        || segments[0] & 0xffc0 == 0xfe80 // link-local
        || segments[0] & 0xffc0 == 0xfec0 // site-local, deprecated but routable by some
        || segments[0] & 0xff00 == 0xff00 // multicast
        || (segments[0] == 0x2001 && segments[1] == 0x0db8) // documentation
        || (segments[0] == 0x2001 && segments[1] < 0x0200) // Teredo, benchmarking, ORCHID
        || segments[..4] == [0x0100, 0, 0, 0] // discard-only
        || segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0] // NAT64
        || segments[..3] == [0x64, 0xff9b, 1] // local-use NAT64
        || segments[0] == 0x2002 // 6to4
        || segments[0] & 0xfff0 == 0x3ff0 // documentation
        || segments[..6] == [0, 0, 0, 0, 0, 0]) // IPv4-compatible, deprecated
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found() -> std::io::Result<Vec<SocketAddr>> {
        Ok(vec!["93.184.216.34:0".parse().expect("address")])
    }

    #[tokio::test]
    async fn a_name_is_resolved_once_while_its_addresses_are_fresh() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let cache = DnsCache::default();
        let lookups = AtomicUsize::new(0);
        let resolve = |_host: String| {
            lookups.fetch_add(1, Ordering::SeqCst);
            async { found() }
        };
        let ttl = Duration::from_secs(60);
        let first = cache
            .lookup("example.com", ttl, resolve)
            .await
            .expect("first");
        let second = cache
            .lookup("example.com", ttl, resolve)
            .await
            .expect("second");
        assert_eq!(first, second);
        assert_eq!(lookups.load(Ordering::SeqCst), 1);

        // Zero keeps nothing, and reads nothing kept.
        cache
            .lookup("example.com", Duration::ZERO, resolve)
            .await
            .expect("uncached");
        assert_eq!(lookups.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_failed_lookup_is_not_kept() {
        let cache = DnsCache::default();
        let ttl = Duration::from_secs(60);
        let failed = cache
            .lookup("example.com", ttl, |_| async {
                Err(std::io::Error::other("no answer"))
            })
            .await;
        assert!(failed.is_err());
        assert!(cache.fresh("example.com", ttl).is_none());
        let resolved = cache
            .lookup("example.com", ttl, |_| async { found() })
            .await
            .expect("resolved");
        assert_eq!(resolved.len(), 1);
    }

    #[tokio::test]
    async fn every_client_refuses_what_its_own_allowance_does_not_cover() {
        // A private address kept for one client that allows it is refused
        // to one that does not.
        let allowing = GuardedResolver {
            allow: vec!["127.0.0.0/8".parse().expect("network")],
            ttl: Duration::from_secs(60),
        };
        let refusing = GuardedResolver {
            allow: Vec::new(),
            ttl: Duration::from_secs(60),
        };
        let name = || "localhost".parse::<Name>().expect("name");
        assert!(allowing.resolve(name()).await.is_ok());
        assert!(refusing.resolve(name()).await.is_err());
    }

    fn public(address: &str) -> bool {
        is_public(address.parse().expect("address"))
    }

    #[test]
    fn public_addresses_are_permitted() {
        for address in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700::1111",
            "2a00:1450::1",
        ] {
            assert!(public(address), "{address}");
        }
    }

    #[test]
    fn reserved_addresses_are_refused() {
        for address in [
            "0.0.0.0",
            "10.1.2.3",
            "127.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.8",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "2001::1",
            "100::1",
        ] {
            assert!(!public(address), "{address}");
        }
    }

    /// An IPv6 address that reaches an IPv4 one is judged by that one.
    #[test]
    fn embedded_ipv4_addresses_are_judged_by_what_they_carry() {
        assert!(!public("::ffff:127.0.0.1"));
        assert!(!public("::ffff:10.0.0.1"));
        assert!(public("::ffff:1.1.1.1"));
        assert!(!public("::127.0.0.1")); // IPv4-compatible
    }

    /// Mastodon refuses the translation prefixes whatever they carry, and a
    /// server behind NAT64 allows the prefix by name.
    #[test]
    fn translation_prefixes_are_refused_whatever_they_carry() {
        for address in [
            "64:ff9b::a9fe:a9fe", // NAT64 of 169.254.169.254
            "64:ff9b::101:101",   // NAT64 of 1.1.1.1
            "64:ff9b:1::101:101", // local-use NAT64
            "2002:7f00:1::1",     // 6to4 of 127.0.0.1
            "2002:101:101::1",    // 6to4 of 1.1.1.1
            "3fff::1",            // documentation
        ] {
            assert!(!public(address), "{address}");
        }
        let allow: Vec<IpNet> = vec!["64:ff9b::/96".parse().expect("network")];
        let url = Url::parse("http://[64:ff9b::101:101]/").expect("url");
        assert!(validate_url(&url, &allow).is_ok());
    }

    #[test]
    fn a_literal_address_in_a_url_is_checked() {
        let allow = [];
        for url in [
            "http://127.0.0.1/inbox",
            "https://[::1]/inbox",
            "http://169.254.169.254/latest/meta-data",
        ] {
            let url = Url::parse(url).expect("url");
            assert!(
                matches!(validate_url(&url, &allow), Err(RequestError::Refused(_))),
                "{url}"
            );
        }
        assert!(matches!(
            validate_url(&Url::parse("file:///etc/passwd").expect("url"), &allow),
            Err(RequestError::InvalidUrl(_))
        ));
        assert!(validate_url(&Url::parse("https://example.com/").expect("url"), &allow).is_ok());
    }

    #[test]
    fn a_url_carrying_credentials_is_invalid() {
        let allow = [];
        for url in [
            "https://user:secret@example.com/inbox",
            "https://user@example.com/inbox",
            "https://:secret@example.com/inbox",
        ] {
            let url = Url::parse(url).expect("url");
            let Err(RequestError::InvalidUrl(shown)) = validate_url(&url, &allow) else {
                panic!("{url} is accepted");
            };
            assert!(!shown.contains("secret"), "{shown} keeps the password");
            assert!(!shown.contains("user"), "{shown} keeps the username");
        }
    }

    #[test]
    fn an_allowed_network_is_reachable() {
        let allow: Vec<IpNet> = vec!["127.0.0.0/8".parse().expect("network")];
        let url = Url::parse("http://127.0.0.1:8080/inbox").expect("url");
        assert!(validate_url(&url, &allow).is_ok());
        let url = Url::parse("http://10.0.0.1/inbox").expect("url");
        assert!(validate_url(&url, &allow).is_err());
    }
}
