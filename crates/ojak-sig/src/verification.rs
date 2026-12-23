//! Checking a signed request that arrives in an inbox.
//!
//! In three steps, kept apart so that each can be inspected and tested alone:
//!
//! 1.  [`parse`] reads the signature, draft-cavage or RFC 9421, into plain
//!     data: which key signed, when, and what it covers.
//! 2.  [`check`] applies the policy a signature has to meet before its key is
//!     even fetched: it covers the request target, the host, when it was made
//!     and, for a request with a body, the body's digest; the digest is there
//!     and matches the body; it was made recently and has not expired; and it
//!     was made for this server.
//! 3.  [`verify`] checks the signature against a key the caller found.
//!
//! What lies between the second and third steps — fetching the key, and
//! checking that the actor who signed is the actor the activity is from — is
//! the caller's, since it needs the network and the application's cache.
//! [`key_owner`] and [`published_key_pem`] are the pure halves of that.
//!
//! Without the second step a signature over `date` alone would authorise any
//! body, and a request captured on its way to another server, or an hour
//! ago, could be replayed here. `signature::verify_request` checks a digest
//! only when one happens to be sent, and never the time or the host.

use crate::digest::{content_digest_matches, digest_matches};
use crate::integrity::{self, PublicKey};
use crate::{Scheme, rfc9421, signature};
use core::fmt;
use serde_json::Value;

/// A request as it arrived.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The method, in any case.
    pub method: &'a str,
    /// The path and query the request was made to, as received.
    pub path_and_query: &'a str,
    /// Every header, with lower-case names.
    pub headers: &'a [(&'a str, &'a str)],
    /// The body, as received, which a digest header is checked against.
    pub body: &'a [u8],
}

impl Request<'_> {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| *value)
    }

    fn has_body(&self) -> bool {
        !self.method.eq_ignore_ascii_case("get") && !self.method.eq_ignore_ascii_case("head")
    }
}

/// What a signature has to meet.
#[derive(Clone, Copy, Debug)]
pub struct Policy<'a> {
    /// The hosts this server answers to — its domain and any aliases. A
    /// request signed for another host is refused. A host listed without a port
    /// also accepts itself with one, which is how a server on a non-default
    /// port is reached; one listed with a port accepts only that port.
    pub hosts: &'a [&'a str],
    /// How far from now a signature may have been made, in either direction.
    pub max_skew_seconds: i64,
}

impl<'a> Policy<'a> {
    /// The policy Mastodon applies: an hour either way.
    #[must_use]
    pub fn new(hosts: &'a [&'a str]) -> Self {
        Self {
            hosts,
            max_skew_seconds: 3600,
        }
    }
}

/// A signature, read but not yet checked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signature {
    /// The scheme it is made in.
    pub scheme: Scheme,
    /// The IRI of the key that made it.
    pub key_id: String,
    /// What it covers: header names in lower case for draft-cavage, component
    /// names for RFC 9421.
    pub covered: Vec<String>,
    /// When it was made, from a signed `created` or the `Date` header, as
    /// seconds since the Unix epoch.
    pub created: Option<i64>,
    /// When the signer said it stops being valid, if it said so in what it
    /// signed.
    pub expires: Option<i64>,
    signature: String,
    signature_input: Option<String>,
}

/// Why a request is refused.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Rejection {
    /// No `Signature` header.
    Unsigned,
    /// A signature header that cannot be read.
    Malformed(String),
    /// The signature does not cover something it has to.
    NotCovered(String),
    /// A header the signature relies on is missing.
    MissingHeader(&'static str),
    /// The body is not the one the digest describes.
    DigestMismatch,
    /// The signature was made too far from now.
    Stale {
        /// When it was made, in seconds after now: negative in the past,
        /// positive in the future.
        seconds: i64,
    },
    /// The signature expired.
    Expired {
        /// How long ago, in seconds.
        seconds: i64,
    },
    /// The request was signed for another host.
    WrongHost(String),
    /// The signature does not verify against the key.
    Invalid(String),
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsigned => f.write_str("no Signature header"),
            Self::Malformed(why) => write!(f, "malformed signature: {why}"),
            Self::NotCovered(what) => write!(f, "signature does not cover {what}"),
            Self::MissingHeader(name) => write!(f, "missing {name} header"),
            Self::DigestMismatch => f.write_str("the body does not match its digest"),
            Self::Stale { seconds } => write!(f, "signature made {seconds}s from now"),
            Self::Expired { seconds } => write!(f, "signature expired {seconds}s ago"),
            Self::WrongHost(host) => write!(f, "signed for another host: {host}"),
            Self::Invalid(why) => write!(f, "signature does not verify: {why}"),
        }
    }
}

impl core::error::Error for Rejection {}

/// The key a signature is checked against.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum Key<'a> {
    /// A PEM-encoded RSA public key.
    RsaPem(&'a str),
    /// A raw Ed25519 public key. Only RFC 9421 signatures use one.
    Ed25519(&'a [u8; 32]),
}

/// Read up to three signature candidates in wire order. Each RFC 9421
/// candidate retains its own label and parameters.
pub fn candidates(request: &Request<'_>) -> Vec<Signature> {
    let field = |field: &str| {
        request
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(field))
            .map(|(_, value)| *value)
            .collect::<Vec<_>>()
            .join(", ")
    };
    if request.header("signature-input").is_none() {
        return parse(request).into_iter().collect();
    }
    let input = field("signature-input");
    let signature = field("signature");
    let Ok(dictionary) = sfv::Parser::new(&input).parse::<sfv::Dictionary>() else {
        return Vec::new();
    };
    let Ok(values) = sfv::Parser::new(&signature).parse::<sfv::Dictionary>() else {
        return Vec::new();
    };
    if dictionary.len() != values.len()
        || dictionary
            .iter()
            .any(|(label, _)| values.get(label).is_none())
    {
        return Vec::new();
    }
    dictionary
        .iter()
        .take(3)
        .filter_map(|(label, entry)| {
            let mut serializer = sfv::ListSerializer::new();
            serializer.members([entry]);
            let input = format!("{}={}", label.as_str(), serializer.finish()?);
            let headers = [
                ("signature-input", input.as_str()),
                ("signature", signature.as_str()),
            ];
            parse(&Request {
                headers: &headers,
                ..*request
            })
            .ok()
        })
        .collect()
}

/// Read the signature on `request`.
///
/// # Errors
///
/// When there is none, or it cannot be read.
pub fn parse(request: &Request<'_>) -> Result<Signature, Rejection> {
    let signature = request
        .header("signature")
        .ok_or(Rejection::Unsigned)?
        .to_owned();
    // A `Signature-Input` beside it means RFC 9421: the two schemes share the
    // `Signature` field name and nothing else.
    if let Some(input) = request.header("signature-input") {
        let key_id = rfc9421::key_id(input)
            .ok_or_else(|| Rejection::Malformed("no keyid in Signature-Input".into()))?;
        let covered = rfc9421::covered_components(input)
            .ok_or_else(|| Rejection::Malformed("unreadable Signature-Input".into()))?;
        return Ok(Signature {
            scheme: Scheme::Rfc9421,
            key_id,
            covered,
            created: rfc9421::created_at(input),
            expires: rfc9421::expires_at(input),
            signature,
            signature_input: Some(input.to_owned()),
        });
    }

    let params = signature::parse_params(&signature);
    let key_id = params
        .get("keyId")
        .cloned()
        .ok_or_else(|| Rejection::Malformed("no keyId".into()))?;
    let covered: Vec<String> = params
        .get("headers")
        .map_or("date", String::as_str)
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();
    // The `created` parameter is signed only when `(created)` is covered;
    // otherwise anyone relaying a captured request could set it to now, and
    // the time the signature vouches for is the `Date` header's.
    let created = if covered.iter().any(|name| name == "(created)") {
        Some(
            params
                .get("created")
                .ok_or_else(|| Rejection::Malformed("(created) covered but not given".into()))?
                .parse()
                .map_err(|_| Rejection::Malformed("unreadable created".into()))?,
        )
    } else {
        request.header("date").and_then(http_date)
    };
    let expires = if covered.iter().any(|name| name == "(expires)") {
        Some(
            params
                .get("expires")
                .ok_or_else(|| Rejection::Malformed("(expires) covered but not given".into()))?
                .parse()
                .map_err(|_| Rejection::Malformed("unreadable expires".into()))?,
        )
    } else {
        None
    };
    Ok(Signature {
        scheme: Scheme::DraftCavage,
        key_id,
        covered,
        created,
        expires,
        signature,
        signature_input: None,
    })
}

/// Apply `policy` to `signature` on `request`, `now` being seconds since the
/// Unix epoch.
///
/// # Errors
///
/// With the first rule the signature breaks.
pub fn check(
    signature: &Signature,
    request: &Request<'_>,
    policy: &Policy<'_>,
    now: i64,
) -> Result<(), Rejection> {
    let covers = |name: &str| signature.covered.iter().any(|covered| covered == name);
    let require = |name: &str| {
        if covers(name) {
            Ok(())
        } else {
            Err(Rejection::NotCovered(name.to_owned()))
        }
    };
    match signature.scheme {
        Scheme::DraftCavage => {
            require("(request-target)")?;
            require("host")?;
            if !covers("date") && !covers("(created)") {
                return Err(Rejection::NotCovered("date".into()));
            }
            if request.has_body() {
                require("digest")?;
                let digest = request
                    .header("digest")
                    .ok_or(Rejection::MissingHeader("Digest"))?;
                if !digest_matches(digest, request.body) {
                    return Err(Rejection::DigestMismatch);
                }
            }
        }
        Scheme::Rfc9421 => {
            require("@method")?;
            require("@target-uri")?;
            if request.has_body() {
                require("content-digest")?;
                let digest = request
                    .header("content-digest")
                    .ok_or(Rejection::MissingHeader("Content-Digest"))?;
                if !content_digest_matches(digest, request.body) {
                    return Err(Rejection::DigestMismatch);
                }
            }
        }
    }

    let created = signature.created.ok_or(Rejection::MissingHeader("Date"))?;
    let seconds = created - now;
    if seconds.abs() > policy.max_skew_seconds {
        return Err(Rejection::Stale { seconds });
    }
    // The skew allowed is for clocks that disagree, not for outliving what
    // the signer allowed.
    if let Some(expires) = signature.expires
        && expires < now
    {
        return Err(Rejection::Expired {
            seconds: now - expires,
        });
    }

    let host = request
        .header("host")
        .ok_or(Rejection::MissingHeader("Host"))?;
    if !policy
        .hosts
        .iter()
        .any(|accepted| host_matches(accepted, host))
    {
        return Err(Rejection::WrongHost(host.to_owned()));
    }
    Ok(())
}

/// Whether a `Host` header names `accepted`: exactly, or with a port when
/// `accepted` has none. Both are compared without case or a trailing dot.
fn host_matches(accepted: &str, host: &str) -> bool {
    let normalise = |value: &str| value.trim().trim_end_matches('.').to_ascii_lowercase();
    let (accepted, host) = (normalise(accepted), normalise(host));
    if accepted == host {
        return true;
    }
    if split_port(&accepted).is_some() {
        return false;
    }
    split_port(&host).is_some_and(|name| name.trim_end_matches('.') == accepted)
}

/// The host part of `host:port`, when there is a numeric port.
fn split_port(value: &str) -> Option<&str> {
    let (name, port) = value.rsplit_once(':')?;
    // A bare IPv6 address is all colons; only `[…]:port` has a port.
    if name.contains(':') && !name.ends_with(']') {
        return None;
    }
    (!port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())).then_some(name)
}

/// Check `signature` on `request`, made over `https`, against `key`.
///
/// # Errors
///
/// When it does not verify, or `key` is not a kind the scheme can use.
pub fn verify(signature: &Signature, request: &Request<'_>, key: Key<'_>) -> Result<(), Rejection> {
    verify_at(signature, request, key, "https")
}

/// [`verify`], for a server whose URLs begin with `scheme`: `http` for one
/// reached only within a private network or in tests. An RFC 9421 signature
/// covers the whole URL, scheme and all, and the scheme is the one part of it
/// a request does not carry.
///
/// # Errors
///
/// As [`verify`].
pub fn verify_at(
    signature: &Signature,
    request: &Request<'_>,
    key: Key<'_>,
    scheme: &str,
) -> Result<(), Rejection> {
    match signature.scheme {
        Scheme::DraftCavage => {
            let Key::RsaPem(pem) = key else {
                return Err(Rejection::Invalid(
                    "a draft-cavage signature is checked with an RSA key".into(),
                ));
            };
            signature::verify_request(
                &request.method.to_ascii_lowercase(),
                request.path_and_query,
                request.headers,
                request.body,
                pem,
            )
            .map_err(|error| Rejection::Invalid(error.to_string()))
        }
        Scheme::Rfc9421 => {
            let host = request
                .header("host")
                .ok_or(Rejection::MissingHeader("Host"))?;
            // The sender signed the URL it addressed, which is the public one,
            // however this process is fronted.
            let target = format!("{scheme}://{host}{}", request.path_and_query);
            let key = match key {
                Key::RsaPem(pem) => rfc9421::VerifyingKey::RsaPem(pem),
                Key::Ed25519(bytes) => rfc9421::VerifyingKey::Ed25519(bytes),
            };
            rfc9421::verify_request(
                request.method,
                &target,
                signature.signature_input.as_deref().unwrap_or_default(),
                &signature.signature,
                request.header("content-digest"),
                request.body,
                request.headers,
                &key,
            )
            .map_err(|error| Rejection::Invalid(error.to_string()))
        }
    }
}

/// The actor a key ID most likely belongs to: the key ID without its
/// fragment, or without GoToSocial's `/main-key` path, which is where the key
/// is fetched from and whose owner is then checked.
#[must_use]
pub fn key_owner(key_id: &str) -> &str {
    if let Some((owner, _)) = key_id.split_once('#') {
        return owner;
    }
    key_id.strip_suffix("/main-key").unwrap_or(key_id)
}

/// The PEM of `key_id` if `actor` publishes it as its own key: a `publicKey`
/// whose `id` is `key_id` and whose `owner`, if it names one, is the actor.
///
/// This is the other half of the claim a key ID makes. The key ID says which
/// actor it belongs to; the actor has to say so too, or anyone who can put a
/// key document on a server could sign as any actor there.
///
/// PeerTube signs with its actor's `id` for the key ID while publishing the
/// key as `#main-key`; a key ID that is the actor's own `id` names that key.
#[must_use]
pub fn published_key_pem(actor: &Value, key_id: &str) -> Option<String> {
    let actor_id = actor.get("id").and_then(Value::as_str)?;
    let keys: Vec<&Value> = match actor.get("publicKey")? {
        Value::Array(keys) => keys.iter().collect(),
        key => vec![key],
    };
    keys.into_iter().find_map(|key| {
        let id = key.get("id").and_then(Value::as_str)?;
        let owner = key.get("owner").and_then(Value::as_str);
        let named =
            id == key_id || (key_id == actor_id && id.strip_prefix(actor_id) == Some("#main-key"));
        (named && owner.is_none_or(|owner| owner == actor_id))
            .then(|| key.get("publicKeyPem").and_then(Value::as_str))
            .flatten()
            .map(str::to_owned)
    })
}

/// A key an actor publishes, as a signature is checked against it.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PublishedKey {
    /// A PEM-encoded RSA public key, from `publicKey`.
    RsaPem(String),
    /// A raw Ed25519 public key, from an `assertionMethod` Multikey.
    Ed25519([u8; 32]),
}

impl PublishedKey {
    /// The key, as [`verify`] takes it.
    #[must_use]
    pub fn as_key(&self) -> Key<'_> {
        match self {
            Self::RsaPem(pem) => Key::RsaPem(pem),
            Self::Ed25519(bytes) => Key::Ed25519(bytes),
        }
    }
}

/// `key_id` if `actor` publishes it as its own key: as [`published_key_pem`]
/// reads a `publicKey`, or an Ed25519 `assertionMethod` Multikey (FEP-521a)
/// whose `id` is `key_id` and whose `controller` is the actor, and which is
/// not `revoked`.
///
/// It does not know the time, so a Multikey past its `expires` is still
/// returned; [`published_key_at`] leaves that out too.
#[must_use]
pub fn published_key(actor: &Value, key_id: &str) -> Option<PublishedKey> {
    published_key_when(actor, key_id, None)
}

/// [`published_key`], leaving out a Multikey whose `expires` is not after
/// `now`, in Unix seconds, as Mastodon 5.0.2 keeps only a usable key
/// (`Keypair.usable`).
#[must_use]
pub fn published_key_at(actor: &Value, key_id: &str, now: i64) -> Option<PublishedKey> {
    published_key_when(actor, key_id, Some(now))
}

/// Whether an `assertionMethod` Multikey may verify anything: it is not
/// `revoked` (any value but `false`, `null` or an empty one) and, when `now`
/// is given, its `expires`, if it reads as an XSD dateTime, is after `now`.
/// An `expires` that does not read as a time is none, as Mastodon stores it.
#[must_use]
pub fn multikey_is_usable(method: &Value, now: Option<i64>) -> bool {
    let revoked = match method.get("revoked") {
        None | Some(Value::Null | Value::Bool(false)) => false,
        Some(Value::String(text)) => !text.trim().is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(members)) => !members.is_empty(),
        Some(_) => true,
    };
    if revoked {
        return false;
    }
    let expires = method
        .get("expires")
        .and_then(Value::as_str)
        .and_then(crate::date_time::parse_date_time);
    match (now, expires) {
        (Some(now), Some(expires)) => expires.timestamp() > now,
        _ => true,
    }
}

fn published_key_when(actor: &Value, key_id: &str, now: Option<i64>) -> Option<PublishedKey> {
    if let Some(pem) = published_key_pem(actor, key_id) {
        return Some(PublishedKey::RsaPem(pem));
    }
    let actor_id = actor.get("id").and_then(Value::as_str)?;
    let methods: Vec<&Value> = match actor.get("assertionMethod")? {
        Value::Array(methods) => methods.iter().collect(),
        method => vec![method],
    };
    methods.into_iter().find_map(|method| {
        if method.get("id").and_then(Value::as_str) != Some(key_id)
            || method.get("controller").and_then(Value::as_str) != Some(actor_id)
            || !multikey_is_usable(method, now)
        {
            return None;
        }
        let multibase = method.get("publicKeyMultibase")?.as_str()?;
        match integrity::decode_multikey(multibase).ok()? {
            PublicKey::Ed25519(bytes) => Some(PublishedKey::Ed25519(*bytes)),
            PublicKey::MlDsa44(_) => None,
        }
    })
}

/// Parse an HTTP-date (RFC 9110), as a `Date` header carries.
fn http_date(value: &str) -> Option<i64> {
    let value = value.trim();
    chrono::NaiveDateTime::parse_from_str(value, "%a, %d %b %Y %H:%M:%S GMT")
        .map(|date| date.and_utc().timestamp())
        .or_else(|_| chrono::DateTime::parse_from_rfc2822(value).map(|date| date.timestamp()))
        .ok()
}

#[cfg(test)]
mod tests {
    use super::{host_matches, multikey_is_usable};

    /// An `expires` without seconds is a time, as `xsd:dateTime` allows
    /// (Fedify #1339), not one that does not read and so is none.
    #[test]
    fn a_multikey_expiry_without_seconds_is_read() {
        // 2026-10-02T00:00:00Z.
        let now = Some(1_790_899_200);
        let key = |expires: &str| serde_json::json!({"type": "Multikey", "expires": expires});
        assert!(!multikey_is_usable(&key("2026-10-01T00:00Z"), now));
        assert!(multikey_is_usable(&key("2026-10-03T00:00Z"), now));
    }

    #[test]
    fn a_host_is_matched_with_or_without_its_port() {
        assert!(host_matches("eunha.example", "eunha.example"));
        assert!(host_matches("eunha.example", "EUNHA.example."));
        assert!(host_matches("eunha.example", "eunha.example:8443"));
        assert!(host_matches("localhost:3000", "localhost:3000"));
        assert!(host_matches("[::1]", "[::1]:3000"));
        assert!(!host_matches("localhost:3000", "localhost:4000"));
        assert!(!host_matches("localhost:3000", "localhost"));
        assert!(!host_matches("eunha.example", "other.example"));
        assert!(!host_matches("eunha.example", "eunha.example.evil.example"));
        assert!(!host_matches("eunha.example", "eunha.example:"));
        assert!(!host_matches("eunha.example", "eunha.example:https"));
    }
}
