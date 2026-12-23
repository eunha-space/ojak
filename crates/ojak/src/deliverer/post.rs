//! Delivering one activity to one inbox: one attempt of a [`Deliverer`](super::Deliverer) job.
//!
//! One signed POST, retried once in the other signature scheme when the
//! first is refused: a peer that answers 400 or 401 may be one that verifies
//! only the other. Mastodon 4.7 does the same. The result says which scheme
//! the peer accepted, so a caller can start there next time, and a failure
//! says whether trying again later could help.
//!
//! The attempt as a whole, both requests included, has one deadline, as
//! Fedify gives each attempt thirty seconds: a slow peer that refuses the
//! first scheme cannot hold a delivery slot for two requests' timeouts.

use super::BlindRecipientsSigned;
use crate::client::{Client, RequestError};
use crate::sig::{Scheme, SenderKey, rfc9421, signature};
use http::header::{HeaderMap, HeaderName, HeaderValue};
use std::fmt;
use std::time::Duration;
use url::Url;

const ACTIVITY_JSON: &str = "application/activity+json";

/// Why a delivery did not go through.
#[derive(Debug)]
#[non_exhaustive]
pub enum DeliveryError {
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
    /// The application has no key for its sender.
    NoKey {
        /// The name it was sent as.
        sender: String,
    },
    /// It names blind recipients that cannot be taken out of it.
    BlindRecipients(BlindRecipientsSigned),
    /// There is nowhere to send it.
    NoTarget,
    /// The application could not say what key its sender signs with. Tried
    /// again later, unless the error is
    /// [permanent](crate::Error::is_permanent).
    Unavailable(crate::Error),
    /// It was not sent: its destination has failed too often in a row, and
    /// the circuit breaker holds deliveries to it until its cool-off ends.
    Held {
        /// How long until a delivery is let through again.
        retry_after: Duration,
    },
    /// The inbox answered with a status other than success.
    Status {
        /// The status it answered with.
        status: u16,
        /// What the inbox asked for with `Retry-After`, in seconds.
        retry_after: Option<Duration>,
        /// The start of the response body, for the log.
        body: String,
    },
    /// The attempt, both schemes included, was not done by its deadline:
    /// [`DelivererConfig::attempt_timeout`](super::DelivererConfig::attempt_timeout)
    /// in a [`Deliverer`](super::Deliverer), the client's
    /// [`timeout`](crate::client::ClientConfig::timeout) for [`deliver`].
    /// Tried again later, as a request that timed out is.
    TimedOut {
        /// The deadline it was given.
        after: Duration,
    },
}

impl DeliveryError {
    /// Whether trying again later cannot help.
    ///
    /// A 4xx says the request itself is wrong, except 408 and 429, which say
    /// it came at a bad time. A refused address or URL stays refused. Anything
    /// else — 5xx, a timeout, a broken connection — may pass.
    #[must_use]
    pub fn is_permanent(&self) -> bool {
        self.is_permanent_by(permanent_status)
    }

    /// [`DeliveryError::is_permanent`], with `permanent` saying which
    /// statuses are.
    #[must_use]
    pub fn is_permanent_by(&self, permanent: fn(u16) -> bool) -> bool {
        match self {
            Self::Status { status, .. } => permanent(*status),
            Self::Request(RequestError::Refused(_) | RequestError::InvalidUrl(_))
            | Self::Signing(_)
            | Self::InvalidHeader { .. }
            | Self::NoKey { .. }
            | Self::BlindRecipients(_)
            | Self::NoTarget => true,
            Self::Unavailable(error) => error.is_permanent(),
            Self::Request(RequestError::TooLarge | RequestError::Network(_))
            | Self::Held { .. }
            | Self::TimedOut { .. } => false,
        }
    }

    /// The status the inbox answered with, if it answered.
    #[must_use]
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Status { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// How long the inbox asked to be left alone, or the circuit breaker
    /// holds it.
    #[must_use]
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::Status { retry_after, .. } => *retry_after,
            Self::Held { retry_after } => Some(*retry_after),
            _ => None,
        }
    }
}

/// Whether an inbox answering `status` is answering what will not change: a
/// 4xx, except 408 and 429, which say the request came at a bad time.
#[must_use]
pub fn permanent_status(status: u16) -> bool {
    (400..500).contains(&status) && !matches!(status, 408 | 429)
}

impl fmt::Display for DeliveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Request(error) => error.fmt(f),
            Self::Signing(error) => write!(f, "signing: {error}"),
            Self::InvalidHeader { name, error } => write!(f, "signing: {name}: {error}"),
            Self::NoKey { sender } => write!(f, "signing: no key for sender {sender}"),
            Self::BlindRecipients(error) => write!(f, "signing: {error}"),
            Self::NoTarget => f.write_str("nowhere to deliver"),
            Self::Unavailable(error) => write!(f, "unavailable: key lookup: {error}"),
            Self::Held { retry_after } => write!(
                f,
                "held: its destination keeps failing; let through in {}s",
                retry_after.as_secs()
            ),
            Self::Status { status, body, .. } => write!(f, "HTTP {status}: {body}"),
            Self::TimedOut { after } => {
                write!(f, "timed out: not delivered in {}s", after.as_secs_f32())
            }
        }
    }
}

impl std::error::Error for DeliveryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Request(error) => Some(error),
            Self::Signing(error) => Some(error),
            Self::InvalidHeader { error, .. } => Some(error),
            Self::BlindRecipients(error) => Some(error),
            Self::Unavailable(error) => error.chain().next(),
            Self::NoKey { .. }
            | Self::NoTarget
            | Self::Held { .. }
            | Self::Status { .. }
            | Self::TimedOut { .. } => None,
        }
    }
}

/// Deliver `body` to `inbox`, signed with `key`, trying `first` and then the
/// other scheme if `first` is refused. Returns the scheme that was accepted.
///
/// Both requests together are given the client's
/// [`timeout`](crate::client::ClientConfig::timeout), past which this is
/// [`DeliveryError::TimedOut`].
///
/// # Errors
///
/// When neither scheme is accepted, or the request fails for another reason.
pub async fn deliver(
    client: &Client,
    inbox: &Url,
    body: &[u8],
    key: &SenderKey,
    first: Scheme,
) -> Result<Scheme, DeliveryError> {
    deliver_with_headers(client, inbox, body, key, first, &[]).await
}

/// [`deliver`], with `extra` headers sent beside the signature's, such as a
/// `Collection-Synchronization` header (FEP-8fcf). They are not signed.
///
/// # Errors
///
/// As [`deliver`].
pub async fn deliver_with_headers(
    client: &Client,
    inbox: &Url,
    body: &[u8],
    key: &SenderKey,
    first: Scheme,
    extra: &[(String, String)],
) -> Result<Scheme, DeliveryError> {
    let mut redacted = None;
    if let Ok(activity) = serde_json::from_slice(body)
        && let std::borrow::Cow::Owned(activity) =
            super::delivery_activity(&activity).map_err(DeliveryError::BlindRecipients)?
    {
        redacted = Some(activity.to_string().into_bytes());
    }
    deliver_prepared(
        client,
        inbox,
        redacted.as_deref().unwrap_or(body),
        key,
        first,
        extra,
        client.config().timeout,
    )
    .await
}

/// One attempt: `first`, then the other scheme if `first` is refused, both
/// within `deadline`.
pub(super) async fn deliver_prepared(
    client: &Client,
    inbox: &Url,
    body: &[u8],
    key: &SenderKey,
    first: Scheme,
    extra: &[(String, String)],
    deadline: Duration,
) -> Result<Scheme, DeliveryError> {
    let first = key.private_key.scheme(first);
    let both = async {
        match attempt(client, inbox, body, key, first, extra).await {
            Ok(()) => Ok(first),
            Err(DeliveryError::Status {
                status: 400 | 401, ..
            }) if key.private_key.scheme(first.other()) != first => {
                let second = first.other();
                attempt(client, inbox, body, key, second, extra).await?;
                Ok(second)
            }
            Err(error) => Err(error),
        }
    };
    tokio::time::timeout(deadline, both)
        .await
        .unwrap_or(Err(DeliveryError::TimedOut { after: deadline }))
}

async fn attempt(
    client: &Client,
    inbox: &Url,
    body: &[u8],
    key: &SenderKey,
    scheme: Scheme,
    extra: &[(String, String)],
) -> Result<(), DeliveryError> {
    let mut headers = HeaderMap::new();
    insert(&mut headers, "content-type", ACTIVITY_JSON)?;
    insert(&mut headers, "accept", ACTIVITY_JSON)?;
    for (name, value) in extra {
        let header =
            HeaderName::try_from(name.as_str()).map_err(|error| invalid_header(name, error))?;
        let value = HeaderValue::from_str(value).map_err(|error| invalid_header(name, error))?;
        headers.insert(header, value);
    }
    match scheme {
        Scheme::DraftCavage => {
            // Mastodon covers Content-Type on deliveries, so it is covered here.
            let signed = signature::sign_request_with_key(
                "post",
                inbox.as_str(),
                body,
                &key.key_id,
                &key.private_key,
                &[("content-type", ACTIVITY_JSON)],
                chrono::Utc::now().timestamp(),
            )
            .map_err(DeliveryError::Signing)?;
            insert(&mut headers, "date", &signed.date)?;
            insert(&mut headers, "digest", &signed.digest)?;
            insert(&mut headers, "signature", &signed.signature)?;
        }
        Scheme::Rfc9421 => {
            let signed = rfc9421::sign_request(
                "post",
                inbox.as_str(),
                Some(body),
                &key.key_id,
                &rfc9421::SigningKey::Key(&key.private_key),
                chrono::Utc::now().timestamp(),
            )
            .map_err(DeliveryError::Signing)?;
            insert(&mut headers, "signature-input", &signed.signature_input)?;
            insert(&mut headers, "signature", &signed.signature)?;
            if let Some(digest) = &signed.content_digest {
                // Covered by the signature, so it goes out exactly as signed.
                insert(&mut headers, "content-digest", digest)?;
            }
        }
    }

    let response = client
        .post_for_status(inbox, headers, body.to_vec())
        .await
        .map_err(DeliveryError::Request)?;
    if (200..300).contains(&response.status) {
        return Ok(());
    }
    let retry_after = response
        .headers
        .get("retry-after")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(Duration::from_secs);
    let body: String = String::from_utf8_lossy(&response.body)
        .chars()
        .take(200)
        .collect();
    Err(DeliveryError::Status {
        status: response.status,
        retry_after,
        body,
    })
}

fn insert(headers: &mut HeaderMap, name: &'static str, value: &str) -> Result<(), DeliveryError> {
    let value = HeaderValue::from_str(value).map_err(|error| invalid_header(name, error))?;
    headers.insert(HeaderName::from_static(name), value);
    Ok(())
}

fn invalid_header(name: &str, error: impl Into<http::Error>) -> DeliveryError {
    DeliveryError::InvalidHeader {
        name: name.to_owned(),
        error: error.into(),
    }
}
