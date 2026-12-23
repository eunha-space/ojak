//! Sending activities through the queue.
//!
//! [`Deliverer::send`] queues an activity for a set of inboxes and returns;
//! [`Deliverer::run`] is the loop that sends what is queued, and the
//! application spawns it on whatever runtime and in whatever task context it
//! uses — Ojak does not spawn tasks of its own. Any number of loops may run,
//! in any number of processes, over one queue.
//!
//! A batch, such as moving every account's followers, has to finish:
//! [`Deliverer::send_batch`] tags each delivery so that the batch can be
//! followed, and gives it a deadline, past which it is given up on rather
//! than retried, so that one server that is down or too slow does not hold
//! the batch open for as long as the retry policy would.
//!
//! A portable inbox (FEP-ef61) has no host of its own, only the gateways its
//! actor lists; [`Deliverer::send_portable`] queues it with them, and one
//! attempt tries each in order until one accepts.

mod keys;
mod post;

pub use keys::CachingSenderKeys;
pub use post::{DeliveryError, deliver, deliver_with_headers, permanent_status};

use crate::Error;
use crate::client::Client;
use crate::portable::ApUri;
use crate::queue::{Job, Queue, QueueError, RetryPolicy};
use crate::sig::{Scheme, SenderKey};
use futures_util::StreamExt as _;
use futures_util::stream;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, Semaphore};
use url::Url;

const BLIND_RECIPIENTS: &[&str] = &[
    "bto",
    "bcc",
    "as:bto",
    "as:bcc",
    "https://www.w3.org/ns/activitystreams#bto",
    "https://www.w3.org/ns/activitystreams#bcc",
];

fn has_blind_recipients(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, child)| {
            BLIND_RECIPIENTS.contains(&key.as_str())
                || (key != "@context" && has_blind_recipients(child))
        }),
        Value::Array(items) => items.iter().any(has_blind_recipients),
        _ => false,
    }
}

/// Remove blind recipient fields before applying a document proof.
///
/// # Errors
///
/// If redaction would modify a document carrying a proof or Linked Data
/// signature. Resolve delivery destinations before calling this function.
pub fn redact_blind_recipients(activity: &mut Value) -> Result<(), BlindRecipientsSigned> {
    fn redact(value: &mut Value) {
        match value {
            Value::Object(map) => {
                for key in BLIND_RECIPIENTS {
                    map.remove(*key);
                }
                for (key, child) in map {
                    if key != "@context" {
                        redact(child);
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    redact(item);
                }
            }
            _ => {}
        }
    }

    fn check(value: &Value) -> Result<(), BlindRecipientsSigned> {
        match value {
            Value::Object(map) => {
                if [
                    "proof",
                    "signature",
                    "https://w3id.org/security#proof",
                    "https://w3id.org/security#signature",
                ]
                .iter()
                .any(|name| map.contains_key(*name))
                    && has_blind_recipients(value)
                {
                    return Err(BlindRecipientsSigned);
                }
                map.iter()
                    .filter(|(key, _)| *key != "@context")
                    .try_for_each(|(_, child)| check(child))
            }
            Value::Array(items) => items.iter().try_for_each(check),
            _ => Ok(()),
        }
    }

    check(activity)?;
    redact(activity);
    Ok(())
}

pub(crate) fn delivery_activity(
    activity: &Value,
) -> Result<std::borrow::Cow<'_, Value>, BlindRecipientsSigned> {
    if !has_blind_recipients(activity) {
        return Ok(std::borrow::Cow::Borrowed(activity));
    }
    let mut activity = activity.clone();
    redact_blind_recipients(&mut activity)?;
    Ok(std::borrow::Cow::Owned(activity))
}

/// An activity names blind recipients (`bto`, `bcc`) and carries a proof or
/// signature over them: they cannot be taken out of it without breaking the
/// signature, nor sent as they are. Remove them before signing it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlindRecipientsSigned;

impl std::fmt::Display for BlindRecipientsSigned {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("remove blind recipients before signing the activity")
    }
}

impl std::error::Error for BlindRecipientsSigned {}

/// Why an activity could not be queued.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum SendError {
    /// The backend could not queue it.
    Queue(QueueError),
    /// It names blind recipients that cannot be taken out of it.
    BlindRecipients(BlindRecipientsSigned),
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Queue(error) => error.fmt(f),
            Self::BlindRecipients(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for SendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Queue(error) => Some(error),
            Self::BlindRecipients(error) => Some(error),
        }
    }
}

impl From<QueueError> for SendError {
    fn from(error: QueueError) -> Self {
        Self::Queue(error)
    }
}

impl From<BlindRecipientsSigned> for SendError {
    fn from(error: BlindRecipientsSigned) -> Self {
        Self::BlindRecipients(error)
    }
}

/// Where a sender's signing key comes from: the application.
pub trait SenderKeys: Send + Sync + 'static {
    /// The key `sender` signs with, or `None` when there is no such sender.
    fn key(&self, sender: &str) -> impl Future<Output = Result<Option<SenderKey>, Error>> + Send;

    /// Whether `sender` is gone for good, so that a status
    /// [`DelivererConfig::permanent_if_sender_gone`] names will not change:
    /// Mastodon gives up at once on a 401 to a delivery from an account that
    /// is deleted or suspended with nothing left to undo
    /// (`unsalvageable_authorization_failure?`). Asked only after such a
    /// status; no sender is gone unless the application says so.
    fn gone(&self, sender: &str) -> impl Future<Output = bool> + Send {
        let _ = sender;
        std::future::ready(false)
    }
}

/// One key, for an application with one sender: it signs whatever is sent.
impl SenderKeys for SenderKey {
    fn key(&self, _sender: &str) -> impl Future<Output = Result<Option<SenderKey>, Error>> + Send {
        std::future::ready(Ok(Some(self.clone())))
    }
}

/// A key for each sender, by the name it is sent as.
impl<S: std::hash::BuildHasher + Send + Sync + 'static> SenderKeys
    for HashMap<String, SenderKey, S>
{
    fn key(&self, sender: &str) -> impl Future<Output = Result<Option<SenderKey>, Error>> + Send {
        std::future::ready(Ok(self.get(sender).cloned()))
    }
}

/// A key for each sender, by the name it is sent as.
impl SenderKeys for std::collections::BTreeMap<String, SenderKey> {
    fn key(&self, sender: &str) -> impl Future<Output = Result<Option<SenderKey>, Error>> + Send {
        std::future::ready(Ok(self.get(sender).cloned()))
    }
}

/// A delivery that will not be tried again.
#[derive(Clone, Debug)]
pub struct DeliveryFailure {
    /// The inbox; a portable one's `ap` URI, percent-encoded.
    pub inbox: Url,
    /// The name it was sent as, by which [`SenderKeys`] found its key.
    pub sender: String,
    /// The status the inbox last answered with, if it answered. A 410 says
    /// the inbox, or its whole server, is gone for good.
    pub status: Option<u16>,
    /// Why the last attempt failed, or why it was given up on, for the log.
    pub error: String,
    /// The tag of the batch it was sent in, if any.
    pub tag: Option<String>,
    /// Whether it was given up on for its batch's deadline, rather than for
    /// the retry policy or an answer that will not change.
    pub deadline: bool,
}

/// One attempt at a delivery, as it came out.
#[derive(Clone, Debug)]
pub struct DeliveryAttempt {
    /// The inbox; a portable one's `ap` URI, percent-encoded.
    pub inbox: Url,
    /// The name it was sent as, by which [`SenderKeys`] found its key.
    pub sender: String,
    /// How it came out.
    pub outcome: AttemptOutcome,
}

/// How an attempt came out.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AttemptOutcome {
    /// The inbox accepted it.
    Delivered,
    /// It was sent and not accepted, or could not be sent. It is tried again
    /// unless `permanent`, or the retry policy or its batch's deadline has
    /// run out, which the failure handler is then told of.
    Failed {
        /// The status the inbox answered with, if it answered.
        status: Option<u16>,
        /// Whether the answer will not change, by
        /// [`DelivererConfig::permanent`].
        permanent: bool,
        /// What went wrong, for the log.
        error: String,
    },
    /// It was not sent, because the circuit breaker for its destination is
    /// open. It is tried again as a failure is.
    Held,
}

/// Holding back deliveries to a destination that keeps failing, rather than
/// sending each one to fail in turn, as a [Stoplight] with its default
/// strategies does.
///
/// After `threshold` failures in a row a destination's breaker opens (red),
/// and deliveries to it are held — retried as failures, without a request —
/// until `cool_off` has passed since the failure that opened it. Then it is
/// half-open (yellow): one delivery at a time is let through as a probe,
/// and the others are held while it is under way. A probe that succeeds
/// closes the breaker; one that fails opens it for another `cool_off`. A
/// probe that never reports back stops being one after `cool_off`, and the
/// next delivery probes instead.
///
/// A failure is what may pass: a 5xx, 408, 429, or no answer. An answer that
/// will not change is the server working. A success while the breaker is
/// closed starts its count of failures again; one that was sent before the
/// breaker opened and answers after does not close it, as only a probe does.
///
/// It is kept in memory, for each deliverer, unless the application gives
/// the deliverer a [`BreakerStore`] of its own: deliverers in several
/// processes sharing one store count their failures together, and let one
/// probe through between them.
///
/// [Stoplight]: https://github.com/bolshakov/stoplight
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CircuitBreaker {
    /// Failures in a row that open it.
    pub threshold: u32,
    /// How long it stays open before a probe is let through, and how long a
    /// probe is waited for.
    pub cool_off: Duration,
    /// What one breaker is kept for.
    pub scope: BreakerScope,
}

/// What a circuit breaker is kept for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum BreakerScope {
    /// Each host: a server that is down fails every inbox on it.
    Host,
    /// Each inbox, as Mastodon keeps its breakers.
    Inbox,
}

impl Default for CircuitBreaker {
    /// Ten failures in a row and a minute's cool-off, as Mastodon's, but for
    /// each host, where Mastodon keeps one for each inbox.
    fn default() -> Self {
        Self {
            threshold: 10,
            cool_off: Duration::from_secs(60),
            scope: BreakerScope::Host,
        }
    }
}

/// Whether a delivery may be sent, as a [`BreakerStore`] answers.
#[derive(Debug)]
#[non_exhaustive]
pub enum Admission {
    /// The breaker is closed: send it.
    Pass,
    /// The breaker is half-open, and this delivery is its probe: send it,
    /// and give the probe back with its outcome.
    Probe(Probe),
    /// The breaker is open, or half-open with a probe under way: hold the
    /// delivery, for about this long.
    Held(Duration),
}

/// The right to probe a half-open breaker, which only one delivery holds at
/// a time. What a store keeps in it — a lock it releases when it is dropped,
/// say — is the store's own.
pub struct Probe(Box<dyn std::any::Any + Send + Sync>);

impl Probe {
    /// A probe holding `guard`, which is dropped once its outcome is
    /// recorded.
    #[must_use]
    pub fn new(guard: impl std::any::Any + Send + Sync) -> Self {
        Self(Box::new(guard))
    }

    /// What the store kept in it.
    #[must_use]
    pub fn guard(&self) -> &(dyn std::any::Any + Send + Sync) {
        &*self.0
    }
}

impl std::fmt::Debug for Probe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Probe")
    }
}

/// A future a [`BreakerStore`] answers with.
pub type BreakerFuture<'a, T> = std::pin::Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Where circuit breakers are kept: in the deliverer's memory unless the
/// application gives it a store of its own, such as one in Redis that the
/// deliverers of every process share, as Mastodon keeps its Stoplights.
pub trait BreakerStore: Send + Sync + 'static {
    /// Whether a delivery to `key` may be sent, as [`CircuitBreaker`] says.
    /// Letting one through as a probe takes the probe, so that no other
    /// delivery is let through until it is given back.
    fn admit<'a>(
        &'a self,
        breaker: &'a CircuitBreaker,
        key: &'a str,
    ) -> BreakerFuture<'a, Admission>;

    /// Record how a delivery to `key` that was let through went: as a
    /// probe, when `probe` is the one [`BreakerStore::admit`] took for it,
    /// which closes the breaker or opens it again, and is given back after.
    fn record<'a>(
        &'a self,
        breaker: &'a CircuitBreaker,
        key: &'a str,
        failed: bool,
        probe: Option<Probe>,
    ) -> BreakerFuture<'a, ()>;
}

/// A destination's breaker, in memory.
#[derive(Clone, Copy, Debug)]
struct Breaker {
    /// Failures in a row while closed.
    failures: u32,
    /// When it opened and until when, while it is open or half-open.
    open_until: Option<Instant>,
    /// The probe under way, and when it stops being waited for.
    probe: Option<(u64, Instant)>,
    /// When it last changed, to forget breakers nothing uses.
    last: Instant,
}

/// Breakers in memory, each deliverer its own: the default.
#[derive(Default)]
pub struct MemoryBreakers {
    breakers: Mutex<HashMap<String, Breaker>>,
    probes: std::sync::atomic::AtomicU64,
}

impl std::fmt::Debug for MemoryBreakers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryBreakers").finish_non_exhaustive()
    }
}

impl MemoryBreakers {
    fn admit_now(&self, breaker: &CircuitBreaker, key: &str) -> Admission {
        let mut breakers = self.breakers.lock().expect("breaker lock");
        let Some(state) = breakers.get_mut(key) else {
            return Admission::Pass;
        };
        let now = Instant::now();
        let Some(open_until) = state.open_until else {
            return Admission::Pass;
        };
        if now < open_until {
            return Admission::Held(open_until - now);
        }
        if let Some((_, until)) = state.probe
            && now < until
        {
            return Admission::Held(until - now);
        }
        let id = self
            .probes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        state.probe = Some((id, now + breaker.cool_off));
        // Entering recovery starts the count of failures again.
        state.failures = 0;
        state.last = now;
        Admission::Probe(Probe::new(id))
    }

    fn record_now(&self, breaker: &CircuitBreaker, key: &str, failed: bool, probe: Option<&Probe>) {
        let mut breakers = self.breakers.lock().expect("breaker lock");
        let now = Instant::now();
        // Destinations nothing has happened to for a while are forgotten, so
        // that the map holds what is failing now.
        if breakers.len() >= 4096 {
            let forget = (breaker.cool_off * 2).max(Duration::from_secs(600));
            breakers.retain(|_, state| state.last.elapsed() < forget);
        }
        if let Some(probe) = probe {
            let Some(state) = breakers.get_mut(key) else {
                return;
            };
            if failed {
                state.open_until = Some(now + breaker.cool_off);
            } else {
                state.open_until = None;
            }
            state.last = now;
            let id = probe.guard().downcast_ref::<u64>().copied();
            if state.probe.map(|(held, _)| held) == id {
                state.probe = None;
            }
            if state.open_until.is_none() && state.failures == 0 {
                breakers.remove(key);
            }
            return;
        }
        if !failed {
            if let Some(state) = breakers.get_mut(key) {
                state.failures = 0;
                state.last = now;
                if state.open_until.is_none() {
                    breakers.remove(key);
                }
            }
            return;
        }
        let state = breakers.entry(key.to_owned()).or_insert(Breaker {
            failures: 0,
            open_until: None,
            probe: None,
            last: now,
        });
        state.failures = state.failures.saturating_add(1);
        state.last = now;
        if state.failures >= breaker.threshold.max(1) {
            state.open_until = Some(now + breaker.cool_off);
        }
    }
}

impl BreakerStore for MemoryBreakers {
    fn admit<'a>(
        &'a self,
        breaker: &'a CircuitBreaker,
        key: &'a str,
    ) -> BreakerFuture<'a, Admission> {
        Box::pin(std::future::ready(self.admit_now(breaker, key)))
    }

    fn record<'a>(
        &'a self,
        breaker: &'a CircuitBreaker,
        key: &'a str,
        failed: bool,
        probe: Option<Probe>,
    ) -> BreakerFuture<'a, ()> {
        self.record_now(breaker, key, failed, probe.as_ref());
        Box::pin(std::future::ready(()))
    }
}

/// A delivery that is done with, other than by running out of retries or
/// its batch's deadline: what [`Deliverer::on_settled`] is told.
#[derive(Clone, Debug)]
pub struct Settled {
    /// The inbox; a portable one's `ap` URI, percent-encoded.
    pub inbox: Url,
    /// The name it was sent as, by which [`SenderKeys`] found its key.
    pub sender: String,
    /// The tag of the batch it was sent in, if any.
    pub tag: Option<String>,
    /// How it settled.
    pub outcome: SettledOutcome,
}

/// How a delivery settled.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SettledOutcome {
    /// The inbox accepted it.
    Delivered,
    /// The inbox answered with a status that will not change, by
    /// [`DelivererConfig::permanent`].
    Refused {
        /// The status the inbox answered with, if it answered.
        status: Option<u16>,
    },
    /// The application's [`Deliverer::skip_if`] dropped it unsent.
    Skipped,
}

/// How the delivery loop behaves.
#[derive(Clone, Debug)]
pub struct DelivererConfig {
    /// The queue deliveries wait in, within the backend.
    pub queue: String,
    /// How many attempts a delivery gets, and how long it waits after each
    /// failure: [`RetryPolicy::default`] unless given.
    pub retry: RetryPolicy,
    /// How many deliveries one claim takes.
    pub batch: usize,
    /// How long a claimed delivery is held before another worker may take it.
    pub lease: Duration,
    /// Deliveries in flight at once, in all.
    pub concurrency: usize,
    /// Deliveries in flight at once to one host.
    pub per_host: usize,
    /// The scheme a host is tried in until it has accepted one.
    pub first_scheme: Scheme,
    /// The longest the loop sleeps with nothing due, so that deliveries
    /// queued by another process are picked up. Each sleep is up to a quarter
    /// shorter, at random, so that the loops of many servers in one process
    /// do not all wake at once.
    pub idle_poll: Duration,
    /// A limit on deliveries in flight shared with other deliverers, such as
    /// every tenant's in a process that serves several; a delivery holds one
    /// of its permits while it is being sent.
    pub shared_limit: Option<Arc<Semaphore>>,
    /// Permits kept for the [`priority`](Self::priority) lane alone, which
    /// one of its deliveries takes when [`shared_limit`](Self::shared_limit)
    /// has none free. Other deliveries never take them.
    ///
    /// `shared_limit` is first come, first served across every deliverer
    /// sharing it, so without these a direct message from one tenant waits
    /// behind another tenant's post to thousands of servers, whatever its
    /// own priority lane does. Size `shared_limit` to the total less these.
    pub shared_priority_limit: Option<Arc<Semaphore>>,
    /// A lane for sends to few inboxes — a direct message, a reply, a follow
    /// — whose deliveries take free slots before any other's.
    ///
    /// Deliveries are otherwise sent in the order they were queued, so a
    /// message to one person queued just after a post to thousands of
    /// servers waits for every one of those: two and a half minutes behind
    /// three posts to 9,258 servers. Off unless given.
    pub priority: Option<Priority>,
    /// Holding back deliveries to a destination that keeps failing. On by
    /// default; `None` sends every delivery whatever came of the last.
    pub breaker: Option<CircuitBreaker>,
    /// Which statuses an inbox answers with say that trying again cannot
    /// help, so that the delivery is given up on at once:
    /// [`permanent_status`] unless given.
    pub permanent: fn(u16) -> bool,
    /// A lane for what can wait — [`Batch::low_priority`] — claimed only once
    /// the other queues have nothing due, as Sidekiq's lighter queues are.
    /// Off unless given; without it such a batch waits in `queue`.
    pub low_priority: Option<String>,
    /// Which statuses also say so when the sender is gone, by
    /// [`SenderKeys::gone`]: none unless given.
    pub permanent_if_sender_gone: fn(u16) -> bool,
    /// Whether a retry waits at least as long as the inbox asked with
    /// `Retry-After`, and a delivery the circuit breaker held at least until
    /// its cool-off ends, rather than only what the retry policy says. On
    /// unless turned off; Mastodon, for one, retries on its schedule alone.
    pub wait_as_asked: bool,
    /// How long one attempt at a delivery may take, the retry in the other
    /// signature scheme included, before it is given up on as
    /// [`DeliveryError::TimedOut`] and retried as a timeout is: thirty
    /// seconds unless given, as Fedify gives it.
    ///
    /// Each of a portable inbox's gateways is given its own, but all of
    /// them together, and the waits for a slot before each, get no more than
    /// [`job_budget`](Self::job_budget), which keeps them inside the lease:
    /// a delivery still being sent when its lease lapses is claimed again,
    /// and may be sent twice. One longer than the budget is cut to it;
    /// [`validate`](Self::validate) says so.
    pub attempt_timeout: Duration,
}

impl DelivererConfig {
    /// How long one claimed delivery may spend being sent, from when it was
    /// claimed, every gateway of a portable inbox together: the
    /// [`lease`](Self::lease), less a fifth of it, and no more than a
    /// minute, kept back for recording how it went. Four minutes of the
    /// default five.
    ///
    /// A delivery out of it before every gateway has been tried is given up
    /// on for now as [`DeliveryError::TimedOut`], and retried as a timeout
    /// is.
    #[must_use]
    pub fn job_budget(&self) -> Duration {
        crate::queue::lease_budget(self.lease)
    }

    /// The [`attempt_timeout`](Self::attempt_timeout) each attempt is given:
    /// no longer than [`job_budget`](Self::job_budget).
    #[must_use]
    pub fn effective_attempt_timeout(&self) -> Duration {
        self.attempt_timeout.min(self.job_budget())
    }

    /// Whether this configuration holds together: an
    /// [`attempt_timeout`](Self::attempt_timeout) longer than the
    /// [`job_budget`](Self::job_budget) the lease leaves, or of zero, is not
    /// what it says, since an attempt is cut to the budget. A [`Deliverer`]
    /// takes any configuration; an application checks its own with this
    /// when it reads it.
    ///
    /// # Errors
    ///
    /// When it does not, saying why.
    pub fn validate(&self) -> Result<(), InvalidConfig> {
        if self.attempt_timeout.is_zero() {
            return Err(InvalidConfig("attempt_timeout is zero".into()));
        }
        let budget = self.job_budget();
        if self.attempt_timeout > budget {
            return Err(InvalidConfig(format!(
                "attempt_timeout ({:.1}s) is longer than the {:.1}s a lease of \
                 {:.1}s leaves for sending; it is cut to {:.1}s, so lengthen \
                 the lease or shorten attempt_timeout",
                self.attempt_timeout.as_secs_f64(),
                budget.as_secs_f64(),
                self.lease.as_secs_f64(),
                budget.as_secs_f64(),
            )));
        }
        Ok(())
    }
}

/// A [`DelivererConfig`] that does not hold together, as
/// [`DelivererConfig::validate`] finds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidConfig(String);

impl std::fmt::Display for InvalidConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid deliverer configuration: {}", self.0)
    }
}

impl std::error::Error for InvalidConfig {}

/// Where sends to few inboxes go, and how few is few.
#[derive(Clone, Debug)]
pub struct Priority {
    /// The queue they wait in, within the backend.
    pub queue: String,
    /// A send to this many inboxes or fewer goes to the priority queue.
    pub max_inboxes: usize,
}

impl DelivererConfig {
    /// Deliveries that are retried, held back and given up on as Mastodon's
    /// are, for an application that is to be taken for one. The rest is as
    /// by [default](Self::default).
    ///
    ///  -  Seventeen attempts over about two and a half days, on Sidekiq's
    ///     schedule whatever `Retry-After` asks (`sidekiq_retry_in` in
    ///     `ActivityPub::DeliveryWorker`).
    ///  -  Given up on at once for a 501 or any 4xx but 401, 408 and 429,
    ///     and for a 401 when the sender is gone
    ///     (`response_error_unsalvageable?`).
    ///  -  Ten failures in a row hold an inbox's deliveries for a minute
    ///     (`STOPLIGHT_FAILURE_THRESHOLD`, `STOPLIGHT_COOL_OFF_TIME`).
    #[must_use]
    pub fn mastodon() -> Self {
        Self {
            retry: RetryPolicy::custom(mastodon_retry_in, 17),
            breaker: Some(CircuitBreaker {
                threshold: 10,
                cool_off: Duration::from_secs(60),
                scope: BreakerScope::Inbox,
            }),
            permanent: |status| {
                status == 501
                    || ((400..500).contains(&status) && !matches!(status, 401 | 408 | 429))
            },
            permanent_if_sender_gone: |status| status == 401,
            wait_as_asked: false,
            ..Self::default()
        }
    }
}

/// How long Mastodon waits after the `failed`-th failure of a delivery, one
/// for the first. With `count` one less, as Sidekiq counts: `count**4 + 15`
/// seconds, up to half `count**4` more at random, and up to
/// `10 * (count + 1)` more, which Sidekiq adds to every job's.
fn mastodon_retry_in(failed: u32) -> Duration {
    let count = u64::from(failed.saturating_sub(1));
    let base = count.saturating_pow(4);
    let mastodon = random_below((base / 2).max(1));
    let sidekiq = random_below(10 * (count + 1));
    Duration::from_secs(base.saturating_add(15 + mastodon + sidekiq))
}

impl Default for DelivererConfig {
    fn default() -> Self {
        Self {
            queue: "delivery".to_owned(),
            retry: RetryPolicy::default(),
            batch: 64,
            lease: Duration::from_secs(300),
            concurrency: 16,
            per_host: 2,
            first_scheme: Scheme::DraftCavage,
            idle_poll: Duration::from_secs(30),
            shared_limit: None,
            shared_priority_limit: None,
            priority: None,
            breaker: Some(CircuitBreaker::default()),
            permanent: permanent_status,
            low_priority: None,
            permanent_if_sender_gone: |_| false,
            wait_as_asked: true,
            attempt_timeout: Duration::from_secs(30),
        }
    }
}

/// How a delivery's attempts are to be made: by when, and whether it takes
/// a permit kept for the priority lane
/// ([`DelivererConfig::shared_priority_limit`]).
#[derive(Clone, Copy)]
struct Turn {
    budget_ends: Instant,
    prioritized: bool,
}

/// A portable actor's inbox, and the gateways that accept deliveries to it,
/// in the order its actor lists them.
#[derive(Clone, Debug)]
pub struct PortableInbox {
    /// The inbox's `ap` URI.
    pub inbox: ApUri,
    /// The gateways to deliver it through, tried in this order.
    pub gateways: Vec<Url>,
}

/// What a batch of deliveries shares: a tag to find them by, when to give up
/// on the ones that have not gone through, and what they are sent in order
/// with.
#[derive(Clone, Debug, Default)]
pub struct Batch {
    /// Kept with each delivery, as `tag` in its payload, for the application
    /// to follow the batch by.
    pub tag: Option<String>,
    /// A delivery that has not gone through by then is given up on, reported
    /// to the failure handler with [`DeliveryFailure::deadline`] set. One that
    /// would next be tried after it is given up on at once.
    pub deadline: Option<std::time::SystemTime>,
    /// Deliveries sent with the same key reach each inbox in the order they
    /// were queued: one waits until those before it to that inbox have gone
    /// through or been given up on. The key is typically the object an
    /// activity is about, so that its `Delete` cannot overtake its `Create`
    /// while the `Create` is being retried. Inboxes do not wait on each other.
    pub ordering_key: Option<String>,
    /// How many times each delivery is tried at most, when fewer than the
    /// retry policy allows: its backoff stays the policy's.
    pub max_attempts: Option<u32>,
    /// Sent in [`DelivererConfig::low_priority`]'s lane, when there is one.
    pub low_priority: bool,
    /// Sent with a `Collection-Synchronization` header (FEP-8fcf), as
    /// [`Deliverer::collection_synchronization`] writes it for the sender
    /// and the inbox when the delivery is made.
    pub synchronize_collection: bool,
}

/// One delivery, as it waits in the queue.
struct Delivery {
    activity: Value,
    /// The inbox; a portable one's `ap` URI, percent-encoded as a `Url`.
    inbox: Url,
    /// Where to send it, in order, when that is not `inbox` itself: a
    /// portable inbox at each of its gateways.
    via: Vec<Url>,
    sender: String,
    tag: Option<String>,
    /// Seconds since the Unix epoch.
    deadline: Option<u64>,
    max_attempts: Option<u32>,
    synchronize_collection: bool,
}

impl Delivery {
    /// A delivery whose activity is queued beside it, once for all of its
    /// batch ([`Queue::enqueue_shared`]).
    fn new(inbox: Url, via: Vec<Url>, sender: &str, batch: &Batch) -> Self {
        Self {
            activity: Value::Null,
            inbox,
            via,
            sender: sender.to_owned(),
            tag: batch.tag.clone(),
            deadline: batch.deadline.map(unix),
            max_attempts: batch.max_attempts,
            synchronize_collection: batch.synchronize_collection,
        }
    }

    /// Whether the deadline, if there is one, is past at `now`.
    fn expired(&self, now: std::time::SystemTime) -> bool {
        self.deadline.is_some_and(|deadline| unix(now) >= deadline)
    }

    fn payload(&self) -> Value {
        let mut payload = json!({
            "inbox": self.inbox.as_str(),
            "sender": self.sender,
        });
        if !self.via.is_empty() {
            payload["via"] = self.via.iter().map(Url::as_str).collect::<Vec<_>>().into();
        }
        if let Some(tag) = &self.tag {
            payload["tag"] = tag.as_str().into();
        }
        if let Some(deadline) = self.deadline {
            payload["deadline"] = deadline.into();
        }
        if let Some(max_attempts) = self.max_attempts {
            payload["max_attempts"] = max_attempts.into();
        }
        if self.synchronize_collection {
            payload["synchronize_collection"] = true.into();
        }
        payload
    }

    fn from_payload(payload: &Value) -> Option<Self> {
        let via = match payload.get("via") {
            Some(Value::Array(via)) => via
                .iter()
                .map(|url| Url::parse(url.as_str()?).ok())
                .collect::<Option<Vec<_>>>()?,
            _ => Vec::new(),
        };
        Some(Self {
            activity: payload.get("activity")?.clone(),
            inbox: Url::parse(payload.get("inbox")?.as_str()?).ok()?,
            via,
            sender: payload.get("sender")?.as_str()?.to_owned(),
            tag: payload
                .get("tag")
                .and_then(Value::as_str)
                .map(str::to_owned),
            deadline: payload.get("deadline").and_then(Value::as_u64),
            max_attempts: payload
                .get("max_attempts")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok()),
            synchronize_collection: payload
                .get("synchronize_collection")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        })
    }

    /// Where the delivery is sent, in the order to try.
    fn targets(&self) -> Vec<&Url> {
        if self.via.is_empty() {
            vec![&self.inbox]
        } else {
            self.via.iter().collect()
        }
    }
}

/// How many hosts' permits are held before those not in use are dropped.
const HOSTS_SWEPT_AT: usize = 4_096;

type FailureHandler = Arc<dyn Fn(&DeliveryFailure) + Send + Sync>;
type ErrorHandler = Arc<dyn Fn(&Error) + Send + Sync>;
type AttemptHandler = Arc<dyn Fn(&DeliveryAttempt) + Send + Sync>;
type SkipPredicate = Arc<dyn Fn(&Url, &Value) -> bool + Send + Sync>;
type SynchronizationFn = Arc<
    dyn Fn(String, Url) -> std::pin::Pin<Box<dyn Future<Output = Option<String>> + Send>>
        + Send
        + Sync,
>;
type SettledHandler =
    Arc<dyn Fn(Settled) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// Queues activities and sends them.
pub struct Deliverer<Q, K> {
    queue: Q,
    keys: K,
    client: Client,
    config: DelivererConfig,
    wake: Notify,
    /// The scheme each host last accepted.
    schemes: crate::fetch::Schemes,
    hosts: Mutex<HashMap<String, Arc<Semaphore>>>,
    /// Each destination's failures in a row, while it has any.
    breakers: Arc<dyn BreakerStore>,
    on_failure: Option<FailureHandler>,
    on_error: Option<ErrorHandler>,
    on_attempt: Option<AttemptHandler>,
    #[cfg(feature = "metrics")]
    metric_labels: Option<Vec<metrics::Label>>,
    on_settled: Option<SettledHandler>,
    skip_if: Option<SkipPredicate>,
    synchronization: Option<SynchronizationFn>,
}

impl<Q, K> std::fmt::Debug for Deliverer<Q, K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Deliverer")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl<Q: Queue, K: SenderKeys> Deliverer<Q, K> {
    /// A deliverer that queues in `queue`, signs with the keys `keys` gives,
    /// and sends with `client`, as `config` says. It keeps circuit breaker
    /// state in memory and has no handlers until they are given.
    pub fn new(queue: Q, keys: K, client: Client, config: DelivererConfig) -> Self {
        Self {
            queue,
            keys,
            client,
            config,
            wake: Notify::new(),
            schemes: crate::fetch::Schemes::default(),
            hosts: Mutex::new(HashMap::new()),
            breakers: Arc::new(MemoryBreakers::default()),
            on_failure: None,
            on_error: None,
            on_attempt: None,
            #[cfg(feature = "metrics")]
            metric_labels: None,
            on_settled: None,
            skip_if: None,
            synchronization: None,
        }
    }

    /// The `Collection-Synchronization` header (FEP-8fcf) a delivery made
    /// with [`Batch::synchronize_collection`] carries, as `header`, given
    /// the sender and the inbox, writes it when the delivery is made: the
    /// sender's followers collection, the digest of its followers on the
    /// inbox's server, and where they are listed
    /// ([`crate::synchronization::CollectionSynchronization`]). `None` sends
    /// none.
    #[must_use]
    pub fn collection_synchronization<F, Fut>(mut self, header: F) -> Self
    where
        F: Fn(String, Url) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Option<String>> + Send + 'static,
    {
        self.synchronization = Some(Arc::new(move |sender, inbox| {
            Box::pin(header(sender, inbox))
        }));
        self
    }

    /// Keep circuit breakers in `store` rather than in this deliverer's
    /// memory.
    #[must_use]
    pub fn breaker_store(mut self, store: impl BreakerStore) -> Self {
        self.breakers = Arc::new(store);
        self
    }

    /// Await `handler` for every delivery that settles — delivered, refused
    /// for good, or skipped — before it leaves the queue: where an
    /// application does what is to follow a delivery having gone through,
    /// such as leaving the account a follower moved away from once the
    /// `Follow` of the new one has. A process that stops in between sends
    /// the delivery again, and calls `handler` again, so it is to be safe to
    /// repeat.
    #[must_use]
    pub fn on_settled<F, Fut>(mut self, handler: F) -> Self
    where
        F: Fn(Settled) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.on_settled = Some(Arc::new(move |settled| Box::pin(handler(settled))));
        self
    }

    /// Drop, unsent, each delivery that `skip`, given its inbox and its
    /// activity, says no longer to send, when it comes due: where an
    /// application stops delivering to a server it has marked unavailable
    /// since the delivery was queued, as Mastodon does for all but a
    /// `Follow`. A skipped delivery is complete, and neither attempted
    /// nor failed; `skip` is asked as often as a delivery comes due, so it
    /// is to answer from memory.
    #[must_use]
    pub fn skip_if(mut self, skip: impl Fn(&Url, &Value) -> bool + Send + Sync + 'static) -> Self {
        self.skip_if = Some(Arc::new(skip));
        self
    }

    /// Export `ojak_delivery_attempts_total` with a bounded `outcome` label
    /// (`delivered`, `failed`, or `held`) through the application's recorder.
    ///
    /// Labels supply application context, such as a tenant, without exposing
    /// inboxes, senders, activities, or errors. Keep their cardinality bounded
    /// and do not supply an `outcome` label. This complements all callbacks.
    /// Each successful send counts, including a redelivery after a queue
    /// acknowledgement fails; it is not a count of unique activities.
    /// Counters are process-local observations, not a durable billing ledger.
    #[cfg(feature = "metrics")]
    #[must_use]
    pub fn metrics(mut self, labels: Vec<metrics::Label>) -> Self {
        metrics::describe_counter!(
            "ojak_delivery_attempts_total",
            "Outbound delivery attempts by outcome; held attempts made no request."
        );
        for outcome in ["delivered", "failed", "held"] {
            let mut labels = labels.clone();
            labels.retain(|label| label.key() != "outcome");
            labels.push(metrics::Label::new("outcome", outcome));
            metrics::counter!("ojak_delivery_attempts_total", labels).absolute(0);
        }
        self.metric_labels = Some(labels);
        self
    }

    /// Call `handler` after every attempt at a delivery, whatever came of it:
    /// where an application keeps its own account of which servers answer,
    /// as Mastodon's delivery failure tracker does.
    #[must_use]
    pub fn on_attempt(
        mut self,
        handler: impl Fn(&DeliveryAttempt) + Send + Sync + 'static,
    ) -> Self {
        self.on_attempt = Some(Arc::new(handler));
        self
    }

    /// Call `handler` for every delivery given up on, which is where an
    /// application marks a server that answered 410 as gone.
    #[must_use]
    pub fn on_failure(
        mut self,
        handler: impl Fn(&DeliveryFailure) + Send + Sync + 'static,
    ) -> Self {
        self.on_failure = Some(Arc::new(handler));
        self
    }

    /// Call `handler` for every failure of the queue, which
    /// [`run`](Self::run) otherwise only waits out: a database that is away,
    /// or a table that is not there, sends nothing and says so nowhere else.
    #[must_use]
    pub fn on_error(mut self, handler: impl Fn(&Error) + Send + Sync + 'static) -> Self {
        self.on_error = Some(Arc::new(handler));
        self
    }

    fn queue_failed(&self, error: QueueError) {
        if let Some(handler) = &self.on_error {
            handler(&Error::new(error));
        }
    }

    /// What the queue answered, once a failure is reported.
    fn queued<T>(&self, answer: Result<T, QueueError>) -> Option<T> {
        answer.map_err(|error| self.queue_failed(error)).ok()
    }

    /// The queue backend deliveries wait in.
    pub fn queue(&self) -> &Q {
        &self.queue
    }

    /// Tell the loop to look at the queue now: for deliveries another process
    /// queued, which [`DelivererConfig::idle_poll`] would otherwise find only
    /// when it next comes round. Sending through this deliverer wakes it
    /// already.
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    /// Queue `activity`, signed by `sender`, for each of `inboxes`, once each.
    ///
    /// # Errors
    ///
    /// When the backend cannot queue them, or `activity` names blind
    /// recipients under a signature.
    pub async fn send(
        &self,
        sender: &str,
        activity: &Value,
        inboxes: impl IntoIterator<Item = Url>,
    ) -> Result<(), SendError> {
        self.send_batch(sender, activity, inboxes, &Batch::default())
            .await
    }

    /// [`Deliverer::send`], in `batch`: tagged, given up on at its deadline,
    /// and sent after the deliveries queued before it with its ordering key.
    ///
    /// # Errors
    ///
    /// When the backend cannot queue them, or `activity` names blind
    /// recipients under a signature.
    pub async fn send_batch(
        &self,
        sender: &str,
        activity: &Value,
        inboxes: impl IntoIterator<Item = Url>,
        batch: &Batch,
    ) -> Result<(), SendError> {
        let inboxes: BTreeSet<Url> = inboxes.into_iter().collect();
        if inboxes.is_empty() {
            return Ok(());
        }
        let activity = delivery_activity(activity)?;
        let queue = match (&self.config.low_priority, batch.low_priority) {
            (Some(low), true) => low.as_str(),
            _ => self.queue_for(inboxes.len()),
        };
        let jobs = inboxes
            .into_iter()
            .map(|inbox| {
                // Each inbox is a sequence of its own.
                let ordering = batch
                    .ordering_key
                    .as_ref()
                    .map(|key| format!("{key} {inbox}"));
                let payload = Delivery::new(inbox, Vec::new(), sender, batch).payload();
                (ordering, payload)
            })
            .collect();
        self.queue
            .enqueue_shared(queue, json!({ "activity": activity }), jobs)
            .await?;
        self.wake.notify_one();
        Ok(())
    }

    /// Queue `activity`, signed by `sender`, for each portable inbox, once
    /// each: sent to the inbox at its first gateway that accepts it, of the
    /// first [`MAX_GATEWAYS`](crate::portable::MAX_GATEWAYS) it lists that
    /// are origins.
    ///
    /// # Errors
    ///
    /// When the backend cannot queue them, or `activity` names blind
    /// recipients under a signature.
    pub async fn send_portable(
        &self,
        sender: &str,
        activity: &Value,
        inboxes: impl IntoIterator<Item = PortableInbox>,
    ) -> Result<(), SendError> {
        let activity = delivery_activity(activity)?;
        let mut seen = BTreeSet::new();
        let mut jobs = Vec::new();
        for PortableInbox { inbox, gateways } in inboxes {
            if !seen.insert(inbox.canonical()) {
                continue;
            }
            let mut via: Vec<Url> = Vec::new();
            for gateway in gateways
                .iter()
                .filter(|gateway| crate::portable::is_gateway(gateway.as_str()))
            {
                if let Ok(target) = Url::parse(&inbox.at_gateway(gateway.as_str()))
                    && !via.contains(&target)
                {
                    via.push(target);
                }
            }
            via.truncate(crate::portable::MAX_GATEWAYS);
            let Ok(encoded) = Url::parse(&inbox.encoded()) else {
                continue;
            };
            if via.is_empty() {
                continue;
            }
            let delivery = Delivery::new(encoded, via, sender, &Batch::default());
            jobs.push((None, delivery.payload()));
        }
        if jobs.is_empty() {
            return Ok(());
        }
        let queue = self.queue_for(jobs.len());
        self.queue
            .enqueue_shared(queue, json!({ "activity": activity }), jobs)
            .await?;
        self.wake.notify_one();
        Ok(())
    }

    /// Send what is queued, forever.
    ///
    /// A backend error is reported to [`on_error`](Self::on_error), waited
    /// out and retried, never returned: the loop is
    /// what keeps federation going, and a database that is briefly away should
    /// not stop it.
    pub async fn run(&self) {
        self.run_until(std::future::pending()).await;
    }

    /// Send what is queued until `stop` completes.
    ///
    /// `concurrency` deliveries are kept in flight: as each finishes, its
    /// slot is taken by the next due delivery, claimed a few slots at a time
    /// rather than one round trip per delivery. A slow or silent inbox holds
    /// one slot for as long as it takes, not a whole batch — sending a batch
    /// and waiting for all of it held every healthy delivery claimed with a
    /// server that never answered until the client gave up on it.
    ///
    /// Once `stop` has completed nothing more is claimed, and what is in
    /// flight is finished first, so that a server shutting down does not drop
    /// deliveries in the middle of sending them.
    pub async fn run_until(&self, stop: impl Future<Output = ()>) {
        tokio::pin!(stop);
        let concurrency = self.config.concurrency.max(1);
        // Claim once this many slots are free, or none are busy.
        let refill = (concurrency / 4).max(1);
        let mut in_flight = stream::FuturesUnordered::new();
        // A claim under way, with how many it asked for. It is polled
        // alongside the deliveries in flight, never instead of them: they may
        // hold the database connections it is waiting for, and a delivery not
        // polled holds its connection for as long. Nor is it ever dropped part
        // way, which would strand what it had claimed until the lease lapsed.
        let mut claiming: Option<(usize, Claim<'_>)> = None;
        let mut stopping = false;
        // Whether the last claim found the queue with nothing more due.
        let mut dry = false;
        loop {
            let free = concurrency.saturating_sub(in_flight.len());
            // Not after a claim that found nothing more due: until a delivery
            // finishes, one is queued, or the idle wait ends, the next would
            // find the same, and with nothing in flight would be asked for
            // again at once, for ever.
            if claiming.is_none()
                && !stopping
                && !dry
                && free > 0
                && (in_flight.is_empty() || free >= refill)
            {
                let asked = free.min(self.config.batch.max(1));
                claiming = Some((asked, Box::pin(self.claim_due(asked))));
            }
            if in_flight.is_empty() && claiming.is_none() {
                if stopping {
                    return;
                }
                tokio::select! {
                    () = &mut stop => return,
                    () = self.idle() => {}
                }
                dry = false;
                continue;
            }
            tokio::select! {
                biased;
                () = &mut stop, if !stopping => stopping = true,
                result = poll_claim(&mut claiming), if claiming.is_some() => {
                    let (asked, _) = claiming.take().expect("a claim was under way");
                    match result {
                        // What a claim took after a stop is sent too: it is
                        // claimed, and would otherwise wait out its lease.
                        Ok((claimed, jobs)) => {
                            dry = jobs.len() < asked;
                            for job in jobs {
                                in_flight.push(self.process(job, claimed));
                            }
                        }
                        Err(error) if in_flight.is_empty() => {
                            self.queue_failed(error);
                            tokio::select! {
                                () = &mut stop, if !stopping => return,
                                () = tokio::time::sleep(Duration::from_secs(5)) => {}
                            }
                        }
                        Err(error) => {
                            self.queue_failed(error);
                            dry = true;
                        }
                    }
                }
                // A delivery that finishes may leave room for a retry that has
                // come due since the last claim.
                Some(()) = in_flight.next(), if !in_flight.is_empty() => dry = false,
                // New deliveries queued while slots are free are sent now,
                // not when the next one in flight happens to finish.
                () = self.wake.notified(), if dry && !stopping && claiming.is_none() => dry = false,
            }
        }
    }

    /// Claim one batch and send it. Returns how many deliveries it held.
    ///
    /// # Errors
    ///
    /// When the backend cannot be read.
    pub async fn run_once(&self) -> Result<usize, QueueError> {
        let (claimed, batch) = self.claim_due(self.config.batch).await?;
        let count = batch.len();
        stream::iter(batch)
            .for_each_concurrent(self.config.concurrency, |job| self.process(job, claimed))
            .await;
        Ok(count)
    }

    /// The queue a send to `inboxes` inboxes waits in.
    fn queue_for(&self, inboxes: usize) -> &str {
        match &self.config.priority {
            Some(priority) if inboxes <= priority.max_inboxes => &priority.queue,
            _ => &self.config.queue,
        }
    }

    /// Claim up to `limit` due deliveries, the priority queue's first, with
    /// when the claim began: no lease it takes starts earlier.
    async fn claim_due(&self, limit: usize) -> Result<Claimed, QueueError> {
        let claimed = Instant::now();
        let mut jobs = match &self.config.priority {
            Some(priority) => {
                self.queue
                    .claim(&priority.queue, limit, self.config.lease)
                    .await?
            }
            None => Vec::new(),
        };
        if jobs.len() < limit {
            jobs.extend(
                self.queue
                    .claim(&self.config.queue, limit - jobs.len(), self.config.lease)
                    .await?,
            );
        }
        if let Some(low) = &self.config.low_priority
            && jobs.len() < limit
        {
            jobs.extend(
                self.queue
                    .claim(low, limit - jobs.len(), self.config.lease)
                    .await?,
            );
        }
        Ok((claimed, jobs))
    }

    async fn idle(&self) {
        let mut due = self
            .queued(self.queue.next_due(&self.config.queue).await)
            .flatten();
        let lanes = self
            .config
            .priority
            .iter()
            .map(|priority| priority.queue.as_str())
            .chain(self.config.low_priority.as_deref());
        for lane in lanes {
            let next = self.queued(self.queue.next_due(lane).await).flatten();
            due = match (due, next) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        }
        let sleep = jitter(due.map_or(self.config.idle_poll, |due| due.min(self.config.idle_poll)));
        tokio::select! {
            () = tokio::time::sleep(sleep) => {}
            () = self.wake.notified() => {}
        }
    }

    /// Send `job`, claimed at `claimed`, within the
    /// [budget](DelivererConfig::job_budget) its lease leaves.
    async fn process(&self, job: Job, claimed: Instant) {
        let Some(delivery) = Delivery::from_payload(&job.payload) else {
            self.queued(self.queue.fail(&job.id, "not a delivery").await);
            return;
        };
        // Past its batch's deadline, it is given up on unsent: the batch is
        // to have finished by now.
        if delivery.expired(std::time::SystemTime::now()) {
            let given_up = self
                .give_up(
                    &job,
                    &delivery,
                    None,
                    "the batch's deadline passed before it was sent",
                    true,
                )
                .await;
            self.queued(given_up);
            return;
        }
        if self
            .skip_if
            .as_ref()
            .is_some_and(|skip| skip(&delivery.inbox, &delivery.activity))
        {
            self.settle(&delivery, SettledOutcome::Skipped).await;
            self.queued(self.queue.complete(&job.id).await);
            return;
        }
        let budget_ends = claimed + self.config.job_budget();
        let prioritized = self
            .config
            .priority
            .as_ref()
            .is_some_and(|priority| priority.queue == job.queue);
        let outcome = self.attempt(&delivery, budget_ends, prioritized).await;
        let permanent = match &outcome {
            Ok(()) => false,
            Err(error) => self.ends(&delivery.sender, error).await,
        };
        #[cfg(feature = "metrics")]
        if let Some(labels) = &self.metric_labels {
            let mut labels = labels.clone();
            labels.retain(|label| label.key() != "outcome");
            labels.push(metrics::Label::new(
                "outcome",
                match &outcome {
                    Ok(()) => "delivered",
                    Err(DeliveryError::Held { .. }) => "held",
                    Err(_) => "failed",
                },
            ));
            metrics::counter!("ojak_delivery_attempts_total", labels).increment(1);
        }
        if let Some(handler) = &self.on_attempt {
            handler(&DeliveryAttempt {
                inbox: delivery.inbox.clone(),
                sender: delivery.sender.clone(),
                outcome: match &outcome {
                    Ok(()) => AttemptOutcome::Delivered,
                    Err(DeliveryError::Held { .. }) => AttemptOutcome::Held,
                    Err(error) => AttemptOutcome::Failed {
                        status: error.status(),
                        permanent,
                        error: error.to_string(),
                    },
                },
            });
        }
        // A backend error here leaves the job claimed; its lease lapses and it
        // is tried again, which is the safe way to be wrong.
        let recorded = match outcome {
            Ok(()) => {
                self.settle(&delivery, SettledOutcome::Delivered).await;
                self.queue.complete(&job.id).await
            }
            Err(error) => {
                if permanent {
                    let status = error.status();
                    self.settle(&delivery, SettledOutcome::Refused { status })
                        .await;
                }
                self.record_failure(&job, &delivery, &error, permanent)
                    .await
            }
        };
        self.queued(recorded);
    }

    async fn settle(&self, delivery: &Delivery, outcome: SettledOutcome) {
        if let Some(handler) = &self.on_settled {
            handler(Settled {
                inbox: delivery.inbox.clone(),
                sender: delivery.sender.clone(),
                tag: delivery.tag.clone(),
                outcome,
            })
            .await;
        }
    }

    /// Whether `error` ends a delivery from `sender`: a status
    /// [`DelivererConfig::permanent`] names, or one
    /// [`DelivererConfig::permanent_if_sender_gone`] names when the sender is
    /// gone.
    async fn ends(&self, sender: &str, error: &DeliveryError) -> bool {
        if error.is_permanent_by(self.config.permanent) {
            return true;
        }
        match error.status() {
            Some(status) if (self.config.permanent_if_sender_gone)(status) => {
                self.keys.gone(sender).await
            }
            _ => false,
        }
    }

    /// Send `delivery` to each of its targets in turn until one takes it,
    /// stopping at `budget_ends`.
    async fn attempt(
        &self,
        delivery: &Delivery,
        budget_ends: Instant,
        prioritized: bool,
    ) -> Result<(), DeliveryError> {
        let activity =
            delivery_activity(&delivery.activity).map_err(DeliveryError::BlindRecipients)?;
        let key = match self.keys.key(&delivery.sender).await {
            Ok(Some(key)) => key,
            Ok(None) => {
                return Err(DeliveryError::NoKey {
                    sender: delivery.sender.clone(),
                });
            }
            // The key store is the application's database; it being away
            // for a moment does not make the delivery wrong.
            Err(error) => {
                return Err(DeliveryError::Unavailable(error));
            }
        };
        let body = activity.to_string().into_bytes();
        // Each gateway in turn: the first that accepts completes the
        // delivery, and one that fails is passed over rather than retried.
        let mut extra = Vec::new();
        if delivery.synchronize_collection
            && let Some(synchronization) = &self.synchronization
            && let Some(header) =
                synchronization(delivery.sender.clone(), delivery.inbox.clone()).await
        {
            extra.push(("collection-synchronization".to_owned(), header));
        }
        let mut last = None;
        for target in delivery.targets() {
            match self
                .attempt_at(
                    target,
                    &body,
                    &key,
                    &delivery.sender,
                    &extra,
                    Turn {
                        budget_ends,
                        prioritized,
                    },
                )
                .await
            {
                Ok(()) => return Ok(()),
                // Out of time before every gateway has been tried: given up
                // on for now, whatever the last said, since one not tried
                // yet may take it.
                Err(error @ DeliveryError::TimedOut { .. }) if Instant::now() >= budget_ends => {
                    return Err(error);
                }
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or_else(|| DeliveryError::NoTarget))
    }

    async fn attempt_at(
        &self,
        target: &Url,
        body: &[u8],
        key: &SenderKey,
        sender: &str,
        extra: &[(String, String)],
        turn: Turn,
    ) -> Result<(), DeliveryError> {
        let Turn {
            budget_ends,
            prioritized,
        } = turn;
        let out_of_budget = || DeliveryError::TimedOut {
            after: self.config.job_budget(),
        };
        if Instant::now() >= budget_ends {
            return Err(out_of_budget());
        }
        let host = target.host_str().unwrap_or_default().to_owned();
        let breaker = self.config.breaker.map(|breaker| {
            let key = match breaker.scope {
                BreakerScope::Host => host.clone(),
                BreakerScope::Inbox => target.as_str().to_owned(),
            };
            (breaker, key)
        });
        let mut probe = None;
        if let Some((breaker, key)) = &breaker {
            match self.breakers.admit(breaker, key).await {
                Admission::Pass => {}
                Admission::Probe(taken) => probe = Some(taken),
                Admission::Held(retry_after) => {
                    return Err(DeliveryError::Held { retry_after });
                }
            }
        }
        let permit = self.host_semaphore(&host).acquire_owned().await;
        let shared_permit = match (
            &self.config.shared_limit,
            &self.config.shared_priority_limit,
        ) {
            // A shared permit if one is free, or else whichever frees first
            // of a shared one and one kept for the priority lane.
            (Some(limit), Some(reserved)) if prioritized => {
                Some(match limit.clone().try_acquire_owned() {
                    Ok(permit) => Ok(permit),
                    Err(_) => tokio::select! {
                        biased;
                        permit = reserved.clone().acquire_owned() => permit,
                        permit = limit.clone().acquire_owned() => permit,
                    },
                })
            }
            (Some(limit), _) => Some(limit.clone().acquire_owned().await),
            (None, _) => None,
        };
        // The wait for a slot came out of the budget too. Out of it, nothing
        // is sent and the destination is not held to it; a probe taken is
        // given back unrecorded.
        let remaining = budget_ends.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(out_of_budget());
        }
        let first = self.schemes.get(&host).unwrap_or(self.config.first_scheme);
        let result = post::deliver_prepared(
            &self.client,
            target,
            body,
            key,
            first,
            extra,
            self.config.effective_attempt_timeout().min(remaining),
        )
        .await;
        drop(shared_permit);
        drop(permit);
        if let Some((breaker, key)) = &breaker {
            let failed = match &result {
                Ok(_) => false,
                Err(error) => !self.ends(sender, error).await,
            };
            self.breakers.record(breaker, key, failed, probe).await;
        }
        let accepted = result?;
        self.schemes.set(&host, accepted);
        Ok(())
    }

    fn host_semaphore(&self, host: &str) -> Arc<Semaphore> {
        let mut hosts = self.hosts.lock().expect("host lock");
        // Kept only while something is being sent to it, or waits to be: the
        // map is swept of the rest as it fills, not left to hold every host
        // ever delivered to.
        if hosts.len() >= HOSTS_SWEPT_AT && !hosts.contains_key(host) {
            hosts.retain(|_, permits| Arc::strong_count(permits) > 1);
        }
        hosts
            .entry(host.to_owned())
            .or_insert_with(|| Arc::new(Semaphore::new(self.config.per_host)))
            .clone()
    }

    async fn record_failure(
        &self,
        job: &Job,
        delivery: &Delivery,
        error: &DeliveryError,
        permanent: bool,
    ) -> Result<(), QueueError> {
        let attempts = job.attempts + 1;
        let delay = if permanent || delivery.max_attempts.is_some_and(|max| attempts >= max) {
            None
        } else {
            self.config.retry.delay(attempts)
        };
        let message = error.to_string();
        match delay {
            Some(delay) => {
                let delay = match error.retry_after() {
                    Some(asked) if self.config.wait_as_asked => asked.max(delay),
                    _ => delay,
                };
                // A retry that would come after the batch's deadline is not
                // made: the batch finishes on time, not when the server
                // comes back.
                if delivery.expired(std::time::SystemTime::now() + delay) {
                    let message = format!("the batch's deadline passed: {message}");
                    return self
                        .give_up(job, delivery, error.status(), &message, true)
                        .await;
                }
                self.queue.retry(&job.id, delay, &message).await
            }
            None => {
                self.give_up(job, delivery, error.status(), &message, false)
                    .await
            }
        }
    }

    /// Fail `job` for good, and tell the failure handler.
    async fn give_up(
        &self,
        job: &Job,
        delivery: &Delivery,
        status: Option<u16>,
        message: &str,
        deadline: bool,
    ) -> Result<(), QueueError> {
        if let Some(handler) = &self.on_failure {
            handler(&DeliveryFailure {
                inbox: delivery.inbox.clone(),
                sender: delivery.sender.clone(),
                status,
                error: message.to_owned(),
                tag: delivery.tag.clone(),
                deadline,
            });
        }
        self.queue.fail(&job.id, message).await
    }
}

/// `time` as whole seconds since the Unix epoch.
fn unix(time: std::time::SystemTime) -> u64 {
    time.duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// A whole number under `limit`, at random enough to spread work over time.
fn random_below(limit: u64) -> u64 {
    use std::hash::{BuildHasher as _, RandomState};

    // A fresh RandomState is seeded from the operating system's randomness,
    // which is all a wake-up time needs; no random-number crate for this.
    RandomState::new().hash_one(std::time::SystemTime::now()) % limit
}

/// `duration`, up to a quarter shorter at random.
fn jitter(duration: Duration) -> Duration {
    let quarter = duration / 4;
    let cut = quarter.mul_f64(random_below(1_000_000) as f64 / 1_000_000.0);
    duration.saturating_sub(cut)
}

/// A claim under way in [`Deliverer::run_until`].
/// Jobs claimed, and when the claim was made, from which their lease runs.
type Claimed = (Instant, Vec<Job>);

type Claim<'a> = std::pin::Pin<Box<dyn Future<Output = Result<Claimed, QueueError>> + Send + 'a>>;

/// Wait on the claim under way, leaving it in place: the caller takes it once
/// it has finished.
async fn poll_claim(claiming: &mut Option<(usize, Claim<'_>)>) -> Result<Claimed, QueueError> {
    match claiming {
        Some((_, claim)) => claim.as_mut().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::jitter;
    use std::time::Duration;

    #[test]
    fn redaction_preserves_signed_children_and_rejects_changes_to_signed_content() {
        let mut activity = serde_json::json!({
            "bto": ["https://remote.example/bob"],
            "object": { "type": "Note", "proof": {"type": "DataIntegrityProof"} },
        });
        let child = activity["object"].clone();
        super::redact_blind_recipients(&mut activity).unwrap();
        assert!(activity.get("bto").is_none());
        assert_eq!(activity["object"], child);

        activity["object"]["as:bcc"] = serde_json::json!("https://remote.example/alice");
        let original = activity.clone();
        assert!(super::redact_blind_recipients(&mut activity).is_err());
        assert_eq!(activity, original);
    }

    #[test]
    fn jitter_shortens_by_at_most_a_quarter() {
        let base = Duration::from_secs(300);
        for _ in 0..100 {
            let slept = jitter(base);
            assert!(slept <= base && slept >= base * 3 / 4, "{slept:?}");
        }
    }

    mod breakers {
        use super::super::{Admission, BreakerScope, CircuitBreaker, MemoryBreakers};
        use std::time::Duration;

        const BREAKER: CircuitBreaker = CircuitBreaker {
            threshold: 2,
            cool_off: Duration::from_millis(50),
            scope: BreakerScope::Inbox,
        };

        fn open(breakers: &MemoryBreakers) {
            breakers.record_now(&BREAKER, "inbox", true, None);
            breakers.record_now(&BREAKER, "inbox", true, None);
        }

        #[test]
        fn a_success_while_closed_starts_the_count_again() {
            let breakers = MemoryBreakers::default();
            breakers.record_now(&BREAKER, "inbox", true, None);
            breakers.record_now(&BREAKER, "inbox", false, None);
            breakers.record_now(&BREAKER, "inbox", true, None);
            assert!(matches!(
                breakers.admit_now(&BREAKER, "inbox"),
                Admission::Pass
            ));
            breakers.record_now(&BREAKER, "inbox", true, None);
            assert!(matches!(
                breakers.admit_now(&BREAKER, "inbox"),
                Admission::Held(_)
            ));
        }

        #[test]
        fn a_success_sent_before_it_opened_does_not_close_it() {
            let breakers = MemoryBreakers::default();
            open(&breakers);
            breakers.record_now(&BREAKER, "inbox", false, None);
            assert!(matches!(
                breakers.admit_now(&BREAKER, "inbox"),
                Admission::Held(_)
            ));
        }

        #[test]
        fn after_the_cool_off_one_probe_at_a_time_is_let_through() {
            let breakers = MemoryBreakers::default();
            open(&breakers);
            std::thread::sleep(BREAKER.cool_off);
            let Admission::Probe(probe) = breakers.admit_now(&BREAKER, "inbox") else {
                panic!("the first delivery after the cool-off probes");
            };
            assert!(
                matches!(breakers.admit_now(&BREAKER, "inbox"), Admission::Held(_)),
                "the others are held while the probe is under way"
            );
            // A failed probe opens it for another cool-off.
            breakers.record_now(&BREAKER, "inbox", true, Some(&probe));
            assert!(matches!(
                breakers.admit_now(&BREAKER, "inbox"),
                Admission::Held(_)
            ));
            std::thread::sleep(BREAKER.cool_off);
            let Admission::Probe(probe) = breakers.admit_now(&BREAKER, "inbox") else {
                panic!("probed again after another cool-off");
            };
            // A successful one closes it.
            breakers.record_now(&BREAKER, "inbox", false, Some(&probe));
            assert!(matches!(
                breakers.admit_now(&BREAKER, "inbox"),
                Admission::Pass
            ));
            breakers.record_now(&BREAKER, "inbox", true, None);
            assert!(
                matches!(breakers.admit_now(&BREAKER, "inbox"), Admission::Pass),
                "closed, it counts its failures from nought"
            );
        }

        #[test]
        fn a_probe_that_never_reports_back_is_given_up_after_the_cool_off() {
            let breakers = MemoryBreakers::default();
            open(&breakers);
            std::thread::sleep(BREAKER.cool_off);
            assert!(matches!(
                breakers.admit_now(&BREAKER, "inbox"),
                Admission::Probe(_)
            ));
            std::thread::sleep(BREAKER.cool_off);
            assert!(matches!(
                breakers.admit_now(&BREAKER, "inbox"),
                Admission::Probe(_)
            ));
        }
    }
}
