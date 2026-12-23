//! The queue work waits in until it is done: a backend the application picks.
//!
//! Ojak runs the loops — claiming, retrying, giving up — and keeps nothing
//! between runs itself. What is queued lives in a [`Queue`], so that it
//! survives a restart. As in Fedify, the queue is pluggable: *ojak-postgres*
//! keeps it in a table of its own, [`MemoryQueue`] keeps it in memory for
//! tests and for servers that can afford to lose it, and an application with
//! tables for the purpose already implements the trait over them.
//!
//! Unlike Fedify's, a queue here is claimed from rather than listened to. A
//! worker claims jobs for a lease and then reports each one done, to be
//! retried after a delay, or failed. A lease is what lets any number of
//! workers in any number of processes share one queue: the two colours of a
//! blue/green deploy both run one, and what a colour was holding when it
//! stopped is handed out again when the lease lapses, not lost.

use serde_json::Value;
use std::future::Future;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A job, claimed for processing.
#[derive(Clone, Debug, PartialEq)]
pub struct Job {
    /// The backend's identifier for this claim of it, by which it is reported
    /// done. A job claimed again, after its lease lapsed or for a retry, may
    /// have another.
    pub id: String,
    /// Which queue it is in, such as `delivery`.
    pub queue: String,
    /// What the job is, as the code that queued it wrote it.
    pub payload: Value,
    /// How many times it has been tried before.
    pub attempts: u32,
}

use crate::backend_error::{Repr, backend_error};

backend_error! {
    /// A failure in the queue backend itself.
    QueueError
}

/// A queue backend.
///
/// One backend holds any number of named queues, each claimed separately, so
/// that deliveries and incoming activities can share a table without one
/// starving the other.
pub trait Queue: Send + Sync + 'static {
    /// Queue `payloads` in `queue`, due now.
    fn enqueue(
        &self,
        queue: &str,
        payloads: Vec<Value>,
    ) -> impl Future<Output = Result<(), QueueError>> + Send;

    /// Queue `jobs` in `queue`, due now, each with its ordering key. A job is
    /// not claimed while another with the same key, queued before it in any
    /// queue, is still waiting, claimed or due to be retried; once that one
    /// is complete or failed, the next is. Jobs with different keys, and
    /// jobs with none, are claimed as they come due.
    fn enqueue_ordered(
        &self,
        queue: &str,
        jobs: Vec<(String, Value)>,
    ) -> impl Future<Output = Result<(), QueueError>> + Send;

    /// Claim up to `limit` due jobs from `queue` for `lease`. None of them is
    /// claimed again until the lease lapses.
    ///
    /// A worker that outlasts its lease no longer has the job: reporting it
    /// done, to be retried or failed by the lapsed claim's [`Job::id`], once
    /// another worker has claimed it, changes nothing and is no error.
    fn claim(
        &self,
        queue: &str,
        limit: usize,
        lease: Duration,
    ) -> impl Future<Output = Result<Vec<Job>, QueueError>> + Send;

    /// Queue `jobs` in `queue`, due now, each with its ordering key, if it
    /// has one, as [`Queue::enqueue_ordered`] takes it. Each job's payload is
    /// an object that is given the members of the object `shared` too, except
    /// those it has itself.
    ///
    /// An activity sent to thousands of inboxes is one document and thousands
    /// of small payloads. Unless a backend says otherwise, `shared` is copied
    /// into each before they are queued; one that can be sent it once does.
    fn enqueue_shared(
        &self,
        queue: &str,
        shared: Value,
        jobs: Vec<(Option<String>, Value)>,
    ) -> impl Future<Output = Result<(), QueueError>> + Send {
        async move {
            let mut ordered = Vec::new();
            let mut unordered = Vec::new();
            for (key, payload) in jobs {
                let payload = with_shared(&shared, payload);
                match key {
                    Some(key) => ordered.push((key, payload)),
                    None => unordered.push(payload),
                }
            }
            if !ordered.is_empty() {
                self.enqueue_ordered(queue, ordered).await?;
            }
            if !unordered.is_empty() {
                self.enqueue(queue, unordered).await?;
            }
            Ok(())
        }
    }

    /// A job is done; it will not be seen again.
    fn complete(&self, id: &str) -> impl Future<Output = Result<(), QueueError>> + Send;

    /// A job is to be tried again after `delay`.
    fn retry(
        &self,
        id: &str,
        delay: Duration,
        error: &str,
    ) -> impl Future<Output = Result<(), QueueError>> + Send;

    /// A job will not be tried again.
    fn fail(&self, id: &str, error: &str) -> impl Future<Output = Result<(), QueueError>> + Send;

    /// How long until the next job in `queue` is due, if one is waiting: how
    /// long a worker with nothing to do may sleep.
    fn next_due(
        &self,
        queue: &str,
    ) -> impl Future<Output = Result<Option<Duration>, QueueError>> + Send;
}

/// `payload` with the members of `shared` it does not have itself.
fn with_shared(shared: &Value, mut payload: Value) -> Value {
    if let (Some(members), Some(shared)) = (payload.as_object_mut(), shared.as_object()) {
        for (key, value) in shared {
            if !members.contains_key(key) {
                members.insert(key.clone(), value.clone());
            }
        }
    }
    payload
}

/// How much of `lease` a claimed job may be worked on for: all but a fifth
/// of it, and at most a minute, which are kept back for recording how it
/// went before another worker may claim it.
pub(crate) fn lease_budget(lease: Duration) -> Duration {
    lease - (lease / 5).min(Duration::from_secs(60))
}

/// When to try a failed job again: how many attempts a job gets, and how
/// long to wait after each failure.
#[derive(Clone, Copy, Debug)]
pub struct RetryPolicy {
    /// Attempts in all, the first included.
    pub max_attempts: u32,
    /// How long to wait after each failure.
    pub backoff: Backoff,
}

/// How long to wait before trying a failed job again.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum Backoff {
    /// `initial` after the first failure, doubling after each one after
    /// it, and never more than `max`.
    Exponential {
        /// The wait after the first failure.
        initial: Duration,
        /// The longest wait.
        max: Duration,
    },
    /// What the function says, given how many attempts have failed, one
    /// for the first: for a schedule of the application's own, such as
    /// another server's it is to behave as.
    Custom(fn(u32) -> Duration),
}

impl Default for RetryPolicy {
    /// Thirty seconds, doubling to an hour, twelve attempts: about eight
    /// hours of a peer being down before a delivery is given up on.
    fn default() -> Self {
        Self::exponential(Duration::from_secs(30), Duration::from_secs(3600), 12)
    }
}

impl RetryPolicy {
    /// `max_attempts` attempts, waiting `initial` after the first failure and
    /// doubling, up to `max`.
    #[must_use]
    pub const fn exponential(initial: Duration, max: Duration, max_attempts: u32) -> Self {
        Self {
            max_attempts,
            backoff: Backoff::Exponential { initial, max },
        }
    }

    /// `max_attempts` attempts, waiting what `delay` says after each
    /// failure, given how many attempts have failed.
    #[must_use]
    pub const fn custom(delay: fn(u32) -> Duration, max_attempts: u32) -> Self {
        Self {
            max_attempts,
            backoff: Backoff::Custom(delay),
        }
    }

    /// The delay before the next attempt, after `attempts` attempts have
    /// failed; `None` when there are to be no more.
    #[must_use]
    pub fn delay(&self, attempts: u32) -> Option<Duration> {
        if attempts >= self.max_attempts {
            return None;
        }
        Some(match self.backoff {
            Backoff::Exponential { initial, max } => {
                let doublings = attempts.saturating_sub(1).min(31);
                initial.saturating_mul(1u32 << doublings).min(max)
            }
            Backoff::Custom(delay) => delay(attempts),
        })
    }
}

/// A [`Queue`] in memory.
#[derive(Debug, Default)]
pub struct MemoryQueue {
    state: Mutex<MemoryState>,
}

#[derive(Debug, Default)]
struct MemoryState {
    next_id: u64,
    /// How many of `entries` are complete or failed.
    finished: usize,
    entries: Vec<MemoryEntry>,
}

/// How many finished jobs a [`MemoryQueue`] keeps for
/// [`MemoryQueue::records`]: enough for a test, and a bound for a server.
const FINISHED_KEPT: usize = 1_024;

#[derive(Clone, Debug)]
struct MemoryEntry {
    job: Job,
    /// How many times it has been claimed, the number of the last claim.
    claims: u64,
    ordering: Option<String>,
    due: Instant,
    status: MemoryStatus,
    last_error: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MemoryStatus {
    Waiting,
    Complete,
    Failed,
}

/// A job's state in a [`MemoryQueue`], for tests to inspect.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct MemoryRecord {
    /// The job, with its attempts so far.
    pub job: Job,
    /// Whether it was completed.
    pub complete: bool,
    /// Whether it failed for good.
    pub failed: bool,
    /// What its last failure said, if it failed.
    pub last_error: Option<String>,
}

impl MemoryQueue {
    /// An empty queue.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The jobs the queue holds, in the order they were queued, and the last
    /// 1,024 or so of those it has finished with.
    ///
    /// # Panics
    ///
    /// When the queue's lock was poisoned by a panic elsewhere.
    #[must_use]
    pub fn records(&self) -> Vec<MemoryRecord> {
        self.lock()
            .entries
            .iter()
            .map(|entry| MemoryRecord {
                job: entry.job.clone(),
                complete: entry.status == MemoryStatus::Complete,
                failed: entry.status == MemoryStatus::Failed,
                last_error: entry.last_error.clone(),
            })
            .collect()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MemoryState> {
        self.state.lock().expect("memory queue lock")
    }

    /// Change the job claimed as `id`, if that claim is still its last.
    fn update(&self, id: &str, change: impl FnOnce(&mut MemoryEntry)) -> Result<(), QueueError> {
        let (job, claim) = id
            .split_once('.')
            .and_then(|(job, claim)| Some((job, claim.parse::<u64>().ok()?)))
            .ok_or_else(|| QueueError::new(format!("not a claimed job's id: {id}")))?;
        let mut state = self.lock();
        let entry = state.entries.iter_mut().find(|entry| {
            entry.job.id == job && entry.claims == claim && entry.status == MemoryStatus::Waiting
        });
        if let Some(entry) = entry {
            change(entry);
            if entry.status != MemoryStatus::Waiting {
                state.forget_finished();
            }
        }
        Ok(())
    }
}

impl MemoryState {
    /// Keep the last [`FINISHED_KEPT`] finished jobs, dropping a half more of
    /// them at a time so that not every one finished looks through them all.
    fn forget_finished(&mut self) {
        self.finished += 1;
        if self.finished < FINISHED_KEPT + FINISHED_KEPT / 2 {
            return;
        }
        let mut excess = self.finished - FINISHED_KEPT;
        self.entries.retain(|entry| {
            let drop = excess > 0 && entry.status != MemoryStatus::Waiting;
            excess -= usize::from(drop);
            !drop
        });
        self.finished = FINISHED_KEPT;
    }
}

impl MemoryQueue {
    fn push(&self, queue: &str, jobs: impl IntoIterator<Item = (Option<String>, Value)>) {
        let mut state = self.lock();
        let now = Instant::now();
        for (ordering, payload) in jobs {
            state.next_id += 1;
            let id = state.next_id.to_string();
            state.entries.push(MemoryEntry {
                job: Job {
                    id,
                    queue: queue.to_owned(),
                    payload,
                    attempts: 0,
                },
                claims: 0,
                ordering,
                due: now,
                status: MemoryStatus::Waiting,
                last_error: None,
            });
        }
    }
}

impl Queue for MemoryQueue {
    async fn enqueue(&self, queue: &str, payloads: Vec<Value>) -> Result<(), QueueError> {
        self.push(queue, payloads.into_iter().map(|payload| (None, payload)));
        Ok(())
    }

    async fn enqueue_ordered(
        &self,
        queue: &str,
        jobs: Vec<(String, Value)>,
    ) -> Result<(), QueueError> {
        self.push(
            queue,
            jobs.into_iter().map(|(key, payload)| (Some(key), payload)),
        );
        Ok(())
    }

    async fn claim(
        &self,
        queue: &str,
        limit: usize,
        lease: Duration,
    ) -> Result<Vec<Job>, QueueError> {
        let mut state = self.lock();
        let now = Instant::now();
        let mut claimed = Vec::new();
        // The keys of the jobs not yet done, in the order they were queued:
        // a job behind one of them waits.
        let mut ahead = std::collections::HashSet::new();
        for entry in &mut state.entries {
            if claimed.len() == limit {
                break;
            }
            if entry.status != MemoryStatus::Waiting {
                continue;
            }
            let waiting = match &entry.ordering {
                Some(key) => !ahead.insert(key.clone()),
                None => false,
            };
            if entry.job.queue == queue && !waiting && entry.due <= now {
                entry.due = now + lease;
                entry.claims += 1;
                let mut job = entry.job.clone();
                job.id = format!("{}.{}", job.id, entry.claims);
                claimed.push(job);
            }
        }
        Ok(claimed)
    }

    async fn complete(&self, id: &str) -> Result<(), QueueError> {
        self.update(id, |entry| entry.status = MemoryStatus::Complete)
    }

    async fn retry(&self, id: &str, delay: Duration, error: &str) -> Result<(), QueueError> {
        self.update(id, |entry| {
            entry.job.attempts += 1;
            entry.due = Instant::now() + delay;
            entry.last_error = Some(error.to_owned());
        })
    }

    async fn fail(&self, id: &str, error: &str) -> Result<(), QueueError> {
        self.update(id, |entry| {
            entry.job.attempts += 1;
            entry.status = MemoryStatus::Failed;
            entry.last_error = Some(error.to_owned());
        })
    }

    async fn next_due(&self, queue: &str) -> Result<Option<Duration>, QueueError> {
        let state = self.lock();
        let now = Instant::now();
        Ok(state
            .entries
            .iter()
            .filter(|entry| entry.job.queue == queue && entry.status == MemoryStatus::Waiting)
            .map(|entry| entry.due.saturating_duration_since(now))
            .min())
    }
}

type BoxFuture<'a, T> = std::pin::Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A [`Queue`] behind a pointer, for where the backend is chosen at run time:
/// an application with a database per tenant hands Ojak a different queue
/// for each request. Any [`Queue`] is one; [`shared`] makes a [`SharedQueue`].
pub trait DynQueue: Send + Sync {
    /// [`Queue::enqueue`].
    fn enqueue<'a>(
        &'a self,
        queue: &'a str,
        payloads: Vec<Value>,
    ) -> BoxFuture<'a, Result<(), QueueError>>;
    /// [`Queue::enqueue_ordered`].
    fn enqueue_ordered<'a>(
        &'a self,
        queue: &'a str,
        jobs: Vec<(String, Value)>,
    ) -> BoxFuture<'a, Result<(), QueueError>>;
    /// [`Queue::enqueue_shared`].
    fn enqueue_shared<'a>(
        &'a self,
        queue: &'a str,
        shared: Value,
        jobs: Vec<(Option<String>, Value)>,
    ) -> BoxFuture<'a, Result<(), QueueError>>;
    /// [`Queue::claim`].
    fn claim<'a>(
        &'a self,
        queue: &'a str,
        limit: usize,
        lease: Duration,
    ) -> BoxFuture<'a, Result<Vec<Job>, QueueError>>;
    /// [`Queue::complete`].
    fn complete<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<(), QueueError>>;
    /// [`Queue::retry`].
    fn retry<'a>(
        &'a self,
        id: &'a str,
        delay: Duration,
        error: &'a str,
    ) -> BoxFuture<'a, Result<(), QueueError>>;
    /// [`Queue::fail`].
    fn fail<'a>(&'a self, id: &'a str, error: &'a str) -> BoxFuture<'a, Result<(), QueueError>>;
    /// [`Queue::next_due`].
    fn next_due<'a>(
        &'a self,
        queue: &'a str,
    ) -> BoxFuture<'a, Result<Option<Duration>, QueueError>>;
}

impl<Q: Queue> DynQueue for Q {
    fn enqueue<'a>(
        &'a self,
        queue: &'a str,
        payloads: Vec<Value>,
    ) -> BoxFuture<'a, Result<(), QueueError>> {
        Box::pin(Queue::enqueue(self, queue, payloads))
    }

    fn enqueue_ordered<'a>(
        &'a self,
        queue: &'a str,
        jobs: Vec<(String, Value)>,
    ) -> BoxFuture<'a, Result<(), QueueError>> {
        Box::pin(Queue::enqueue_ordered(self, queue, jobs))
    }

    fn enqueue_shared<'a>(
        &'a self,
        queue: &'a str,
        shared: Value,
        jobs: Vec<(Option<String>, Value)>,
    ) -> BoxFuture<'a, Result<(), QueueError>> {
        Box::pin(Queue::enqueue_shared(self, queue, shared, jobs))
    }

    fn claim<'a>(
        &'a self,
        queue: &'a str,
        limit: usize,
        lease: Duration,
    ) -> BoxFuture<'a, Result<Vec<Job>, QueueError>> {
        Box::pin(Queue::claim(self, queue, limit, lease))
    }

    fn complete<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<(), QueueError>> {
        Box::pin(Queue::complete(self, id))
    }

    fn retry<'a>(
        &'a self,
        id: &'a str,
        delay: Duration,
        error: &'a str,
    ) -> BoxFuture<'a, Result<(), QueueError>> {
        Box::pin(Queue::retry(self, id, delay, error))
    }

    fn fail<'a>(&'a self, id: &'a str, error: &'a str) -> BoxFuture<'a, Result<(), QueueError>> {
        Box::pin(Queue::fail(self, id, error))
    }

    fn next_due<'a>(
        &'a self,
        queue: &'a str,
    ) -> BoxFuture<'a, Result<Option<Duration>, QueueError>> {
        Box::pin(Queue::next_due(self, queue))
    }
}

/// A queue shared behind a pointer; see [`DynQueue`].
pub type SharedQueue = std::sync::Arc<dyn DynQueue>;

/// `queue` as a [`SharedQueue`].
pub fn shared(queue: impl Queue) -> SharedQueue {
    std::sync::Arc::new(queue)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_default_policy_doubles_to_an_hour_and_stops_at_twelve() {
        let policy = RetryPolicy::default();
        assert_eq!(policy.delay(1), Some(Duration::from_secs(30)));
        assert_eq!(policy.delay(2), Some(Duration::from_secs(60)));
        assert_eq!(policy.delay(7), Some(Duration::from_secs(1920)));
        assert_eq!(policy.delay(8), Some(Duration::from_secs(3600)));
        assert_eq!(policy.delay(11), Some(Duration::from_secs(3600)));
        assert_eq!(policy.delay(12), None);
    }

    #[test]
    fn a_custom_backoff_is_asked_how_many_have_failed() {
        let policy = RetryPolicy::custom(|failed| Duration::from_secs(u64::from(failed) * 10), 3);
        assert_eq!(policy.delay(1), Some(Duration::from_secs(10)));
        assert_eq!(policy.delay(2), Some(Duration::from_secs(20)));
        assert_eq!(policy.delay(3), None, "the third attempt was the last");
    }

    #[tokio::test]
    async fn a_memory_queue_forgets_what_it_finished_long_ago() {
        let queue = MemoryQueue::new();
        let count = 4 * FINISHED_KEPT;
        let jobs = (0..count).map(Value::from).collect();
        Queue::enqueue(&queue, "q", jobs).await.unwrap();
        let claimed = Queue::claim(&queue, "q", count, Duration::from_secs(60))
            .await
            .unwrap();
        for job in &claimed[1..] {
            Queue::complete(&queue, &job.id).await.unwrap();
        }
        let records = queue.records();
        assert!(records.len() <= 2 * FINISHED_KEPT, "{}", records.len());
        assert!(
            records.iter().any(|record| !record.complete),
            "what is not finished is never forgotten"
        );
        assert_eq!(records.last().unwrap().job.payload, json!(count - 1));
    }
}
