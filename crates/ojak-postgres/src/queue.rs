//! The queue, in a table of its own.
//!
//! Jobs live in one table, `ojak_queue` unless named otherwise, created by
//! [`PostgresQueue::initialize`] if it is not there. Every queue — deliveries,
//! and whatever else an application runs through Ojak — shares the table,
//! each claimed separately.
//!
//! A claim is an `UPDATE … FOR UPDATE SKIP LOCKED` that pushes `run_at` out by
//! the lease, so any number of workers in any number of processes can claim
//! from one table without two of them taking the same job, and a job whose
//! worker stopped comes back when its lease lapses. The `run_at` a claim sets
//! is also what tells it from the next: it is part of the claimed job's id,
//! and a job is completed, retried or failed only while it still holds, so a
//! worker that outlasted its lease does not touch what another now has. A job that is done is
//! deleted; one given up on keeps its row, with `failed_at` and the last
//! error, until [`PostgresQueue::prune_failed`] removes it.
//!
//! A job queued with an ordering key keeps it in `ordering_key`, and a claim
//! passes over a job while a row with the same key and a smaller `id` is
//! still there and not failed: the jobs before it are waiting, claimed or to
//! be retried, and it goes once they are done.
//!
//! A payload is `jsonb`, which refuses a string with NUL in it, and a payload
//! is often a document a peer sent: one Note with `\u0000` in its content
//! would fail the enqueue, and the activity would be lost. A payload that
//! holds NUL anywhere is stored as its JSON text instead, in which NUL is
//! only ever the escape `\u0000`, wrapped as `{"ojak:json": text}`, and
//! unwrapped when it is claimed. Nothing else changes, so the table needs no
//! migration.

use crate::table_name;
use ojak::queue::{Job, Queue, QueueError};
use serde_json::Value;
use sqlx::{PgPool, Row};
use std::time::Duration;

/// A [`Queue`] in a PostgreSQL table.
#[derive(Clone, Debug)]
pub struct PostgresQueue {
    pool: PgPool,
    table: String,
}

impl PostgresQueue {
    /// A queue in the table `ojak_queue`.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            table: "ojak_queue".to_owned(),
        }
    }

    /// A queue in the table `table`.
    ///
    /// # Errors
    ///
    /// When `table` is not a plain SQL identifier: ASCII letters, digits and
    /// underscores, not starting with a digit, optionally prefixed by a schema
    /// of the same shape and a dot.
    pub fn with_table(pool: PgPool, table: &str) -> Result<Self, QueueError> {
        Ok(Self {
            pool,
            table: table_name(table).map_err(QueueError::new)?,
        })
    }

    /// Create the table and its index if they do not exist.
    ///
    /// Safe to run from every process at start-up, including both colours of
    /// a blue/green deploy at once. An application that changes its schema
    /// only through its own migrations creates the table there instead, from
    /// [`PostgresQueue::schema`].
    ///
    /// # Errors
    ///
    /// When the database refuses.
    pub async fn initialize(&self) -> Result<(), QueueError> {
        for statement in Self::schema(&self.table) {
            sqlx::query(crate::sql(statement))
                .execute(&self.pool)
                .await
                .map_err(error)?;
        }
        Ok(())
    }

    /// The statements that create a queue table named `table` and its
    /// indexes, each safe to run again, and bring one made before ordering
    /// keys up to date. What [`PostgresQueue::initialize`] runs, for an
    /// application to put in a migration of its own.
    #[must_use]
    pub fn schema(table: &str) -> Vec<String> {
        let index = format!("{}_due", table.replace('.', "_"));
        let ordering = format!("{}_ordering", table.replace('.', "_"));
        vec![
            format!(
                "CREATE TABLE IF NOT EXISTS {table} (
                    id BIGSERIAL PRIMARY KEY,
                    queue TEXT NOT NULL,
                    payload JSONB NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    run_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                    last_error TEXT,
                    failed_at TIMESTAMPTZ,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                    ordering_key TEXT
                )"
            ),
            format!(
                "CREATE INDEX IF NOT EXISTS {index} ON {table} (queue, run_at) \
                 WHERE failed_at IS NULL"
            ),
            format!("ALTER TABLE {table} ADD COLUMN IF NOT EXISTS ordering_key TEXT"),
            format!(
                "CREATE INDEX IF NOT EXISTS {ordering} ON {table} (ordering_key, id) \
                 WHERE ordering_key IS NOT NULL AND failed_at IS NULL"
            ),
        ]
    }

    /// Delete jobs given up on more than `age` ago.
    ///
    /// # Errors
    ///
    /// When the database refuses.
    pub async fn prune_failed(&self, age: Duration) -> Result<u64, QueueError> {
        let result = sqlx::query(crate::sql(format!(
            "DELETE FROM {} WHERE failed_at < now() - make_interval(secs => $1)",
            self.table
        )))
        .bind(age.as_secs_f64())
        .execute(&self.pool)
        .await
        .map_err(error)?;
        Ok(result.rows_affected())
    }
}

/// How much of a job's last error is kept.
const MAX_ERROR_CHARS: usize = 2000;

/// An error message made safe to store: without NUL, which PostgreSQL `text`
/// refuses, and bounded.
///
/// A delivery's error can carry part of a peer's response. If recording it
/// failed, the job would keep its lease, be handed out again when the lease
/// lapsed, and never reach its last attempt: a job that cannot be failed is
/// retried forever.
fn storable(error: &str) -> String {
    let cleaned = error.replace('\0', "");
    match cleaned.char_indices().nth(MAX_ERROR_CHARS) {
        Some((end, _)) => format!("{}…", &cleaned[..end]),
        None => cleaned,
    }
}

/// The key a payload stored as its JSON text is wrapped under.
const WRAPPED: &str = "ojak:json";

/// `payload` as `jsonb` can hold it: itself, or, when it holds NUL or could
/// be mistaken for a wrapped payload, its JSON text wrapped.
fn wrap(payload: &Value) -> Value {
    let ambiguous = payload
        .as_object()
        .is_some_and(|object| object.len() == 1 && object.contains_key(WRAPPED));
    if ambiguous || holds_nul(payload) {
        serde_json::json!({ WRAPPED: payload.to_string() })
    } else {
        payload.clone()
    }
}

/// A payload as it was enqueued.
fn unwrap(stored: Value) -> Value {
    if let Some(object) = stored.as_object()
        && object.len() == 1
        && let Some(Value::String(text)) = object.get(WRAPPED)
        && let Ok(payload) = serde_json::from_str(text)
    {
        return payload;
    }
    stored
}

/// `payload` with the members of `shared` it does not have, as `||` merges
/// them.
fn merged(shared: &Value, payload: Value) -> Value {
    match (shared, payload) {
        (Value::Object(shared), Value::Object(payload)) => {
            let mut whole = shared.clone();
            whole.extend(payload);
            Value::Object(whole)
        }
        (_, payload) => payload,
    }
}

fn holds_nul(value: &Value) -> bool {
    match value {
        Value::String(text) => text.contains('\0'),
        Value::Array(items) => items.iter().any(holds_nul),
        Value::Object(object) => object
            .iter()
            .any(|(key, value)| key.contains('\0') || holds_nul(value)),
        _ => false,
    }
}

fn error(error: sqlx::Error) -> QueueError {
    QueueError::from_source(error)
}

/// A claimed job's row, and the `run_at` its claim gave it, in microseconds
/// since the Unix epoch, which is as finely as PostgreSQL keeps one.
fn id(id: &str) -> Result<(i64, i64), QueueError> {
    id.split_once('@')
        .and_then(|(row, claim)| Some((row.parse().ok()?, claim.parse().ok()?)))
        .ok_or_else(|| QueueError::new(format!("not a claimed job's id: {id}")))
}

/// `run_at`, as [`id`] has it.
const CLAIM: &str = "(EXTRACT(EPOCH FROM run_at) * 1000000)::bigint";

impl Queue for PostgresQueue {
    async fn enqueue(&self, queue: &str, payloads: Vec<Value>) -> Result<(), QueueError> {
        if payloads.is_empty() {
            return Ok(());
        }
        sqlx::query(crate::sql(format!(
            "INSERT INTO {} (queue, payload) SELECT $1, unnest($2::jsonb[])",
            self.table
        )))
        .bind(queue)
        .bind(payloads.iter().map(wrap).collect::<Vec<_>>())
        .execute(&self.pool)
        .await
        .map_err(error)?;
        Ok(())
    }

    async fn enqueue_ordered(
        &self,
        queue: &str,
        jobs: Vec<(String, Value)>,
    ) -> Result<(), QueueError> {
        if jobs.is_empty() {
            return Ok(());
        }
        let (keys, payloads): (Vec<String>, Vec<Value>) = jobs
            .into_iter()
            .map(|(key, payload)| (storable(&key), wrap(&payload)))
            .unzip();
        // `WITH ORDINALITY` keeps the ids in the order the jobs were given,
        // which is the order they are claimed in.
        sqlx::query(crate::sql(format!(
            "INSERT INTO {} (queue, ordering_key, payload)
             SELECT $1, job.key, job.payload
             FROM unnest($2::text[], $3::jsonb[]) WITH ORDINALITY AS job(key, payload, n)
             ORDER BY job.n",
            self.table
        )))
        .bind(queue)
        .bind(keys)
        .bind(payloads)
        .execute(&self.pool)
        .await
        .map_err(error)?;
        Ok(())
    }

    /// `shared` is sent to the database once, however many jobs there are,
    /// and copied into each row there.
    async fn enqueue_shared(
        &self,
        queue: &str,
        shared: Value,
        jobs: Vec<(Option<String>, Value)>,
    ) -> Result<(), QueueError> {
        if jobs.is_empty() {
            return Ok(());
        }
        let (keys, payloads): (Vec<Option<String>>, Vec<Value>) = jobs
            .into_iter()
            .map(|(key, payload)| (key.as_deref().map(storable), payload))
            .unzip();
        // A payload `jsonb` cannot hold is wrapped whole, with what is shared
        // in it, and nothing is left to merge.
        let (shared, payloads) = if holds_nul(&shared) || payloads.iter().any(holds_nul) {
            let whole = payloads
                .into_iter()
                .map(|payload| wrap(&merged(&shared, payload)))
                .collect();
            (Value::Object(serde_json::Map::new()), whole)
        } else {
            (shared, payloads)
        };
        sqlx::query(crate::sql(format!(
            "INSERT INTO {} (queue, ordering_key, payload)
             SELECT $1, job.key, $4::jsonb || job.payload
             FROM unnest($2::text[], $3::jsonb[]) WITH ORDINALITY AS job(key, payload, n)
             ORDER BY job.n",
            self.table
        )))
        .bind(queue)
        .bind(keys)
        .bind(payloads)
        .bind(shared)
        .execute(&self.pool)
        .await
        .map_err(error)?;
        Ok(())
    }

    async fn claim(
        &self,
        queue: &str,
        limit: usize,
        lease: Duration,
    ) -> Result<Vec<Job>, QueueError> {
        let table = &self.table;
        let rows = sqlx::query(crate::sql(format!(
            // `UPDATE ... RETURNING` hands rows back in no particular order,
            // so the picked order is carried through and reapplied.
            "WITH picked AS (
                 SELECT id, run_at FROM {table} AS job
                 WHERE queue = $1 AND failed_at IS NULL AND run_at <= now()
                   AND (ordering_key IS NULL OR NOT EXISTS (
                       SELECT 1 FROM {table} AS ahead
                       WHERE ahead.ordering_key = job.ordering_key
                         AND ahead.id < job.id AND ahead.failed_at IS NULL
                   ))
                 ORDER BY run_at, id
                 LIMIT $2
                 FOR UPDATE SKIP LOCKED
             ), claimed AS (
                 UPDATE {table} AS job SET run_at = now() + make_interval(secs => $3)
                 FROM picked WHERE job.id = picked.id
                 RETURNING job.id, job.queue, job.payload, job.attempts, job.run_at,
                     picked.run_at AS picked_at
             )
             SELECT id, queue, payload, attempts, {CLAIM} AS claim
             FROM claimed ORDER BY picked_at, id"
        )))
        .bind(queue)
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .bind(lease.as_secs_f64())
        .fetch_all(&self.pool)
        .await
        .map_err(error)?;
        rows.into_iter()
            .map(|row| {
                Ok(Job {
                    id: format!(
                        "{}@{}",
                        row.try_get::<i64, _>("id").map_err(error)?,
                        row.try_get::<i64, _>("claim").map_err(error)?
                    ),
                    queue: row.try_get("queue").map_err(error)?,
                    payload: unwrap(row.try_get("payload").map_err(error)?),
                    attempts: u32::try_from(row.try_get::<i32, _>("attempts").map_err(error)?)
                        .unwrap_or(0),
                })
            })
            .collect()
    }

    async fn complete(&self, job: &str) -> Result<(), QueueError> {
        let (row, claim) = id(job)?;
        sqlx::query(crate::sql(format!(
            "DELETE FROM {} WHERE id = $1 AND {CLAIM} = $2 AND failed_at IS NULL",
            self.table
        )))
        .bind(row)
        .bind(claim)
        .execute(&self.pool)
        .await
        .map_err(error)?;
        Ok(())
    }

    async fn retry(&self, job: &str, delay: Duration, message: &str) -> Result<(), QueueError> {
        let (row, claim) = id(job)?;
        sqlx::query(crate::sql(format!(
            "UPDATE {} SET attempts = attempts + 1,
                 run_at = now() + make_interval(secs => $2),
                 last_error = $3
             WHERE id = $1 AND {CLAIM} = $4 AND failed_at IS NULL",
            self.table
        )))
        .bind(row)
        .bind(delay.as_secs_f64())
        .bind(storable(message))
        .bind(claim)
        .execute(&self.pool)
        .await
        .map_err(error)?;
        Ok(())
    }

    async fn fail(&self, job: &str, message: &str) -> Result<(), QueueError> {
        let (row, claim) = id(job)?;
        sqlx::query(crate::sql(format!(
            "UPDATE {} SET attempts = attempts + 1, failed_at = now(), last_error = $2
             WHERE id = $1 AND {CLAIM} = $3 AND failed_at IS NULL",
            self.table
        )))
        .bind(row)
        .bind(storable(message))
        .bind(claim)
        .execute(&self.pool)
        .await
        .map_err(error)?;
        Ok(())
    }

    async fn next_due(&self, queue: &str) -> Result<Option<Duration>, QueueError> {
        let seconds: Option<f64> = sqlx::query_scalar(crate::sql(format!(
            "SELECT EXTRACT(EPOCH FROM (min(run_at) - now()))::float8
             FROM {} WHERE queue = $1 AND failed_at IS NULL",
            self.table
        )))
        .bind(queue)
        .fetch_one(&self.pool)
        .await
        .map_err(error)?;
        Ok(seconds.map(|seconds| Duration::from_secs_f64(seconds.max(0.0))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn what_jsonb_refuses_is_wrapped_and_comes_back() {
        for payload in [
            json!({"activity": {"content": "a\u{0}b"}}),
            json!({"a\u{0}": 1}),
            json!(["x", ["\u{0}"]]),
            json!({WRAPPED: "not wrapped by us"}),
        ] {
            let stored = wrap(&payload);
            assert!(!stored.to_string().contains('\0'));
            assert_ne!(stored, payload);
            assert_eq!(unwrap(stored), payload);
        }
        let plain = json!({"activity": {"content": "hello"}});
        assert_eq!(wrap(&plain), plain);
        assert_eq!(unwrap(plain.clone()), plain);
    }
}
