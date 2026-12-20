//! The PostgreSQL key-value store against a real database.
//!
//! Run with a database to write to, which each test leaves as it found it:
//!
//! ~~~~ sh
//! OJAK_TEST_DATABASE_URL=postgres:///ojak_test \
//!   cargo test -p ojak-postgres -- --ignored
//! ~~~~

use ojak::kv::KvStore;
use ojak_postgres::PostgresKvStore;
use serde_json::json;
use sqlx::PgPool;
use std::time::Duration;

async fn pool() -> PgPool {
    let url = std::env::var("OJAK_TEST_DATABASE_URL")
        .expect("OJAK_TEST_DATABASE_URL names a database the tests may write to");
    PgPool::connect(&url).await.expect("connect")
}

/// A store in a table of its own, dropped afterwards.
async fn scratch(pool: &PgPool, name: &str) -> PostgresKvStore {
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP TABLE IF EXISTS {name}")))
        .execute(pool)
        .await
        .expect("drop");
    let store = PostgresKvStore::with_table(pool.clone(), name).expect("table name");
    store.initialize().await.expect("initialize");
    store
}

async fn drop_table(pool: &PgPool, name: &str) {
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP TABLE {name}")))
        .execute(pool)
        .await
        .expect("drop");
}

#[tokio::test]
#[ignore = "needs OJAK_TEST_DATABASE_URL"]
async fn postgres_kv_passes_the_checks() {
    let pool = pool().await;
    let store = scratch(&pool, "ojak_kv_checks").await;
    ojak::testing::check_kv(&store).await;
    drop_table(&pool, "ojak_kv_checks").await;
}

/// Inserts from separate connections at once: exactly one puts.
#[tokio::test]
#[ignore = "needs OJAK_TEST_DATABASE_URL"]
async fn concurrent_inserts_put_once() {
    let pool = pool().await;
    let store = scratch(&pool, "ojak_kv_race").await;
    for round in 0..20 {
        let key = format!("activity-{round}");
        let tasks: Vec<_> = (0..8)
            .map(|n| {
                let store = store.clone();
                let key = key.clone();
                tokio::spawn(async move { store.insert(&["seen", &key], json!(n), None).await })
            })
            .collect();
        let mut put = 0;
        for task in tasks {
            if task.await.expect("task").expect("insert") {
                put += 1;
            }
        }
        assert_eq!(put, 1, "round {round}");
    }
    drop_table(&pool, "ojak_kv_race").await;
}

#[tokio::test]
#[ignore = "needs OJAK_TEST_DATABASE_URL"]
async fn pruning_removes_only_what_has_expired() {
    let pool = pool().await;
    let store = scratch(&pool, "ojak_kv_prune").await;
    store
        .set(&["short"], json!(1), Some(Duration::from_millis(10)))
        .await
        .expect("set short");
    store
        .set(&["long"], json!(2), Some(Duration::from_secs(3600)))
        .await
        .expect("set long");
    store.set(&["forever"], json!(3), None).await.expect("set");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(store.prune_expired().await.expect("prune"), 1);
    assert_eq!(store.get(&["long"]).await.expect("get"), Some(json!(2)));
    assert_eq!(store.get(&["forever"]).await.expect("get"), Some(json!(3)));
    drop_table(&pool, "ojak_kv_prune").await;
}

/// More expired entries than one batch holds are all pruned, a batch at a
/// time, and nothing that has not expired goes with them.
#[tokio::test]
#[ignore = "needs OJAK_TEST_DATABASE_URL"]
async fn pruning_deletes_in_batches_until_nothing_has_expired() {
    let pool = pool().await;
    let store = scratch(&pool, "ojak_kv_prune_batches").await;
    sqlx::query(sqlx::AssertSqlSafe(
        "INSERT INTO ojak_kv_prune_batches (key, value, expires_at) \
         SELECT '[\"gone\",\"' || n || '\"]', '1', now() - interval '1 minute' \
         FROM generate_series(1, 2500) AS n"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("insert expired");
    store
        .set(&["long"], json!(2), Some(Duration::from_secs(3600)))
        .await
        .expect("set long");
    store.set(&["forever"], json!(3), None).await.expect("set");

    // 2500 is two full batches of 1000 and one of 500.
    assert_eq!(store.prune_expired().await.expect("prune"), 2500);
    assert_eq!(store.prune_expired().await.expect("prune again"), 0);
    // A batch exactly as large as what has expired takes one more, empty,
    // statement to find that nothing is left.
    sqlx::query(sqlx::AssertSqlSafe(
        "INSERT INTO ojak_kv_prune_batches (key, value, expires_at) \
         SELECT '[\"gone\",\"' || n || '\"]', '1', now() - interval '1 minute' \
         FROM generate_series(1, 6) AS n"
            .to_owned(),
    ))
    .execute(&pool)
    .await
    .expect("insert expired");
    assert_eq!(
        store
            .prune_expired_in_batches(3)
            .await
            .expect("prune by threes"),
        6
    );
    let left: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(
        "SELECT count(*) FROM ojak_kv_prune_batches".to_owned(),
    ))
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(left, 2);
    assert_eq!(store.get(&["long"]).await.expect("get"), Some(json!(2)));
    assert_eq!(store.get(&["forever"]).await.expect("get"), Some(json!(3)));
    drop_table(&pool, "ojak_kv_prune_batches").await;
}
