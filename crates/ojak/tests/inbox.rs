//! Receiving activities: a remote server on the loopback interface publishes
//! the sender's key, and activities are POSTed to `oeee.test`'s inboxes as
//! that server would sign them.

use axum::Router;
use axum::extract::State;
use axum::routing;
use ojak::client::{Client, ClientConfig};
use ojak::federation::{
    ActorRef, CollectionRef, Context, Federation, Forward, ForwardTo, Found, Handled, InboxWorker,
    InboxWorkerConfig, Received, SignedFetch,
};
use ojak::fetch::Fetcher;
use ojak::kv::MemoryKvStore;
use ojak::queue::{MemoryQueue, QueueError, RetryPolicy, SharedQueue, shared};
use ojak::sig::Scheme;
use ojak::sig::signature::{PrivateKey, sign_request_with_key};
use ojak_vocab::generated::{Create, Delete, Follow, Like};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use url::Url;

const PRIVATE_KEY: &str = include_str!("../src/testing/rfc9421_test_key_rsa.pem");
const PUBLIC_KEY: &str = include_str!("../src/testing/rfc9421_test_key_rsa_public.pem");
const HOST: &str = "oeee.test";

/// What the listeners saw.
#[derive(Clone, Debug)]
struct Seen {
    kind: &'static str,
    sender: String,
    recipient: Option<ActorRef>,
    forwarder: Option<String>,
    vouched_by: ojak::federation::VouchedBy,
    activity: Value,
    vouched: Value,
}

#[derive(Default)]
struct Store {
    seen: Mutex<Vec<Seen>>,
    unverified: Mutex<Vec<Value>>,
    queue: Option<SharedQueue>,
    /// Listener calls to fail before succeeding.
    failures: AtomicUsize,
    /// Likes refused, as a refusal no retry mends.
    refused: AtomicUsize,
    forwarded: Mutex<Vec<Forward>>,
    /// The key-value store `kv_for` picks for this one.
    kv: Arc<MemoryKvStore>,
}

type App = Arc<Store>;

impl Store {
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

fn record<T: ojak_vocab::json::ToJson>(
    ctx: &Context<App>,
    kind: &'static str,
    received: &Received<T>,
) -> Result<(), ojak::Error> {
    let store = ctx.data();
    if store
        .failures
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .is_ok()
    {
        return Err("the database is away".into());
    }
    store.seen.lock().unwrap().push(Seen {
        kind,
        sender: received.sender.to_string(),
        recipient: received.recipient.clone(),
        forwarder: received.forwarder.as_ref().map(ToString::to_string),
        vouched_by: received.vouched_by,
        activity: received.activity.to_json(),
        vouched: received.vouched.clone(),
    });
    Ok(())
}

/// The remote server: bob, with his key, counting fetches.
#[derive(Clone, Default)]
struct Remote {
    fetches: Arc<AtomicUsize>,
    /// The Ed25519 key bob lists as an assertionMethod, if he lists one.
    multikey: Arc<Mutex<Option<String>>>,
}

async fn bob(
    State(remote): State<Remote>,
    axum::extract::Path(name): axum::extract::Path<String>,
    headers: http::HeaderMap,
) -> ([(&'static str, &'static str); 1], String) {
    remote.fetches.fetch_add(1, Ordering::SeqCst);
    let host = headers["host"].to_str().unwrap();
    let id = format!("http://{host}/users/{name}");
    let mut actor = json!({
        "@context": [
            "https://www.w3.org/ns/activitystreams",
            "https://w3id.org/security/v1",
            "https://w3id.org/security/multikey/v1"
        ],
        "id": id,
        "type": "Person",
        "inbox": format!("{id}/inbox"),
        "publicKey": {"id": format!("{id}#main-key"), "owner": id, "publicKeyPem": PUBLIC_KEY},
    });
    if let Some(multikey) = remote.multikey.lock().unwrap().clone() {
        actor["assertionMethod"] = json!([{
            "id": format!("{id}#ed25519-key"),
            "type": "Multikey",
            "controller": id,
            "publicKeyMultibase": multikey,
        }]);
    }
    (
        [("content-type", "application/activity+json")],
        actor.to_string(),
    )
}

async fn serve_remote(remote: Remote) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/users/{name}", routing::get(bob))
        .with_state(remote);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{address}/users/bob")
}

fn federation(
    configure: impl FnOnce(ojak::federation::Builder<App>) -> ojak::federation::Builder<App>,
) -> Federation<App> {
    built(|keys| keys, configure)
}

/// [`federation`], with senders verified as `verify` has it.
fn federation_verifying(
    verify: impl FnOnce(SignedFetch<App>) -> SignedFetch<App>,
) -> Federation<App> {
    built(verify, |builder| builder)
}

fn built(
    verify: impl FnOnce(SignedFetch<App>) -> SignedFetch<App>,
    configure: impl FnOnce(ojak::federation::Builder<App>) -> ojak::federation::Builder<App>,
) -> Federation<App> {
    let client = Client::new(ClientConfig {
        allow_private: vec!["127.0.0.0/8".parse().unwrap()],
        ..ClientConfig::default()
    })
    .unwrap();
    let builder = Federation::builder()
        .origin(Url::parse(&format!("https://{HOST}")).unwrap())
        .actor(
            ojak::federation::ActorKind::new("person"),
            "/ap/users/{user_id}",
            |_, id: String| async move {
                Ok(Found::Found(
                    json!({"id": format!("https://{HOST}/ap/users/{id}")}),
                ))
            },
        )
        .inbox(
            ojak::federation::ActorKind::new("person"),
            "/ap/users/{user_id}/inbox",
        )
        .shared_inbox("/ap/inbox")
        .signed_fetch(verify(SignedFetch::new(
            Arc::new(Fetcher::new(client, Scheme::DraftCavage)),
            MemoryKvStore::new(),
        )))
        .on::<Follow, _, _>(|ctx, received| async move { record(&ctx, "Follow", &received) })
        .on::<Create, _, _>(|ctx, received| async move { record(&ctx, "Create", &received) })
        .on::<Delete, _, _>(|ctx, received| async move { record(&ctx, "Delete", &received) })
        .on_unverified(|ctx: Context<App>, document| async move {
            ctx.data().unverified.lock().unwrap().push(document);
        })
        .inbox_queue(|store: &App| store.queue.clone());
    configure(builder).build().unwrap()
}

/// A POST of `body`, signed by bob over `signed_body`.
fn post(
    path: &str,
    key_id: &str,
    signed_body: &Value,
    body: &Value,
) -> (http::request::Parts, Vec<u8>) {
    let signed_bytes = serde_json::to_vec(signed_body).unwrap();
    let key = PrivateKey::from_pem(PRIVATE_KEY).unwrap();
    let signed = sign_request_with_key(
        "post",
        &format!("https://{HOST}{path}"),
        &signed_bytes,
        key_id,
        &key,
        &[],
        chrono::Utc::now().timestamp(),
    )
    .unwrap();
    let parts = http::Request::builder()
        .method("POST")
        .uri(path)
        .header("host", HOST)
        .header("content-type", "application/activity+json")
        .header("date", signed.date)
        .header("digest", signed.digest)
        .header("signature", signed.signature)
        .body(())
        .unwrap()
        .into_parts()
        .0;
    (parts, serde_json::to_vec(body).unwrap())
}

async fn deliver(
    federation: &Federation<App>,
    store: &App,
    (parts, body): (http::request::Parts, Vec<u8>),
) -> u16 {
    match federation
        .handle_with_body(&parts, &body, store.clone())
        .await
    {
        Handled::Response(response) => response.status().as_u16(),
        other => panic!("{other:?}"),
    }
}

fn follow(bob: &str, n: u32) -> Value {
    json!({
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": format!("{bob}/follows/{n}"),
        "type": "Follow",
        "actor": bob,
        "object": format!("https://{HOST}/ap/users/1"),
    })
}

#[tokio::test]
async fn an_authenticated_activity_reaches_its_listener_typed() {
    let bob = serve_remote(Remote::default()).await;
    let key_id = format!("{bob}#main-key");
    let federation = federation(|b| b);
    let store = App::default();

    let activity = follow(&bob, 1);
    let status = deliver(
        &federation,
        &store,
        post("/ap/users/1/inbox", &key_id, &activity, &activity),
    )
    .await;
    assert_eq!(status, 202);
    let activity = follow(&bob, 2);
    assert_eq!(
        deliver(
            &federation,
            &store,
            post("/ap/inbox", &key_id, &activity, &activity)
        )
        .await,
        202
    );

    let seen = store.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].kind, "Follow");
    assert_eq!(seen[0].sender, bob);
    assert_eq!(seen[0].forwarder, None, "delivered by its own server");
    assert_eq!(seen[0].vouched_by, ojak::federation::VouchedBy::Signature);
    assert_eq!(
        seen[0].recipient,
        Some(ActorRef::new(
            ojak::federation::ActorKind::new("person"),
            "1"
        ))
    );
    assert_eq!(
        seen[1].recipient, None,
        "the shared inbox names no recipient"
    );
    assert_eq!(
        seen[0].activity["object"],
        format!("https://{HOST}/ap/users/1")
    );
}

#[tokio::test]
async fn repeats_are_deduplicated_per_inbox_and_unknown_recipients_are_refused() {
    let bob = serve_remote(Remote::default()).await;
    let key_id = format!("{bob}#main-key");
    let federation = federation(|builder| {
        builder.inbox_recipient(|_, actor| async move { Ok(actor.identifier != "missing") })
    });
    let store = App::default();
    let body = follow(&bob, 1);
    for (path, expected) in [
        ("/ap/users/missing/inbox", 404),
        ("/ap/users/1/inbox", 202),
        ("/ap/users/1/inbox", 202),
        ("/ap/users/2/inbox", 202),
        ("/ap/inbox", 202),
    ] {
        assert_eq!(
            deliver(&federation, &store, post(path, &key_id, &body, &body)).await,
            expected,
        );
    }
    assert_eq!(store.seen().len(), 3);
}

/// The actor document fetched for a key is handed over once it verifies.
#[tokio::test]
async fn the_actor_fetched_for_a_key_is_handed_over() {
    let bob = serve_remote(Remote::default()).await;
    let key_id = format!("{bob}#main-key");
    let documents: Arc<Mutex<Vec<Value>>> = Arc::default();
    let seen = documents.clone();
    let federation = federation_verifying(move |keys| {
        let seen = seen.clone();
        keys.key_fetched(move |_, document| {
            let seen = seen.clone();
            async move { seen.lock().unwrap().push(document) }
        })
    });
    let store = App::default();
    let activity = follow(&bob, 1);
    assert_eq!(
        deliver(
            &federation,
            &store,
            post("/ap/inbox", &key_id, &activity, &activity)
        )
        .await,
        202
    );
    let documents = documents.lock().unwrap();
    assert_eq!(documents.len(), 1);
    assert_eq!(documents[0]["id"], bob);
}

#[tokio::test]
async fn what_is_not_authenticated_reaches_no_listener() {
    let bob = serve_remote(Remote::default()).await;
    let key_id = format!("{bob}#main-key");
    let federation = federation(|b| b);
    let store = App::default();

    // Unsigned.
    let activity = follow(&bob, 1);
    let parts = http::Request::post("/ap/inbox")
        .header("host", HOST)
        .body(())
        .unwrap()
        .into_parts()
        .0;
    let body = serde_json::to_vec(&activity).unwrap();
    assert_eq!(deliver(&federation, &store, (parts, body)).await, 401);

    // Signed over one body, carrying another.
    let other = follow(&bob, 2);
    assert_eq!(
        deliver(
            &federation,
            &store,
            post("/ap/inbox", &key_id, &activity, &other)
        )
        .await,
        401
    );

    // Signed by bob, claiming an actor on another server: taken as
    // forwarded, and dropped when that server does not serve it — answered
    // 202, as Mastodon answers a relayed activity it cannot verify, since
    // bob's own signature holds and a retry would change nothing.
    let forged = json!({
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": "https://elsewhere.test/follows/1",
        "type": "Follow",
        "actor": "https://elsewhere.test/users/eve",
        "object": format!("https://{HOST}/ap/users/1"),
    });
    assert_eq!(
        deliver(
            &federation,
            &store,
            post("/ap/inbox", &key_id, &forged, &forged)
        )
        .await,
        202
    );

    // An unverified Delete is accepted and dropped, and the hook sees it.
    let delete = json!({
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": "https://gone.test/users/carol#delete",
        "type": "Delete",
        "actor": "https://gone.test/users/carol",
        "object": "https://gone.test/users/carol",
    });
    let parts = http::Request::post("/ap/inbox")
        .header("host", HOST)
        .body(())
        .unwrap()
        .into_parts()
        .0;
    assert_eq!(
        deliver(
            &federation,
            &store,
            (parts, serde_json::to_vec(&delete).unwrap())
        )
        .await,
        202
    );

    assert!(store.seen().is_empty(), "{:?}", store.seen());
    // The forged actor was sent by bob, authenticated, and refused for
    // claiming someone else: not unverified.
    assert_eq!(store.unverified.lock().unwrap().len(), 3);
}

// An activity's id may differ from its actor's in scheme and port, as some
// servers write `http://` ids for `https://` actors, and even in host, as
// hackers.pub names its Accept of a QuoteRequest after the request. Mastodon
// processes both.
#[tokio::test]
async fn an_activity_id_on_another_host_is_processed() {
    let bob = serve_remote(Remote::default()).await;
    let key_id = format!("{bob}#main-key");
    let federation = federation(|b| b);
    let store = App::default();
    let host = bob
        .trim_start_matches("http://")
        .split([':', '/'])
        .next()
        .unwrap()
        .to_owned();

    let mut other_scheme = follow(&bob, 1);
    other_scheme["id"] = json!(format!("https://{host}/#Follow/1"));
    assert_eq!(
        deliver(
            &federation,
            &store,
            post("/ap/users/1/inbox", &key_id, &other_scheme, &other_scheme)
        )
        .await,
        202
    );
    assert_eq!(store.seen().len(), 1);

    let mut other_host = follow(&bob, 2);
    other_host["id"] = json!("https://elsewhere.test/follows/2");
    assert_eq!(
        deliver(
            &federation,
            &store,
            post("/ap/users/1/inbox", &key_id, &other_host, &other_host)
        )
        .await,
        202
    );
    assert_eq!(store.seen().len(), 2);
}

#[tokio::test]
async fn an_embedded_object_from_elsewhere_arrives_as_a_reference() {
    let bob = serve_remote(Remote::default()).await;
    let key_id = format!("{bob}#main-key");
    let federation = federation(|b| b);
    let store = App::default();
    let origin = bob.trim_end_matches("/users/bob");

    let create = |n: u32, object: Value| {
        json!({
            "@context": "https://www.w3.org/ns/activitystreams",
            "id": format!("{bob}/creates/{n}"),
            "type": "Create",
            "actor": bob,
            "object": object,
        })
    };
    let foreign = create(
        1,
        json!({
            "id": "https://elsewhere.test/notes/1",
            "type": "Note",
            "attributedTo": "https://elsewhere.test/users/eve",
            "content": "words put in eve's mouth",
        }),
    );
    let own = create(
        2,
        json!({
            "id": format!("{origin}/notes/2"),
            "type": "Note",
            "attributedTo": bob,
            "content": "bob's own",
        }),
    );
    for activity in [&foreign, &own] {
        assert_eq!(
            deliver(
                &federation,
                &store,
                post("/ap/inbox", &key_id, activity, activity)
            )
            .await,
            202
        );
    }
    let seen = store.seen();
    assert_eq!(seen[0].activity["object"], "https://elsewhere.test/notes/1");
    assert_eq!(seen[1].activity["object"]["content"], "bob's own");
}

/// What an object the sender vouches for embeds is held to the same rule:
/// a post of bob's own cannot carry one of eve's as his word, however deep
/// (Fedify's GHSA-r388-57j3-5fgp). Below the activity's `object` it stays a
/// reference with its `type`.
#[tokio::test]
async fn an_object_embedded_in_a_kept_one_from_elsewhere_arrives_as_a_reference() {
    let bob = serve_remote(Remote::default()).await;
    let key_id = format!("{bob}#main-key");
    let federation = federation(|b| b);
    let store = App::default();
    let origin = bob.trim_end_matches("/users/bob");

    let create = json!({
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": format!("{bob}/creates/3"),
        "type": "Create",
        "actor": bob,
        "object": {
            "id": format!("{origin}/notes/3"),
            "type": "Note",
            "attributedTo": bob,
            "content": "bob's own",
            "inReplyTo": {
                "id": "https://elsewhere.test/notes/1",
                "type": "Note",
                "content": "words put in eve's mouth",
            },
        },
    });
    assert_eq!(
        deliver(
            &federation,
            &store,
            post("/ap/inbox", &key_id, &create, &create)
        )
        .await,
        202
    );
    let seen = store.seen();
    assert_eq!(seen[0].activity["object"]["content"], "bob's own");
    // A typed reference, without what eve was made to say.
    let reference = json!({"id": "https://elsewhere.test/notes/1", "type": "Note"});
    assert_eq!(seen[0].activity["object"]["inReplyTo"], reference);
    assert_eq!(seen[0].vouched["object"]["inReplyTo"], reference);
}

/// With a store for each application's data, what one has seen is
/// remembered in its own store, and is news to another.
#[tokio::test]
async fn each_tenant_remembers_what_it_has_seen_in_its_own_store() {
    let bob = serve_remote(Remote::default()).await;
    let key_id = format!("{bob}#main-key");
    let federation = federation_verifying(|keys| keys.kv_for(|store: &App| store.kv.clone()));
    let (first, second) = (App::default(), App::default());

    let activity = follow(&bob, 1);
    for store in [&first, &first, &second] {
        assert_eq!(
            deliver(
                &federation,
                store,
                post("/ap/inbox", &key_id, &activity, &activity)
            )
            .await,
            202
        );
    }
    assert_eq!(first.seen().len(), 1, "the second delivery is a duplicate");
    assert_eq!(
        second.seen().len(),
        1,
        "another tenant's store knew nothing"
    );
    assert!(!first.kv.is_empty() && !second.kv.is_empty());
}

#[tokio::test]
async fn an_activity_is_processed_once_and_unknown_ones_are_dropped() {
    let bob = serve_remote(Remote::default()).await;
    let key_id = format!("{bob}#main-key");
    let federation = federation(|b| b);
    let store = App::default();

    let activity = follow(&bob, 1);
    for _ in 0..2 {
        assert_eq!(
            deliver(
                &federation,
                &store,
                post("/ap/inbox", &key_id, &activity, &activity)
            )
            .await,
            202
        );
    }
    assert_eq!(store.seen().len(), 1, "the second delivery is a duplicate");

    // Another activity under the same id is not a duplicate: Mastodon names
    // every Reject of a QuoteRequest an account sends alike.
    let mut another = activity.clone();
    another["object"] = json!(format!("https://{HOST}/ap/users/2"));
    assert_eq!(
        deliver(
            &federation,
            &store,
            post("/ap/inbox", &key_id, &another, &another)
        )
        .await,
        202
    );
    assert_eq!(store.seen().len(), 2, "what arrived differs");

    let unknown = json!({
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": format!("{bob}/views/1"),
        "type": "View",
        "actor": bob,
        "object": format!("https://{HOST}/ap/users/1"),
    });
    assert_eq!(
        deliver(
            &federation,
            &store,
            post("/ap/inbox", &key_id, &unknown, &unknown)
        )
        .await,
        202
    );
    assert_eq!(store.seen().len(), 2);
}

/// Refused 403, as Mastodon's `keypair_from_key_id` refuses a key on a
/// domain it does not federate with, and without fetching the key.
#[tokio::test]
async fn a_blocked_server_costs_no_key_fetch() {
    let remote = Remote::default();
    let bob = serve_remote(remote.clone()).await;
    let key_id = format!("{bob}#main-key");
    let federation =
        federation(|b| b.blocked(|_, host: String| async move { Ok(host == "127.0.0.1") }));
    let store = App::default();

    let activity = follow(&bob, 1);
    assert_eq!(
        deliver(
            &federation,
            &store,
            post("/ap/inbox", &key_id, &activity, &activity)
        )
        .await,
        403
    );
    assert!(store.seen().is_empty());
    assert_eq!(remote.fetches.load(Ordering::SeqCst), 0);
}

/// The refusal says what it is, unless the application answers as Mastodon.
#[tokio::test]
async fn a_blocked_key_is_refused_in_the_words_asked_for() {
    let bob = serve_remote(Remote::default()).await;
    let key_id = format!("{bob}#main-key");
    let activity = follow(&bob, 1);
    let refusal = async |federation: Federation<App>| {
        let (parts, body) = post("/ap/inbox", &key_id, &activity, &activity);
        let handled = federation
            .handle_with_body(&parts, &body, App::default())
            .await;
        let Handled::Response(response) = handled else {
            panic!("not answered");
        };
        assert_eq!(response.status(), 403);
        response.into_body()
    };
    let block = |_, _: String| async { Ok(true) };

    let plain = refusal(federation(|b| b.blocked(block))).await;
    assert!(serde_json::from_slice::<Value>(&plain).is_err());
    let mastodon = refusal(federation(|b| b.blocked(block).like_mastodon())).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&mastodon).unwrap(),
        json!({"error": format!("Public key not found for key {key_id}")})
    );
}

#[tokio::test]
async fn a_failing_listener_is_retried() {
    let bob = serve_remote(Remote::default()).await;
    let key_id = format!("{bob}#main-key");
    let federation = federation(|b| b);

    // Inline: a failure is a 500, and the sender's retry is processed.
    let store = App::default();
    store.failures.store(1, Ordering::SeqCst);
    let activity = follow(&bob, 1);
    assert_eq!(
        deliver(
            &federation,
            &store,
            post("/ap/inbox", &key_id, &activity, &activity)
        )
        .await,
        500
    );
    assert_eq!(
        deliver(
            &federation,
            &store,
            post("/ap/inbox", &key_id, &activity, &activity)
        )
        .await,
        202
    );
    assert_eq!(store.seen().len(), 1);

    // Queued: accepted at once, run by the worker, retried there.
    let queue = shared(MemoryQueue::new());
    let store = Arc::new(Store {
        queue: Some(queue.clone()),
        failures: AtomicUsize::new(1),
        ..Store::default()
    });
    let activity = follow(&bob, 2);
    assert_eq!(
        deliver(
            &federation,
            &store,
            post("/ap/inbox", &key_id, &activity, &activity)
        )
        .await,
        202
    );
    assert!(store.seen().is_empty(), "nothing runs before the worker");
    let worker =
        InboxWorker::new(federation.clone(), store.clone(), queue).with_config(InboxWorkerConfig {
            retry: RetryPolicy::exponential(Duration::from_millis(1), Duration::from_millis(1), 3),
            ..InboxWorkerConfig::default()
        });
    assert_eq!(worker.run_once().await.unwrap(), 1);
    assert!(store.seen().is_empty(), "the first run failed");
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(worker.run_once().await.unwrap(), 1);
    let seen = store.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].sender, bob);
}

/// An application's own error, which is not a `std::error::Error`.
#[derive(Debug)]
struct Refusal;

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("refused")
    }
}

impl From<Refusal> for ojak::Error {
    fn from(refusal: Refusal) -> Self {
        Self::msg(refusal).permanent()
    }
}

/// A listener registered as it is written: no closure, no type arguments.
async fn refuse_likes(ctx: Context<App>, _: Received<Like>) -> Result<(), ojak::Error> {
    ctx.data().refused.fetch_add(1, Ordering::SeqCst);
    Err(Refusal.into())
}

fn like(bob: &str, n: u32) -> Value {
    json!({
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": format!("{bob}/likes/{n}"),
        "type": "Like",
        "actor": bob,
        "object": format!("https://{HOST}/ap/users/1"),
    })
}

#[tokio::test]
async fn a_permanent_failure_is_not_retried() {
    let bob = serve_remote(Remote::default()).await;
    let key_id = format!("{bob}#main-key");
    let federation = federation(|b| b.on(refuse_likes));

    // Inline: accepted, so that the sender does not send it again, and seen,
    // so that if it does, it is not processed again.
    let store = App::default();
    let activity = like(&bob, 1);
    for _ in 0..2 {
        assert_eq!(
            deliver(
                &federation,
                &store,
                post("/ap/inbox", &key_id, &activity, &activity)
            )
            .await,
            202
        );
    }
    assert_eq!(store.refused.load(Ordering::SeqCst), 1);

    // Queued: failed at once rather than retried.
    let queue = shared(MemoryQueue::new());
    let store = Arc::new(Store {
        queue: Some(queue.clone()),
        ..Store::default()
    });
    let activity = like(&bob, 2);
    assert_eq!(
        deliver(
            &federation,
            &store,
            post("/ap/inbox", &key_id, &activity, &activity)
        )
        .await,
        202
    );
    let worker =
        InboxWorker::new(federation.clone(), store.clone(), queue).with_config(InboxWorkerConfig {
            retry: RetryPolicy::exponential(Duration::from_millis(1), Duration::from_millis(1), 3),
            ..InboxWorkerConfig::default()
        });
    assert_eq!(worker.run_once().await.unwrap(), 1);
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(worker.run_once().await.unwrap(), 0, "nothing left to retry");
    assert_eq!(store.refused.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_inbox_that_could_not_authenticate_is_not_built() {
    let error =
        |builder: ojak::federation::Builder<App>| builder.build().err().unwrap().to_string();
    let base = || {
        Federation::<App>::builder()
            .origin(Url::parse("https://oeee.test").unwrap())
            .actor(
                ojak::federation::ActorKind::new("person"),
                "/ap/users/{id}",
                |_, _: String| async { Ok(Found::NotFound) },
            )
    };
    assert!(error(base().shared_inbox("/ap/inbox")).contains("needs signed_fetch"));
    assert!(
        error(base().inbox(
            ojak::federation::ActorKind::new("robot"),
            "/robots/{id}/inbox"
        ))
        .contains("no actor kind")
    );
    assert!(
        error(
            base()
                .on::<Follow, _, _>(|_, _| async { Ok(()) })
                .on::<Follow, _, _>(|_, _| async { Ok(()) })
        )
        .contains("two listeners")
    );
}

/// Without a signature, an FEP-8b32 proof made with a key the actor lists as
/// an assertionMethod authenticates the activity.
#[tokio::test]
async fn an_integrity_proof_authenticates_an_unsigned_activity() {
    use ojak::sig::integrity;

    let remote = Remote::default();
    let bob = serve_remote(remote.clone()).await;
    let pem =
        integrity::generate_ed25519_key(&mut rand_core::UnwrapErr(getrandom::SysRng)).unwrap();
    let (seed, public) = integrity::parse_ed25519_key(&pem).unwrap();
    *remote.multikey.lock().unwrap() = Some(integrity::encode_ed25519_multikey(&public));
    let federation = federation(|b| b);
    let store = App::default();

    let activity = integrity::sign_object_integrity_proof(
        &follow(&bob, 1),
        &format!("{bob}#ed25519-key"),
        &seed,
        chrono::Utc::now().timestamp(),
    )
    .unwrap();
    let unsigned = |body: &Value| {
        let parts = http::Request::post("/ap/inbox")
            .header("host", HOST)
            .body(())
            .unwrap()
            .into_parts()
            .0;
        (parts, serde_json::to_vec(body).unwrap())
    };
    assert_eq!(deliver(&federation, &store, unsigned(&activity)).await, 202);
    let seen = store.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].sender, bob);
    assert_eq!(seen[0].vouched_by, ojak::federation::VouchedBy::Proof);

    // The proof covers what it signed: altered, it proves nothing.
    let mut altered = activity.clone();
    altered["object"] = json!(format!("https://{HOST}/ap/users/2"));
    altered["id"] = json!(format!("{bob}/follows/2"));
    assert_eq!(deliver(&federation, &store, unsigned(&altered)).await, 401);
}

/// Only the first few proofs by keys on the actor's origin are tried, each
/// a canonicalization and a hash of the whole activity: a valid one after
/// as many invalid ones as are tried is not reached.
#[tokio::test]
async fn only_the_first_few_integrity_proofs_are_tried() {
    use ojak::sig::integrity;

    let remote = Remote::default();
    let bob = serve_remote(remote.clone()).await;
    let pem =
        integrity::generate_ed25519_key(&mut rand_core::UnwrapErr(getrandom::SysRng)).unwrap();
    let (seed, public) = integrity::parse_ed25519_key(&pem).unwrap();
    *remote.multikey.lock().unwrap() = Some(integrity::encode_ed25519_multikey(&public));
    let federation = federation(|b| b);
    let store = App::default();
    let unsigned = |body: &Value| {
        let parts = http::Request::post("/ap/inbox")
            .header("host", HOST)
            .body(())
            .unwrap()
            .into_parts()
            .0;
        (parts, serde_json::to_vec(body).unwrap())
    };
    let proven = |n: u32, invalid: usize| {
        let mut activity = integrity::sign_object_integrity_proof(
            &follow(&bob, n),
            &format!("{bob}#ed25519-key"),
            &seed,
            chrono::Utc::now().timestamp(),
        )
        .unwrap();
        let proof = activity["proof"].clone();
        let mut forged = proof.clone();
        forged["proofValue"] =
            json!("z1111111111111111111111111111111111111111111111111111111111111111");
        let mut proofs = vec![forged; invalid];
        proofs.push(proof);
        activity["proof"] = Value::Array(proofs);
        activity
    };

    assert_eq!(
        deliver(&federation, &store, unsigned(&proven(1, 7))).await,
        202
    );
    assert_eq!(
        deliver(&federation, &store, unsigned(&proven(2, 8))).await,
        401
    );
    assert_eq!(store.seen().len(), 1);
}

/// What an integrity proof covers is what is read: a context added after
/// the one the proof restates, unsigned, cannot give the signed terms
/// another meaning (Mastodon 5.0.3's fix for `eddsa-jcs-2022`).
#[tokio::test]
async fn an_integrity_proof_is_read_as_it_covers_the_activity() {
    use ojak::sig::integrity;

    let remote = Remote::default();
    let bob = serve_remote(remote.clone()).await;
    let pem =
        integrity::generate_ed25519_key(&mut rand_core::UnwrapErr(getrandom::SysRng)).unwrap();
    let (seed, public) = integrity::parse_ed25519_key(&pem).unwrap();
    *remote.multikey.lock().unwrap() = Some(integrity::encode_ed25519_multikey(&public));
    let federation = federation(|b| b);
    let store = App::default();

    let mut follow = follow(&bob, 1);
    follow["@context"] = json!(["https://www.w3.org/ns/activitystreams"]);
    let mut activity = integrity::sign_object_integrity_proof(
        &follow,
        &format!("{bob}#ed25519-key"),
        &seed,
        chrono::Utc::now().timestamp(),
    )
    .unwrap();
    // Added after signing: `object` would read as the activity's actor.
    activity["@context"].as_array_mut().unwrap().push(json!({
        "object": {"@id": "https://www.w3.org/ns/activitystreams#actor", "@type": "@id"}
    }));
    let (parts, body) = {
        let parts = http::Request::post("/ap/inbox")
            .header("host", HOST)
            .body(())
            .unwrap()
            .into_parts()
            .0;
        (parts, serde_json::to_vec(&activity).unwrap())
    };
    assert_eq!(deliver(&federation, &store, (parts, body)).await, 202);
    let seen = store.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].vouched_by, ojak::federation::VouchedBy::Proof);
    assert_eq!(
        seen[0].activity["object"],
        json!(format!("https://{HOST}/ap/users/1"))
    );
    assert_eq!(
        seen[0].vouched["@context"],
        json!(["https://www.w3.org/ns/activitystreams"])
    );
    assert!(seen[0].vouched.get("proof").is_none());
}

/// A key the application already holds is used without a fetch, and an
/// activity with no typed listener reaches the catch-all, whose `vouched`
/// document is reduced as the typed one is.
#[tokio::test]
async fn a_known_key_and_the_catch_all() {
    let remote = Remote::default();
    let bob = serve_remote(remote.clone()).await;
    let key_id = format!("{bob}#main-key");
    let caught: Arc<Mutex<Vec<(String, Value)>>> = Arc::default();
    let catch = caught.clone();
    let bob_url = Url::parse(&bob).unwrap();
    let known_key = move |_, key: String| {
        let bob_url = bob_url.clone();
        async move {
            Ok((key == format!("{bob_url}#main-key"))
                .then(|| ojak::federation::KnownKey::rsa(PUBLIC_KEY, bob_url)))
        }
    };
    let on_any = move |_, received: Received<ojak_vocab::generated::AnyObject>| {
        let catch = catch.clone();
        async move {
            catch
                .lock()
                .unwrap()
                .push((received.sender.to_string(), received.vouched));
            Ok(())
        }
    };
    let federation = built(|keys| keys.known_key(known_key), |b| b.on_any(on_any));
    let store = App::default();

    let announce = json!({
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": format!("{bob}/announces/1"),
        "type": "Announce",
        "actor": bob,
        "object": {
            "id": "https://elsewhere.test/notes/1",
            "type": "Note",
            "attributedTo": "https://elsewhere.test/users/eve",
            "content": "eve's words, as bob tells them"
        },
    });
    assert_eq!(
        deliver(
            &federation,
            &store,
            post("/ap/inbox", &key_id, &announce, &announce)
        )
        .await,
        202
    );
    assert_eq!(
        remote.fetches.load(Ordering::SeqCst),
        0,
        "the known key was used"
    );
    let caught = caught.lock().unwrap();
    assert_eq!(caught.len(), 1);
    assert_eq!(caught[0].0, bob);
    assert_eq!(caught[0].1["object"], "https://elsewhere.test/notes/1");
    assert_eq!(
        caught[0].1["type"], "Announce",
        "in the sender's own spelling"
    );
}

/// A reply to a post of ours, addressed to its author's followers, is
/// forwarded to them, once; what concerns nothing of ours, or is not
/// addressed to a collection of ours, is not.
#[tokio::test]
async fn a_reply_to_our_post_is_forwarded_to_its_authors_followers() {
    use ojak::federation::{Collection, Page};

    let bob = serve_remote(Remote::default()).await;
    let key_id = format!("{bob}#main-key");
    let federation = federation(|b| {
        b.object(
            ojak::federation::ObjectKind::new("post"),
            "/ap/posts/{post_id}",
            |_, _| async { Ok(Found::NotFound) },
        )
        .collection(
            ojak::federation::CollectionKind::new("followers"),
            "/ap/users/{user_id}/followers",
            Collection::new(|_, _, _| async { Ok(None::<Page>) }),
        )
        .forward(|ctx: Context<App>, forward| async move {
            ctx.data().forwarded.lock().unwrap().push(forward);
            Ok(())
        })
    });
    let store = App::default();
    let followers = format!("https://{HOST}/ap/users/1/followers");
    let reply = |n: u32, in_reply_to: &str, cc: &str| {
        json!({
            "@context": "https://www.w3.org/ns/activitystreams",
            "id": format!("{bob}/notes/{n}/activity"),
            "type": "Create",
            "actor": bob,
            "to": ["https://www.w3.org/ns/activitystreams#Public"],
            "cc": [cc],
            "object": {
                "id": format!("{bob}/notes/{n}"),
                "type": "Note",
                "attributedTo": bob,
                "inReplyTo": in_reply_to,
                "content": "a reply",
            },
        })
    };
    let ours = format!("https://{HOST}/ap/posts/1");
    let send = |activity: Value| post("/ap/inbox", &key_id, &activity, &activity);

    let activity = reply(1, &ours, &followers);
    assert_eq!(
        deliver(&federation, &store, send(activity.clone())).await,
        202
    );
    assert_eq!(
        deliver(&federation, &store, send(activity.clone())).await,
        202
    );
    assert_eq!(
        deliver(
            &federation,
            &store,
            send(reply(2, "https://elsewhere.test/notes/1", &followers))
        )
        .await,
        202
    );
    assert_eq!(
        deliver(
            &federation,
            &store,
            send(reply(3, &ours, &format!("{bob}/followers")))
        )
        .await,
        202
    );

    // Processed, but not forwarded: the id is not its sender's to speak for.
    let mut foreign = reply(4, &ours, &followers);
    foreign["id"] = json!("https://elsewhere.test/notes/4/activity");
    assert_eq!(deliver(&federation, &store, send(foreign)).await, 202);

    let forwarded = store.forwarded.lock().unwrap().clone();
    assert_eq!(forwarded.len(), 1, "{forwarded:?}");
    assert_eq!(forwarded[0].activity, activity);
    let ForwardTo::Collections(collections) = &forwarded[0].to else {
        panic!("forwarded to a collection: {:?}", forwarded[0].to);
    };
    assert_eq!(
        collections,
        &[CollectionRef {
            kind: ojak::federation::CollectionKind::new("followers"),
            identifier: "1".into()
        }]
    );
}

/// Read as written, an activity reaches its listener without JSON-LD
/// processing: in its sender's spelling, and even with a context ojak could
/// not have processed, which is otherwise refused.
#[tokio::test]
async fn an_activity_can_be_read_as_written() {
    let bob = serve_remote(Remote::default()).await;
    let key_id = format!("{bob}#main-key");
    let mut unprocessable = follow(&bob, 1);
    unprocessable["@context"] = json!(5);

    let processing = federation(|b| b);
    let store = App::default();
    assert_eq!(
        deliver(
            &processing,
            &store,
            post("/ap/inbox", &key_id, &unprocessable, &unprocessable)
        )
        .await,
        400,
        "processed, a context that cannot be is refused"
    );

    let as_written = federation(ojak::federation::Builder::read_inbox_as_written);
    let store = App::default();
    assert_eq!(
        deliver(
            &as_written,
            &store,
            post("/ap/inbox", &key_id, &unprocessable, &unprocessable)
        )
        .await,
        202
    );
    let seen = store.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].kind, "Follow");
    assert_eq!(
        seen[0].activity["object"],
        format!("https://{HOST}/ap/users/1")
    );
}

/// A key the application keeps — handed its actor's document and giving the
/// key back through `known_key` — is not cached by Ojak too;
/// without the application keeping it, Ojak caches it as before.
#[tokio::test]
async fn a_key_the_application_keeps_is_not_cached_twice() {
    let remote = Remote::default();
    let bob = serve_remote(remote.clone()).await;
    let key_id = format!("{bob}#main-key");
    // The application's own store of actors' keys.
    let kept: Arc<Mutex<Option<String>>> = Arc::default();
    let (keep, give) = (kept.clone(), kept.clone());
    let keeping = federation_verifying(move |keys| {
        let (keep, give) = (keep.clone(), give.clone());
        keys.key_fetched(move |_, document: Value| {
            let keep = keep.clone();
            async move {
                *keep.lock().unwrap() = document["publicKey"]["publicKeyPem"]
                    .as_str()
                    .map(str::to_owned);
            }
        })
        .known_key(move |_, key: String| {
            let give = give.clone();
            async move {
                let actor = Url::parse(key.split('#').next().unwrap()).unwrap();
                Ok(give
                    .lock()
                    .unwrap()
                    .clone()
                    .map(|pem| ojak::federation::KnownKey::rsa(pem, actor)))
            }
        })
    });
    let store = App::default();
    for n in 1..=2 {
        let activity = follow(&bob, n);
        let request = post("/ap/inbox", &key_id, &activity, &activity);
        assert_eq!(deliver(&keeping, &store, request).await, 202);
    }
    assert_eq!(
        remote.fetches.load(Ordering::SeqCst),
        1,
        "the second came from the application's store"
    );

    // Had Ojak cached the key too, it would survive the application
    // forgetting it; it is fetched again instead.
    *kept.lock().unwrap() = None;
    let activity = follow(&bob, 3);
    let request = post("/ap/inbox", &key_id, &activity, &activity);
    assert_eq!(deliver(&keeping, &store, request).await, 202);
    assert_eq!(remote.fetches.load(Ordering::SeqCst), 2);

    // An application that keeps no keys has Ojak cache them, as before.
    let remote = Remote::default();
    let bob = serve_remote(remote.clone()).await;
    let key_id = format!("{bob}#main-key");
    let caching = federation(|b| b);
    let store = App::default();
    for n in 1..=2 {
        let activity = follow(&bob, n);
        let request = post("/ap/inbox", &key_id, &activity, &activity);
        assert_eq!(deliver(&caching, &store, request).await, 202);
    }
    assert_eq!(remote.fetches.load(Ordering::SeqCst), 1);
}

/// A POST of `body` signed with RFC 9421 by bob's Ed25519 key.
fn post_ed25519(
    path: &str,
    key_id: &str,
    seed: &[u8; 32],
    body: &Value,
) -> (http::request::Parts, Vec<u8>) {
    use ojak::sig::rfc9421;

    let bytes = serde_json::to_vec(body).unwrap();
    let signed = rfc9421::sign_request(
        "post",
        &format!("https://{HOST}{path}"),
        Some(&bytes),
        key_id,
        &rfc9421::SigningKey::Ed25519(seed),
        chrono::Utc::now().timestamp(),
    )
    .unwrap();
    let parts = http::Request::builder()
        .method("POST")
        .uri(path)
        .header("host", HOST)
        .header("content-type", "application/activity+json")
        .header("content-digest", signed.content_digest.unwrap())
        .header("signature-input", signed.signature_input)
        .header("signature", signed.signature)
        .body(())
        .unwrap()
        .into_parts()
        .0;
    (parts, bytes)
}

/// An RFC 9421 signature by an Ed25519 key the actor lists as an
/// `assertionMethod` authenticates, as an RSA `publicKey` does.
#[tokio::test]
async fn an_ed25519_signature_by_a_listed_multikey_authenticates() {
    use ojak::sig::integrity;

    let remote = Remote::default();
    let bob = serve_remote(remote.clone()).await;
    let pem =
        integrity::generate_ed25519_key(&mut rand_core::UnwrapErr(getrandom::SysRng)).unwrap();
    let (seed, public) = integrity::parse_ed25519_key(&pem).unwrap();
    *remote.multikey.lock().unwrap() = Some(integrity::encode_ed25519_multikey(&public));
    let federation = federation(|b| b);
    let store = App::default();

    let activity = follow(&bob, 1);
    let key_id = format!("{bob}#ed25519-key");
    assert_eq!(
        deliver(
            &federation,
            &store,
            post_ed25519("/ap/inbox", &key_id, &seed, &activity)
        )
        .await,
        202
    );
    // A bad first candidate with the same key does not cause a refresh
    // when a later candidate verifies with the cached key.
    let activity = follow(&bob, 2);
    let (mut request, bytes) = post_ed25519("/ap/inbox", &key_id, &seed, &activity);
    let good_input = request.headers.remove("signature-input").unwrap();
    let good_signature = request.headers.remove("signature").unwrap();
    let bad_input = good_input.to_str().unwrap().replacen("sig1=", "bad=", 1);
    request
        .headers
        .append("signature-input", bad_input.parse().unwrap());
    request.headers.append("signature-input", good_input);
    request
        .headers
        .append("signature", http::HeaderValue::from_static("bad=:AA==:"));
    request.headers.append("signature", good_signature);
    assert_eq!(deliver(&federation, &store, (request, bytes)).await, 202);
    assert_eq!(remote.fetches.load(Ordering::SeqCst), 1);
    let seen = store.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].sender, bob);

    // A key bob does not list proves nothing.
    let other = integrity::parse_ed25519_key(
        &integrity::generate_ed25519_key(&mut rand_core::UnwrapErr(getrandom::SysRng)).unwrap(),
    )
    .unwrap()
    .0;
    let activity = follow(&bob, 3);
    assert_eq!(
        deliver(
            &federation,
            &store,
            post_ed25519("/ap/inbox", &key_id, &other, &activity)
        )
        .await,
        401
    );
}

/// PeerTube signs with its actor's id for the key ID, for the key it
/// publishes as `#main-key`.
#[tokio::test]
async fn a_key_id_that_is_the_actor_names_its_main_key() {
    let bob = serve_remote(Remote::default()).await;
    let federation = federation(|b| b);
    let store = App::default();

    let activity = follow(&bob, 1);
    assert_eq!(
        deliver(
            &federation,
            &store,
            post("/ap/inbox", &bob, &activity, &activity)
        )
        .await,
        202
    );
    assert_eq!(store.seen()[0].sender, bob);
}

/// A Create by `author`, as Mastodon signs one for relays to pass on.
fn signed_create(author: &str, n: u32) -> Value {
    let create = json!({
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": format!("{author}/notes/{n}/activity"),
        "type": "Create",
        "actor": author,
        "to": ["https://www.w3.org/ns/activitystreams#Public"],
        "object": {
            "id": format!("{author}/notes/{n}"),
            "type": "Note",
            "attributedTo": author,
            "to": ["https://www.w3.org/ns/activitystreams#Public"],
            "content": "signed by its author",
        },
    });
    let now = chrono::Utc::now().timestamp();
    ojak::sig::linked_data::sign(
        &ojak_jsonld::Registry::bundled(),
        &create,
        &format!("{author}#main-key"),
        &PrivateKey::from_pem(PRIVATE_KEY).unwrap(),
        now,
        now + ojak::sig::linked_data::DEFAULT_LIFETIME_SECONDS,
    )
    .unwrap()
}

/// `signed_create`, reworded so that a reader of keys reads other content:
/// the signed content moved under `as:content`, and `content`, mapped to
/// nothing in its `@context`, saying something else. The statements are
/// the same, so the signature still holds.
fn reworded_create(author: &str, n: u32) -> Value {
    let mut reworded = signed_create(author, n);
    reworded["@context"] = json!([
        "https://www.w3.org/ns/activitystreams",
        "https://w3id.org/security/v1",
        {"content": null}
    ]);
    let object = reworded["object"].as_object_mut().unwrap();
    let content = object.remove("content").unwrap();
    object.insert("as:content".into(), content);
    object.insert("content".into(), json!("read by a reader of keys"));
    reworded
}

/// Passed on by a relay, an activity its author signed in Linked Data is
/// taken on that signature, from its author; one changed on the way, or
/// signed by someone else, is dropped.
#[tokio::test]
async fn a_relayed_activity_is_taken_on_its_linked_data_signature() {
    let author = serve_remote(Remote::default()).await;
    let relay = serve_remote(Remote::default()).await;
    let relay_key = format!("{relay}#main-key");
    let federation = federation(|b| b);
    let store = App::default();
    let relayed = |activity: &Value| post("/ap/inbox", &relay_key, activity, activity);

    // Signed by its author, sent by the relay: taken, from the author.
    let create = signed_create(&author, 1);
    assert_eq!(deliver(&federation, &store, relayed(&create)).await, 202);
    let seen = store.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].kind, "Create");
    assert_eq!(seen[0].sender, author);
    assert_eq!(seen[0].forwarder.as_deref(), Some(relay.as_str()));
    assert_eq!(seen[0].vouched_by, ojak::federation::VouchedBy::LinkedData);

    // Changed on the way: not the author's, and dropped.
    let mut changed = signed_create(&author, 2);
    changed["object"]["content"] = json!("changed by the relay");
    assert_eq!(deliver(&federation, &store, relayed(&changed)).await, 202);
    assert_eq!(store.seen().len(), 1);

    // Reworded: what arrives is what was signed.
    let reworded = reworded_create(&author, 3);
    assert_eq!(deliver(&federation, &store, relayed(&reworded)).await, 202);
    let seen = store.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(
        seen[1].activity["object"]["content"],
        "signed by its author"
    );

    // Signed by the relay in its author's name: not the author's.
    let impersonated = {
        let now = chrono::Utc::now().timestamp();
        let mut create = signed_create(&author, 4);
        create.as_object_mut().unwrap().remove("signature");
        ojak::sig::linked_data::sign(
            &ojak_jsonld::Registry::bundled(),
            &create,
            &relay_key,
            &PrivateKey::from_pem(PRIVATE_KEY).unwrap(),
            now,
            now + 60,
        )
        .unwrap()
    };
    assert_eq!(
        deliver(&federation, &store, relayed(&impersonated)).await,
        202
    );
    assert_eq!(store.seen().len(), 2);
}

/// Passed on by a relay, an activity its author both proved and signed in
/// Linked Data is taken on its proof by default, and on its signature when
/// the application asks for that first, as Mastodon checks them; with a
/// signature that does not hold, it is still taken on its proof.
#[tokio::test]
async fn a_relayed_activity_is_taken_on_its_linked_data_signature_before_its_proof() {
    use ojak::federation::VouchedBy;
    use ojak::sig::integrity;

    let remote = Remote::default();
    let author = serve_remote(remote.clone()).await;
    let pem =
        integrity::generate_ed25519_key(&mut rand_core::UnwrapErr(getrandom::SysRng)).unwrap();
    let (seed, public) = integrity::parse_ed25519_key(&pem).unwrap();
    *remote.multikey.lock().unwrap() = Some(integrity::encode_ed25519_multikey(&public));
    let relay = serve_remote(Remote::default()).await;
    let relay_key = format!("{relay}#main-key");
    let relayed = |activity: &Value| post("/ap/inbox", &relay_key, activity, activity);

    // Proved, then signed over the proof, as Fedify and eunha sign: with
    // the data integrity context, without which the proof's terms are blank
    // nodes, and a Linked Data signature over them is refused.
    let both = |n: u32| {
        let mut create = signed_create(&author, n);
        create.as_object_mut().unwrap().remove("signature");
        let create = integrity::with_data_integrity_context(create).unwrap();
        let proved = integrity::sign_object_integrity_proof(
            &create,
            &format!("{author}#ed25519-key"),
            &seed,
            chrono::Utc::now().timestamp(),
        )
        .unwrap();
        let now = chrono::Utc::now().timestamp();
        ojak::sig::linked_data::sign(
            &ojak_jsonld::Registry::bundled(),
            &proved,
            &format!("{author}#main-key"),
            &PrivateKey::from_pem(PRIVATE_KEY).unwrap(),
            now,
            now + ojak::sig::linked_data::DEFAULT_LIFETIME_SECONDS,
        )
        .unwrap()
    };

    let proof_first = federation(|b| b);
    let store = App::default();
    assert_eq!(deliver(&proof_first, &store, relayed(&both(1))).await, 202);
    assert_eq!(store.seen()[0].vouched_by, VouchedBy::Proof);

    let federation = federation(|b| b.linked_data_before_proof());
    let store = App::default();
    assert_eq!(deliver(&federation, &store, relayed(&both(2))).await, 202);
    let seen = store.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].sender, author);
    assert_eq!(seen[0].vouched_by, VouchedBy::LinkedData);

    // A signature that no longer holds falls back to the proof.
    let mut forged = both(3);
    forged["signature"]["signatureValue"] = json!("AAAA");
    assert_eq!(deliver(&federation, &store, relayed(&forged)).await, 202);
    let seen = store.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(seen[1].vouched_by, VouchedBy::Proof);
}

/// Read as written, an activity taken on its Linked Data signature still
/// reaches an application that reads JSON as JSON-LD reads it, since that is
/// what the signature covers.
#[tokio::test]
async fn a_relayed_activity_read_as_written_is_read_as_signed() {
    let author = serve_remote(Remote::default()).await;
    let relay = serve_remote(Remote::default()).await;
    let relay_key = format!("{relay}#main-key");
    let vouched: Arc<Mutex<Vec<Value>>> = Arc::default();
    let kept = vouched.clone();
    let client = Client::new(ClientConfig {
        allow_private: vec!["127.0.0.0/8".parse().unwrap()],
        ..ClientConfig::default()
    })
    .unwrap();
    let federation = Federation::<App>::builder()
        .origin(Url::parse(&format!("https://{HOST}")).unwrap())
        .shared_inbox("/ap/inbox")
        .signed_fetch(SignedFetch::new(
            Arc::new(Fetcher::new(client, Scheme::DraftCavage)),
            MemoryKvStore::new(),
        ))
        .read_inbox_as_written()
        .on_any(move |_, received| {
            let kept = kept.clone();
            async move {
                kept.lock().unwrap().push(received.vouched);
                Ok(())
            }
        })
        .build()
        .unwrap();
    let store = App::default();

    let reworded = reworded_create(&author, 1);
    let request = post("/ap/inbox", &relay_key, &reworded, &reworded);
    assert_eq!(deliver(&federation, &store, request).await, 202);

    let vouched = vouched.lock().unwrap();
    assert_eq!(vouched.len(), 1);
    assert_eq!(vouched[0]["actor"], author);
    assert_eq!(vouched[0]["object"]["content"], "signed by its author");
}

/// Passed on by a relay, an activity signed over a context ojak does not
/// ship is taken on its signature when the application loads contexts, as
/// Mastodon fetches them, and read over that context; without a loader it
/// is not taken.
#[tokio::test]
async fn a_relayed_activity_is_checked_over_a_context_the_application_loads() {
    const CONTEXT: &str = "https://contexts.example/ns";
    let document = json!({"@context": {"mood": "https://contexts.example/ns#mood"}});
    let author = serve_remote(Remote::default()).await;
    let relay = serve_remote(Remote::default()).await;
    let relay_key = format!("{relay}#main-key");
    let store = App::default();

    let create = |n: u32| {
        let create = json!({
            "@context": ["https://www.w3.org/ns/activitystreams", CONTEXT],
            "id": format!("{author}/notes/{n}/activity"),
            "type": "Create",
            "actor": author,
            "to": ["https://www.w3.org/ns/activitystreams#Public"],
            "object": {
                "id": format!("{author}/notes/{n}"),
                "type": "Note",
                "attributedTo": author,
                "content": "signed over another context",
                "mood": "sunny",
            },
        });
        let now = chrono::Utc::now().timestamp();
        ojak::sig::linked_data::sign(
            &ojak_jsonld::Registry::bundled().with(CONTEXT, document.clone()),
            &create,
            &format!("{author}#main-key"),
            &PrivateKey::from_pem(PRIVATE_KEY).unwrap(),
            now,
            now + 60,
        )
        .unwrap()
    };

    // No loader: the signature cannot be checked, and the author's server
    // does not serve the activity, so it is dropped.
    let without = federation(|b| b);
    let activity = create(1);
    let request = post("/ap/inbox", &relay_key, &activity, &activity);
    assert_eq!(deliver(&without, &store, request).await, 202);
    assert!(store.seen().is_empty());

    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let kept = asked.clone();
    let body = document.to_string();
    let with = federation(move |b| {
        b.remote_contexts(ojak::contexts::Limits::default(), move |_, iri: String| {
            kept.lock().unwrap().push(iri.clone());
            let body = body.clone();
            async move {
                if iri == CONTEXT {
                    Ok(body)
                } else {
                    Err(format!("{iri} is not served").into())
                }
            }
        })
    });
    let activity = create(2);
    let request = post("/ap/inbox", &relay_key, &activity, &activity);
    assert_eq!(deliver(&with, &store, request).await, 202);
    let seen = store.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].sender, author);
    assert_eq!(*asked.lock().unwrap(), [CONTEXT]);

    // Changed on the way, it is still dropped.
    let mut changed = create(3);
    changed["object"]["mood"] = json!("stormy");
    let request = post("/ap/inbox", &relay_key, &changed, &changed);
    assert_eq!(deliver(&with, &store, request).await, 202);
    assert_eq!(store.seen().len(), 1);

    // Naming one the loader cannot load, it is dropped too.
    let mut elsewhere = create(4);
    elsewhere["@context"] = json!([
        "https://www.w3.org/ns/activitystreams",
        CONTEXT,
        "https://contexts.example/gone"
    ]);
    let request = post("/ap/inbox", &relay_key, &elsewhere, &elsewhere);
    assert_eq!(deliver(&with, &store, request).await, 202);
    assert_eq!(store.seen().len(), 1);
}

/// Signed by another actor on its actor's own server, an activity is not
/// taken on that signature: Mastodon holds the signer to be the actor
/// (`ProcessCollectionService#different_actor?`) and otherwise wants the
/// actor's Linked Data signature, with the signer as the one that passed it
/// on.
#[tokio::test]
async fn an_activity_signed_by_another_actor_on_its_server_needs_its_actors_signature() {
    let author = serve_remote(Remote::default()).await;
    let carol = author.replace("/users/bob", "/users/carol");
    let carol_key = format!("{carol}#main-key");
    let federation = federation(|b| b);
    let store = App::default();
    let by_carol = |activity: &Value| post("/ap/inbox", &carol_key, activity, activity);

    // Bob's Follow, signed by carol alone: dropped, as a forwarded activity
    // nobody vouches for is.
    let carols = follow(&author, 1);
    assert_eq!(deliver(&federation, &store, by_carol(&carols)).await, 202);
    assert!(store.seen().is_empty(), "{:?}", store.seen());

    // Bob's Create, signed by bob in Linked Data and sent by carol: taken,
    // from bob, as passed on by carol.
    let create = signed_create(&author, 1);
    assert_eq!(deliver(&federation, &store, by_carol(&create)).await, 202);
    let seen = store.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].sender, author);
    assert_eq!(seen[0].forwarder.as_deref(), Some(carol.as_str()));
    assert_eq!(seen[0].vouched_by, ojak::federation::VouchedBy::LinkedData);

    // Signed by bob himself: taken on his signature.
    let bob_key = format!("{author}#main-key");
    let bobs = follow(&author, 2);
    assert_eq!(
        deliver(
            &federation,
            &store,
            post("/ap/inbox", &bob_key, &bobs, &bobs)
        )
        .await,
        202
    );
    let seen = store.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(seen[1].forwarder, None);
    assert_eq!(seen[1].vouched_by, ojak::federation::VouchedBy::Signature);
}

/// `parts` with another signature than the one its body was signed with.
fn forge((mut parts, body): (http::request::Parts, Vec<u8>)) -> (http::request::Parts, Vec<u8>) {
    let signature = parts.headers["signature"].to_str().unwrap();
    let (head, value) = signature.split_once("signature=\"").unwrap();
    let forged = format!("{head}signature=\"{}\"", "A".repeat(value.len() - 1));
    parts.headers.insert("signature", forged.parse().unwrap());
    (parts, body)
}

/// `body`, POSTed with no signature.
fn unsigned(body: &Value) -> (http::request::Parts, Vec<u8>) {
    let parts = http::Request::post("/ap/inbox")
        .header("host", HOST)
        .body(())
        .unwrap()
        .into_parts()
        .0;
    (parts, serde_json::to_vec(body).unwrap())
}

/// An Ed25519 key bob lists as `#ed25519-key`: its seed and its bytes.
fn give_multikey(remote: &Remote) -> ([u8; 32], [u8; 32]) {
    use ojak::sig::integrity;

    let pem =
        integrity::generate_ed25519_key(&mut rand_core::UnwrapErr(getrandom::SysRng)).unwrap();
    let (seed, public) = integrity::parse_ed25519_key(&pem).unwrap();
    *remote.multikey.lock().unwrap() = Some(integrity::encode_ed25519_multikey(&public));
    (seed, public)
}

fn proven(bob: &str, n: u32, seed: &[u8; 32]) -> Value {
    ojak::sig::integrity::sign_object_integrity_proof(
        &follow(bob, n),
        &format!("{bob}#ed25519-key"),
        seed,
        chrono::Utc::now().timestamp(),
    )
    .unwrap()
}

/// A `@context` can make another member mean `actor`, and so name one nobody
/// authenticated to a listener that reads the activity as JSON-LD does.
#[tokio::test]
async fn an_activity_that_reads_as_another_actors_is_refused() {
    let bob = serve_remote(Remote::default()).await;
    let key_id = format!("{bob}#main-key");
    let federation = federation(|b| b);
    let store = App::default();
    let context = |terms: Value| json!(["https://www.w3.org/ns/activitystreams", terms]);

    let mut actor = follow(&bob, 1);
    actor["@context"] = context(json!({
        "actor": "https://bob.example/ignored",
        "performer": {"@id": "as:actor", "@type": "@id"},
    }));
    actor["performer"] = json!("https://victim.example/users/alice");
    let mut id = follow(&bob, 2);
    id["@context"] = context(json!({"id": "https://bob.example/ignored", "name_of_it": "@id"}));
    id["name_of_it"] = json!("https://victim.example/follows/1");
    for activity in [actor, id] {
        let request = post("/ap/inbox", &key_id, &activity, &activity);
        assert_eq!(deliver(&federation, &store, request).await, 400);
    }
    assert!(store.seen().is_empty(), "{:?}", store.seen());
}

/// A sender that hangs up cancels the request and the listener in it. Its
/// retry is told to come back, not that the activity was accepted.
#[tokio::test]
async fn an_activity_whose_request_was_cancelled_is_not_taken_for_handled() {
    let bob = serve_remote(Remote::default()).await;
    let key_id = format!("{bob}#main-key");
    let federation = federation(|b| {
        b.on::<Like, _, _>(|_, _| async {
            std::future::pending::<()>().await;
            Ok(())
        })
    });
    let store = App::default();
    let activity = like(&bob, 1);
    let request = || post("/ap/inbox", &key_id, &activity, &activity);
    tokio::time::timeout(
        Duration::from_millis(500),
        deliver(&federation, &store, request()),
    )
    .await
    .expect_err("the listener never finishes");
    assert_eq!(deliver(&federation, &store, request()).await, 503);
}

/// A panic in a listener is a failure the sender retries.
#[tokio::test]
async fn a_listener_that_panics_in_a_request_fails_it() {
    let bob = serve_remote(Remote::default()).await;
    let key_id = format!("{bob}#main-key");
    let federation = federation(|b| {
        b.on::<Like, _, _>(|ctx: Context<App>, _| async move {
            assert_ne!(
                ctx.data().refused.fetch_add(1, Ordering::SeqCst),
                0,
                "the first time"
            );
            Ok(())
        })
    });
    let store = App::default();
    let activity = like(&bob, 1);
    for expected in [500, 202, 202] {
        let request = post("/ap/inbox", &key_id, &activity, &activity);
        assert_eq!(deliver(&federation, &store, request).await, expected);
    }
    assert_eq!(store.refused.load(Ordering::SeqCst), 2);
}

/// A request signed for another server and replayed here, `Host` and all, is
/// not one made to this server.
#[tokio::test]
async fn a_request_signed_for_another_host_is_refused() {
    let bob = serve_remote(Remote::default()).await;
    let key_id = format!("{bob}#main-key");
    let federation = federation(|b| b);
    let store = App::default();
    let activity = follow(&bob, 1);
    let body = serde_json::to_vec(&activity).unwrap();
    let signed = sign_request_with_key(
        "post",
        "https://other.example/ap/inbox",
        &body,
        &key_id,
        &PrivateKey::from_pem(PRIVATE_KEY).unwrap(),
        &[],
        chrono::Utc::now().timestamp(),
    )
    .unwrap();
    let parts = http::Request::post("/ap/inbox")
        .header("host", "other.example")
        .header("date", signed.date)
        .header("digest", signed.digest)
        .header("signature", signed.signature)
        .body(())
        .unwrap()
        .into_parts()
        .0;
    assert_eq!(deliver(&federation, &store, (parts, body)).await, 401);
    assert!(store.seen().is_empty());
}

/// Forging a request costs nothing, so it may not cost the server it claims
/// to be from a fetch each.
#[tokio::test]
async fn forged_requests_do_not_each_fetch_the_key() {
    let remote = Remote::default();
    let bob = serve_remote(remote.clone()).await;
    let key_id = format!("{bob}#main-key");
    let federation = federation(|b| b);
    let store = App::default();
    let genuine = follow(&bob, 1);
    let request = post("/ap/inbox", &key_id, &genuine, &genuine);
    assert_eq!(deliver(&federation, &store, request).await, 202);
    for n in 2..12 {
        let activity = follow(&bob, n);
        let request = forge(post("/ap/inbox", &key_id, &activity, &activity));
        assert_eq!(deliver(&federation, &store, request).await, 401);
    }
    // One for the key, and one to see whether it was rotated.
    assert_eq!(remote.fetches.load(Ordering::SeqCst), 2);

    // A key its actor does not publish is looked for once.
    let stranger = format!("{bob}#another-key");
    for n in 12..22 {
        let activity = follow(&bob, n);
        let request = post("/ap/inbox", &stranger, &activity, &activity);
        assert_eq!(deliver(&federation, &store, request).await, 401);
    }
    assert_eq!(remote.fetches.load(Ordering::SeqCst), 3);

    // The key still verifies what is genuine.
    let genuine = follow(&bob, 22);
    let request = post("/ap/inbox", &key_id, &genuine, &genuine);
    assert_eq!(deliver(&federation, &store, request).await, 202);
}

/// Nor do requests that each name another key: a server is asked for only so
/// many keys that come to nothing, and is then left alone.
#[tokio::test]
async fn made_up_keys_do_not_each_cost_their_server_a_fetch() {
    let remote = Remote::default();
    let bob = serve_remote(remote.clone()).await;
    let federation = federation_verifying(|keys| keys.max_fruitless_key_fetches(5));
    let store = App::default();
    let from = |actor: &str, n| {
        let activity = follow(actor, n);
        post(
            "/ap/inbox",
            &format!("{actor}#main-key"),
            &activity,
            &activity,
        )
    };

    // However many people its server has, meeting them is not limited.
    assert_eq!(deliver(&federation, &store, from(&bob, 1)).await, 202);
    for n in 0..10 {
        let someone = bob.replace("bob", &format!("someone{n}"));
        assert_eq!(deliver(&federation, &store, from(&someone, 1)).await, 202);
    }
    assert_eq!(remote.fetches.swap(0, Ordering::SeqCst), 11);

    for n in 0..5 {
        let nobody = bob.replace("bob", &format!("nobody{n}"));
        let request = forge(from(&nobody, 1));
        assert_eq!(deliver(&federation, &store, request).await, 401);
    }
    let unverified = store.unverified.lock().unwrap().len();
    for n in 5..20 {
        let nobody = bob.replace("bob", &format!("nobody{n}"));
        let request = forge(from(&nobody, 1));
        assert_eq!(deliver(&federation, &store, request).await, 503);
    }
    assert_eq!(remote.fetches.load(Ordering::SeqCst), 5);
    assert_eq!(store.unverified.lock().unwrap().len(), unverified);

    // Whoever is new there is asked to try again, a Delete included, since
    // nothing says it is forged; whose key is held is still taken.
    let carol = bob.replace("bob", "carol");
    assert_eq!(deliver(&federation, &store, from(&carol, 1)).await, 503);
    let mut delete = follow(&carol, 2);
    delete["type"] = json!("Delete");
    let request = post("/ap/inbox", &format!("{carol}#main-key"), &delete, &delete);
    assert_eq!(deliver(&federation, &store, request).await, 503);
    assert_eq!(deliver(&federation, &store, from(&bob, 2)).await, 202);
}

/// A server clearing out its accounts sends a `Delete` for each, whose key went
/// with it. That does not hold back the rest of its people, nor is it asked to
/// send them again.
#[tokio::test]
async fn a_server_clearing_out_accounts_does_not_use_up_its_fetches() {
    let remote = Remote::default();
    let bob = serve_remote(remote.clone()).await;
    let federation = federation_verifying(|keys| keys.max_fruitless_key_fetches(5));
    let store = App::default();
    for n in 0..20 {
        let gone = bob.replace("/users/bob", &format!("/gone/{n}"));
        let mut delete = follow(&gone, 1);
        delete["type"] = json!("Delete");
        delete["object"] = json!(gone);
        let request = post("/ap/inbox", &format!("{gone}#main-key"), &delete, &delete);
        assert_eq!(deliver(&federation, &store, request).await, 202);
    }
    // The application hears of every one, dropped as they are.
    assert_eq!(store.unverified.lock().unwrap().len(), 20);
    assert!(store.seen().is_empty());

    let activity = follow(&bob, 1);
    let request = post(
        "/ap/inbox",
        &format!("{bob}#main-key"),
        &activity,
        &activity,
    );
    assert_eq!(deliver(&federation, &store, request).await, 202);
    assert_eq!(store.seen().len(), 1);
}

/// A key the application holds from before it was rotated is replaced by the
/// one its actor publishes now.
#[tokio::test]
async fn a_rotated_key_is_fetched_once_and_used() {
    let remote = Remote::default();
    let bob = serve_remote(remote.clone()).await;
    let key_id = format!("{bob}#main-key");
    let old =
        ojak::sig::signature::generate_rsa_keypair(&mut rand_core::UnwrapErr(getrandom::SysRng))
            .unwrap()
            .1;
    let actor = Url::parse(&bob).unwrap();
    let federation = federation_verifying(|keys| {
        keys.known_key(move |_, _| {
            let known = ojak::federation::KnownKey::rsa(old.clone(), actor.clone());
            async move { Ok(Some(known)) }
        })
    });
    let store = App::default();
    for n in 1..=5 {
        let activity = follow(&bob, n);
        let request = post("/ap/inbox", &key_id, &activity, &activity);
        assert_eq!(deliver(&federation, &store, request).await, 202);
    }
    assert_eq!(remote.fetches.load(Ordering::SeqCst), 1);
}

/// Neither do proofs, which need no signature to be tried.
#[tokio::test]
async fn the_keys_of_proofs_are_kept() {
    let remote = Remote::default();
    let bob = serve_remote(remote.clone()).await;
    let (seed, _) = give_multikey(&remote);
    let federation = federation(|b| b);
    let store = App::default();
    for n in 1..=3 {
        let request = unsigned(&proven(&bob, n, &seed));
        assert_eq!(deliver(&federation, &store, request).await, 202);
    }
    assert_eq!(remote.fetches.load(Ordering::SeqCst), 1);

    for n in 4..14 {
        let mut forged = proven(&bob, n, &seed);
        forged["object"] = json!("https://elsewhere.test/users/eve");
        assert_eq!(deliver(&federation, &store, unsigned(&forged)).await, 401);
    }
    assert_eq!(
        remote.fetches.load(Ordering::SeqCst),
        2,
        "once more, in case the key was rotated"
    );

    assert_eq!(store.seen().len(), 3);
}

/// An Ed25519 key the application holds verifies proofs without a fetch.
#[tokio::test]
async fn a_known_ed25519_key_verifies_a_proof() {
    let remote = Remote::default();
    let bob = serve_remote(remote.clone()).await;
    let (seed, public) = give_multikey(&remote);
    let actor = Url::parse(&bob).unwrap();
    let federation = federation_verifying(|keys| {
        keys.known_key(move |_, key_id: String| {
            let known = key_id
                .ends_with("#ed25519-key")
                .then(|| ojak::federation::KnownKey::ed25519(public, actor.clone()));
            async move { Ok(known) }
        })
    });
    let store = App::default();
    let request = unsigned(&proven(&bob, 1, &seed));
    assert_eq!(deliver(&federation, &store, request).await, 202);
    assert_eq!(store.seen().len(), 1);
    assert_eq!(remote.fetches.load(Ordering::SeqCst), 0);
}

/// Queue `count` likes of bob's for a worker of `federation`, run as `config`
/// says.
async fn queued_likes(
    federation: &Federation<App>,
    count: u32,
    config: InboxWorkerConfig,
) -> (App, Arc<MemoryQueue>, InboxWorker<App>) {
    let bob = serve_remote(Remote::default()).await;
    let key_id = format!("{bob}#main-key");
    let queue = Arc::new(MemoryQueue::new());
    let shared: SharedQueue = queue.clone();
    let store = Arc::new(Store {
        queue: Some(shared.clone()),
        ..Store::default()
    });
    for n in 0..count {
        let activity = like(&bob, n);
        let request = post("/ap/inbox", &key_id, &activity, &activity);
        assert_eq!(deliver(federation, &store, request).await, 202);
    }
    let worker = InboxWorker::new(federation.clone(), store.clone(), shared).with_config(config);
    (store, queue, worker)
}

/// A listener that panics fails its activity and no other, and the worker
/// goes on.
#[tokio::test]
async fn a_worker_outlives_a_listener_that_panics() {
    let federation = federation(|b| {
        b.on::<Like, _, _>(|ctx: Context<App>, _| async move {
            assert_ne!(
                ctx.data().refused.fetch_add(1, Ordering::SeqCst),
                0,
                "the first one"
            );
            Ok(())
        })
    });
    let config = InboxWorkerConfig {
        concurrency: 1,
        idle_poll: Duration::from_millis(20),
        retry: RetryPolicy::exponential(Duration::from_millis(1), Duration::from_millis(1), 3),
        ..InboxWorkerConfig::default()
    };
    let (store, queue, worker) = queued_likes(&federation, 3, config).await;
    worker
        .run_until(tokio::time::sleep(Duration::from_millis(500)))
        .await;
    assert_eq!(store.refused.load(Ordering::SeqCst), 4, "one tried again");
    let records = queue.records();
    assert!(records.iter().all(|record| record.complete), "{records:?}");
    assert!(
        records
            .iter()
            .any(|record| record.last_error.as_deref().is_some_and(|error| {
                error.contains("panicked") && error.contains("the first one")
            })),
        "{records:?}"
    );
}

/// A listener that outlasts its lease is stopped before another worker takes
/// its activity, and does not hold up the others.
#[tokio::test]
async fn a_listener_is_stopped_within_its_lease() {
    let running = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));
    let (now, peak) = (running.clone(), most.clone());
    let federation = federation(move |b| {
        b.on::<Like, _, _>(move |ctx: Context<App>, _| {
            let (now, peak) = (now.clone(), peak.clone());
            async move {
                struct Leave(Arc<AtomicUsize>);
                impl Drop for Leave {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::SeqCst);
                    }
                }
                peak.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                let _leave = Leave(now);
                if ctx.data().refused.fetch_add(1, Ordering::SeqCst) < 2 {
                    std::future::pending::<()>().await;
                }
                Ok(())
            }
        })
    });
    let config = InboxWorkerConfig {
        lease: Duration::from_millis(200),
        idle_poll: Duration::from_millis(10),
        retry: RetryPolicy::exponential(Duration::from_millis(1), Duration::from_millis(1), 5),
        ..InboxWorkerConfig::default()
    };
    let (store, queue, worker) = queued_likes(&federation, 1, config.clone()).await;
    let other = InboxWorker::new(
        federation.clone(),
        store.clone(),
        queue.clone() as SharedQueue,
    )
    .with_config(config);
    tokio::join!(
        worker.run_until(tokio::time::sleep(Duration::from_secs(1))),
        other.run_until(tokio::time::sleep(Duration::from_secs(1))),
    );
    assert_eq!(store.refused.load(Ordering::SeqCst), 3);
    assert_eq!(most.load(Ordering::SeqCst), 1, "never twice at once");
    assert!(queue.records()[0].complete);
}

/// A queue whose database is away.
struct Away;

impl ojak::queue::Queue for Away {
    async fn enqueue(&self, _: &str, _: Vec<Value>) -> Result<(), QueueError> {
        Err(QueueError::new("away"))
    }

    async fn enqueue_ordered(&self, _: &str, _: Vec<(String, Value)>) -> Result<(), QueueError> {
        Err(QueueError::new("away"))
    }

    async fn claim(
        &self,
        _: &str,
        _: usize,
        _: std::time::Duration,
    ) -> Result<Vec<ojak::queue::Job>, QueueError> {
        Err(QueueError::new("away"))
    }

    async fn complete(&self, _: &str) -> Result<(), QueueError> {
        Err(QueueError::new("away"))
    }

    async fn retry(&self, _: &str, _: std::time::Duration, _: &str) -> Result<(), QueueError> {
        Err(QueueError::new("away"))
    }

    async fn fail(&self, _: &str, _: &str) -> Result<(), QueueError> {
        Err(QueueError::new("away"))
    }

    async fn next_due(&self, _: &str) -> Result<Option<std::time::Duration>, QueueError> {
        Err(QueueError::new("away"))
    }
}

/// Both workers wait out a queue that fails, but say so.
#[tokio::test]
async fn a_queue_that_fails_is_reported() {
    let reports: Arc<Mutex<Vec<String>>> = Arc::default();
    let report = |reports: &Arc<Mutex<Vec<String>>>| {
        let reports = reports.clone();
        move |error: &ojak::Error| {
            assert!(error.downcast_ref::<QueueError>().is_some());
            reports.lock().unwrap().push(error.to_string());
        }
    };
    let soon = || tokio::time::sleep(std::time::Duration::from_millis(50));

    let federation = federation(|b| b.on_error(report(&reports)));
    InboxWorker::new(federation, App::default(), ojak::queue::shared(Away))
        .run_until(soon())
        .await;
    assert_eq!(*reports.lock().unwrap(), ["away"]);

    let keys: std::collections::HashMap<String, ojak::sig::SenderKey> = Default::default();
    let client = Client::new(ClientConfig::default()).unwrap();
    ojak::deliverer::Deliverer::new(Away, keys, client, Default::default())
        .on_error(report(&reports))
        .run_until(soon())
        .await;
    assert_eq!(*reports.lock().unwrap(), ["away", "away"]);
}
