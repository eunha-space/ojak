//! Serving, through a small application: people, communities, notes and
//! their collections, on `oeee.test` with `www.oeee.test` as an alias.

use axum::Router;
use axum::extract::State;
use axum::routing;
use chrono::{TimeZone, Utc};
use ojak::client::{Client, ClientConfig};
use ojak::federation::Values;
use ojak::federation::{
    Access, ActorRef, Collection, CollectionDocument, Context, Federation, First, Found, Handled,
    NodeInfo, Page, PublicKey, Route, SignedFetch, Signing, Software, with_keys,
};
use ojak::fetch::Fetcher;
use ojak::kv::MemoryKvStore;
use ojak::sig::Scheme;
use ojak::sig::signature::{self, PrivateKey};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use url::Url;

const PRIVATE_KEY: &str = include_str!("../src/testing/rfc9421_test_key_rsa.pem");
const PUBLIC_KEY: &str = include_str!("../src/testing/rfc9421_test_key_rsa_public.pem");
const ACCEPT_AP: &str = "application/activity+json";
const BROWSER: &str = "text/html,application/xhtml+xml,*/*;q=0.8";

/// The application's data: what its dispatchers read.
#[derive(Default)]
struct Store {
    /// Remote actors that follow alice, for the followers-only note.
    followers: Mutex<Vec<String>>,
}

type App = Arc<Store>;

fn canonical() -> Url {
    Url::parse("https://oeee.test").unwrap()
}

async fn person(ctx: Context<App>, id: String) -> Result<Found<Value>, ojak::Error> {
    let (username, name) = match id.as_str() {
        "1" => ("alice", "Alice"),
        "2" => return Ok(Found::Gone(None)),
        _ => return Ok(Found::NotFound),
    };
    let uri = ctx.actor_uri(ojak::federation::ActorKind::new("person"), &id);
    let mut actor = json!({
        "id": uri.as_str(),
        "type": "Person",
        "preferredUsername": username,
        "name": name,
        "url": format!("{}@{username}", ctx.origin()),
        "followers": ctx.collection_uri(ojak::federation::CollectionKind::new("followers"), &id).as_str(),
        "featured": ctx.collection_uri(ojak::federation::CollectionKind::new("featured"), &id).as_str(),
    });
    let keys = ctx
        .actor_keys(&ActorRef::new(
            ojak::federation::ActorKind::new("person"),
            &id,
        ))
        .await
        .map_err(|e| e.to_string())?;
    with_keys(&mut actor, &keys);
    Ok(Found::Found(actor))
}

async fn group(ctx: Context<App>, id: String) -> Result<Found<Value>, ojak::Error> {
    if id != "cafe" {
        return Ok(Found::NotFound);
    }
    Ok(Found::Found(json!({
        "id": ctx.actor_uri(ojak::federation::ActorKind::new("group"), &id).as_str(),
        "type": "Group",
        "preferredUsername": "cafe",
    })))
}

async fn instance(ctx: Context<App>, _id: String) -> Result<Found<Value>, ojak::Error> {
    Ok(Found::Found(json!({
        "id": ctx.actor_uri(ojak::federation::ActorKind::new("instance"), "").as_str(),
        "type": "Application",
        "preferredUsername": ctx.origin().host_str().unwrap(),
    })))
}

async fn note(ctx: Context<App>, values: Values) -> Result<Found<Value>, ojak::Error> {
    let id = values["post_id"].to_owned();
    match id.as_str() {
        "10" => {}
        "11" => {
            // Followers only: served to a follower's server, and nobody else.
            let followed = match ctx.signer().await {
                Some(signer) => ctx
                    .data()
                    .followers
                    .lock()
                    .unwrap()
                    .contains(&signer.to_string()),
                None => false,
            };
            if !followed {
                return Ok(Found::NotFound);
            }
        }
        "12" => {
            return Ok(Found::Gone(Some(
                Utc.with_ymd_and_hms(2026, 9, 1, 12, 0, 0).unwrap(),
            )));
        }
        _ => return Ok(Found::NotFound),
    }
    Ok(Found::Found(json!({
        "id": ctx.object_uri(ojak::federation::ObjectKind::new("note"), &[("post_id", &id)]).as_str(),
        "type": "Note",
        "attributedTo": ctx.actor_uri(ojak::federation::ActorKind::new("person"), "1").as_str(),
        "content": "hello",
    })))
}

/// Five followers, two to a page; the cursor is an offset.
fn followers() -> Collection<App> {
    Collection::new(
        |ctx: Context<App>, id: String, cursor: Option<String>| async move {
            if id != "1" {
                return Ok(None);
            }
            let all: Vec<Value> = (1..=5)
                .map(|n| json!(format!("https://remote.test/users/{n}")))
                .collect();
            let start: usize = cursor.unwrap_or_default().parse().unwrap_or(0);
            let _ = ctx.origin();
            Ok(Some(Page {
                items: all.iter().skip(start).take(2).cloned().collect(),
                next: (start + 2 < all.len()).then(|| (start + 2).to_string()),
                prev: (start > 0).then(|| start.saturating_sub(2).to_string()),
            }))
        },
    )
    .count(|_, id: String| async move { Ok((id == "1").then_some(5)) })
    .first_cursor(|_, id: String| async move {
        Ok(match id.as_str() {
            "1" => Some(First::At("0".into())),
            "3" => Some(First::Hidden),
            _ => None,
        })
    })
    .last_cursor(|_, _| async move { Ok(Some("4".into())) })
}

/// Featured, named by the canonical `/ap/users/{id}` form even when it is
/// asked for under the handle form.
fn featured_by_handle() -> Collection<App> {
    featured().uri(|ctx: Context<App>, handle: String| async move {
        Ok((handle == "alice")
            .then(|| ctx.collection_uri(ojak::federation::CollectionKind::new("featured"), "1")))
    })
}

fn featured() -> Collection<App> {
    Collection::new(
        |ctx: Context<App>, _id: String, _cursor: Option<String>| async move {
            Ok(Some(Page {
                items: vec![json!(
                    ctx.object_uri(
                        ojak::federation::ObjectKind::new("note"),
                        &[("post_id", "10")]
                    )
                    .as_str()
                )],
                ..Page::default()
            }))
        },
    )
}

/// The hashtags alice features, in no order that means anything.
fn tags() -> Collection<App> {
    Collection::new(|_, id: String, _cursor: Option<String>| async move {
        Ok((id == "1").then(|| Page {
            items: vec![json!({"type": "Hashtag", "name": "#cats"})],
            ..Page::default()
        }))
    })
    .unordered()
    .context(|items| {
        if items.is_empty() {
            json!("https://www.w3.org/ns/activitystreams")
        } else {
            json!(["https://www.w3.org/ns/activitystreams", {"Hashtag": "as:Hashtag"}])
        }
    })
}

/// Alice's posts, newest first, two to a page, paged as Mastodon pages an
/// outbox: `?page=true` and `?max_id=&page=true`.
fn outbox() -> Collection<App> {
    Collection::new(|_, _id: String, cursor: Option<String>| async move {
        let below: u32 = cursor.unwrap_or_default().parse().unwrap_or(6);
        let items: Vec<Value> = (1..below)
            .rev()
            .take(2)
            .map(|n| json!(format!("https://oeee.test/ap/posts/{n}")))
            .collect();
        let next = (below > 3).then(|| (below - 2).to_string());
        Ok(Some(Page {
            items,
            next,
            prev: None,
        }))
    })
    .first_cursor(|_, _| async { Ok(Some(First::At(String::new()))) })
    .count(|_, _| async { Ok(Some(5)) })
    .count_pages()
    .page_query(
        |cursor| {
            if cursor.is_empty() {
                "page=true".to_owned()
            } else {
                format!("max_id={cursor}&page=true")
            }
        },
        |query| {
            let pairs: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            let value = |name: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| v.clone())
            };
            (value("page").as_deref() == Some("true")).then(|| value("max_id").unwrap_or_default())
        },
    )
}

/// A document that says how it may be cached, by whether it was asked for
/// with a signature.
async fn cached(ctx: Context<App>, _: Values) -> Result<Found<Value>, ojak::Error> {
    ctx.set_response_header("vary", Some("Signature"));
    if ctx.request_header("signature").is_some() {
        ctx.set_response_header("cache-control", Some("private, no-store"));
    } else {
        ctx.set_response_header("cache-control", Some("max-age=180, public"));
    }
    Ok(Found::Found(
        json!({"id": "https://oeee.test/ap/cached", "type": "Note"}),
    ))
}

/// A note's replies, paged by a query of the application's own rather than
/// Ojak's cursor: `?page=true&min_id=`.
async fn replies(ctx: Context<App>, values: Values) -> Result<Found<Value>, ojak::Error> {
    let note = ctx.object_uri(
        ojak::federation::ObjectKind::new("note"),
        &[("post_id", &values["post_id"])],
    );
    let uri = Url::parse(&format!("{note}/replies")).unwrap();
    let min_id: usize = ctx
        .query_value("min_id")
        .and_then(|id| id.parse().ok())
        .unwrap_or(0);
    let mut next = uri.clone();
    next.query_pairs_mut()
        .append_pair("min_id", &(min_id + 1).to_string())
        .append_pair("page", "true");
    let page = CollectionDocument {
        part_of: Some(uri.clone()),
        next: Some(next),
        items: Some(vec![json!(format!(
            "https://remote.test/notes/{}",
            min_id + 1
        ))]),
        ..CollectionDocument::default()
    };
    if ctx.query_value("page").as_deref() == Some("true") {
        let mut page = page;
        page.id = Some(Url::parse(&format!("{uri}?{}", ctx.query().unwrap())).unwrap());
        return Ok(Found::Found(page.to_value()));
    }
    Ok(Found::Found(
        CollectionDocument {
            id: Some(uri),
            first: Some(page.to_value()),
            ..CollectionDocument::default()
        }
        .to_value(),
    ))
}

fn builder() -> ojak::federation::Builder<App> {
    Federation::builder()
        .origin_with(|host, _| match host {
            "oeee.test" | "www.oeee.test" => Some(canonical()),
            _ => None,
        })
        .actor(
            ojak::federation::ActorKind::new("person"),
            "/ap/users/{user_id}",
            person,
        )
        .actor(
            ojak::federation::ActorKind::new("group"),
            "/ap/communities/{community_id}",
            group,
        )
        .actor(
            ojak::federation::ActorKind::new("instance"),
            "/actor",
            instance,
        )
        .object(
            ojak::federation::ObjectKind::new("note"),
            "/ap/posts/{post_id}",
            note,
        )
        .collection(
            ojak::federation::CollectionKind::new("followers"),
            "/ap/users/{user_id}/followers",
            followers(),
        )
        .collection(
            ojak::federation::CollectionKind::new("featured"),
            "/ap/users/{user_id}/featured",
            featured(),
        )
        .collection(
            ojak::federation::CollectionKind::new("tags"),
            "/ap/users/{user_id}/tags",
            tags(),
        )
        .object(
            ojak::federation::ObjectKind::new("replies"),
            "/ap/posts/{post_id}/replies",
            replies,
        )
        .object(
            ojak::federation::ObjectKind::new("cached"),
            "/ap/cached",
            cached,
        )
        .object(
            ojak::federation::ObjectKind::new("boost"),
            "/ap/boosts/{boost_id}",
            |_, _| async {
                Ok(Found::Redirect(
                    Url::parse("https://oeee.test/@alice/10").unwrap(),
                ))
            },
        )
        .collection(
            ojak::federation::CollectionKind::new("posts"),
            "/ap/users/{user_id}/posts",
            outbox(),
        )
        .collection(
            ojak::federation::CollectionKind::new("featured_by_handle"),
            "/users/{handle}/featured",
            featured_by_handle(),
        )
        .key_pairs(|ctx: Context<App>, actor: ActorRef| async move {
            let id = ctx.actor_uri(actor.kind, &actor.identifier);
            Ok(vec![PublicKey::Rsa {
                id: format!("{id}#main-key"),
                pem: "PEM".into(),
            }])
        })
        .handle(|_, username: String| async move {
            Ok(match username.as_str() {
                "alice" => Some(ActorRef::new(
                    ojak::federation::ActorKind::new("person"),
                    "1",
                )),
                "cafe" => Some(ActorRef::new(
                    ojak::federation::ActorKind::new("group"),
                    "cafe",
                )),
                _ => None,
            })
        })
        .map_alias(|_, url: Url| async move {
            Ok((url.path() == "/@alice")
                .then(|| ActorRef::new(ojak::federation::ActorKind::new("person"), "1")))
        })
        .webfinger_links(|ctx, _, _| {
            vec![json!({
                "rel": "http://ostatus.org/schema/1.0/subscribe",
                "template": format!("{}authorize_interaction?uri={{uri}}", ctx.origin()),
            })]
        })
        .nodeinfo(|_| async move {
            let mut nodeinfo = NodeInfo::new(Software {
                name: "oeee-cafe".into(),
                version: "1.0".into(),
                repository: Some("https://github.com/oeee-cafe/web".into()),
                homepage: None,
            });
            nodeinfo.open_registrations = true;
            nodeinfo.usage.users_total = Some(2);
            Ok(nodeinfo)
        })
}

fn federation() -> Federation<App> {
    builder().build().unwrap()
}

fn request(method: &str, host: &str, path: &str, accept: Option<&str>) -> http::request::Parts {
    let mut builder = http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", host);
    if let Some(accept) = accept {
        builder = builder.header("accept", accept);
    }
    builder.body(()).unwrap().into_parts().0
}

struct Answer {
    status: u16,
    headers: http::HeaderMap,
    body: Vec<u8>,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }

    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .map_or("", |value| value.to_str().unwrap())
    }
}

async fn get(federation: &Federation<App>, path: &str) -> Answer {
    send(
        federation,
        request("GET", "oeee.test", path, Some(ACCEPT_AP)),
    )
    .await
}

async fn send(federation: &Federation<App>, parts: http::request::Parts) -> Answer {
    match federation.handle(&parts, App::default()).await {
        Handled::Response(response) => {
            let (parts, body) = response.into_parts();
            Answer {
                status: parts.status.as_u16(),
                headers: parts.headers,
                body,
            }
        }
        other => panic!("not answered: {other:?}"),
    }
}

#[tokio::test]
async fn an_actor_is_served_with_its_context_and_keys() {
    let answer = get(&federation(), "/ap/users/1").await;
    assert_eq!(answer.status, 200);
    assert_eq!(answer.header("content-type"), ACCEPT_AP);
    assert_eq!(answer.header("vary"), "Accept");
    let actor = answer.json();
    assert_eq!(actor["@context"], ojak::federation::default_context());
    assert_eq!(actor["id"], "https://oeee.test/ap/users/1");
    assert_eq!(actor["followers"], "https://oeee.test/ap/users/1/followers");
    assert_eq!(
        actor["publicKey"]["id"],
        "https://oeee.test/ap/users/1#main-key"
    );
    assert_eq!(actor["publicKey"]["owner"], "https://oeee.test/ap/users/1");
    let first = actor.as_object().unwrap().keys().next().unwrap();
    assert_eq!(first, "@context", "the context comes first");

    let instance = get(&federation(), "/actor").await.json();
    assert_eq!(instance["id"], "https://oeee.test/actor");
}

#[tokio::test]
async fn a_request_that_does_not_ask_for_activitypub_is_the_applications() {
    let federation = federation();
    for accept in [Some(BROWSER), None, Some("*/*")] {
        let parts = request("GET", "oeee.test", "/ap/users/1", accept);
        assert!(matches!(
            federation.handle(&parts, App::default()).await,
            Handled::NotAcceptable
        ));
    }
    let parts = request("GET", "oeee.test", "/@alice", Some(ACCEPT_AP));
    assert!(matches!(
        federation.handle(&parts, App::default()).await,
        Handled::NotFound
    ));
    let parts = request("GET", "unknown.test", "/ap/users/1", Some(ACCEPT_AP));
    assert!(
        matches!(
            federation.handle(&parts, App::default()).await,
            Handled::NotFound
        ),
        "a host that is not ours is not answered"
    );
}

#[tokio::test]
async fn head_is_get_without_a_body_and_other_methods_are_refused() {
    let federation = federation();
    let head = send(
        &federation,
        request("HEAD", "oeee.test", "/ap/users/1", Some(ACCEPT_AP)),
    )
    .await;
    assert_eq!(head.status, 200);
    assert!(head.body.is_empty());
    assert_ne!(head.header("content-length"), "0");
    let post = send(
        &federation,
        request("POST", "oeee.test", "/ap/users/1", Some(ACCEPT_AP)),
    )
    .await;
    assert_eq!(post.status, 405);
    assert_eq!(post.header("allow"), "GET, HEAD");
}

#[tokio::test]
async fn what_is_gone_is_a_tombstone_and_what_is_not_there_is_404() {
    let federation = federation();
    let gone = get(&federation, "/ap/posts/12").await;
    assert_eq!(gone.status, 410);
    assert_eq!(
        gone.json(),
        json!({
            "@context": "https://www.w3.org/ns/activitystreams",
            "id": "https://oeee.test/ap/posts/12",
            "type": "Tombstone",
            "deleted": "2026-09-01T12:00:00Z",
        })
    );
    assert_eq!(get(&federation, "/ap/users/2").await.status, 410);
    assert_eq!(get(&federation, "/ap/users/9").await.status, 404);
    assert_eq!(get(&federation, "/ap/posts/99").await.status, 404);
}

#[tokio::test]
async fn a_paged_collection_links_its_pages() {
    let federation = federation();
    let collection = get(&federation, "/ap/users/1/followers").await.json();
    assert_eq!(
        collection,
        json!({
            "@context": ojak::federation::default_context(),
            "id": "https://oeee.test/ap/users/1/followers",
            "type": "OrderedCollection",
            "totalItems": 5,
            "first": "https://oeee.test/ap/users/1/followers?cursor=0",
            "last": "https://oeee.test/ap/users/1/followers?cursor=4",
        })
    );
    let page = get(&federation, "/ap/users/1/followers?cursor=2")
        .await
        .json();
    assert_eq!(page["type"], "OrderedCollectionPage");
    assert_eq!(
        page["id"],
        "https://oeee.test/ap/users/1/followers?cursor=2"
    );
    assert_eq!(page["partOf"], "https://oeee.test/ap/users/1/followers");
    assert_eq!(
        page["orderedItems"],
        json!(["https://remote.test/users/3", "https://remote.test/users/4"])
    );
    assert_eq!(
        page["next"],
        "https://oeee.test/ap/users/1/followers?cursor=4"
    );
    assert_eq!(
        page["prev"],
        "https://oeee.test/ap/users/1/followers?cursor=0"
    );

    let hidden = get(&federation, "/ap/users/3/followers").await.json();
    assert_eq!(
        hidden.get("first"),
        None,
        "a hidden collection has no pages"
    );
    assert_eq!(get(&federation, "/ap/users/9/followers").await.status, 404);
}

#[tokio::test]
async fn an_unpaged_collection_is_one_document() {
    let featured = get(&federation(), "/ap/users/1/featured").await.json();
    assert_eq!(featured["type"], "OrderedCollection");
    assert_eq!(featured["totalItems"], 1);
    assert_eq!(
        featured["orderedItems"],
        json!(["https://oeee.test/ap/posts/10"])
    );
}

#[tokio::test]
async fn an_unordered_collection_has_items() {
    let tags = get(&federation(), "/ap/users/1/tags").await.json();
    assert_eq!(
        tags,
        json!({
            "@context": ["https://www.w3.org/ns/activitystreams", {"Hashtag": "as:Hashtag"}],
            "id": "https://oeee.test/ap/users/1/tags",
            "type": "Collection",
            "totalItems": 1,
            "items": [{"type": "Hashtag", "name": "#cats"}],
        })
    );
}

#[tokio::test]
async fn a_dispatcher_pages_a_collection_by_its_own_query() {
    let federation = federation();
    let collection = get(&federation, "/ap/posts/10/replies").await.json();
    assert_eq!(collection["type"], "Collection");
    assert_eq!(collection["id"], "https://oeee.test/ap/posts/10/replies");
    assert_eq!(
        collection["first"],
        json!({
            "type": "CollectionPage",
            "next": "https://oeee.test/ap/posts/10/replies?min_id=1&page=true",
            "partOf": "https://oeee.test/ap/posts/10/replies",
            "items": ["https://remote.test/notes/1"],
        })
    );
    let page = get(&federation, "/ap/posts/10/replies?min_id=1&page=true")
        .await
        .json();
    assert_eq!(
        page["id"],
        "https://oeee.test/ap/posts/10/replies?min_id=1&page=true"
    );
    assert_eq!(page["items"], json!(["https://remote.test/notes/2"]));
    assert_eq!(
        page["next"],
        "https://oeee.test/ap/posts/10/replies?min_id=2&page=true"
    );
}

#[tokio::test]
async fn a_collection_is_paged_by_the_query_it_is_given() {
    let federation = federation();
    let outbox = get(&federation, "/ap/users/1/posts").await.json();
    assert_eq!(
        outbox["first"],
        "https://oeee.test/ap/users/1/posts?page=true"
    );
    let first = get(&federation, "/ap/users/1/posts?page=true").await.json();
    assert_eq!(first["id"], "https://oeee.test/ap/users/1/posts?page=true");
    assert_eq!(first["totalItems"], 5, "a page counts too, when told to");
    assert_eq!(
        first["orderedItems"],
        json!([
            "https://oeee.test/ap/posts/5",
            "https://oeee.test/ap/posts/4"
        ])
    );
    assert_eq!(
        first["next"],
        "https://oeee.test/ap/users/1/posts?max_id=4&page=true"
    );
    let next = get(&federation, "/ap/users/1/posts?max_id=4&page=true")
        .await
        .json();
    assert_eq!(
        next["orderedItems"],
        json!([
            "https://oeee.test/ap/posts/3",
            "https://oeee.test/ap/posts/2"
        ])
    );
    let cursor = get(&federation, "/ap/users/1/posts?cursor=4").await.json();
    assert_eq!(
        cursor["type"], "OrderedCollection",
        "a cursor it does not read asks for the collection"
    );
}

#[tokio::test]
async fn a_dispatcher_may_send_the_requester_elsewhere() {
    let answer = get(&federation(), "/ap/boosts/1").await;
    assert_eq!(answer.status, 302);
    assert_eq!(answer.header("location"), "https://oeee.test/@alice/10");
}

#[tokio::test]
async fn a_dispatcher_sets_the_headers_a_response_is_cached_by() {
    let federation = federation();
    let answer = get(&federation, "/ap/cached").await;
    assert_eq!(answer.header("cache-control"), "max-age=180, public");
    assert_eq!(answer.header("vary"), "Signature");
    let mut parts = request("GET", "oeee.test", "/ap/cached", Some(ACCEPT_AP));
    parts
        .headers
        .insert("signature", http::HeaderValue::from_static("keyId=\"x\""));
    let answer = send(&federation, parts).await;
    assert_eq!(answer.header("cache-control"), "private, no-store");
}

#[test]
fn a_collection_document_is_written_as_activity_streams_says() {
    let page = CollectionDocument {
        ordered: true,
        page: true,
        items: Some(Vec::new()),
        ..CollectionDocument::default()
    };
    assert_eq!(
        page.to_value(),
        json!({"type": "OrderedCollectionPage", "orderedItems": []})
    );
    let counted = CollectionDocument {
        id: Some(Url::parse("https://oeee.test/ap/posts/10/likes").unwrap()),
        total_items: Some(3),
        ..CollectionDocument::default()
    };
    assert_eq!(
        counted.to_value(),
        json!({
            "id": "https://oeee.test/ap/posts/10/likes",
            "type": "Collection",
            "totalItems": 3,
        })
    );
}

#[tokio::test]
async fn a_collection_asked_for_under_another_template_is_named_by_its_own_uri() {
    let featured = get(&federation(), "/users/alice/featured").await.json();
    assert_eq!(featured["id"], "https://oeee.test/ap/users/1/featured");
}

#[tokio::test]
async fn webfinger_finds_an_actor_by_handle_uri_or_page() {
    let federation = federation();
    for resource in [
        "acct:alice@oeee.test",
        "acct:alice@www.oeee.test",
        "alice@oeee.test",
        "acct:@alice@oeee.test",
        "https://oeee.test/ap/users/1",
        "https://oeee.test/@alice",
    ] {
        let path = format!(
            "/.well-known/webfinger?resource={}",
            url::form_urlencoded::byte_serialize(resource.as_bytes()).collect::<String>()
        );
        let answer = send(&federation, request("GET", "oeee.test", &path, None)).await;
        assert_eq!(answer.status, 200, "{resource}");
        assert_eq!(answer.header("content-type"), "application/jrd+json");
        assert_eq!(answer.header("access-control-allow-origin"), "*");
        let jrd = answer.json();
        assert_eq!(jrd["subject"], "acct:alice@oeee.test", "{resource}");
        assert_eq!(
            jrd["aliases"],
            json!(["https://oeee.test/ap/users/1", "https://oeee.test/@alice"])
        );
        assert_eq!(
            jrd["links"][0],
            json!({"rel": "self", "type": ACCEPT_AP, "href": "https://oeee.test/ap/users/1"})
        );
        assert_eq!(
            jrd["links"][1],
            json!({"rel": "http://webfinger.net/rel/profile-page", "type": "text/html", "href": "https://oeee.test/@alice"})
        );
        assert_eq!(
            jrd["links"][2]["rel"],
            "http://ostatus.org/schema/1.0/subscribe"
        );
    }

    let group = send(
        &federation,
        request(
            "GET",
            "oeee.test",
            "/.well-known/webfinger?resource=acct:cafe@oeee.test",
            None,
        ),
    )
    .await
    .json();
    assert_eq!(group["subject"], "acct:cafe@oeee.test");

    for (resource, status) in [
        ("acct:alice@elsewhere.test", 404),
        ("acct:nobody@oeee.test", 404),
        ("https://elsewhere.test/ap/users/1", 404),
        ("", 400),
    ] {
        let path = format!("/.well-known/webfinger?resource={resource}");
        let answer = send(&federation, request("GET", "oeee.test", &path, None)).await;
        assert_eq!(answer.status, status, "{resource:?}");
    }
}

#[tokio::test]
async fn webfinger_names_handles_in_the_handle_host() {
    let federation = builder()
        .handle_host(|_| Some("www.oeee.test".to_owned()))
        .build()
        .unwrap();
    for resource in [
        "acct:alice@www.oeee.test",
        "acct:alice@oeee.test",
        "https://oeee.test/ap/users/1",
    ] {
        let path = format!("/.well-known/webfinger?resource={resource}");
        let answer = send(&federation, request("GET", "oeee.test", &path, None)).await;
        assert_eq!(answer.status, 200, "{resource}");
        let jrd = answer.json();
        assert_eq!(jrd["subject"], "acct:alice@www.oeee.test", "{resource}");
        assert_eq!(
            jrd["links"][0]["href"], "https://oeee.test/ap/users/1",
            "{resource}"
        );
    }
}

#[tokio::test]
async fn host_meta_says_where_webfinger_is() {
    let answer = send(
        &federation(),
        request("GET", "www.oeee.test", "/.well-known/host-meta", None),
    )
    .await;
    assert_eq!(answer.status, 200);
    let body = String::from_utf8(answer.body).unwrap();
    assert!(
        body.contains(r#"template="https://oeee.test/.well-known/webfinger?resource={uri}""#),
        "{body}"
    );
}

#[tokio::test]
async fn nodeinfo_is_served_in_both_versions() {
    let federation = federation();
    let links = send(
        &federation,
        request("GET", "oeee.test", "/.well-known/nodeinfo", None),
    )
    .await
    .json();
    assert_eq!(
        links["links"],
        json!([
            {"rel": "http://nodeinfo.diaspora.software/ns/schema/2.0", "href": "https://oeee.test/nodeinfo/2.0"},
            {"rel": "http://nodeinfo.diaspora.software/ns/schema/2.1", "href": "https://oeee.test/nodeinfo/2.1"},
        ])
    );
    let v20 = send(
        &federation,
        request("GET", "oeee.test", "/nodeinfo/2.0", None),
    )
    .await;
    assert_eq!(
        v20.header("content-type"),
        "application/json; profile=\"http://nodeinfo.diaspora.software/ns/schema/2.0#\""
    );
    let v20 = v20.json();
    assert_eq!(v20["version"], "2.0");
    assert_eq!(v20["software"].get("repository"), None);
    assert_eq!(v20["openRegistrations"], true);
    assert_eq!(v20["usage"]["users"]["total"], 2);
    let v21 = send(
        &federation,
        request("GET", "oeee.test", "/nodeinfo/2.1", None),
    )
    .await
    .json();
    assert_eq!(
        v21["software"]["repository"],
        "https://github.com/oeee-cafe/web"
    );
}

#[tokio::test]
async fn uris_are_built_in_the_canonical_origin_and_parsed_back() {
    let federation = federation();
    let answer = send(
        &federation,
        request("GET", "www.oeee.test", "/ap/users/1", Some(ACCEPT_AP)),
    )
    .await;
    assert_eq!(
        answer.json()["id"],
        "https://oeee.test/ap/users/1",
        "an alias is answered in the canonical origin's URIs"
    );

    let ctx = federation.context(canonical(), App::default());
    let did = "did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2";
    let uri = ctx.actor_uri(ojak::federation::ActorKind::new("person"), did);
    assert_eq!(
        ctx.parse_uri(uri.as_str()),
        Some(Route::Actor(ActorRef::new(
            ojak::federation::ActorKind::new("person"),
            did
        )))
    );
    assert_eq!(
        ctx.parse_uri("https://www.oeee.test/ap/posts/10"),
        Some(Route::Object {
            kind: ojak::federation::ObjectKind::new("note"),
            values: [("post_id", "10")].into_iter().collect()
        })
    );
    assert_eq!(
        ctx.parse_uri("https://oeee.test/ap/users/1/followers"),
        Some(Route::Collection {
            kind: ojak::federation::CollectionKind::new("followers"),
            identifier: "1".into()
        })
    );
    assert_eq!(ctx.parse_uri("https://elsewhere.test/ap/users/1"), None);
    assert_eq!(ctx.parse_uri("http://oeee.test/ap/users/1"), None);
    assert_eq!(ctx.parse_uri("https://oeee.test/about"), None);
    assert!(panics(
        || ctx.actor_uri(ojak::federation::ActorKind::new("robot"), "1")
    ));
    assert!(
        panics(|| ctx.collection_uri(ojak::federation::CollectionKind::new("outbox"), "1")),
        "an unregistered collection has no URI"
    );
}

#[tokio::test]
async fn a_federation_that_could_not_route_is_not_built() {
    let error =
        |builder: ojak::federation::Builder<App>| builder.build().err().unwrap().to_string();
    assert!(error(Federation::builder()).contains("no origin"));
    assert!(
        error(builder().actor(
            ojak::federation::ActorKind::new("robot"),
            "/ap/users/{id}",
            person
        ))
        .contains("could match one path")
    );
    assert!(
        error(builder().actor(
            ojak::federation::ActorKind::new("person"),
            "/people/{id}",
            person
        ))
        .contains("two dispatchers")
    );
    assert!(
        error(builder().actor(
            ojak::federation::ActorKind::new("robot"),
            "/.well-known/{x}",
            person
        ))
        .contains("Ojak serves")
    );
    assert!(
        error(builder().actor(
            ojak::federation::ActorKind::new("robot"),
            "/robots/{a}/{b}",
            person
        ))
        .contains("more than one expression")
    );
    assert!(
        error(builder().authorize(
            ojak::federation::CollectionKind::new("outbox"),
            |_, _, _| async { Ok(true) }
        ))
        .contains("no collection of kind")
    );
}

/// A remote server publishing bob's key, counting how often it is fetched.
#[derive(Clone, Default)]
struct Remote {
    fetches: Arc<AtomicUsize>,
}

async fn bob(
    State(remote): State<Remote>,
    headers: http::HeaderMap,
) -> ([(&'static str, &'static str); 1], String) {
    remote.fetches.fetch_add(1, Ordering::SeqCst);
    let host = headers["host"].to_str().unwrap();
    let id = format!("http://{host}/users/bob");
    (
        [("content-type", ACCEPT_AP)],
        json!({
            "id": id,
            "type": "Person",
            "publicKey": {"id": format!("{id}#main-key"), "owner": id, "publicKeyPem": PUBLIC_KEY},
        })
        .to_string(),
    )
}

async fn serve_remote(remote: Remote) -> Url {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/users/bob", routing::get(bob))
        .with_state(remote);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Url::parse(&format!("http://{address}/users/bob")).unwrap()
}

fn signed_request(path: &str, key_id: &str) -> http::request::Parts {
    let key = PrivateKey::from_pem(PRIVATE_KEY).unwrap();
    let signed = signature::sign_get_with_key(
        &format!("https://oeee.test{path}"),
        key_id,
        &key,
        chrono::Utc::now().timestamp(),
    )
    .unwrap();
    let mut parts = request("GET", "oeee.test", path, Some(ACCEPT_AP));
    parts.headers.insert("date", signed.date.parse().unwrap());
    parts
        .headers
        .insert("signature", signed.signature.parse().unwrap());
    parts
}

fn with_signed_fetch(builder: ojak::federation::Builder<App>) -> Federation<App> {
    let client = Client::new(ClientConfig {
        allow_private: vec!["127.0.0.0/8".parse().unwrap()],
        ..ClientConfig::default()
    })
    .unwrap();
    builder
        .signed_fetch(SignedFetch::new(
            Arc::new(Fetcher::new(client, Scheme::DraftCavage)),
            MemoryKvStore::new(),
        ))
        .build()
        .unwrap()
}

#[tokio::test]
async fn a_signed_fetch_is_verified_when_a_dispatcher_asks() {
    let remote = Remote::default();
    let bob = serve_remote(remote.clone()).await;
    let key_id = format!("{bob}#main-key");
    let federation = with_signed_fetch(builder());
    let store = App::default();
    store.followers.lock().unwrap().push(bob.to_string());

    let answer = |parts: http::request::Parts| {
        let federation = federation.clone();
        let store = store.clone();
        async move {
            match federation.handle(&parts, store).await {
                Handled::Response(response) => response.status().as_u16(),
                other => panic!("{other:?}"),
            }
        }
    };

    assert_eq!(
        answer(request("GET", "oeee.test", "/ap/posts/11", Some(ACCEPT_AP))).await,
        404,
        "unsigned, a followers-only note is not there"
    );
    assert_eq!(answer(signed_request("/ap/posts/11", &key_id)).await, 200);
    assert_eq!(answer(signed_request("/ap/posts/11", &key_id)).await, 200);
    assert_eq!(
        remote.fetches.load(Ordering::SeqCst),
        1,
        "the key is fetched once and then read from the cache"
    );

    // Signed for another path, the signature does not verify.
    let mut replayed = signed_request("/ap/posts/10", &key_id);
    replayed.uri = "/ap/posts/11".parse().unwrap();
    assert_eq!(answer(replayed).await, 404);

    // A signer that does not follow sees nothing either.
    store.followers.lock().unwrap().clear();
    assert_eq!(answer(signed_request("/ap/posts/11", &key_id)).await, 404);
}

#[tokio::test]
async fn authorize_refuses_what_it_does_not_allow() {
    let remote = Remote::default();
    let bob = serve_remote(remote).await;
    let key_id = format!("{bob}#main-key");
    // Secure mode for people: only signed requests see an actor.
    let federation = with_signed_fetch(builder().authorize(
        ojak::federation::ActorKind::new("person"),
        |_, _, signer: Option<Url>| async move { Ok(signer.is_some()) },
    ));

    let unsigned = send(
        &federation,
        request("GET", "oeee.test", "/ap/users/1", Some(ACCEPT_AP)),
    )
    .await;
    assert_eq!(unsigned.status, 401);
    assert!(unsigned.header("www-authenticate").starts_with("Signature"));
    let signed = send(&federation, signed_request("/ap/users/1", &key_id)).await;
    assert_eq!(signed.status, 200);
    let instance = send(
        &federation,
        request("GET", "oeee.test", "/actor", Some(ACCEPT_AP)),
    )
    .await;
    assert_eq!(instance.status, 200, "the instance actor stays public");
}

#[tokio::test]
async fn a_guard_verifies_only_what_it_asks_about() {
    let remote = Remote::default();
    let bob = serve_remote(remote.clone()).await;
    let key_id = format!("{bob}#main-key");
    // Lets everyone see people without asking who signed, and refuses
    // notes as each of its answers says.
    let federation = with_signed_fetch(
        builder()
            .guard(ojak::federation::ActorKind::new("person"), |_, _| async {
                Ok(Access::Allow)
            })
            .guard(
                ojak::federation::ObjectKind::new("note"),
                |ctx: Context<App>, values: Values| async move {
                    Ok(match &values["post_id"] {
                        "10" => match ctx.signing().await {
                            Signing::Verified(_) => Access::Allow,
                            _ => Access::Unauthorized,
                        },
                        "11" => Access::Forbidden,
                        _ => Access::NotFound,
                    })
                },
            ),
    );

    let person = send(&federation, signed_request("/ap/users/1", &key_id)).await;
    assert_eq!(person.status, 200);
    assert_eq!(
        remote.fetches.load(Ordering::SeqCst),
        0,
        "a guard that does not ask verifies nothing"
    );

    let unsigned = send(
        &federation,
        request("GET", "oeee.test", "/ap/posts/10", Some(ACCEPT_AP)),
    )
    .await;
    assert_eq!(unsigned.status, 401);
    assert!(unsigned.header("www-authenticate").starts_with("Signature"));
    let signed = send(&federation, signed_request("/ap/posts/10", &key_id)).await;
    assert_eq!(signed.status, 200);
    assert_eq!(remote.fetches.load(Ordering::SeqCst), 1);

    let forbidden = send(&federation, signed_request("/ap/posts/11", &key_id)).await;
    assert_eq!(forbidden.status, 403);
    assert_eq!(forbidden.header("vary"), "Accept, Signature");
    let hidden = send(&federation, signed_request("/ap/posts/12", &key_id)).await;
    assert_eq!(hidden.status, 404);
}

#[tokio::test]
async fn a_key_on_a_blocked_server_is_never_fetched() {
    let remote = Remote::default();
    let bob = serve_remote(remote.clone()).await;
    let key_id = format!("{bob}#main-key");
    let seen = Arc::new(Mutex::new(None));
    let federation = with_signed_fetch(
        builder()
            .blocked(|_, host: String| async move { Ok(host == "127.0.0.1") })
            .guard(ojak::federation::ActorKind::new("person"), {
                let seen = seen.clone();
                move |ctx: Context<App>, _| {
                    let seen = seen.clone();
                    async move {
                        let signing = ctx.signing().await;
                        let access = match &signing {
                            Signing::Verified(_) => Access::Allow,
                            Signing::Blocked(_) => Access::Forbidden,
                            _ => Access::Unauthorized,
                        };
                        *seen.lock().unwrap() = Some(signing);
                        Ok(access)
                    }
                }
            }),
    );

    let answer = send(&federation, signed_request("/ap/users/1", &key_id)).await;
    assert_eq!(answer.status, 403);
    assert_eq!(
        seen.lock().unwrap().clone(),
        Some(Signing::Blocked("127.0.0.1".into()))
    );
    assert_eq!(remote.fetches.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn inboxes_have_uris_and_uris_need_no_data() {
    let with_inboxes = with_signed_fetch(
        builder()
            .inbox(
                ojak::federation::ActorKind::new("person"),
                "/ap/users/{user_id}/inbox",
            )
            .inbox(ojak::federation::ActorKind::new("instance"), "/actor/inbox")
            .shared_inbox("/ap/inbox"),
    );

    // Before there is any request or data, as for the ID of a key.
    let uris = with_inboxes.uris(canonical());
    assert_eq!(
        uris.actor_uri(ojak::federation::ActorKind::new("person"), "1")
            .as_str(),
        "https://oeee.test/ap/users/1"
    );
    assert_eq!(
        uris.inbox_uri(ojak::federation::ActorKind::new("person"), "1")
            .as_str(),
        "https://oeee.test/ap/users/1/inbox"
    );
    assert_eq!(
        uris.shared_inbox_uri().as_str(),
        "https://oeee.test/ap/inbox"
    );
    assert_eq!(
        uris.inbox_uri(ojak::federation::ActorKind::new("instance"), "")
            .as_str(),
        "https://oeee.test/actor/inbox",
        "an actor with no expression has an inbox with none"
    );
    assert!(with_inboxes.is_inbox("/actor/inbox"), "and it is an inbox");
    assert!(
        Federation::<App>::builder()
            .actor(
                ojak::federation::ActorKind::new("person"),
                "/ap/users/{user_id}",
                person
            )
            .inbox(
                ojak::federation::ActorKind::new("person"),
                "/ap/users/inbox"
            )
            .build()
            .is_err(),
        "an actor with an identifier has an inbox that names it"
    );
    assert!(
        panics(|| uris.inbox_uri(ojak::federation::ActorKind::new("group"), "cafe")),
        "a kind with no inbox has no inbox URI"
    );
    let without = federation().uris(canonical());
    assert!(
        panics(|| without.shared_inbox_uri()),
        "nor does a federation with no shared inbox"
    );

    let ctx = with_inboxes.context(canonical(), App::default());
    assert_eq!(
        ctx.inbox_uri(ojak::federation::ActorKind::new("person"), "1"),
        uris.inbox_uri(ojak::federation::ActorKind::new("person"), "1")
    );
    assert_eq!(ctx.shared_inbox_uri(), uris.shared_inbox_uri());
}

#[tokio::test]
async fn an_iri_is_parsed_as_an_actor_or_object_of_one_kind() {
    let ctx = federation().context(canonical(), App::default());
    assert_eq!(
        ctx.parse_actor(
            ojak::federation::ActorKind::new("person"),
            "https://www.oeee.test/ap/users/1"
        ),
        Some("1".to_owned()),
        "an alias's IRI is ours"
    );
    assert_eq!(
        ctx.parse_actor(
            ojak::federation::ActorKind::new("group"),
            "https://oeee.test/ap/users/1"
        ),
        None
    );
    assert_eq!(
        ctx.parse_actor(
            ojak::federation::ActorKind::new("person"),
            "https://oeee.test/ap/posts/10"
        ),
        None
    );
    assert_eq!(
        ctx.parse_object(
            ojak::federation::ObjectKind::new("note"),
            "https://oeee.test/ap/posts/10"
        )
        .map(|values| values["post_id"].to_owned()),
        Some("10".to_owned())
    );
    assert_eq!(
        ctx.parse_object(
            ojak::federation::ObjectKind::new("note"),
            "https://oeee.test/ap/users/1"
        ),
        None
    );
    assert_eq!(
        ctx.parse_object(
            ojak::federation::ObjectKind::new("note"),
            "https://elsewhere.test/ap/posts/10"
        ),
        None
    );
}

#[tokio::test]
async fn uris_can_be_kept_apart_from_the_federation_and_name_keys() {
    let uris = federation().uris(canonical());
    // No data and no federation: what an application keeps in its state.
    fn kept(uris: ojak::federation::Uris) -> ojak::federation::Uris {
        uris
    }
    let uris = kept(uris.clone());
    assert_eq!(
        uris.key_id(ojak::federation::ActorKind::new("person"), "1")
            .as_str(),
        "https://oeee.test/ap/users/1#main-key"
    );
    let tenant = uris.with_origin(Url::parse("https://other.test").unwrap());
    assert_eq!(
        tenant
            .actor_uri(ojak::federation::ActorKind::new("person"), "1")
            .as_str(),
        "https://other.test/ap/users/1"
    );
    assert_eq!(uris.origin().as_str(), "https://oeee.test/");

    let ctx = federation().context(canonical(), App::default());
    assert_eq!(
        ctx.key_id(ojak::federation::ActorKind::new("person"), "1"),
        uris.key_id(ojak::federation::ActorKind::new("person"), "1")
    );
}

#[tokio::test]
async fn an_object_is_served_and_recognised_at_its_alias_and_named_by_its_template() {
    let federation = builder()
        .object_alias(
            ojak::federation::ObjectKind::new("note"),
            "/@{handle}/{post_id}",
        )
        .build()
        .unwrap();
    let answer = get(&federation, "/@alice/10").await;
    assert_eq!(answer.status, 200);
    assert_eq!(
        answer.json()["id"],
        "https://oeee.test/ap/posts/10",
        "the document names the object by its template"
    );

    let ctx = federation.context(canonical(), App::default());
    let values = ctx
        .parse_object(
            ojak::federation::ObjectKind::new("note"),
            "https://oeee.test/@alice/10",
        )
        .unwrap();
    assert_eq!((&values["post_id"], &values["handle"]), ("10", "alice"));
    assert_eq!(
        ctx.object_uri(
            ojak::federation::ObjectKind::new("note"),
            &[("post_id", "10")]
        )
        .as_str(),
        "https://oeee.test/ap/posts/10",
        "URIs are built from the template, never the alias"
    );
}

#[tokio::test]
async fn an_alias_is_authorized_as_its_kind() {
    let federation = with_signed_fetch(
        builder()
            .object_alias(
                ojak::federation::ObjectKind::new("note"),
                "/@{handle}/{post_id}",
            )
            .authorize(
                ojak::federation::ObjectKind::new("note"),
                |_, _, signer: Option<Url>| async move { Ok(signer.is_some()) },
            ),
    );
    assert_eq!(get(&federation, "/ap/posts/10").await.status, 401);
    assert_eq!(get(&federation, "/@alice/10").await.status, 401);
}

#[tokio::test]
async fn an_alias_has_to_be_of_an_object_kind_and_name_its_values() {
    let error =
        |builder: ojak::federation::Builder<App>| builder.build().err().unwrap().to_string();
    assert!(
        error(builder().object_alias(ojak::federation::ObjectKind::new("robot"), "/robots/{id}"))
            .contains("no object kind")
    );
    assert!(
        error(builder().object_alias(
            ojak::federation::ObjectKind::new("person"),
            "/people/{user_id}"
        ))
        .contains("no object kind")
    );
    assert!(
        error(builder().object_alias(ojak::federation::ObjectKind::new("note"), "/@{handle}"))
            .contains("does not name post_id")
    );
    assert!(
        error(builder().object_alias(
            ojak::federation::ObjectKind::new("note"),
            "/ap/posts/{post_id}"
        ))
        .contains("could match one path"),
        "an alias that nothing tells apart from a template is ambiguous"
    );
}

#[tokio::test]
async fn an_alias_leaves_the_application_what_it_does_not_serve() {
    let federation = builder()
        .object_alias(
            ojak::federation::ObjectKind::new("note"),
            "/@{handle}/{post_id}",
        )
        .build()
        .unwrap();
    let handled = |method: &'static str, path: &'static str| {
        let federation = federation.clone();
        async move {
            federation
                .handle(
                    &request(method, "oeee.test", path, Some(ACCEPT_AP)),
                    App::default(),
                )
                .await
        }
    };
    assert!(
        matches!(handled("POST", "/@alice/follow").await, Handled::NotFound),
        "a form posted to a page at the alias's shape is the application's"
    );
    assert!(
        matches!(handled("GET", "/@alice/guestbook").await, Handled::NotFound),
        "and so is a page there that is no object"
    );
    assert_eq!(
        send(
            &federation,
            request("POST", "oeee.test", "/ap/posts/10", None)
        )
        .await
        .status,
        405,
        "the kind's own template is still Ojak's alone"
    );

    let gone = get(&federation, "/@alice/12").await;
    assert_eq!(gone.status, 410);
    assert_eq!(
        gone.json()["id"],
        "https://oeee.test/ap/posts/12",
        "a Tombstone at an alias names the object, not the alias"
    );
}

#[tokio::test]
async fn a_collection_is_served_at_its_alias_and_named_by_its_template() {
    let federation = builder()
        .collection_alias(
            ojak::federation::CollectionKind::new("followers"),
            "/@{handle}/followers",
        )
        .build()
        .unwrap();
    let collection = get(&federation, "/@1/followers").await.json();
    assert_eq!(collection["id"], "https://oeee.test/ap/users/1/followers");
    assert_eq!(
        collection["first"], "https://oeee.test/ap/users/1/followers?cursor=0",
        "its pages are linked by its template too"
    );
    let page = get(&federation, "/@1/followers?cursor=2").await.json();
    assert_eq!(page["partOf"], "https://oeee.test/ap/users/1/followers");

    let ctx = federation.context(canonical(), App::default());
    assert_eq!(
        ctx.parse_uri("https://oeee.test/@1/followers"),
        Some(Route::Collection {
            kind: ojak::federation::CollectionKind::new("followers"),
            identifier: "1".into()
        })
    );
    assert!(
        matches!(
            federation
                .handle(
                    &request("POST", "oeee.test", "/@1/followers", Some(ACCEPT_AP)),
                    App::default()
                )
                .await,
            Handled::NotFound
        ),
        "other methods at an alias are the application's"
    );
}

#[tokio::test]
async fn a_collection_alias_has_to_be_of_a_collection_kind_and_name_its_owner() {
    let error =
        |builder: ojak::federation::Builder<App>| builder.build().err().unwrap().to_string();
    assert!(
        error(builder().collection_alias(
            ojak::federation::CollectionKind::new("note"),
            "/@{handle}/notes"
        ))
        .contains("no collection kind")
    );
    assert!(
        error(builder().collection_alias(
            ojak::federation::CollectionKind::new("followers"),
            "/followers"
        ))
        .contains("has to name its owner")
    );
}

#[tokio::test]
async fn a_path_goes_to_the_most_specific_template_it_matches() {
    // Mastodon's shapes: a status at /@{username}/{id}, and the account's
    // followers at /@{username}/followers, which the first also matches.
    let federation = builder()
        .object_alias(
            ojak::federation::ObjectKind::new("note"),
            "/@{handle}/{post_id}",
        )
        .collection_alias(
            ojak::federation::CollectionKind::new("followers"),
            "/@{handle}/followers",
        )
        .build()
        .unwrap();
    assert_eq!(
        get(&federation, "/@1/followers").await.json()["id"],
        "https://oeee.test/ap/users/1/followers",
        "the literal followers is more specific than {{post_id}}"
    );
    assert_eq!(
        get(&federation, "/@alice/10").await.json()["id"],
        "https://oeee.test/ap/posts/10"
    );
    let ctx = federation.context(canonical(), App::default());
    assert!(matches!(
        ctx.parse_uri("https://oeee.test/@1/followers"),
        Some(Route::Collection { .. })
    ));
    assert!(matches!(
        ctx.parse_uri("https://oeee.test/@alice/10"),
        Some(Route::Object { .. })
    ));
}

/// Whether `f` panics: what building the URI of a kind never registered does.
fn panics<T>(f: impl FnOnce() -> T) -> bool {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_err()
}

/// A second would silently replace the first.
#[test]
fn what_there_can_be_one_of_is_not_given_twice() {
    let person = ojak::federation::ActorKind::new("person");
    let handle = |_: Context<App>, _: String| async { Ok(None) };
    let guard = |_: Context<App>, _: Values| async { Ok(ojak::federation::Access::Allow) };
    let error = Federation::<App>::builder()
        .origin(Url::parse("https://a.example").unwrap())
        .actor(person, "/users/{name}", |_, _| async {
            Ok(Found::NotFound)
        })
        .handle(handle)
        .handle(handle)
        .guard(person, guard)
        .guard(person, guard)
        .on_error(|_| {})
        .on_error(|_| {})
        .build()
        .err()
        .unwrap();
    assert_eq!(
        error.problems(),
        [
            "handle is given twice",
            "on_error is given twice",
            "two guards for the actor of kind \"person\""
        ]
    );
}
