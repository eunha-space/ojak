//! A group that federates, built with Ojak: people follow it, and what a
//! follower posts to it is passed on to the rest.
//!
//! Where the blog of the tutorial publishes, this only receives and passes
//! on, and it shows the other half of an inbox: activities are queued, and an
//! [`InboxWorker`] runs their listeners, so that a sender is answered before
//! any work is done for it, and what fails here is tried again here.
//!
//! Nothing in it is any other server's way of doing things. It is a `Group`
//! with typed listeners, Ojak's defaults, and Ojak's own cache of keys.

use ojak::client::{Client, ClientConfig};
use ojak::deliverer::{Deliverer, DelivererConfig};
use ojak::federation::{
    ActorKind, ActorRef, Collection, CollectionKind, Context, Error, Federation, First, Found,
    InboxWorker, Page, PublicKey, Received, with_keys,
};
use ojak::fetch::Fetcher;
use ojak::kv::MemoryKvStore;
use ojak::queue::{MemoryQueue, SharedQueue, shared};
use ojak::sig::{PrivateKey, Scheme, SenderKey};
use ojak_vocab::{AnyObject, Create, Follow, Undo};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use url::Url;

/// The one kind of actor here, of which there is one.
pub const GROUP: ActorKind = ActorKind::new("group");

/// What every actor has to have, and some servers will not take a group
/// without: Lemmy wants both.
pub const OUTBOX: CollectionKind = CollectionKind::new("outbox");
pub const FOLLOWERS: CollectionKind = CollectionKind::new("followers");

const PUBLIC: [&str; 3] = [
    "https://www.w3.org/ns/activitystreams#Public",
    "as:Public",
    "Public",
];

/// How the group is set up.
#[derive(Clone, Debug)]
pub struct Config {
    /// Where the group is served, such as `https://group.example`.
    pub origin: Url,
    /// Its username: it is `@{name}@{host}`.
    pub name: String,
    /// Its RSA key pair, as PKCS#8 and SPKI PEM.
    pub private_key_pem: String,
    pub public_key_pem: String,
    /// The HTTP client's settings; tests allow the loopback network here.
    pub client: ClientConfig,
}

/// Everything a request needs: the federation's `D`.
pub type App = Arc<Group>;

pub struct Group {
    pub config: Config,
    /// The inbox of each member, by who they are.
    pub members: Mutex<HashMap<Url, Url>>,
    key: SenderKey,
    fetcher: Arc<Fetcher>,
    pub deliverer: Deliverer<MemoryQueue, SenderKey>,
    /// Activities received and not yet handled.
    pub inbox: SharedQueue,
    pub federation: Federation<App>,
}

impl Group {
    /// # Errors
    ///
    /// When the private key cannot be read, or the HTTP client or the
    /// federation cannot be built.
    pub fn new(config: Config) -> Result<App, Box<dyn std::error::Error>> {
        let client = Client::new(config.client.clone())?;
        let fetcher = Arc::new(Fetcher::new(client.clone(), Scheme::DraftCavage));
        let federation = federation(&config, fetcher.clone())?;
        let key_id = federation
            .uris(config.origin.clone())
            .key_id(GROUP, &config.name);
        let key = SenderKey {
            key_id: key_id.to_string(),
            private_key: Arc::new(PrivateKey::from_pem(&config.private_key_pem)?),
        };
        Ok(Arc::new(Self {
            members: Mutex::default(),
            deliverer: Deliverer::new(
                MemoryQueue::new(),
                key.clone(),
                client,
                DelivererConfig::default(),
            ),
            key,
            fetcher,
            inbox: shared(MemoryQueue::new()),
            federation,
            config,
        }))
    }

    /// What runs the listeners. Ojak spawns no tasks of its own, so the
    /// application runs this beside its server, as it does the deliverer.
    #[must_use]
    pub fn worker(self: &Arc<Self>) -> InboxWorker<App> {
        InboxWorker::new(self.federation.clone(), self.clone(), self.inbox.clone())
    }

    fn members(&self) -> std::sync::MutexGuard<'_, HashMap<Url, Url>> {
        self.members.lock().expect("no panic while it was held")
    }
}

/// The group as an axum router: Ojak answers everything there is to ask.
pub fn router(app: App) -> axum::Router {
    let federation = app.federation.clone();
    ojak_axum::wrap(axum::Router::new(), federation, move |_| Some(app.clone()))
}

fn federation(
    config: &Config,
    fetcher: Arc<Fetcher>,
) -> Result<Federation<App>, ojak::federation::BuildError> {
    Federation::builder()
        .origin(config.origin.clone())
        .actor(GROUP, "/groups/{name}", group)
        .key_pairs(|ctx: Context<App>, actor: ActorRef| async move {
            Ok::<_, Error>(vec![PublicKey::Rsa {
                id: ctx.key_id(actor.kind, &actor.identifier).to_string(),
                pem: ctx.data().config.public_key_pem.clone(),
            }])
        })
        .handle(|ctx: Context<App>, name: String| async move {
            let ours = name == ctx.data().config.name;
            Ok::<_, Error>(ours.then(|| ActorRef::new(GROUP, name)))
        })
        .inbox(GROUP, "/groups/{name}/inbox")
        // What it announced is not kept, so there is none of it to list.
        .collection(OUTBOX, "/groups/{name}/outbox", counted(|_| 0))
        .collection(
            FOLLOWERS,
            "/groups/{name}/followers",
            counted(|group| group.members().len()),
        )
        .shared_inbox("/inbox")
        .inbox_queue(|group: &App| Some(group.inbox.clone()))
        // Remote keys are kept for an hour, and their owners asked again
        // when something stops verifying.
        .signed_fetch(
            fetcher,
            MemoryKvStore::with_capacity(100_000),
            Duration::from_secs(60 * 60),
            |ctx: Context<App>| async move { Ok::<_, Error>(Some(ctx.data().key.clone())) },
        )
        .on(follow)
        .on(undo)
        .on(create)
        .on_error(|error| eprintln!("ActivityPub: {error}"))
        .build()
}

/// A collection of the group's that says how much is in it, and not what.
fn counted(count: fn(&Group) -> usize) -> Collection<App> {
    Collection::new(|ctx: Context<App>, name: String, _| async move {
        Ok::<_, Error>((name == ctx.data().config.name).then(Page::default))
    })
    .count(
        move |ctx: Context<App>, _| async move { Ok::<_, Error>(Some(count(ctx.data()) as u64)) },
    )
    .first_cursor(|_, _| async { Ok::<_, Error>(Some(First::Hidden)) })
}

/// The group, as a `Group`.
async fn group(ctx: Context<App>, name: String) -> Result<Found<Value>, Error> {
    if name != ctx.data().config.name {
        return Ok(Found::NotFound);
    }
    let mut actor = json!({
        "id": ctx.actor_uri(GROUP, &name).as_str(),
        "type": "Group",
        "preferredUsername": name,
        "inbox": ctx.inbox_uri(GROUP, &name).as_str(),
        "outbox": ctx.collection_uri(OUTBOX, &name).as_str(),
        "followers": ctx.collection_uri(FOLLOWERS, &name).as_str(),
        "endpoints": {"sharedInbox": ctx.shared_inbox_uri().as_str()},
    });
    let keys = ctx.actor_keys(&ActorRef::new(GROUP, name)).await?;
    with_keys(&mut actor, &keys);
    Ok(Found::Found(actor))
}

/// Someone joins, by following: note where to deliver to them, and accept.
/// The fetch may fail and the activity be tried again, so nothing before it
/// changes anything.
async fn follow(ctx: Context<App>, follow: Received<Follow>) -> Result<(), Error> {
    let group = ctx.data();
    let us = ctx.actor_uri(GROUP, &group.config.name);
    if !names(&follow.activity.objects, &us) {
        return Ok(());
    }
    let actor = group
        .fetcher
        .lookup(&follow.sender, Some(&group.key))
        .await?;
    let inbox: Url = actor.json["endpoints"]["sharedInbox"]
        .as_str()
        .or_else(|| actor.json["inbox"].as_str())
        .ok_or_else(|| Error::msg("the follower has no inbox").permanent())?
        .parse()?;
    group.members().insert(follow.sender, inbox.clone());
    let accept = json!({
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": format!("{us}#accepts/{}", digest(&follow.document)),
        "type": "Accept",
        "actor": us.as_str(),
        "object": follow.document,
    });
    group.deliverer.send(us.as_str(), &accept, [inbox]).await?;
    Ok(())
}

/// Someone leaves: whichever of their follows they undo, they have one here.
async fn undo(ctx: Context<App>, undo: Received<Undo>) -> Result<(), Error> {
    let follows = undo.activity.objects.iter().any(|object| match object {
        AnyObject::Follow(follow) => names(
            &follow.objects,
            &ctx.actor_uri(GROUP, &ctx.data().config.name),
        ),
        _ => false,
    });
    if follows {
        ctx.data().members().remove(&undo.sender);
    }
    Ok(())
}

/// A member's public post to the group is announced to the other members.
/// The `Announce` is named after the post, so that a listener run twice
/// announces it once.
async fn create(ctx: Context<App>, create: Received<Create>) -> Result<(), Error> {
    let group = ctx.data();
    let us = ctx.actor_uri(GROUP, &group.config.name);
    let post = &create.vouched["object"];
    // One the sender could not vouch for is a bare reference, and no post.
    let Some(id) = post["id"].as_str() else {
        return Ok(());
    };
    let addressed = |to: &[&str]| {
        ["to", "cc"].iter().any(|key| match &post[*key] {
            Value::String(iri) => to.contains(&iri.as_str()),
            Value::Array(iris) => iris
                .iter()
                .any(|iri| iri.as_str().is_some_and(|iri| to.contains(&iri))),
            _ => false,
        })
    };
    if !addressed(&PUBLIC) || !addressed(&[us.as_str()]) {
        return Ok(());
    }
    let inboxes: Vec<Url> = {
        let members = group.members();
        if !members.contains_key(&create.sender) {
            return Ok(());
        }
        members
            .iter()
            .filter(|(member, _)| **member != create.sender)
            .map(|(_, inbox)| inbox.clone())
            .collect()
    };
    let announce = json!({
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": format!("{us}#announces/{}", digest(&json!(id))),
        "type": "Announce",
        "actor": us.as_str(),
        "object": id,
        // GoToSocial takes one without a date to be from the year 1, and so
        // shows it to nobody.
        "published": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "to": [PUBLIC[0]],
        "cc": [ctx.collection_uri(FOLLOWERS, &group.config.name).as_str()],
    });
    group
        .deliverer
        .send(us.as_str(), &announce, inboxes)
        .await?;
    Ok(())
}

fn names(objects: &[AnyObject], actor: &Url) -> bool {
    objects
        .iter()
        .any(|object| object.id().is_some_and(|id| id.as_str() == actor.as_str()))
}

/// A name for what is made of `value`, the same each time it is made.
fn digest(value: &Value) -> String {
    ojak::synchronization::Digest::of([value.to_string().as_str()]).to_hex()
}
