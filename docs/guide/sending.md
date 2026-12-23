Sending and fetching
====================

How Ojak delivers your application's activities to other servers, and how it
fetches their documents.  Both go through one guarded HTTP client.


Delivering activities
---------------------

A `Deliverer` sends activities through a queue, signed with keys your
application supplies through `SenderKeys`.  A key that is costly to load,
from a database and decrypted, can be kept for a while once loaded by
wrapping your `SenderKeys` in `CachingSenderKeys`, so that a post fanned out
to thousands of inboxes loads its key once:

~~~~ rust
let deliverer = Deliverer::new(queue, sender_keys, client, DelivererConfig::default())
    .on_failure(|failure| mark_unavailable(failure));
deliverer.send(&sender_key_id, &create, inboxes).await?;
deliverer.send_batch(&sender_key_id, &move_, inboxes, &Batch { tag, deadline }).await?;
tokio::spawn(async move { deliverer.run_until(stop).await });
~~~~

Your application works out the inboxes, typically as a query over its own
tables, preferring shared inboxes.  `Document::delivery_inbox` gives the one to
keep for an actor just fetched: its server's shared inbox, or its own.
`send_batch` tags a batch so it can be followed, and gives it a deadline past
which a delivery is given up on rather than retried.  A batch with an
`ordering_key` reaches each inbox in the order it was queued among the batches
with that key: give an activity's object as the key, and its `Delete` waits
until its `Create` has gone through or been given up on, rather than overtaking
it while it is retried.  The queue keeps the order, through
`Queue::enqueue_ordered`, so it holds across processes; *ojak-postgres* keeps
the key in an `ordering_key` column, which `PostgresQueue::schema` adds to a
table made before it. `send_portable` delivers to a portable actor's gateways
(see [Portable objects](./portable.md#delivery)).

Resolve blind recipients when choosing the destination inboxes. The
`Deliverer` strips `bto` and `bcc` from unsigned content before queueing.
If you add an integrity proof or Linked Data signature, call
`ojak::deliverer::redact_blind_recipients` before signing. Delivery rejects
blind addressing covered by a document proof or signature because removing
it would invalidate the signature. Ojak signs the HTTP request with the
application's key. The application adds document proofs itself.

~~~~ mermaid
flowchart TD
  accTitle: How a Deliverer sends an activity
  app([Your application]) -- send or send_batch --> deliverer[Deliverer]
  deliverer -- one job per inbox --> queue[(Queue)]
  queue -- claimed when due --> loop["run_until(stop)"]
  loop --> post[POST, signed with a key from SenderKeys]
  loop -- breaker open --> retry
  post -- 2xx --> delivered([Delivered])
  post -- network error, 408, 429, 5xx --> retry[Wait out the backoff or Retry-After]
  post -- other 4xx, or out of attempts --> failed([Given up, on_failure])
  retry -.-> queue
~~~~

Delivery:

 -  removes duplicate inboxes;
 -  fans out through the queue, one job per inbox, so each inbox is retried
    on its own.  An optional priority queue lets sends to a few inboxes, such
    as a reply or a direct message, go ahead of a post to thousands of
    servers;
 -  retries on network errors, 408, 429 and 5xx, and honours `Retry-After`.
    `DelivererConfig::retry` says how many attempts a delivery gets and how
    long to wait after each failure: thirty seconds doubling to an hour, twelve
    attempts, unless given.  `RetryPolicy::exponential` sets other numbers, and
    `RetryPolicy::custom` takes a function of how many attempts have failed,
    for a schedule of your own.  A `Batch` may give its
    deliveries fewer attempts with `max_attempts`, and put them in a
    low-priority lane, claimed only when nothing else is due, with
    `low_priority` and `DelivererConfig::low_priority`.  A retry waits at least
    what `Retry-After` asked, and a delivery the circuit breaker held at least
    until its cool-off ends, unless `DelivererConfig::wait_as_asked` is off;
 -  treats every other 4xx as permanent and reports it to `on_failure` with
    its status, which is where your application marks a domain unavailable.
    Which statuses are permanent is `DelivererConfig::permanent`'s to say:
    Mastodon, for one, retries a 401 and gives up on a 501.  A status
    `DelivererConfig::permanent_if_sender_gone` names is permanent too when
    `SenderKeys::gone` says the sender is gone for good, as Mastodon gives up
    on a 401 to a deleted or suspended account's delivery;
 -  holds back deliveries to a destination that keeps failing.  After ten
    failures in a row, its circuit breaker opens, and deliveries to it are
    retried without being sent until a minute has passed; then one delivery
    at a time is let through as a probe while the rest are held, as
    Mastodon's Stoplights do.  A probe that succeeds closes the breaker, and
    one that fails opens it for another minute.  A held delivery counts as
    an attempt, as Mastodon counts it.  The breaker
    is kept for each host, or for each inbox, as Mastodon keeps it, in
    memory unless `breaker_store` gives the deliverer a `BreakerStore` of
    your own, such as one in Redis that every process shares, as Mastodon's
    Stoplights are, which answers `admit` for each delivery and takes the
    probe back with its outcome in `record`; *ojak-redis*'s `RedisBreakers`
    is one, keyed as Stoplight keys them.  `DelivererConfig::breaker` sets
    it, and `None` turns it off;
 -  reports every attempt, delivered, failed or held, to `on_attempt`, for an
    application that keeps its own account of which servers answer, and
    whose `skip_if` then leaves out those it has stopped sending to;
 -  awaits `on_settled` for each delivery that is done with — delivered,
    refused for good, or skipped — before it leaves the queue, with its
    batch's tag, for what is to follow a delivery having gone through;
 -  drops unsent what `skip_if`, given the inbox and the activity, says no
    longer to send when it comes due, such as a delivery to a server marked
    unavailable since it was queued;
 -  runs at most a configured number of deliveries per remote host at once,
    and optionally shares a limit across deliverers, such as every tenant's
    in one process;
 -  starts with draft-cavage by default, tries the other scheme on a 400
    or 401, and remembers the successful scheme per host;
 -  gives each attempt, both schemes included, thirty seconds, as Fedify
    does, so that a slow inbox refusing the first scheme cannot hold a slot
    for two requests' timeouts.  An attempt past it is
    `DeliveryError::TimedOut` and retried as a timeout is.
    `DelivererConfig::attempt_timeout` sets it;
 -  keeps each delivery inside its lease, so that it is not claimed again
    while it is still being sent, and sent twice.  A portable inbox's
    gateways are each given `attempt_timeout`, but all of them together, and
    the waits for a slot before each, get no more than
    `DelivererConfig::job_budget`: the lease less a fifth of it, and no more
    than a minute, four minutes of the default five.  A delivery out of it
    with gateways left untried is `DeliveryError::TimedOut`, and retried.  An
    `attempt_timeout` longer than the budget is cut to it;
    `DelivererConfig::validate` says so, for an application to check its
    configuration when it reads it;
 -  goes by the status an inbox answers with.  A body too large or too slow to
    read does not make a delivery the inbox accepted a failed one;
 -  returns typed errors, so whether a failure is worth retrying is a
    variant, not a substring of a message.

`DelivererConfig::mastodon()` is a configuration that retries, gives up and
holds back as Mastodon does, for an application that is to be taken for a
Mastodon server.

An activity is handed to the queue once for all its inboxes, through
`Queue::enqueue_shared`.  *ojak-postgres* sends it to the database once and
has the database copy it into each inbox's row, so a post to thousands of
servers is not thousands of copies in your process or on the wire.

A `SenderKey` holds an RSA or an Ed25519 key (`PrivateKey::from_pem` and
`PrivateKey::ed25519`).  An Ed25519 key signs with RFC 9421 only, so a server
that knows only draft-cavage refuses what it signs.  Use it for the servers
you know to take it.

The loop, `run_until(stop)`, finishes what is in flight once `stop`
completes, so a server shutting down does not drop deliveries mid-send.

To attach an integrity proof to an activity, sign it with your
`ProofSigner` before sending.  The proof signs the document's `@context`,
which has to define `proof` for a JSON-LD reader to find it:
`ojak::sig::integrity::with_data_integrity_context` adds the Data Integrity
context first, however `@context` is shaped.

A batch sent with `synchronize_collection` carries a
`Collection-Synchronization` header ([FEP-8fcf]), which
`Deliverer::collection_synchronization` writes for each sender and inbox
when the delivery is made: the sender's followers collection, the digest of
its followers on the inbox's server, and where those are listed.
`ojak::synchronization` has the digest, the XOR of each follower ID's
SHA-256 in hex, and reads and writes the header as Mastodon does; a
receiving application reads it from `ctx.request_header` in its listener.

[FEP-8fcf]: https://codeberg.org/fediverse/fep/src/branch/main/fep/8fcf/fep-8fcf.md


The guarded client
------------------

All of Ojak's outgoing requests, fetches and deliveries alike, go through one
pooled HTTP client, `ojak::client::Client`, which:

 -  refuses loopback, private, link-local, shared-address and similar ranges,
    checked on the addresses DNS returns, so a name cannot be pointed at an
    internal address after it passes the check;
 -  follows a GET's redirects itself, checking and re-signing each hop, up to
    three, never from `https` to plain `http`, and never follows a POST's;
 -  refuses a URL with a username or password in it, whether asked for or
    redirected to, as Fedify does;
 -  bounds response size, at 1 MiB, and time;
 -  ignores the `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` environment
    variables.

The ranges it refuses are those Mastodon's `PrivateAddressCheck` refuses,
the NAT64 and 6to4 prefixes included whatever address they carry.  For
development against servers on your own network, or a server reaching the
internet through NAT64, allow that network with `ClientConfig::allow_private`,
as a Mastodon server names it in `ALLOWED_PRIVATE_ADDRESSES`.

The addresses a name resolves to are kept for `ClientConfig::dns_cache_ttl`,
30 seconds unless given, so that a fan-out opening one connection after
another to a host does not resolve it each time.  The cache is shared by every
client in the process; a client still checks what it takes from it against
its own `allow_private`, and a failed lookup is not kept.  Zero turns it off.

A proxy resolves the names it is asked for itself, so a request sent through
one skips the check on the addresses a name resolves to: only literal
addresses and redirects are still checked.  That is why the client reads no
proxy from the environment.  An application that has to send through one
names it with `ClientConfig::proxy`, and leaves refusing private addresses to
the proxy.

What is not a document, such as a link's preview page or a media file, an
application can fetch through the same guard and read itself, as a stream if
it is large: `Client::request` returns a `RequestBuilder` whose URL,
addresses and redirects are all checked, and which sends for a
`StreamingResponse` read a chunk at a time, or whole up to a limit.
`ojak::client::validate_url` checks a URL against the same rules without
sending anything.


Fetching documents
------------------

A `Fetcher` fetches documents through the client, signing its GETs when
given a key, for servers that require authorized fetch.

`Fetcher::lookup` and `lookup_as`, which reads the document into a
vocabulary type, establish what they fetch the same way the inbox does:

 -  An `https` object whose `id` is on a different origin from the URL it
    came from is not trusted as that object.  Ojak fetches it once more from
    its own `id`, and trusts what the owner of the `id` serves there, as
    Mastodon does.  A second disagreement is refused.
 -  A document that names an author, in `attributedTo` or `actor`, on a
    different origin from its `id` is refused: a server can vouch for its own
    objects, not for who wrote them elsewhere.
 -  A portable object is trusted only with a valid proof (see [Portable
    objects](./portable.md#fetching)).
 -  Only `application/activity+json`, or `application/ld+json` with the
    ActivityStreams profile, counts as ActivityPub.  Plain JSON never does,
    since a server that takes uploads would otherwise serve it in its own
    name.

A fetched document comes back with the URL it was finally served from.

A fetched document is held to the same [payload
limits](./inbox.md#what-a-sender-can-inflate-is-bounded) an inbox holds an
activity to, `PayloadLimits::default()` unless the fetcher is given others
with `Fetcher::with_payload_limits`: one with an object over them is
`FetchError::Oversized`, whether it was fetched with `document`,
`document_at`, `lookup`, `unverified_json` or from a portable object's
gateway, and `lookup_as` holds what it read to them as well, since a context
can name `tag` or `content` something else. The client bounds the response
itself, at 1 MiB, before it is read as JSON at all. With the `metrics` feature
each refusal is counted in `ojak_payloads_refused_total`, labelled
`source="fetch"`.

Each call to a `Fetcher` has ten seconds, `fetch::DEFAULT_DEADLINE`, to
finish, as Fedify gives its document loader, WebFinger and NodeInfo calls:
every request the call makes, the redirects it follows, the other signature
scheme it tries, WebFinger's host-meta fallback, the gateways it asks for a
portable object and the response bodies it reads, together.  A call that takes
longer is `FetchError::Timeout`.  The client's own timeout, 30 seconds a
request, bounds each request alone, so without the deadline a server answering
slowly through a chain of redirects could hold one call for minutes.
`Fetcher::with_deadline` sets another, and `None` leaves only the client's.

A URL someone pastes is more often a web page than a document.  A server
that serves its pages and its objects at different paths names the object
from the page with a `rel="alternate"` link of an ActivityStreams type, and
`ojak::fetch::link_header_alternate` finds it in a response's `Link` header,
and `html_alternate` in the page itself, as Mastodon's
`FetchResourceService` looks for it.  The page is read with an HTML parser
behind the `html` feature, which is on by default.

`Fetcher::walk` goes through a collection's items, an outbox or a
followers collection, fetching its pages as their items are wanted:

~~~~ rust
let mut walk = fetcher.walk(&outbox, key, WalkLimits::default());
while let Some(item) = walk.next().await? { … }
~~~~

It follows `first` and then each page's `next`, reading pages embedded in
the one before without a request.  Each page is fetched as `lookup` fetches
a document, and has to be on the collection's origin: a page elsewhere is
another server's say about what the collection holds.  A page seen before
ends the walk, and so do `WalkLimits`, a hundred pages and ten thousand items
unless given.  An item is as the page gives it, an IRI or an embedded object,
and an embedded object on another origin than the collection is that
server's claim, to be fetched from its own `id` before it is trusted.

`Walk::next_page` hands the items out a page at a time instead, for limits
counted in pages; the item limit then ends the walk at the end of the page
that reaches it.  A collection with a `first` page is not a page of its own
unless it holds items too, and one without is its only page, even when empty.

`Fetcher::walk_embedded` starts from a collection as another object embeds
it, as a post embeds its `replies` with their first page: an IRI, or the
collection itself, read without a request.  The walk keeps to the
embedder's origin, for the collection and each of its pages, whatever the
collection's `id` says.  `Walk::by_host` compares pages by host rather than
by origin, taking another scheme or port of the same host, as Mastodon does.

An application that has to read a collection by rules of its own, as a
server agreeing with Mastodon about what one holds does, fetches each page
with `Fetcher::unverified_json`, which takes any JSON object a `200` serves
as ActivityPub without checking its `id`, and returns a status other than
success as `FetchError::Status`, for the caller to tell a temporary failure
from a permanent one.  `ojak::origin::same_host` is the host comparison.

An application that knows the `id` it is asking for has no reason to go
anywhere else for it.  `Fetcher::document_at` follows no redirect and takes
the document only if it names that URL as its `id`, and
`Fetcher::unverified_json_at` and `Fetcher::get_exact` follow no redirect
either; each answers a redirect as a status.


Finding out what a server runs
------------------------------

`Fetcher::nodeinfo(&origin)` reads the links at `/.well-known/nodeinfo`, and
the NodeInfo document of the newest schema they link, into the `NodeInfo`
a server serves its own as.  It is read leniently, as servers write it:
the software's name lower-cased, what is missing left out.  A link to
another host is not followed, since a server answers only for itself.


Finding an actor by its handle
------------------------------

`Fetcher::webfinger` reads a handle, such as `@alice@social.example`, as an
`Address`, asks the host's WebFinger endpoint for it, and returns the actors
its `self` links name.  A host whose endpoint answers 404 is asked again where
its host-meta document's `lrdd` template says, once, as Mastodon asks; only a
200 is an answer.  Each comes with its type when the link gives one, as
Lemmy's does for a name that is both a user and a community.  The host
answers only for itself, so look the actor up afterwards to establish it like
any other.

`Fetcher::resolve` goes as far as Mastodon's `ResolveAccountService` does
before it fetches the actor: the answer has to have a `subject` and an
ActivityPub `self` link, and when the `subject` names another handle, that
handle is asked about once and has to name itself.  It returns the canonical
handle and the actor it names.  A `410 Gone` comes back as an error with that
status, which says the handle is gone from its host.  `Fetcher::confirm` also
requires the actor named to be the one you expected, as Mastodon checks an
actor's handle before believing it, and reads a `subject` by its first two
parts, as Mastodon does there.  Each has one deadline for the whole of it, the
redirected handle's query included, as every other `Fetcher` call does, so
a handle that redirects does not get twice as long.  `resolve_with` and
`confirm_with` do the same with a lookup of your own, under no deadline but
the one the lookup keeps.  An onion service is asked over `http`,
and `Fetcher::with_plain_http_webfinger` asks every host so, for tests whose
servers cannot serve `https`.


Optional delivery metrics
-------------------------

Enable ojak's `metrics` feature and call
`.metrics(vec![metrics::Label::new("tenant", "garden.example")])` on the
deliverer to record `ojak_delivery_attempts_total` through your application's
`metrics` recorder. Ojak installs no recorder, exporter or tracing subscriber.
Existing attempt, settlement and failure callbacks still run.

The `outcome` label is bounded to `delivered`, `failed` and `held`. Held means
no request was made; a successful send counts even if queue acknowledgement
fails and causes a redelivery. Labels supply application context: keep them
bounded, never include secrets, and do not supply `outcome`. Ojak does not add
inbox URLs, senders, activity IDs, payloads or error text as labels.

These counters reset with the process. Keep counter series from expiring in
your exporter if you accumulate them across scrapes. A monthly collector must
account for restarts, gaps and calendar boundaries and label partial totals
as observations. Exact billing needs a durable ledger instead.
