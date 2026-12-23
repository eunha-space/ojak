The inbox
=========

What Ojak does with an activity another server POSTs.  Listeners you
register per activity type receive it typed, from a sender Ojak has
authenticated, with nothing in it trusted that the sender could not vouch
for.  The inbox is part of `ojak::federation`, beside [serving](./serving.md),
and also accepts portable activities at gateways ([Portable
objects](./portable.md)).

A personal inbox checks that its local recipient exists before verifying
the sender. By default Ojak uses the actor dispatcher. Use
`Builder::inbox_recipient` for a lightweight existence check when actor
dispatch renders a document or has side effects. The deduplication key
distinguishes each personal inbox from the shared inbox.

`Builder::observe_inbox` reports the recipient, HTTP status, authentication
method, and disposition of processed inbox requests.
Ojak tries up to three labeled RFC 9421 signatures. When an ordinary
activity lacks acceptable authentication, its 401 advertises the
supported POST signature in `Accept-Signature`.


Why the inbox is strict
-----------------------

An inbox has to verify signatures to a policy strict enough to matter, and
above all has to check that an activity acts only on what its sender owns.
Without that check, a remote `Delete` could delete any local post, an `Undo`
could undo a local user's follow, and an `Update` naming an account could
replace its public key, which is an account takeover.  Ojak makes the check
the framework's, so no listener can forget it.


The sender is authenticated, and is the only one trusted
--------------------------------------------------------

Before a listener sees anything, Ojak establishes one fact: which actor sent
the activity. Everything the activity says about anyone else is a claim.

~~~~ mermaid
flowchart TD
  accTitle: The path of an activity POSTed to an inbox
  post([POST to an inbox]) --> bound[Bound the body<br/>and payload]
  bound --> blocked[Ask the blocked hook]
  blocked -- blocked --> refused([403, or 202 and dropped])
  blocked --> auth[Authenticate the sender]
  auth -- fails --> unauthenticated([401])
  auth --> reduce[Keep what the sender vouches for]
  reduce --> forward[Forward hook, if it is for our collections]
  forward --> listener[Find its listener]
  listener -- none, or seen before --> dropped([202])
  listener -- with a queue --> enqueue[Queue it, answer 202] --> worker[InboxWorker runs the listener]
  listener -- without --> run[Run the listener, answer 202]
~~~~

Authentication needs the signed-fetch settings described in
[Serving](./serving.md#authorized-fetch-is-a-question-the-dispatcher-asks)
(`.signed_fetch`), which hold the fetcher and the key cache. Without them no
HTTP signature can be verified, and every request but a portable actor's is
unauthenticated.

1.  The body is bounded, at 1 MiB (`MAX_INBOX_BODY`), and must be a JSON
    object with an `actor`. It is held to the [payload
    limits](#what-a-sender-can-inflate-is-bounded) as it is written, before
    anything is looked up, fetched or verified for it.
2.  A `blocked` hook is asked first about the host of the HTTP signature's
    key, before the key is looked for: a request signed with a key on a
    blocked server is refused 403. `Builder::like_mastodon` has it say so
    with the body Mastodon's `SignatureVerification` renders,
    `{"error":"Public key not found for key …"}`. It then sees the host the
    activity claims to come from, or a portable actor's DID, before any key
    is fetched, so a blocked server costs nothing: such an activity is
    answered 202 and dropped. A hook that fails is a 500.
3.  The HTTP signature is parsed and checked. A draft-cavage
    signature covers `(request-target)`, `host`, and `date` or `(created)`;
    an RFC 9421 one covers `@method` and `@target-uri`. Either way the digest
    is signed and matches the body, and the signature was made within the
    hour, for a host that is ours, and has not passed an `expires` its signer
    set. With `.origin`, the host that is ours is the origin's, whatever host
    the request came to: one signed for another server and replayed here,
    `Host` and all, is refused. With `.origin_with`, it is also any host your
    application maps to an origin, its aliases included. `@target-uri` is
    read with the origin's scheme.
4.  The key comes from the application (`known_key`), the key-value store, or
    is fetched, and has to be one its actor publishes as its own: an RSA
    `publicKey`, or, for RFC 9421, an Ed25519 Multikey it lists in its
    `assertionMethod`. A key ID that is the actor's own `id`, as PeerTube
    signs, names its `#main-key`. A key that no longer verifies may have been
    rotated, so it is fetched again, but no more than once a minute, whoever
    asks: otherwise each forged request would be a fetch from the server it
    claims to be from. For the same reason a key that is not found is not
    looked for again for five minutes, or for one when its server could not be
    reached. Requests can also name a different key each, so after a hundred
    fetches from one host in a minute that did not find the key they were for
    (`SignedFetch::max_fruitless_key_fetches`), it is not asked again until the
    minute is over: a request from it whose key is not held is answered 503
    with `Retry-After`, and its sender tries again. Fetches that do find it are
    not counted, so a large server's people are not limited. An actor's
    `Delete` of itself often comes when its key is gone, so these are counted
    apart, and a server clearing out accounts holds back nobody else; past
    their hundred they are answered 202 and handed to `on_unverified`, as any
    `Delete` that does not verify is. Each process counts for itself. The
    *sender* is that actor. A fetched key that verifies and came with its
    actor's document, handed to an application that stores actors
    (`key_fetched`) and gives their keys back (`known_key`), is left to the
    application rather than cached as well. A key that does not verify is
    cached all the same, so that a run of forged requests does not fetch it
    again. A Multikey marked `revoked`, or whose `expires` has passed, is not
    used, as FEP-521a has it.
5.  Failing a signature, an FEP-8b32 integrity proof on the activity
    authenticates it instead, with a key the actor lists in its
    `assertionMethod`, on the actor's origin, and has not revoked or let expire.
    The keys are found as a signature's are: from `known_key`, asked for the
    proof's `verificationMethod`, which an application that keeps Ed25519 keys
    answers with `KnownKey::ed25519`; from the key-value store; or fetched, no
    more than once a minute for one actor.
    The activity is then read as the proof covers it, with the proof's own
    `@context` rather than whatever the document adds after it, which the proof
    does not sign. No more than eight proofs by keys on the actor's origin are
    tried, since each costs a canonicalization and a hash of the whole
    activity.
6.  The activity's `actor` has to be on the sender's origin. A server vouches
    for its own actors, as Mastodon's rule has it, and for nobody else's. Its
    `id` need not be, as Mastodon does not ask it to be, though an activity
    whose `id` is on another host is not forwarded; a portable actor's has to
    be under its DID. Once the activity is normalised, its `actor` and `id`
    have to be what they were as it was written: a `@context` can make another
    member mean `actor`, and a listener would be told of one nobody
    authenticated. One that reads otherwise is refused 400.
7.  A request signed by anyone other than the actor itself was forwarded: by
    a relay, by a gateway ([Portable objects](./portable.md)), or by a server
    passing a reply on to its followers. Another actor on the actor's own
    server is no different: Mastodon holds the signer to be the actor
    (`ProcessCollectionService#different_actor?`). Its signature says nothing
    of the actor, so a proof by the actor is looked for; then a Linked Data
    Signature (`RsaSignature2017`) by a key the actor publishes, as Mastodon
    signs what relays pass on; and failing both the activity is fetched from
    its `id` and processed as the actor's server serves it, if it is the same
    activity by the same actor. Only a request that verified gets this far, so
    an unsigned POST cannot make the server fetch. Mastodon and Fedify check
    the Linked Data Signature before the proof; `linked_data_before_proof`
    on the builder has ojak do the same, so that an activity carrying both
    is taken on its signature, which is what Mastodon passes on.
    `like_mastodon` asks for that too, with whatever else an application that
    is to be taken for a Mastodon server needs answered as one.

A Linked Data signature covers canonical RDF (URDNA2015). Ojak normalizes
activities accepted on that signature even with `read_inbox_as_written`,
so applications read the signed graph. It rejects a mismatch in actor or ID
between the original and normalized documents, and applies the block hook
to the signature creator. The inbox rejects `@graph`, `@included`, and
`@reverse` in this verification path. Canonicalization has a work budget
for blank-node labeling.

As Mastodon 5.0 does (GHSA-5j82-r5fw-73xp), the signature is also refused
when the document could read differently to a reader of JSON than the graph
it signs: a node described in two places, or a typed value under a term
(`ojak::sig::linked_data::ambiguous_shape`); or when it holds a statement RDF
cannot, such as a relative IRI, a blank node as a predicate, or a malformed
language tag, which canonicalization refuses rather than drops. A term no
context defines is a blank-node predicate under ActivityStreams'
`@vocab`, so a document signed with one is refused too: sign over the
contexts that define every term, such as the data integrity context for a
`proof`.

Ojak uses bundled contexts by default. For Mastodon-compatible remote
context loading, set `Builder::remote_contexts`. `contexts::Limits` bounds
the number of loads and total time. `contexts::fetch_cached` accepts a 200
`application/ld+json` response up to 1 MiB through the guarded client and
caches it for 30 days. Verification and normalization use the same contexts.

`Received::forwarder` identifies the forwarding peer, which lets the
application check its relay subscriptions. `Received::vouched_by` records
which verification path succeeded. An application that passes an activity on
asks the second, since whoever it passes it to can check only what the activity
carries in itself.

A portable actor, whose identity is a key, is authenticated
by the proof on its activity alone, checked against its DID; an HTTP
signature on the request is ignored. Its activity is read as the proof covers
it, as a server's actor's activity taken on its proof is, and what is forwarded
to the actor's other gateways is the activity as it came, proof and all.

An activity that is not authenticated is answered 401, except a `Delete`,
which is answered 202 and dropped: the usual reason a `Delete` does not
verify is that its actor is gone, key and all, and the server will retry it
until told otherwise. An `on_unverified` hook sees each one, which is where
an application removes an actor whose deletion it could not verify but whose
document is now gone. A portable activity whose proof fails is stricter, and
is answered 401 even as a `Delete`; the hook sees it.

A forwarded activity that could be established neither by proof nor from its
origin is answered 202 and dropped, whatever its type, and the hook does not
see it. The forwarder's own signature verified, so a retry would change
nothing, and a 401 would only make the forwarder resend it. Mastodon
answers the same way. The reason it was dropped is the response body, for
the application to log.


What a sender can inflate is bounded
------------------------------------

A megabyte of JSON holds about 2,500 `Mention`s of distinct actors, all of
them in `to` as well, and an application that resolves each mention it does
not know, as Mastodon does, fetches every one of those actors. Ojak holds
each object an activity holds, the activity itself, the object it embeds and
every object inside those, to `PayloadLimits` (`ojak::limits`):

| Field               | Default | Bounds                                          |
| ------------------- | ------: | ----------------------------------------------- |
| `max_tags`          |   1,000 | `tag` entries of any type                       |
| `max_mentions`      |     500 | `tag` entries that are `Mention`s               |
| `max_recipients`    |   1,000 | `to`, `cc`, `bto`, `bcc` and `audience`, summed |
| `max_content_bytes` | 512 KiB | `content`, and each value of `contentMap`       |
| `max_summary_bytes` |  64 KiB | `summary`, and each value of `summaryMap`       |
| `max_name_bytes`    |  16 KiB | `name`, and each value of `nameMap`             |

Nothing Mastodon, Misskey or Pleroma sends comes near them: a Mastodon post
is 500 characters, a Misskey note 3,000 characters with 20 mentions at most
by default, and a long-form article tens of kilobytes of HTML.

An activity over any of them is answered 422, with what it was over in the
body (`refused: 2502 recipients, more than 1000`), and nothing else is done
for it: it is checked as it is written before its signature is so much as
looked at, so no key is fetched for it, and again once it is read, since a
context can name `tag` something else, before it is forwarded, queued or
seen by a listener. An `InboxWorker` checks what it claims too, failing the
job for good, in case it was queued under looser limits. A sender treats a
422 as a failure not worth retrying. Each refusal is reported to `on_error`,
naming the activity and its actor, and counted, with the `metrics` feature,
in `ojak_payloads_refused_total`, labelled `source="inbox"` and the `limit`
it was over (`tags`, `mentions`, `recipients`, `content`, `summary` or
`name`).

`Builder::payload_limits` sets other limits, and `PayloadLimits::UNLIMITED`
turns them off. Documents fetched are held to the fetcher's own limits (see
[Fetching documents](./sending.md#fetching-documents)).

Ojak itself does nothing for each recipient or mention of an activity it
accepts. Authenticating an activity fetches at most its signer's key, again
once if the key has rotated, the actor's document for a proof, the activity
from its origin when it was forwarded, and at most `contexts::Limits`'s
contexts for a Linked Data signature; verifying the portable objects it
embeds stops at 32. It is queued as one job, and forwarded at most once to
a bounded number of collections (see [Forwarding](#forwarding)). Resolving
the actors it mentions, if the application does, is the application's, and
the limits bound how many there can be.


Nothing embedded is trusted that the sender cannot vouch for
------------------------------------------------------------

An activity may embed its `object`, and the object may claim an `id` and an
author, in `attributedTo` or `actor`. Ojak keeps an embedded object only when
its `id` is on the sender's origin and every author it names is too. Anything
else is reduced to a reference before a listener sees it, so the listener
fetches it from where the id says it lives, with the fetcher, which
establishes it the same way. One with no `id` that names someone else as its
author is dropped, key and all. An `Announce` of someone else's post, the
ordinary case, arrives as a reference.

The activity's `object` is reduced to its bare `id`. Anywhere else, an object
is reduced to a typed reference, its `id` and `type` (or `@id` and `@type`,
as the sender spelled them) and nothing else, since its `type` says what the
reference means there: a remote post's `tag` that names a
`FeaturedCollection` on another server, as Mastodon 5.0's
`Create#process_tagged_collection` reads it, still says so, and so does a
foreign `Mention` with an `id`. What else such an object said, its `name`,
its `content`, is gone with it.

A custom emoji, an `Emoji` (or `toot:Emoji`, or its IRI), is kept whole,
`name`, `icon` and all, whatever host its `id` is on, though what it embeds
is still held to the rule. An emoji tag asserts nothing about another
origin: Mastodon files a remote emoji under the sending account's domain,
by its shortcode (`ActivityPub::Parser::CustomEmojiParser`), not under its
id's host. Akkoma writes an emoji's `id` as its image URL, which for an
emoji it has from another server is on that server; reduced, its reactions
and its posts' emoji would lose their pictures.

Every member of the activity is held to this, not only its `object`: a
`target`, `origin`, `instrument`, `result`, `inReplyTo` or `context`
embedded on another origin is the sender's word no more than an `object`
is. The activity's `@context`, and the `proof` and `signature` already
checked as they came, are left alone. The `actor` has been authenticated as
the sender's by then, so it is kept, and only what it embeds is reduced. An
IRI is never changed, so an `Add` to the sender's own featured collection, a
`Move` naming its `target` account elsewhere by IRI, or an `Accept` whose
`result` is the sender's own quote stamp arrives as it was sent.

What a kept object embeds is held to the same rule in turn, at every level:
an `Announce` whose object is a `Create` with no `id` cannot pass on the
`Create`'s object as the sender's word when its `id` is on another origin.
Below eight levels of embedding, every object is reduced to a reference, or
dropped when it has none.

Rules that need the application's data stay the listener's: that an `Undo`
names the sender's own `Follow`, that a `Delete` names something the sender
owns. The listener receives the sender to compare against, and Ojak never
hands it an activity whose sender is in doubt.


Listeners are typed
-------------------

~~~~ rust
.inbox(PERSON, "/ap/users/{user_id}/inbox")
.inbox(GROUP, "/ap/communities/{community_id}/inbox")
.shared_inbox("/ap/inbox")
.on(on_follow) // async fn on_follow(ctx: Context<App>, follow: Received<Follow>)
.on(on_create)
.on::<Undo, _, _>(|ctx, undo| async move { … }) // a closure names its type
~~~~

A listener is an async function of the context and a `Received<T>`:

 -  `activity`, the activity read into `T`, a generated vocabulary type;
 -  `sender`, the authenticated actor, as a `Url`: a portable actor's `ap:`
    URI is percent-encoded to be one;
 -  `recipient`, the actor whose inbox it arrived at, or `None` for the shared
    inbox, where the listener works the recipients out from the addressing;
 -  `document`, the activity as it was authenticated, for forwarding;
 -  `vouched`, the activity as the sender spelled it, with what the sender
    cannot vouch for reduced;
 -  `lost`, what reading it into `T` did not keep.

The listener is chosen by the activity's `type` after normalisation, so
`as:Follow` and `Follow` reach the same one, unless the inbox reads
activities as written (`read_inbox_as_written`), when it is chosen by the
`type` the sender wrote. With more than one type, the first with a listener
is used. A type has one listener; a second is a build error. `on_any`
receives, as `Received<AnyObject>`, every activity no typed listener takes,
and an activity no listener takes is answered 202 and dropped, as Mastodon
does. An activity that cannot be read into its listener's type is reported
and answered 202 as well: retrying it would not change it.

An application that already dispatches on the type itself can take every
activity through one `on_any`, reading `vouched`, and keep its own queue.


Queued, or not
--------------

~~~~ rust
.inbox_queue(|state: &AppState| Some(state.inbox_queue.clone()))
~~~~

With a queue, an authenticated activity is queued in the queue named `inbox`
and answered 202; an `InboxWorker` claims it, reads and reduces the stored
document again, and runs its listener. The worker has its own retry policy,
with its batch, lease, concurrency and idle poll, in `InboxWorkerConfig`:

~~~~ rust
InboxWorker::new(federation, data, queue).with_config(config).run_until(stop).await
~~~~

A listener runs within its activity's lease: what is left of it, less a fifth
and at most a minute kept back for recording how it went, so four minutes of
the default five. One that takes longer is dropped where it waits and counted
as failed, since another worker is about to claim the activity and would run
it beside the first. Give listeners that take long a longer
`InboxWorkerConfig::lease`. A listener that panics has failed too, in the
worker or inside a request, and the worker goes on to the next activity.

The [*examples/group/*][group] program runs one.

The queue is the application's, per request, so an application whose tenants
each have their own database can keep one queue per tenant; `None` runs the
listener inside the request, where a listener that fails is answered 500, so
the sender retries. A queue that refuses the activity is a 500 too.

A listener whose error is permanent (`ojak::Error::permanent`) is not
retried: inside the request the activity is answered 202 and stays seen, so
that the sender's retry is not processed either, and in the worker its job
fails at once. An error of Ojak's own that trying again cannot mend, such as a
`FetchError` for a 404, is permanent without being marked.

An activity processed once is not processed again: its `id` goes into the
key-value store, with a digest of the activity as it arrived, under the
canonical origin it arrived at, for a day, once a listener is found for it.
Another activity under an `id` already seen is processed, since Mastodon
remembers no ids and names some activities alike (every `Reject` of a
`QuoteRequest` an account sends has one `id`).

It counts as processed only once its listener has run, or once it is queued.
Until then it is marked as being handled, for five minutes at most, and a
repeat that arrives meanwhile is answered 503 with a `Retry-After`. The mark is
taken back when the listener fails without a queue or the activity could not
be queued, so that the retry is processed. It lapses by itself when nothing is
left to take it back: a sender that hangs up cancels the request, and the
listener in it wherever it was waiting. So a listener run inside a request may
be stopped partway and run again, and one that runs for longer than five
minutes may be run beside itself; a queue avoids both. Either way an activity
is handled at least once, not exactly once, and a listener should bear being
run twice.

[group]: https://github.com/eunha-space/ojak/tree/main/examples/group


Forwarding
----------

A reply to a post of ours reaches the servers its author sent it to, and
not the followers of the post's author, who would see half a conversation.
ActivityPub (§7.1.2) has the server that owns the post pass it on: an
activity seen for the first time, addressed in `to`, `cc` or `audience` to a
collection of ours, that concerns something of ours in its `object`,
`target`, `inReplyTo` or `tag`, or in those of the object it embeds. Ojak
decides that, before any listener and whether or not there is one, and calls
the application's hook:

~~~~ rust
.forward(|ctx, Forward { activity, to }| async move {
    match to {
        ForwardTo::Collections(collections) => { /* send to their members */ }
        ForwardTo::Gateways(inbox) => { /* see Portable objects */ }
    }
    Ok(())
})
~~~~

The application sends it to the collections' members, signed by the
collection's owner, as Mastodon does. That it was forwarded is kept in the
key-value store for a week, so it is forwarded once. An activity with no `id`
is not forwarded, and a hook that fails is reported without changing the
answer.

Each collection forwarded to is a fan-out to its members, and anyone may
reply to a post of ours and address every followers collection here. An
activity addressed to more than two collections of ours
(`MAX_FORWARDED_COLLECTIONS`, or `Builder::max_forwarded_collections`) is
forwarded to none of them, and that is reported to `on_error`; it is still
processed. Mastodon forwards a reply to one collection, the followers of the
author of the post it replies to.

What is forwarded is the activity as it was authenticated here, whose proof,
if it has one, still holds; a server receiving it without one fetches it
from its origin, as above.


Relays
------

A relay passes public activities between the servers subscribed to it,
signed by the relay, so what it sends on is forwarded and is established as
any forwarded activity is, by its author's Linked Data Signature when it has
one: receiving from one needs nothing more. Subscribing
to one is a Follow the application sends and keeps, in whichever convention
the relay speaks, Mastodon's follow of `as:Public` or LitePub's follow of the
relay's actor. Running a relay is not supported yet.


Errors and responses
--------------------

| Outcome                                            | Status |
| -------------------------------------------------- | ------ |
| queued, run, blocked actor, duplicate, no listener | 202    |
| not readable as the listener's type                | 202    |
| unauthenticated `Delete`                           | 202    |
| forwarded and not established                      | 202    |
| body too large                                     | 413    |
| not a JSON object, no `actor`, not JSON-LD         | 400    |
| reads as another actor's, or another activity      | 400    |
| actor on another origin than sender                | 401    |
| portable, `id` not under the actor's DID           | 401    |
| unauthenticated                                    | 401    |
| portable, proof failed, `Delete` included          | 401    |
| signed with a key on a blocked server              | 403    |
| not a POST                                         | 405    |
| `blocked` failed, listener failed with no queue    | 500    |
| could not be queued, listener panicked, no queue   | 500    |
| the same activity is being handled                 | 503    |

A 400 or 401 says why in plain text. Every failure is reported to
`.on_error`.
