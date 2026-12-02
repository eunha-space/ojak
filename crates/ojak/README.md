ojak
====

The application framework of [Ojak], for building ActivityPub
applications in Rust.  Your application keeps its own data: it says where its
actors, objects and collections live, supplies them from its own storage, and
decides what to do with what arrives.  Ojak does the protocol around them:
serving actors, objects, collections, WebFinger and NodeInfo; receiving and
verifying activities; fetching other servers' documents through a guarded
HTTP client; and delivering activities through a queue, with retries and
circuit breakers.

It re-exports the crates its API is made of, so that one dependency is
enough: `ojak::sig` (*ojak-sig*), `ojak::vocab` (*ojak-vocab*) and
`ojak::jsonld` (*ojak-jsonld*).

Features:

 -  `html` (default): finding the ActivityPub object a web page links to.
 -  `metrics`: protocol observations through the `metrics` crate.
 -  `testing`: another server to federate with in an application's tests,
    and the checks every queue and key-value backend has to pass.  What it
    exports is for tests, and may change in any release.

Serve it with *ojak-axum*, and keep its queue and caches in PostgreSQL
(*ojak-postgres*) or Redis (*ojak-redis*).

Ojak is young, and its APIs may still change; while it is 0.x, a breaking
change takes a new minor version.  Documentation, including a guide, is at
<https://ojak.dev/>.  Ojak is under the MIT License.

[Ojak]: https://ojak.dev/
