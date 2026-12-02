Ojak
====

A bridge between your application and the fediverse.

Ojak is a Rust framework for building ActivityPub applications.  Your
application keeps its own data: it says where its actors, objects and
collections live, supplies them from its own storage, and decides what to do
with what arrives.  Ojak does the protocol around them: serving, verifying,
fetching and delivering.

The name comes from *Ojakgyo* (오작교, 烏鵲橋), the bridge of crows and
magpies that, in the Korean telling of the Weaver and the Herdsman, spans the
Milky Way so that two stars kept apart can meet.

Documentation, including a [getting started] guide, is at
<https://ojak.dev/>.

[getting started]: https://ojak.dev/getting-started


Using it
--------

Ojak is young, and its APIs may still change; while it is 0.x, a breaking
change takes a new minor version.  It is on [crates.io]:

~~~~ toml
[dependencies]
ojak = "0.1"
~~~~

What does no I/O is kept apart from what does.  The vocabulary and JSON-LD
crates are `no_std`, and signatures and proofs are a crate of their own that
takes bytes, keys and the time rather than fetching or reading them.  The
[crate list] says what is where.

[crates.io]: https://crates.io/crates/ojak
[crate list]: https://ojak.dev/crates


Testing ActivityPub deliveries
------------------------------

Run `ojak inbox` to inspect deliveries at a temporary actor with public
HTTPS, or `ojak tunnel` to expose an app already running locally.
[Build and run the inbox](./docs/guide/test-inbox.md).


License
-------

Ojak is licensed under the MIT License. See [*LICENSE*](./LICENSE) for
details. The Fedify schemas in *crates/ojak-vocab/schemas/* and the FEP-ef61
fixtures keep their own MIT licenses, and Lemmy's test assets in
*crates/ojak-vocab/tests/corpus/lemmy/* their GNU AGPL-3.0; they are test
data, and nothing Ojak builds includes them.
