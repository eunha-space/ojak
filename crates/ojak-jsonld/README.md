ojak-jsonld
===========

JSON-LD for [Ojak]: term expansion and compaction over bundled contexts,
so that a document is read by what its keys stand for rather than how they
are spelled, and the RDF a document means, in the canonical N-Quads of
URDNA2015, which is what a Linked Data Signature signs.

It is `no_std` (it needs `alloc`) and fetches nothing; *ojak*'s `contexts`
module fetches, within bounds, the contexts an application asks for.

Ojak is young, and its APIs may still change; while it is 0.x, a breaking
change takes a new minor version.  Documentation, including a guide, is at
<https://ojak.dev/>.  Ojak is under the MIT License.

[Ojak]: https://ojak.dev/
