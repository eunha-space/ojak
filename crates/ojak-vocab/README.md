ojak-vocab
==========

The Activity Vocabulary for [Ojak]: every ActivityStreams type and the
extensions the fediverse uses, as Rust types generated from [Fedify]'s
vocabulary schemas and Ojak's own additions, read and written through
*ojak-jsonld*.  `ojak_vocab::meaning` says what a post or reaction means
where the fediverse says it several ways.

It is `no_std` (it needs `alloc`) and does no I/O.

The types follow the vocabulary: when a property or a type is added to it,
the structs gain a field and the enums a variant, and while this crate is
0.x that takes a new minor version.  Build values with
`..Default::default()` for the fields you do not set, and match the enums
with a wildcard arm, so that such a release asks little of your code.

The schemas are Fedify's work, under the MIT License in *schemas/LICENSE*,
and so are the types generated from them.

Ojak is young, and its APIs may still change; while it is 0.x, a breaking
change takes a new minor version.  Documentation, including a guide, is at
<https://ojak.dev/>.  Ojak is under the MIT License.

[Ojak]: https://ojak.dev/
[Fedify]: https://fedify.dev/
