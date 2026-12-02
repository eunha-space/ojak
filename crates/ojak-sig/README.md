ojak-sig
========

Signatures and proofs for ActivityPub, from [Ojak]: HTTP Signatures
(draft-cavage, and RFC 9421 with RSA or Ed25519, on requests and on
responses) and the policy an inbox holds them to, FEP-8b32 Object Integrity
Proofs (`eddsa-jcs-2022`, and `mldsa44-jcs-2024` to verify), Linked Data
Signatures (`RsaSignature2017`, as Mastodon makes them), and `did:key`.

It does no I/O and needs no async runtime: the caller passes in bytes,
headers, keys, the time and, to make a key, randomness (any
`rand_core` 0.10 `CryptoRng`, re-exported as `ojak_sig::CryptoRng`).
*ojak* re-exports it as `ojak::sig`.

Ojak is young, and its APIs may still change; while it is 0.x, a breaking
change takes a new minor version.  Documentation, including a guide, is at
<https://ojak.dev/>.  Ojak is under the MIT License.

[Ojak]: https://ojak.dev/
