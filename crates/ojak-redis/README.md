ojak-redis
==========

A [Redis] backend for [Ojak]'s key-value store (`RedisKvStore`), its keys
under a prefix the application gives, and for the deliverer's circuit
breakers (`RedisBreakers`), so that several processes share them.  It is
built on the `redis` crate, which it re-exports as `ojak_redis::redis`.

Ojak is young, and its APIs may still change; while it is 0.x, a breaking
change takes a new minor version.  Documentation, including a guide, is at
<https://ojak.dev/>.  Ojak is under the MIT License.

[Redis]: https://redis.io/
[Ojak]: https://ojak.dev/
