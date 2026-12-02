ojak-postgres
=============

PostgreSQL backends for [Ojak]'s queue (`PostgresQueue`) and key-value
store (`PostgresKvStore`), over [sqlx] 0.9, which this crate re-exports as
`ojak_postgres::sqlx`.  It turns on no TLS backend of sqlx's: the
application's own sqlx features choose the one it connects with.

Ojak is young, and its APIs may still change; while it is 0.x, a breaking
change takes a new minor version.  Documentation, including a guide, is at
<https://ojak.dev/>.  Ojak is under the MIT License.

[Ojak]: https://ojak.dev/
[sqlx]: https://github.com/launchbadge/sqlx
