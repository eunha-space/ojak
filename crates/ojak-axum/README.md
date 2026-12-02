ojak-axum
=========

Serving an [Ojak] federation from an [axum] 0.8 application.
`ojak_axum::wrap` puts the federation in front of the application's router:
a request Ojak answers is answered, and every other one goes on to the
application.

Ojak is young, and its APIs may still change; while it is 0.x, a breaking
change takes a new minor version.  Documentation, including a guide, is at
<https://ojak.dev/>.  Ojak is under the MIT License.

[Ojak]: https://ojak.dev/
[axum]: https://github.com/tokio-rs/axum
