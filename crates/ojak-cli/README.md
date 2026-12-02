ojak-cli
========

Command-line tools for testing ActivityPub with [Ojak].  It installs the
`ojak` executable:

~~~~ sh
cargo install ojak-cli
~~~~

 -  `ojak inbox`: an inbox that shows the live ActivityPub deliveries it
    receives, verified as Ojak verifies them.
 -  `ojak tunnel`: publish a local HTTP port at a public HTTPS address, so
    that other servers can reach an application in development.

Ojak is young, and its APIs may still change; while it is 0.x, a breaking
change takes a new minor version.  Documentation, including a guide, is at
<https://ojak.dev/>.  Ojak is under the MIT License.

[Ojak]: https://ojak.dev/
