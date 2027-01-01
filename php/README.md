# BoneMesh — PHP

The PHP implementation of BoneMesh v3: a full routing mesh node, wire-compatible
with the Java, Go, Rust, JS, and Elixir implementations. Symmetric crypto
(X25519, HKDF-SHA-256, ChaCha20-Poly1305) comes from the bundled **sodium**
extension; the post-quantum primitives (ML-KEM-768, ML-DSA-65/87) come from
**OpenSSL 3.5**, so the `openssl` extension must be linked against OpenSSL ≥ 3.5.

Requires PHP 8.5 with the `sodium`, `openssl` (≥ 3.5) and `sockets`
extensions, as `composer.json` declares; the interop toolchain is `php:8.5-cli`
(Debian trixie, which ships OpenSSL 3.5). Sources are autoloaded
(`src/autoload.php`, or Composer's PSR-4 autoloader); there is no build step.

`sockets` is required, and a node refuses to start without it (issue #19). PHP's
stream layer cannot set the socket options protocol §3.1 fixes, read any of them
back, or bound a name lookup; `sockets` does all three. With it the node binds
its listener itself, with `SO_REUSEADDR` on and `IPV6_V6ONLY` off before the
bind and the 65535 backlog, sets `TCP_NODELAY` on and `SO_KEEPALIVE` off on every
accepted and dialed socket, and resolves a dialed name in a child process
(`socket_addrinfo_lookup`, getaddrinfo's order) that is killed when the 5 s dial
deadline passes, so a hung resolver cannot hold a dial past it (issue #16). A
literal address is never looked up. Install it with `pkg install php85-sockets`
(FreeBSD) or `docker-php-ext-install sockets` (the official images).

## Test

```sh
cd php
php tests/run.php
```

`tests/run.php` runs every `tests/*.test.php` file and exits non-zero on any
failure — this is what the `bonemesh-php` reaper tenant (`php/.reaper.toml`)
runs, with `sockets` loaded.

## Interop

The neutral driver is [`../interop/drivers/php.sh`](../interop/drivers/php.sh)
(`keygen` / `listen` / `connect` / `mesh`, plus `caps` and `--acks` /
`--sessions`). See [`../interop/README.md`](../interop/README.md) and
[`../docs/testing.md`](../docs/testing.md).

## Embedding

`new Node(...)` then `connect`, `send` / `sendMid`, and the `onMessage` /
`onAck` callbacks (drive the loop with `serve`). The worked example, alongside
the other five languages, is in
[`../docs/user-guide.md`](../docs/user-guide.md) §5.

`Node::start($config, $port)` binds `$config['listenHost']` if set, and
otherwise `::` with `IPV6_V6ONLY` cleared, falling back to `0.0.0.0` only on a
host without IPv6 ([`../spec/protocol.md`](../spec/protocol.md) §3.1). The
interop driver's `--listen-host H` sets it on `listen`, `connect` and `mesh`.

A PHP built without IPv6 support (no `AF_INET6`, as on the FreeBSD CI runner)
counts as a host without IPv6: an unset listen host binds `0.0.0.0`, an
explicit `::` fails, and a dial skips IPv6 addresses, saying so. IPv6 literals
are still read as literals there: the node parses addresses itself rather than
with `inet_pton`, which on such a PHP reads no IPv6 at all.
