# Migrating from BoneMesh v2 to v3

v3 is a **deliberate clean break**, not a compatible upgrade. A v2 node and a v3
node cannot talk to each other: the wire protocol, the security model, and the
connection model all changed. This note explains what changed and how to move a
deployment across.

## What changed, and why it is incompatible

| | v2 | v3 |
|---|---|---|
| Connection | one TCP connection per message | one long-lived session per neighbor |
| Framing | bare newline, no size limit | newline JSON with hard size caps (defect D7) |
| Identity | self-declared `from` label | ML-DSA-65 keypair; label bound by a root-signed certificate (defect D8) |
| Confidentiality | payload-only, unauthenticated key exchange | full channel encryption from a mutually-authenticated handshake |
| Latency | time since heartbeat tick (meaningless) | real EWMA round-trip time (defect D3) |
| Failure attribution | blamed the destination | blamed the failing hop (defect D4) |
| Loops | unbounded | `ttl` hop limit + poisoned reverse |
| Message identity | none | 128-bit message ids (dedup, ack correlation) |

Because v3 requires a root-signed certificate and a hybrid post-quantum
handshake before any application data flows, there is no configuration that lets
a v2 node join a v3 mesh. Interop was not a design goal; a trustworthy protocol
was.

## Migration path

1. **Stand up a certificate authority.** Use `bonemesh-ca init-root` to generate
   a mesh root keypair offline. Keep `root.priv` off every node; distribute
   `root.pub` (the pin) to all of them.
2. **Issue identities.** For each node, `bonemesh-ca keygen` produces its
   identity keypair and `bonemesh-ca issue` signs its membership certificate.
   Deploy each node with its identity keypair, its certificate, and the pinned
   root public key.
3. **Choose a cutover style.**
   - *Flag day* (simplest): stop the v2 mesh, deploy v3 everywhere, start it.
     Appropriate because the two cannot interoperate anyway.
   - *Bridged* (for staged rollout): run a bridge process that is a v2 node on
     one side and a v3 node on the other, relaying application payloads between
     the two meshes. The bridge is the trust boundary between the encrypted v3
     mesh and the plaintext v2 mesh; document it as such.
4. **Update application code.** The v3 API is `com.axonibyte.bonemesh.v3.Node`:
   `Node.start(label, mesh, rootPublicKey, certificate, identity, port)`,
   `node.connect(host, port)`, `node.send(to, payload)`, and
   `node.addDataListener(...)`. Payloads are still `org.json.JSONObject`.

## Provisioning tooling

The mesh certificate authority is `bonemesh-ca`, a Go command
(`go build -o bonemesh-ca ./cmd/bonemesh-ca` from `go/`). Its subcommands
(`init-root`, `keygen`, `issue`, `verify`) and file formats are unchanged from
the earlier Java `BoneMeshCA` CLI, which has been retired; certificates issued
by either verify interchangeably, so any keys or certs already minted remain
valid. A companion `bonemesh-inspect` decrypts a captured transport stream
against a `BONEMESH_KEYLOG` file for debugging (security.md §8).

## What a v2 user keeps

- JSON application payloads — the object you send is delivered unchanged.
- The label-addressed send model — `send("some-label", payload)`.
- The listener model for receiving delivered payloads.

Everything underneath — identity, encryption, framing, routing metrics — is new.

## Notes for 3.3.0

- **The v2 implementation is no longer in the tree.** Java carried its v2 code
  alongside the v3 port through 3.2.0, including the `CryptoEngine` that is defect
  D8; all 23 files were deleted in 3.3.0, and the jar no longer declares a
  `Main-Class` (it named the v2 entry point, and nothing ever used it). A v2
  deployment that still needs that code should pin a 3.2.0 artifact, which is
  unaffected: nothing in v3 ever referenced it.

- **A 3.2.0 node and a 3.3.0 node do not interoperate for split messages**, and only
  for those. `v` stays 3 and every other pinned vector is unchanged, so handshakes,
  transport frames, routing, acks and whole messages are compatible in both
  directions. What changed is the segment encoding: 3.2.0's Java and Elixir ports
  split an oversized payload into `payload = {"seg": "<base64>"}` at 32000 characters,
  and 3.3.0 uses a 24000-byte UTF-8 text slice in a top-level `seg` (protocol.md
  §6.1, decision #25). That was safe to change precisely because it was never
  specified, never pinned by a vector, and implemented by only two of the seven --
  but a mixed 3.2/3.3 mesh carrying payloads over 64 KiB will drop them, so finish
  the upgrade before sending one.

  Within a single version there is no such caveat: the 49-cell interop matrix sends
  96 KB in every pair.

## Notes for the next release (unreleased)

- **Nothing on the wire changed.** These are parity, security and release
  fixes; a mixed mesh interoperates.

- **The repository's history was rewritten (issue #15).** Every commit and
  tag is now authored, committed and tagged by Caleb L. Power, so every sha
  changed and every tag from 0.1.0 to 3.5.0 was moved to its rewritten
  commit. Trees did not change: the Go module sums for v3.3.2 through v3.5.0
  still verify against sum.golang.org. A clone from before 2026-12-31 should
  be re-cloned, or reset to the new `main`.

- **A listen host is a literal IP address in every port.** `protocol.md` §3.1
  now says so: dotted-decimal IPv4 (four parts, no leading zeros) or IPv6
  text, with no brackets, no zone, and not IPv4-mapped. A name, or anything
  else, is refused before a socket is made, with an error naming the listen
  host as not a literal IP address. Before, Elixir refused a name, Rust bound
  its first getaddrinfo answer, Go and Python bound a resolved address, and
  the others passed it to their runtime. The empty string now means unset
  everywhere (Go and JS already treated it so). If you set a listen host to a
  name, set it to the address you mean.

- **Every port dials a name's addresses in one fixed order.** `protocol.md`
  §3.1 no longer says "the resolver's order": that order follows host policy
  (`/etc/gai.conf`, `ip6addrctl`), and Go's pure-Go resolver and Java's
  `InetAddress` each reorder it their own way, so the ports dialed
  differently. Each port now orders the answers itself, from the set alone:
  duplicates removed, IPv6 addresses first, then IPv4, each group ascending by
  address bytes. A literal address is still dialed as the one address. A peer
  address names one node, so nothing is lost by not following DNS
  round-robin. Elixir still asks for each family in its own lookup: one
  `:net.getaddrinfo/1` call, tried during this work, lost `::1` where a host
  has IPv6 only on loopback (D42).

- **Every port is tested on Windows (issue #20).** Each port's tenant runs its
  unit suite a second time as a Windows program under Wine 10. That found
  six defects, now fixed: Java's link writer could not give up on a peer
  that never reads, and read a byte per system call (D40); Python could not
  dial an IPv6 literal (D41); an Elixir node could not start, because OTP on
  Windows refuses the named V6ONLY option (D43); PHP's bounded name lookup
  waited for a hung resolver on Windows (D44); and PHP's no-IPv6 fallback
  had no Windows error codes. Elixir's run also found that a closed link's
  socket outlived the flush deadline behind a peer that never reads, on every
  platform (D45). Wine runs Winsock over the host's sockets, so
  this proves each port's Windows code paths, not a Windows kernel's quirks.

- **Go requests a backlog of 65535 on every platform.** Go's `net` package
  takes no backlog, so it asked for 128 where it could not read the host
  maximum, and `SOMAXCONN` on Windows. The listener is now built through
  syscalls (`listen(fd, 65535)`) and wrapped with `net.FileListener`, with no
  new dependency.

- **PHP requires ext/sockets.** `php/composer.json` declares it, and a node
  refuses to start or dial without it, naming the extension. With it, PHP sets
  every §3.1 socket option itself (SO_REUSEADDR, V6ONLY, keepalive) instead of
  relying on PHP's and the kernel's defaults. Install `php-sockets` (or your
  platform's equivalent) before upgrading.

- **A name lookup that never answers ends the dial at 5 s in every port.**
  Rust, Java and PHP resolved in calls that could not be cut short, so a hung
  resolver held their dials past §3.1's one deadline. Rust and Java now
  resolve on a thread they abandon at the deadline; PHP resolves in a child
  process it kills.

- **The key log is created owner-only (0600) in every port.** It holds
  session keys; six ports created it with the umask's mode. An existing file
  keeps its mode. Rust also wrote each record in pieces, so a reader could see
  half a record; every port now appends a record in one write.

- **Every release attaches a package for every port.** Beside the jar: the
  Rust crate, the npm tarball, a Python wheel and sdist, a PHP zip and an
  Elixir source tarball, all covered by `SHA256SUMS`. Go is fetched by tag,
  and a new CI job proves each `go/v*` tag fetchable. Publishing to the
  language registries is documented in `docs/releasing.md`.

- **End-to-end payload protection is out of scope for v3** (decision #30).
  Relays are trusted members and see what they forward; an application that
  needs confidentiality from other members protects its payload itself.

- **Known limits.** On Windows, Go releases the original listener handle with
  `CloseHandle` rather than `closesocket` once `net.FileListener` holds its
  duplicate. Wine runs Winsock over Linux sockets, so Windows-only kernel
  quirks are not covered by the Rust Windows run.

## Notes for 3.5.0

- **Nothing on the wire changed.** `v` stays 3, no pinned vector moves, and a
  mixed 3.4.0/3.5.0 mesh interoperates. What changed is how every port's
  sockets behave, which a peer can observe: `protocol.md` §3.1 now fixes it so
  no behavior tells a peer which language a node is written in.

- **A configurable listen address, dual-stack by default.** Before 3.5.0 no
  port let a caller choose the listen address, and four of seven (Rust, Python,
  PHP, Elixir) accepted IPv4 peers only. Every port now listens on `::` with
  `IPV6_V6ONLY` cleared, so one socket takes IPv6 peers and IPv4 peers (as
  v4-mapped), and takes an optional listen host:

  | Port | Option |
  |---|---|
  | Go | `Config.ListenHost` |
  | Rust | `Config.listen_host: Option<String>` |
  | Python | `Config(..., listen_host=...)` |
  | JS | `listenHost` in the node config |
  | PHP | `$cfg['listenHost']` |
  | Java | `Node.start(..., port, listenHost)`; the old overload still works |
  | Elixir | `listen_host:` start option |

  Unset, a node falls back to `0.0.0.0` only when the host has no IPv6
  (`EAFNOSUPPORT`, `EADDRNOTAVAIL` or `EPROTONOSUPPORT`); a host you set is
  bound as given or the start fails.

- **The other socket behavior, now the same everywhere and set explicitly:**
  `SO_REUSEADDR` on (an Elixir node can now restart on its port while old
  connections sit in `TIME_WAIT`); a listen backlog of 65535 requested, which
  the host caps (it was 5 to 511 depending on the port); `TCP_NODELAY` on and
  kernel keepalive off on every socket (Go ran a 15 s keepalive); and a dial
  that tries each resolved address in order, one at a time, under one 5 s
  deadline (Rust, Python and JS had no deadline -- about 133 s against a dead
  peer -- and Java tried only the first address).

- **Fixes found along the way.** PHP mangled a bare IPv6 literal it dialed;
  an Elixir node that cannot bind now returns an error rather than crashing;
  and in Rust, a closed link whose peer never reads now gives up at its 5 s
  flush deadline on Windows too (it relied on a cross-thread `shutdown`, which
  does not interrupt a blocked send there).

- **Rust stays cross-platform.** It sets the socket options itself -- `libc` on
  Unix, its own Winsock declarations on Windows -- with no new crates, and its
  tenant now builds, lints and runs the whole suite for Windows under Wine.

- **Known limits.** PHP cannot set keepalive or address reuse itself without
  its sockets extension; both already behave as §3.1 requires by default.
  Rust, PHP and Java cannot cut short a name lookup that hangs inside the
  resolver. Go asks for a backlog of 128 if it cannot read the host maximum.
  Elixir orders a host's IPv6 addresses before its IPv4 ones, the nearest it
  can come to the resolver's own order. Wine runs Winsock over Linux sockets,
  so Windows-only kernel quirks are not covered by the Rust Windows run.

## Notes for 3.4.0

- **Nothing on the wire changed.** `v` stays 3, no pinned vector moves, and a
  mixed 3.3.x/3.4.0 mesh interoperates.

- **The mid-returning send now returns the id together with whether the
  message went, in all seven ports (D30).** `protocol.md` §6 now pins it: the
  same boolean `send` returns, beside the id, in every case — handed on,
  queued, refused, or over a §0 bound. Go (`SendM`), Python (`send_mid`) and JS
  (`sendMid`) already did; the other four change signature, so a caller there
  needs a one-line edit:

  | Port | Before | 3.4.0 |
  |---|---|---|
  | Rust | `send_mid(..) -> Option<String>` | `-> (String, bool)` |
  | Java | `String sendMid(..)` | `Node.SendResult sendMid(..)`, with `mid()` and `ok()` |
  | PHP | `sendMid(..): ?string` | `sendMid(..): array` — `[$mid, $ok]` |
  | Elixir | `{:ok, mid}` | `{mid, ok}` |

  Why it matters: with retry disabled (`BONEMESH_RETRY_MAX_MS=0`) a message
  that did not go is never queued and no `nak` ever names its id, so in those
  four ports a caller holding only the id waited for an answer that would
  never come. Rust also returned `None` for a message over a §0 bound, the one
  permanent failure; it now returns the id and `false`, as every other port
  always did.

## Notes for 3.3.4

- **Nothing on the wire changed, except one new nak reason.** `v` stays 3 and no
  pinned vector moves. A relay may now answer `nak{reason:"congested"}` (below);
  a receiver already tolerates any reason (§8), so a mixed 3.3.3/3.3.4 mesh
  interoperates, and the interop matrix and every tier pass.

- **A link's outbound backlog is bounded, and a send still never waits (D27).**
  3.3.3 made every port's queue unbounded. `BONEMESH_SEND_HWM_BYTES` (default
  1 MiB; 0 restores 3.3.3) now bounds each link's unwritten bytes
  (`protocol.md` §7):
  - **A message is admitted whole or not at all.** An application send is
    judged once, before any segment goes. Below the mark all of it goes; at or
    over it none does, the whole message is queued for retry, and `send`
    returns false.
  - **Callers that discard `send`'s result should stop.** A false now happens
    under ordinary load, not only when a peer is unreachable. A caller that
    must not lose a message retries it, or relies on the retry queue and
    listens for acks.
  - **A refusal is no longer silent.** The retry queue takes a message whole or
    not at all, also when a link dies mid-send, and a message it cannot hold is
    reported at once as a synthesized `nak{reason:"queue-full"}` on the ack
    listener, beside the existing `expired`.
  - **Relays are bounded too.** A relay whose onward link is over the mark drops
    the segment and answers `nak{reason:"congested"}` naming that hop, so the
    bound holds at every hop and not only at the origin.
  - **Rust's `send` changed meaning to match its documentation.** It returned
    true for a message that was only queued; like every other port's, it now
    returns true only when every segment was handed to a next hop.

- **Every port reads a tunable the same way (D28).** The ports disagreed about
  `+12` (four read it as 12, three refused it), about surrounding whitespace and
  non-ASCII digits (Java accepted them), about a trailing newline (Python and
  PHP accepted it), and about values past the 64-bit range. §0 now states the
  rule exactly -- an optional minus sign, ASCII digits, nothing else, within the
  signed 64-bit range -- and `spec/corpus/tunables.json` pins it as a tenth
  corpus family. A value one port used to accept may now fall back to its
  default: check any `BONEMESH_*` setting written with a `+`, spaces, or
  separators.

- **Elixir dials a peer given by IP address without a name lookup (D29).** OTP
  sends every string address through its configured resolver, which on Unix is
  an external helper that can time out under load and answer `nxdomain` even
  for `"127.0.0.1"`. A literal address is now used as one; hostnames are still
  resolved.

## Notes for 3.3.3

- **Nothing on the wire changed.** `v` stays 3, no pinned vector moves, and a
  mixed 3.3.2/3.3.3 mesh speaks the same protocol; the interop matrix and every
  interop tier pass unchanged.

- **A link no longer wedges when both of its ends send hard at once (D26).** In
  Go, Rust, Java and Elixir a send could block on a full socket while holding
  what the read side needed, and two such peers stopped draining each other for
  good; PHP stalled for 5 s and then tore a frame. Every port now queues
  outbound frames and writes them from somewhere other than the reader. Upgrade
  both ends of a busy link: a 3.3.2 end can still wedge its half.

- **Sending no longer pushes back.** A send used to block while the peer was
  slow to read; it now queues and returns at once, as it always did in JS and
  Python. The queue is unbounded, so a sender that must not outrun a slow peer
  should pace itself on acks (`SendM` and the ack listener) rather than on the
  send call. *Superseded in 3.3.4 (D27):* the queue is now bounded by the send
  mark and `send` returns false at it. Pacing on acks was never a full answer --
  an ack bounds what the origin has in flight, not a relay's queue.

- **Closing delivers what is queued, for at most 5 s.** A bye, kill, or idle or
  probe-timeout teardown writes what is already queued before the socket goes,
  and gives up after 5000 ms if the peer never reads -- the bound JS has had
  since D23, now in every port (Python's close had no limit at all). A link that
  lost a dial tiebreak or was displaced still closes at once.

## Notes for 3.3.2

- **Nothing on the wire changed, and no implementation's behaviour changed.** `v`
  stays 3, no pinned vector moves, and a mixed 3.3.1/3.3.2 mesh is
  indistinguishable from a uniform one. The release exists to make the Go
  implementation installable at all: its module path was wrong three ways over
  and `go get` could not fetch it (D25). Every implementation's version string
  moves to 3.3.2 regardless, which is this repository's convention -- 3.3.1
  shipped a JS-only fix the same way -- and is what lets a Go version and a Java
  version be compared for interoperability at a glance.

- **Go consumers must rewrite their imports.** The path is now
  `forge.axonibyte.com/axonibyte/bonemesh/go/v3/...`, replacing
  `github.com/axonibyte/bonemesh/gonode/...`, which named a directory that does
  not exist on a host this repository is only mirrored to. Nothing about the
  packages themselves changes -- same names, same API, same wire behaviour. See
  [go/README.md](../go/README.md).

- **A release is now tagged twice on the same commit**: `3.3.2` for the
  repository, which is what the other seven implementations are versioned by, and
  `go/v3.3.2`, which is the only tag Go's resolver will read for a module in a
  subdirectory. Neither replaces the other.

## Notes for 3.3.1

- **A transport-level fault now closes the session in every port, and says why.**
  Nothing on the wire changed — `v` stays 3, no pinned vector moves, and the
  `bye` control already carried an open-ended `reason` that receivers are
  required to accept and act on none of. What changed is behaviour after a frame
  fails to open (an AEAD tag that does not verify, a `seq` out of order, an
  oversize frame, bytes that are not one JSON object): Go, Rust, JS and Python
  used to drop that frame and keep the link, which left them expecting a `seq`
  the peer had already moved past, so the session was up and permanently
  undeliverable (D20). They now close, as Java, PHP and Elixir already did, and
  all seven send `bye{reason:"protocol-error"}` first.

  A mixed 3.3.0/3.3.1 mesh is unaffected: the reason is diagnostic, a 3.3.0 node
  ignores it exactly as §8 requires, and the faults that trigger it were already
  session-ending in three ports and session-killing in the other four. The
  practical difference is that a link which would previously have wedged until
  the process restarted now re-dials.

- **`rekey-failed` is gone from the spec's defined close reasons.** No
  implementation ever emitted it, and it contradicted the safe degrade
  `security.md` §6 specifies for a peer that does not implement rekey (D22,
  decision #28). Nothing to do on upgrade; a receiver that special-cased the
  string would simply never have seen it.
