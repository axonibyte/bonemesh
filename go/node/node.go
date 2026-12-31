// Package node is a BoneMesh v3 mesh node (protocol.md §3, §5) over TCP: one
// authenticated, encrypted session per neighbor, each served by a goroutine.
// It routes — distance-vector discovery over a 1 s heartbeat (probe/echo for
// link latency, disco for route advertisement with poisoned reverse), relays
// data toward a next hop with TTL, and delivers payloads addressed to itself,
// deduping by message id. Wire-compatible with the Java, Elixir, Rust, JS, and
// PHP implementations.
package node

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"forge.axonibyte.com/axonibyte/bonemesh/go/v3/frame"
	"forge.axonibyte.com/axonibyte/bonemesh/go/v3/handshake"
	"forge.axonibyte.com/axonibyte/bonemesh/go/v3/message"
	"forge.axonibyte.com/axonibyte/bonemesh/go/v3/routing"
	"forge.axonibyte.com/axonibyte/bonemesh/go/v3/transport"
)

const heartbeatInterval = time.Second

// Config is a node's identity and mesh membership.
type Config struct {
	Label      string
	Mesh       string
	RootPublic []byte
	Cert       map[string]any
	IDPrivate  []byte
	// CapturePath, when set, tees every transport carrier this node sends or
	// receives to a newline-delimited JSON file as {"dir","frame"} — the
	// capture bonemesh-inspect reads. A debugging aid, off unless set.
	CapturePath string
	// ListenHost is the address the listener binds (protocol.md §3.1). Unset
	// means `::` with IPV6_V6ONLY cleared, so one socket takes IPv6 and IPv4
	// (as v4-mapped) peers, falling back to 0.0.0.0 only if the host has no
	// IPv6. A host set here is bound as given or Start fails; it never falls
	// back.
	ListenHost string
}

type link struct {
	conn net.Conn
	// out is the only path to conn for sealed frames (D26): pushes never block,
	// so a peer that stops reading can never stall this link's read loop.
	out       *outbox
	transport *transport.Transport
	mu        sync.Mutex
	// initiator records whether this node dialed the connection this link
	// runs over (protocol.md §3: the simultaneous-dial tiebreak needs to
	// know who initiated each competing session).
	initiator bool
	// th is a short hex prefix of the session's transcript hash — a session
	// identifier both ends agree on, surfaced for the interop harness.
	th string
	// establishedAt is when the handshake completed, in unix millis.
	establishedAt int64
	// lastInbound is the unix-millis time of the last successfully opened
	// inbound frame — any authenticated frame proves the peer is alive.
	lastInbound atomic.Int64
	// lastData is the unix-millis time of the last data frame sent over or
	// received on this link (probe/echo/disco never count as activity).
	lastData atomic.Int64
	// Rekey state (F5), all guarded by mu. rekeyHS is the in-flight handshake
	// before any key swap has happened (abandonable, keeping the old keys);
	// rekeySession is the initiator's new session between swapping its send key
	// (after phase 2) and swapping its receive key (on phase 4).
	rekeyHS        *handshake.Handshake
	rekeySession   *handshake.Session
	rekeyMID       string
	rekeyStartedAt int64
	rekeyEpoch     int
}

// Node is a running mesh node.
type Node struct {
	cfg          Config
	tun          tunables
	listener     net.Listener
	links        map[string]*link
	mu           sync.Mutex
	listeners    []chan map[string]any
	ackListeners []chan map[string]any
	pending      map[string][]*pendingSend
	table        *routing.Table
	dedup        *routing.Dedup
	reassembler  *message.Reassembler
	keylogMu     sync.Mutex
	done         chan struct{}
}

// pendingSend is an origin data message awaiting a retry: it could not be
// handed to a next hop yet (no route, or the write failed). It is re-tried on
// each heartbeat with exponential backoff until it lands or its lifetime is
// spent (F2, protocol.md §7).
type pendingSend struct {
	inner      map[string]any
	enqueuedAt int64
	nextAt     int64
	delay      int64
}

// Start starts a node listening on cfg.ListenHost and port (0 for ephemeral).
func Start(cfg Config, port int) (*Node, error) {
	l, err := listen(cfg.ListenHost, port)
	if err != nil {
		return nil, err
	}
	n := &Node{
		cfg:         cfg,
		tun:         loadTunables(),
		listener:    l,
		links:       make(map[string]*link),
		pending:     make(map[string][]*pendingSend),
		table:       routing.NewTable(cfg.Label),
		dedup:       routing.NewDedup(4096),
		reassembler: message.NewReassembler(),
		done:        make(chan struct{}),
	}
	go n.acceptLoop()
	go n.heartbeatLoop()
	return n, nil
}

// Port is the port the node listens on.
func (n *Node) Port() int { return n.listener.Addr().(*net.TCPAddr).Port }

// AddListener returns a channel that receives delivered application payloads.
func (n *Node) AddListener() <-chan map[string]any {
	ch := make(chan map[string]any, 16)
	n.mu.Lock()
	n.listeners = append(n.listeners, ch)
	n.mu.Unlock()
	return ch
}

// RouteTable is a snapshot of learned destinations to their next hop.
func (n *Node) RouteTable() map[string]string { return n.table.RouteTable() }

// Broadcast sends an application payload to every reachable label except this
// node's own (protocol.md §6).
//
// Targets are every peer with a live session plus every destination with a next
// hop, compared case-insensitively so one peer is never targeted twice. This is
// not a message type: each destination gets its own ordinary data send with its own
// message id, which dedup and ack correlation both require -- a shared id would
// have the first relay suppress every other copy, and an ack names only an id.
//
// Excluding this node's own label is the D5 fix, and so is including direct session
// peers: the v2 implementation iterated indirect routes only and could list itself.
//
// Returns how many destinations the message was handed to a next hop for.
func (n *Node) Broadcast(payload any) int {
	targets := map[string]struct{}{}
	n.mu.Lock()
	for label := range n.links {
		targets[lower(label)] = struct{}{}
	}
	n.mu.Unlock()
	for dest := range n.table.RouteTable() {
		targets[lower(dest)] = struct{}{}
	}
	// Defence in depth, and honestly labelled: LearnRoute's first guard already makes
	// a route to ourselves impossible, and a session peer's label comes from its
	// certificate, so this line's condition cannot be reached from either source. Kept
	// because D5 was exactly this bug and the guard it duplicates lives in another
	// package -- but no broadcast test can distinguish it. What pins D5 is
	// routing.TestNoRouteIsEverInstalledToOurselves, which IS mutation-caught.
	delete(targets, lower(n.cfg.Label))

	handed := 0
	for to := range targets {
		if _, ok := n.SendM(to, payload); ok {
			handed++
		}
	}
	return handed
}

// Connect dials a peer and completes the handshake as initiator.
func (n *Node) Connect(host string, port int) (string, error) {
	conn, err := dialPeer(host, port)
	if err != nil {
		return "", err
	}
	r := bufio.NewReader(conn)
	hs := handshake.Initiator(n.cfg.Mesh, n.cfg.RootPublic, now(), n.cfg.Cert, n.cfg.IDPrivate)
	if _, err := conn.Write(hs.WriteMessage1()); err != nil {
		return "", err
	}
	m2, err := frame.ReadFrame(r, frame.HandshakeCap)
	if err != nil {
		return "", err
	}
	m3, err := hs.ReadMessage2WriteMessage3(frame.Encode(m2))
	if err != nil {
		return "", err
	}
	if _, err := conn.Write(m3); err != nil {
		return "", err
	}
	sess := hs.SessionResult()
	peer, _ := sess.PeerCert["label"].(string)
	if n.register(peer, conn, r, sess, true) {
		n.writeKeylog(0, true, sess)
	}
	return peer, nil
}

// Send routes an application payload toward any reachable destination. Returns
// true if the message was handed to a next hop.
func (n *Node) Send(to string, payload any) bool {
	_, ok := n.SendM(to, payload)
	return ok
}

// SendM is Send that also returns the message id, so a caller can correlate the
// ack/nak delivered to AckListener (protocol.md §7). If the destination is not
// routable now (or the first-hop write fails) the message is queued for bounded
// retry (F2) when retry is enabled; the boolean reports whether it was handed to
// a next hop this instant, unchanged from before.
//
// The send mark (D27, protocol.md §0 BONEMESH_SEND_HWM_BYTES) is decided once
// per MESSAGE, before any segment is sealed: while the next hop's link already
// holds the mark's worth of unwritten bytes, none of the message goes to it --
// the whole message waits in the retry queue instead, or, if the queue has no
// room for all of it, nothing is queued -- and the boolean is false. A send
// never waits (a caller's event loop must not stall on it), and a message is
// never split across the mark. Below the mark the whole message goes, so the
// link can run over the mark by at most one message. Relayed data is held to
// the mark too (handleData, nak "congested"); the node's own control frames
// (acks, naks, echoes, routing, rekey, bye) bypass it, so the read side never
// waits and D26 cannot return.
//
// With retry disabled (BONEMESH_RETRY_MAX_MS=0) there is no queue, so the
// boolean is the whole answer: a false is followed by no nak and no later
// delivery -- neither "queue-full" nor "expired" is ever synthesized for it.
func (n *Node) SendM(to string, payload any) (string, bool) {
	mid := message.NewMID()
	segments, err := message.Split(mid, n.cfg.Label, to, message.DefaultTTL, payload)
	if err != nil {
		return mid, false // over a §0 bound: no conforming destination would accept it
	}
	nh, hasRoute := n.table.NextHop(to)
	if !hasRoute || n.overMark(nh) {
		n.enqueueRetryAll(to, segments)
		return mid, false
	}
	// A link that dies part-way through still takes the rest as one unit:
	// every segment that did not go is queued together, or none is (D27).
	var failed []map[string]any
	for _, msg := range segments {
		if !n.sendToLink(nh, msg) {
			failed = append(failed, msg)
		}
	}
	if len(failed) > 0 {
		n.enqueueRetryAll(to, failed)
		return mid, false
	}
	return mid, true
}

// overMark reports whether the link to label holds the send mark's worth of
// unwritten bytes (D27). No mark (0) and no link are both "not over".
func (n *Node) overMark(label string) bool {
	if n.tun.sendHWM <= 0 {
		return false
	}
	n.mu.Lock()
	lk := n.links[lower(label)]
	n.mu.Unlock()
	return lk != nil && lk.out.queuedBytes() >= n.tun.sendHWM
}

// enqueueRetryAll queues every segment of one message for retry, or none of
// them: a message the queue cannot hold whole is refused at the door rather
// than kept in part, which the receiver could not tell from one still
// arriving (D27). A refusal is not silent: the origin's ack listener gets a
// synthesized nak{reason:"queue-full"} (never on the wire), as it gets
// "expired" when a queued message runs out of lifetime. A no-op when retry is
// disabled: there is no queue to refuse from, so no nak either (see SendM).
func (n *Node) enqueueRetryAll(to string, segments []map[string]any) {
	if n.tun.retryMaxMS <= 0 || len(segments) == 0 {
		return
	}
	now := nowMillis()
	n.mu.Lock()
	q := n.pending[lower(to)]
	if len(q)+len(segments) > retryQueueMax {
		n.mu.Unlock()
		mid, _ := segments[0]["mid"].(string)
		n.deliverAck(map[string]any{
			"type": "nak", "mid": mid, "hop": n.cfg.Label,
			"reason": "queue-full", "to": n.cfg.Label, "from": n.cfg.Label,
			"ttl": message.DefaultTTL,
		})
		return
	}
	for _, msg := range segments {
		q = append(q, &pendingSend{
			inner:      msg,
			enqueuedAt: now,
			nextAt:     now + n.tun.retryBaseMS,
			delay:      n.tun.retryBaseMS,
		})
	}
	n.pending[lower(to)] = q
	n.mu.Unlock()
}

// retryQueueMax bounds the retry queue per destination, in segments.
const retryQueueMax = 64

// enqueueRetry queues one origin data message (a single segment) for retry,
// under the same all-or-nothing rule as enqueueRetryAll.
func (n *Node) enqueueRetry(inner map[string]any) {
	to, _ := inner["to"].(string)
	n.enqueueRetryAll(to, []map[string]any{inner})
}

// drainRetries re-attempts due pending sends once per heartbeat: a landed
// message is dropped, a still-stuck one backs off (delay doubles to the cap),
// and one past its lifetime is dropped and reported to the origin's ack
// listener as a synthesized nak{reason:"expired"} (never on the wire).
func (n *Node) drainRetries(now int64) {
	n.mu.Lock()
	type due struct {
		dest string
		p    *pendingSend
	}
	var dues []due
	for dest, q := range n.pending {
		for _, p := range q {
			if now >= p.nextAt {
				dues = append(dues, due{dest, p})
			}
		}
	}
	n.mu.Unlock()

	for _, d := range dues {
		to, _ := d.p.inner["to"].(string)
		delivered := false
		// A retry is a caller's send too, so it waits while its link is over
		// the mark (D27) rather than adding to the backlog it is waiting on.
		if nh, ok := n.table.NextHop(to); ok && !n.overMark(nh) {
			delivered = n.sendToLink(nh, d.p.inner)
		}
		expired := now-d.p.enqueuedAt > n.tun.retryMaxMS
		if delivered || expired {
			n.removePending(d.dest, d.p)
			if !delivered && expired {
				mid, _ := d.p.inner["mid"].(string)
				n.deliverAck(map[string]any{
					"type": "nak", "mid": mid, "hop": n.cfg.Label,
					"reason": "expired", "to": n.cfg.Label, "from": n.cfg.Label,
					"ttl": message.DefaultTTL,
				})
			}
			continue
		}
		d.p.delay = min64(d.p.delay*2, n.tun.retryCapMS)
		d.p.nextAt = now + d.p.delay
	}
}

func (n *Node) removePending(dest string, p *pendingSend) {
	n.mu.Lock()
	defer n.mu.Unlock()
	q := n.pending[dest]
	for i, e := range q {
		if e == p {
			n.pending[dest] = append(q[:i], q[i+1:]...)
			break
		}
	}
	if len(n.pending[dest]) == 0 {
		delete(n.pending, dest)
	}
}

func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

// sendWithTTL is Send with an explicit initial TTL, used by tests to force a
// relay to exhaust the hop limit and emit a NAK.
func (n *Node) sendWithTTL(to string, payload any, ttl int) (string, bool) {
	mid := message.NewMID()
	segments, err := message.Split(mid, n.cfg.Label, to, ttl, payload)
	if err != nil {
		return mid, false
	}
	nh, ok := n.table.NextHop(to)
	if !ok {
		return mid, false
	}
	all := true
	for _, msg := range segments {
		if !n.sendToLink(nh, msg) {
			all = false
		}
	}
	return mid, all
}

// AckListener returns a channel that receives ack and nak messages addressed to
// this node (the origin), each as the raw inner map.
func (n *Node) AckListener() <-chan map[string]any {
	ch := make(chan map[string]any, 16)
	n.mu.Lock()
	n.ackListeners = append(n.ackListeners, ch)
	n.mu.Unlock()
	return ch
}

func (n *Node) acceptLoop() {
	for {
		conn, err := n.listener.Accept()
		if err != nil {
			return
		}
		if err := tuneConn(conn); err != nil {
			conn.Close() // §3.1 options could not be set: refuse the session
			continue
		}
		go n.respond(conn)
	}
}

func (n *Node) respond(conn net.Conn) {
	r := bufio.NewReader(conn)
	hs := handshake.Responder(n.cfg.Mesh, n.cfg.RootPublic, now(), n.cfg.Cert, n.cfg.IDPrivate)
	m1, err := frame.ReadFrame(r, frame.HandshakeCap)
	if err != nil {
		conn.Close()
		return
	}
	m2, err := hs.ReadMessage1WriteMessage2(frame.Encode(m1))
	if err != nil {
		conn.Close()
		return
	}
	if _, err := conn.Write(m2); err != nil {
		conn.Close()
		return
	}
	m3, err := frame.ReadFrame(r, frame.HandshakeCap)
	if err != nil {
		conn.Close()
		return
	}
	if err := hs.ReadMessage3(frame.Encode(m3)); err != nil {
		conn.Close()
		return
	}
	sess := hs.SessionResult()
	peer, _ := sess.PeerCert["label"].(string)
	if n.register(peer, conn, r, sess, false) {
		n.writeKeylog(0, false, sess)
	}
}

// register installs a new link for peer and starts its reader. It returns true
// if the new link was kept. On a collision with an existing link it applies the
// simultaneous-dial tiebreak (protocol.md §3): if the two links were initiated
// by the same side it is a reconnect (last writer wins); if by opposite sides
// it is a genuine dial collision, and both ends deterministically keep the
// session initiated by the lexicographically-lower label, so the pair converges
// on exactly one session.
func (n *Node) register(peer string, conn net.Conn, r *bufio.Reader, sess *handshake.Session, initiator bool) bool {
	now := nowMillis()
	lk := &link{conn: conn, out: newOutbox(conn), transport: transport.New(sess), initiator: initiator, establishedAt: now, th: thPrefix(sess)}
	lk.lastInbound.Store(now)
	lk.lastData.Store(now)

	n.mu.Lock()
	prev := n.links[lower(peer)]
	keepNew := true
	if prev != nil && prev.initiator != initiator {
		// Dial collision: keep the session the lower-labelled node initiated.
		// Both ends compute the same winner, so they agree on which to drop.
		selfWins := lower(n.cfg.Label) < lower(peer)
		keepNew = initiator == selfWins
	}
	if keepNew {
		n.links[lower(peer)] = lk
	}
	n.mu.Unlock()

	if !keepNew {
		// This new link lost the tiebreak; drop it and keep the existing one.
		lk.out.destroy()
		return false
	}
	if prev != nil && prev != lk {
		// Displaced an existing link (reconnect, or collision the new link won):
		// close it so its socket and reader goroutine do not linger. Its
		// deregister is identity-guarded, so its death cannot withdraw this
		// new link's routes.
		prev.out.destroy()
	}
	n.table.ObserveNeighbor(peer, 1) // optimistic seed so it is immediately routable
	go n.readLoop(peer, r, lk)
	return true
}

func (n *Node) readLoop(peer string, r *bufio.Reader, lk *link) {
	for {
		carrier, err := frame.ReadFrame(r, frame.TransportCap)
		if err != nil {
			// A framing violation is the peer's error and is named as such; a
			// stream that merely ended is not (protocol.md §8).
			if errors.Is(err, frame.ErrViolation) {
				n.protocolError(lk)
			}
			n.deregister(peer, lk)
			return
		}
		if lk.out.isClosing() {
			return // closed while the flush runs: handle nothing more (D26)
		}
		n.capture(lk.initiator, false, carrier)
		lk.mu.Lock()
		inner, err := lk.transport.Open(carrier)
		lk.mu.Unlock()
		if err != nil {
			// An AEAD or ordering fault tears the session down (protocol.md §4):
			// receiveSeq advances only on a successful open, so continuing here
			// would leave this end expecting a seq the peer will never send
			// again — a link that is up and can never deliver (D20).
			n.protocolError(lk)
			n.deregister(peer, lk)
			return
		}
		lk.lastInbound.Store(nowMillis())
		if inner["type"] == "data" {
			lk.lastData.Store(nowMillis())
		}
		if inner["type"] == "bye" {
			// Peer is closing this session gracefully; tear it down and stop.
			n.deregister(peer, lk)
			return
		}
		n.handleInner(peer, lk, inner)
	}
}

// protocolError tells the peer why this session is closing (protocol.md §8).
//
// Send keys and counters are per-direction, so a receive-side fault leaves this
// end able to seal one last frame. It writes to the faulting link directly rather
// than looking the peer up: a reconnect may already have made a different link
// current, and announcing this link's fault on that one would be a lie sealed
// with the wrong keys. Best effort — the socket may already be gone, and the
// close happens either way.
func (n *Node) protocolError(lk *link) {
	lk.mu.Lock()
	defer lk.mu.Unlock()
	carrier := lk.transport.Seal(message.Bye("protocol-error"))
	n.capture(lk.initiator, true, carrier)
	lk.out.push(frame.Encode(carrier))
}

// deregister removes a dropped link and withdraws routes through it — but only
// if this is still the current link for peer (a reconnect may have replaced it,
// in which case the stale link's death must not withdraw the live link's routes).
func (n *Node) deregister(peer string, lk *link) {
	// Deliver whatever is already queued (a bye, most often) before closing.
	lk.out.closeAfterFlush()
	n.mu.Lock()
	wasCurrent := n.links[lower(peer)] == lk
	if wasCurrent {
		delete(n.links, lower(peer))
	}
	n.mu.Unlock()
	if wasCurrent {
		n.table.RemoveNeighbor(peer)
	}
}

func (n *Node) heartbeatLoop() {
	ticker := time.NewTicker(heartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-n.done:
			return
		case <-ticker.C:
			now := nowMillis()
			type pl struct {
				peer string
				lk   *link
			}
			n.mu.Lock()
			pairs := make([]pl, 0, len(n.links))
			for label, lk := range n.links {
				pairs = append(pairs, pl{label, lk})
			}
			n.mu.Unlock()
			for _, p := range pairs {
				if n.sweepLink(now, p.peer, p.lk) {
					n.maybeRekey(p.lk, now)
				}
			}
			n.drainRetries(now)
		}
	}
}

// sweepLink runs the once-per-heartbeat maintenance for one link: tear it down
// if it is probe-timeout dead (F3) or data-idle past the idle timeout (F4,
// disabled at idleMS==0), otherwise send it a probe and a route advertisement.
// Returns true if the link was kept.
func (n *Node) sweepLink(now int64, peer string, lk *link) bool {
	if now-lk.lastInbound.Load() > n.tun.probeTimeoutMS {
		n.deregister(peer, lk)
		return false
	}
	if n.tun.idleMS > 0 && now-lk.lastData.Load() > n.tun.idleMS {
		n.sendToLink(peer, message.Bye("idle"))
		n.deregister(peer, lk)
		return false
	}
	n.sendToLink(peer, message.Probe(now))
	n.sendToLink(peer, message.Disco(n.table.AdvertiseTo(peer)))
	return true
}

func (n *Node) handleInner(peer string, lk *link, msg map[string]any) {
	switch msg["type"] {
	case "probe":
		n.sendToLink(peer, message.Echo(asInt64(msg["token"])))
	case "echo":
		rtt := nowMillis() - asInt64(msg["token"])
		if rtt < 0 {
			rtt = 0
		}
		n.table.ObserveNeighbor(peer, rtt)
	case "disco":
		if routes, ok := msg["routes"].(map[string]any); ok {
			for dest, cost := range routes {
				n.table.LearnRoute(dest, peer, asInt64(cost))
			}
		}
	case "data":
		n.handleData(msg)
	case "ack":
		n.handleControl(msg, "a:")
	case "nak":
		n.handleControl(msg, "n:")
	case "rekey":
		n.handleRekey(lk, msg)
	}
}

func (n *Node) handleData(msg map[string]any) {
	mid, _ := msg["mid"].(string)
	chunkIdx := -1
	if ch, ok := msg["chunk"].(map[string]any); ok {
		chunkIdx = asInt(ch["i"])
	}
	if n.dedup.Seen("d:" + mid + ":" + strconv.Itoa(chunkIdx)) {
		return
	}
	to, _ := msg["to"].(string)
	from, _ := msg["from"].(string)
	if lower(to) == lower(n.cfg.Label) {
		// F6: acknowledge receipt back toward the origin -- once, when the whole
		// message is reassembled, never per segment (§6.1, Ack).
		if n.deliver(msg) && from != "" && lower(from) != lower(n.cfg.Label) {
			n.routeControl(message.AckTo(mid, n.cfg.Label, from, message.DefaultTTL))
		}
		return
	}
	ttl := asInt(msg["ttl"]) - 1
	if ttl <= 0 {
		// F6/D4: the relay that dropped it names itself as the failing hop.
		n.emitNak(mid, from, "ttl")
		return
	}
	nh, ok := n.table.NextHop(to)
	if !ok {
		n.emitNak(mid, from, "no-route")
		return
	}
	fwd := make(map[string]any, len(msg))
	for k, v := range msg {
		fwd[k] = v
	}
	fwd["ttl"] = ttl
	if n.overMark(nh) {
		// Relayed data is held to the same send mark as the origin's (D27):
		// without it the bound held at the sender and not one hop on. The
		// segment is dropped here and the origin told which onward link is
		// backed up; the receiver sweeps the partial (chunk timeout).
		n.emitNakHop(mid, from, nh, "congested")
		return
	}
	if !n.sendToLink(nh, fwd) {
		// The next-hop link died between routing and writing; name it as the
		// failing hop so the origin learns which hop broke (F2/D4).
		n.emitNakHop(mid, from, nh, "link-dead")
	}
}

// handleControl relays or delivers an ack/nak (routed back toward the origin
// like data). A type-prefixed dedup key keeps a relayed ack from colliding with
// the data it answers (same mid). ack/nak are never themselves ack'd or nak'd.
func (n *Node) handleControl(msg map[string]any, prefix string) {
	mid, _ := msg["mid"].(string)
	if n.dedup.Seen(prefix + mid) {
		return
	}
	to, _ := msg["to"].(string)
	if lower(to) == lower(n.cfg.Label) {
		n.deliverAck(msg)
		return
	}
	ttl := asInt(msg["ttl"]) - 1
	if ttl <= 0 {
		return // drop silently; no nak-of-nak
	}
	nh, ok := n.table.NextHop(to)
	if !ok {
		return
	}
	fwd := make(map[string]any, len(msg))
	for k, v := range msg {
		fwd[k] = v
	}
	fwd["ttl"] = ttl
	n.sendToLink(nh, fwd)
}

// emitNak sends a NAK back toward the origin naming this node as the failing
// hop. Best-effort: if the NAK itself cannot be routed it is dropped (no
// recursion).
func (n *Node) emitNak(mid, origin, reason string) {
	n.emitNakHop(mid, origin, n.cfg.Label, reason)
}

// emitNakHop sends a NAK naming an explicit failing hop (this node for a local
// drop, the next-hop label for a dead onward link).
func (n *Node) emitNakHop(mid, origin, hop, reason string) {
	if origin == "" || lower(origin) == lower(n.cfg.Label) {
		return
	}
	n.routeControl(message.Nak(mid, n.cfg.Label, origin, hop, reason, message.DefaultTTL))
}

// routeControl sends a freshly-built ack/nak toward its destination, dropping
// silently if there is no route (never producing a control-of-control).
func (n *Node) routeControl(msg map[string]any) {
	to, _ := msg["to"].(string)
	nh, ok := n.table.NextHop(to)
	if !ok {
		return
	}
	n.sendToLink(nh, msg)
}

func (n *Node) deliver(msg map[string]any) bool {
	n.mu.Lock()
	whole, done := n.reassembler.Offer(msg, nowMillis())
	n.mu.Unlock()
	if !done {
		return false // still incomplete, or refused by a §0 bound
	}
	payload, _ := whole.(map[string]any)
	n.mu.Lock()
	listeners := append([]chan map[string]any{}, n.listeners...)
	n.mu.Unlock()
	for _, ch := range listeners {
		select {
		case ch <- payload:
		default:
		}
	}
	return true
}

// deliverAck hands an ack/nak addressed to this node to the ack listeners.
func (n *Node) deliverAck(msg map[string]any) {
	n.mu.Lock()
	listeners := append([]chan map[string]any{}, n.ackListeners...)
	n.mu.Unlock()
	for _, ch := range listeners {
		select {
		case ch <- msg:
		default:
		}
	}
}

// maybeRekey drives the initiator side of a periodic rekey (F5). It abandons a
// stalled pre-swap handshake at the rekey timeout (keeping the old keys — the
// safe degrade against a peer that does not understand rekey), and otherwise,
// on the session initiator only, starts a fresh BMX when the frame count or
// session age crosses the threshold. Runs under the link lock so the phase-1
// frame is sealed with the current keys without racing another sender.
func (n *Node) maybeRekey(lk *link, nowMs int64) {
	lk.mu.Lock()
	defer lk.mu.Unlock()
	if lk.rekeyHS != nil {
		if nowMs-lk.rekeyStartedAt > n.tun.rekeyTimeoutMS {
			lk.rekeyHS = nil // no swap has happened yet; the old keys stand
		}
		return
	}
	if lk.rekeySession != nil {
		return // initiator has swapped its send key and is awaiting phase 4
	}
	if !lk.initiator {
		return // only the session's original initiator drives rekey
	}
	due := lk.transport.SendSeq() >= uint64(n.tun.rekeyFrames) ||
		lk.transport.ReceiveSeq() >= uint64(n.tun.rekeyFrames) ||
		nowMs-lk.establishedAt >= n.tun.rekeyMS
	if !due {
		return
	}
	hs := handshake.Initiator(n.cfg.Mesh, n.cfg.RootPublic, now(), n.cfg.Cert, n.cfg.IDPrivate)
	mid := message.NewMID()
	n.writeLocked(lk, map[string]any{"type": "rekey", "mid": mid, "phase": 1, "body": b64(hs.WriteMessage1())})
	lk.rekeyHS = hs
	lk.rekeyMID = mid
	lk.rekeyStartedAt = nowMs
}

// handleRekey advances the tunneled-BMX rekey state machine for one link. The
// BMX messages ride inside transport frames, so they arrive through the normal
// reader with no raw-stream race; the key swaps happen at exact frame
// boundaries (protocol.md §5 / security.md §6): each side swaps its send key
// immediately after sealing its last old-key frame, and its receive key
// immediately after opening the peer's.
func (n *Node) handleRekey(lk *link, msg map[string]any) {
	phase := asInt(msg["phase"])
	mid, _ := msg["mid"].(string)
	bodyStr, _ := msg["body"].(string)
	body, _ := base64.StdEncoding.DecodeString(bodyStr)

	lk.mu.Lock()
	defer lk.mu.Unlock()
	switch phase {
	case 1: // responder: accept the fresh bmx1 and reply bmx2
		hs := handshake.Responder(n.cfg.Mesh, n.cfg.RootPublic, now(), n.cfg.Cert, n.cfg.IDPrivate)
		m2, err := hs.ReadMessage1WriteMessage2(body)
		if err != nil {
			return
		}
		lk.rekeyHS = hs
		lk.rekeyMID = mid
		lk.rekeyStartedAt = nowMillis()
		n.writeLocked(lk, map[string]any{"type": "rekey", "mid": mid, "phase": 2, "body": b64(m2)})
	case 2: // initiator: finish with bmx3, then swap its send key
		if lk.rekeyHS == nil {
			return
		}
		m3, err := lk.rekeyHS.ReadMessage2WriteMessage3(body)
		if err != nil {
			lk.rekeyHS = nil
			return
		}
		sess := lk.rekeyHS.SessionResult()
		n.writeLocked(lk, map[string]any{"type": "rekey", "mid": mid, "phase": 3, "body": b64(m3)})
		lk.transport.SwapSend(sess.SendKey) // last old-key frame sent above
		lk.rekeySession = sess
		lk.rekeyHS = nil
	case 3: // responder: verify bmx3, swap receive, send phase 4, swap send
		if lk.rekeyHS == nil {
			return
		}
		if err := lk.rekeyHS.ReadMessage3(body); err != nil {
			lk.rekeyHS = nil
			return
		}
		sess := lk.rekeyHS.SessionResult()
		lk.transport.SwapReceive(sess.ReceiveKey) // phase-3 frame was the last old-key inbound
		n.writeLocked(lk, map[string]any{"type": "rekey", "mid": mid, "phase": 4})
		lk.transport.SwapSend(sess.SendKey)
		lk.rekeyHS = nil
		lk.rekeyEpoch++
		n.writeKeylog(lk.rekeyEpoch, lk.initiator, sess)
		lk.th = thPrefix(sess)
	case 4: // initiator: swap receive; rekey complete
		if lk.rekeySession == nil {
			return
		}
		lk.transport.SwapReceive(lk.rekeySession.ReceiveKey)
		lk.rekeyEpoch++
		n.writeKeylog(lk.rekeyEpoch, lk.initiator, lk.rekeySession)
		lk.th = thPrefix(lk.rekeySession)
		lk.rekeySession = nil
	}
}

// writeLocked seals and writes an inner message on a link the caller already
// holds the lock for — used inside the rekey machine so a seal-then-swap is
// atomic against other senders.
func (n *Node) writeLocked(lk *link, inner map[string]any) {
	if inner["type"] == "data" {
		lk.lastData.Store(nowMillis())
	}
	carrier := lk.transport.Seal(inner)
	n.capture(lk.initiator, true, carrier)
	lk.out.push(frame.Encode(carrier))
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// thPrefix is the first 16 hex chars of a session's transcript hash, a compact
// session label for the harness's --sessions dump.
func thPrefix(sess *handshake.Session) string {
	h := hex.EncodeToString(sess.H)
	if len(h) > 16 {
		h = h[:16]
	}
	return h
}

// SessionInfo reports, per neighbor, its rekey epoch and transcript-hash label
// — the observability the interop harness dumps via --sessions (both ends of a
// session agree on th, and epoch advances on rekey).
func (n *Node) SessionInfo() map[string]map[string]any {
	n.mu.Lock()
	pairs := make(map[string]*link, len(n.links))
	for peer, lk := range n.links {
		pairs[peer] = lk
	}
	n.mu.Unlock()
	out := map[string]map[string]any{}
	for peer, lk := range pairs {
		lk.mu.Lock()
		out[peer] = map[string]any{"epoch": lk.rekeyEpoch, "th": lk.th}
		lk.mu.Unlock()
	}
	return out
}

// capture tees a transport carrier to the capture file, tagged with the
// absolute wire direction (i2r/r2i) derived from this node's role on the link.
func (n *Node) capture(initiator, sending bool, carrier map[string]any) {
	if n.cfg.CapturePath == "" {
		return
	}
	// The initiator's send is i2r and its receive is r2i; the responder is the
	// mirror.
	i2r := initiator == sending
	dir := "r2i"
	if i2r {
		dir = "i2r"
	}
	n.keylogMu.Lock()
	defer n.keylogMu.Unlock()
	f, err := os.OpenFile(n.cfg.CapturePath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	b, _ := json.Marshal(map[string]any{"dir": dir, "frame": carrier})
	_, _ = f.Write(append(b, '\n'))
}

// writeKeylog appends this session's directional transport keys to the file
// named by BONEMESH_KEYLOG, in the pinned format (security.md §8):
//
//	BMX3_I2R_TRAFFIC_<epoch> <hex transcript-hash> <hex key>
//	BMX3_R2I_TRAFFIC_<epoch> <hex transcript-hash> <hex key>
//
// It is a no-op unless the env var is set, and it logs a loud warning per
// session because it defeats forward secrecy for anyone holding the file. The
// node maps its role-relative send/receive keys onto the absolute I2R/R2I
// directions so one inspector reads logs from either end.
func (n *Node) writeKeylog(epoch int, initiator bool, sess *handshake.Session) {
	if n.tun.keylogPath == "" || sess == nil {
		return
	}
	i2r, r2i := sess.SendKey, sess.ReceiveKey
	if !initiator {
		i2r, r2i = sess.ReceiveKey, sess.SendKey
	}
	th := hex.EncodeToString(sess.H)
	line := func(dir string, key []byte) string {
		return fmt.Sprintf("BMX3_%s_TRAFFIC_%d %s %s\n", dir, epoch, th, hex.EncodeToString(key))
	}
	n.keylogMu.Lock()
	defer n.keylogMu.Unlock()
	f, err := os.OpenFile(n.tun.keylogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line("I2R", i2r) + line("R2I", r2i))
	if epoch == 0 {
		fmt.Fprintf(os.Stderr, "WARNING: BONEMESH_KEYLOG is on; transport keys written to %s — forward secrecy is defeated for anyone holding that file\n", n.tun.keylogPath)
	}
}

func (n *Node) sendToLink(label string, inner map[string]any) bool {
	n.mu.Lock()
	lk := n.links[lower(label)]
	n.mu.Unlock()
	if lk == nil {
		return false
	}
	if inner["type"] == "data" {
		lk.lastData.Store(nowMillis())
	}
	// Seal under the link's lock, so wire order is seal order, and queue the
	// frame rather than writing it here: a write that blocks on a peer that has
	// stopped reading must never hold this lock, which the read loop needs (D26).
	lk.mu.Lock()
	defer lk.mu.Unlock()
	carrier := lk.transport.Seal(inner)
	n.capture(lk.initiator, true, carrier)
	return lk.out.push(frame.Encode(carrier))
}

// Kill stops the node.
func (n *Node) Kill() error {
	// Say goodbye before closing (protocol.md §8, reason "shutdown"), so a peer learns
	// the close was deliberate instead of waiting out its probe timeout. Best-effort: a
	// link already broken simply cannot be told.
	n.mu.Lock()
	peers := make([]string, 0, len(n.links))
	for label := range n.links {
		peers = append(peers, label)
	}
	n.mu.Unlock()
	for _, label := range peers {
		n.sendToLink(label, message.Bye("shutdown"))
	}

	err := n.listener.Close()
	close(n.done)
	n.mu.Lock()
	for _, lk := range n.links {
		lk.out.closeAfterFlush() // the shutdown bye is queued; deliver it
	}
	n.mu.Unlock()
	return err
}

func lower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 32
		}
	}
	return string(b)
}

func asInt64(v any) int64 {
	switch t := v.(type) {
	case json.Number:
		i, _ := t.Int64()
		return i
	case float64:
		return int64(t)
	case int64:
		return t
	case int:
		return int64(t)
	}
	return 0
}

func asInt(v any) int { return int(asInt64(v)) }

func now() int64       { return time.Now().Unix() }
func nowMillis() int64 { return time.Now().UnixMilli() }
