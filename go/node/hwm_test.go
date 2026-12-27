// The send mark (protocol.md §7, defect D27): a link's unwritten backlog is
// bounded by refusing whole messages at the door, never by making a send wait
// (D26), and a refused message is queued whole or not at all.
//
// A stuck link here is one half of a net.Pipe that nobody reads: the outbox's
// writer blocks on its first frame, so every later push stays counted in
// queuedBytes. That is exactly the state the mark exists for, made
// deterministic.
//
// What these tests do NOT prove: that two real nodes under load settle at the
// mark. The flood test in sendlock_test.go and BAM!'s relay suite carry that.
package node

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"forge.axonibyte.com/axonibyte/bonemesh/go/v3/frame"
	"forge.axonibyte.com/axonibyte/bonemesh/go/v3/message"
)

// stuckLink registers a link to label whose far end is never read.
func stuckLink(t *testing.T, n *Node, label string) *link {
	t.Helper()
	ca, cb := net.Pipe()
	t.Cleanup(func() { ca.Close(); cb.Close() })
	n.register(label, ca, bufio.NewReader(ca), dummySession(label), true)
	n.mu.Lock()
	lk := n.links[label]
	n.mu.Unlock()
	return lk
}

// readLink registers a link to label whose far end is read, and returns the
// inner messages the node writes to it, opened with the mirror session.
func readLink(t *testing.T, n *Node, label string) <-chan map[string]any {
	t.Helper()
	ca, cb := net.Pipe()
	t.Cleanup(func() { ca.Close(); cb.Close() })
	sess := dummySession(label)
	n.register(label, ca, bufio.NewReader(ca), sess, true)
	peer := peerSide(sess)
	got := make(chan map[string]any, 64)
	go func() {
		r := bufio.NewReader(cb)
		for {
			carrier, err := frame.ReadFrame(r, frame.TransportCap)
			if err != nil {
				return
			}
			inner, err := peer.Open(carrier)
			if err != nil {
				return
			}
			got <- inner
		}
	}()
	return got
}

// overTheMark makes lk hold at least one byte unwritten, with the mark at 1.
func overTheMark(t *testing.T, n *Node, lk *link) {
	t.Helper()
	n.tun.sendHWM = 1
	lk.out.push([]byte("backlog"))
	if lk.out.queuedBytes() < n.tun.sendHWM {
		t.Fatalf("precondition: the link is not over the mark (%d queued)", lk.out.queuedBytes())
	}
}

// multi is a payload that splits into exactly k segments.
func multi(t *testing.T, k int) (any, int) {
	t.Helper()
	p := map[string]any{"pad": strings.Repeat("x", (k-1)*message.MaxSegmentBytes+100)}
	segs, err := message.Split("dddddddddddddddddddddddddddddddd", "self", "peer", message.DefaultTTL, p)
	if err != nil || len(segs) != k {
		t.Fatalf("precondition: payload is %d segments (err %v), want %d", len(segs), err, k)
	}
	return p, k
}

func ackOf(t *testing.T, acks <-chan map[string]any, reason string) map[string]any {
	t.Helper()
	select {
	case a := <-acks:
		if a["type"] != "nak" || a["reason"] != reason {
			t.Fatalf("want nak{reason:%q}, got %v", reason, a)
		}
		return a
	case <-time.After(2 * time.Second):
		t.Fatalf("no nak{reason:%q} reached the ack listener", reason)
	}
	return nil
}

// Below the mark every segment goes, even though the first one crosses it:
// admission is decided once per message, so a message is never split across
// the mark.
func TestBelowTheMarkTheWholeMessageGoes(t *testing.T) {
	n := bareNode()
	n.tun.retryMaxMS = 100000
	n.tun.sendHWM = 1
	lk := stuckLink(t, n, "peer")
	p, k := multi(t, 3)

	if _, ok := n.SendM("peer", p); !ok {
		t.Fatal("a send below the mark was refused")
	}
	if q := len(n.pending["peer"]); q != 0 {
		t.Fatalf("%d of %d segments went to the retry queue instead of the link", q, k)
	}
	// The writer holds the first frame; the rest are still counted.
	if b := lk.out.queuedBytes(); b < int64(2*message.MaxSegmentBytes) {
		t.Fatalf("only %d bytes reached the link: the message was cut at the mark", b)
	}
}

// At or over the mark none of the message goes to the link, all of it waits in
// the retry queue, and the send reports false. Asserted from both sides: the
// queue holds every segment, and the link got no byte.
func TestOverTheMarkTheWholeMessageWaitsAndNothingIsWritten(t *testing.T) {
	n := bareNode()
	n.tun.retryMaxMS = 100000
	lk := stuckLink(t, n, "peer")
	overTheMark(t, n, lk)
	before := lk.out.queuedBytes()
	p, k := multi(t, 3)

	if _, ok := n.SendM("peer", p); ok {
		t.Fatal("a send over the mark reported it was handed to the link")
	}
	if b := lk.out.queuedBytes(); b != before {
		t.Fatalf("the link took %d bytes of a message refused at the mark", b-before)
	}
	if q := len(n.pending["peer"]); q != k {
		t.Fatalf("retry queue holds %d segments, want all %d", q, k)
	}
}

// With the mark at 0 there is no mark: 3.3.3's behaviour.
func TestAZeroMarkAdmitsEverySend(t *testing.T) {
	n := bareNode()
	n.tun.retryMaxMS = 100000
	lk := stuckLink(t, n, "peer")
	overTheMark(t, n, lk)
	n.tun.sendHWM = 0
	if _, ok := n.SendM("peer", map[string]any{"x": 1}); !ok {
		t.Fatal("a send was refused with the mark disabled")
	}
}

// fill puts count single-segment entries in the retry queue for dest.
func fill(t *testing.T, n *Node, dest string, count int) {
	t.Helper()
	for i := 0; i < count; i++ {
		mid := fmt.Sprintf("%032d", i)
		n.enqueueRetry(message.Data(mid, "self", dest, message.DefaultTTL, map[string]any{}))
	}
	if q := len(n.pending[dest]); q != count {
		t.Fatalf("precondition: queue holds %d, want %d", q, count)
	}
}

// A message the retry queue cannot hold whole is refused at the door -- none of
// it is queued -- and the origin hears so at once, instead of 64 segments of it
// being kept and the rest dropped without a word.
func TestAMessageTheQueueCannotHoldWholeIsRefusedAndReported(t *testing.T) {
	n := bareNode()
	n.tun.retryMaxMS = 100000
	acks := n.AckListener()
	lk := stuckLink(t, n, "peer")
	overTheMark(t, n, lk)
	fill(t, n, "peer", retryQueueMax-1)
	p, _ := multi(t, 2)

	mid, ok := n.SendM("peer", p)
	if ok {
		t.Fatal("a refused message reported success")
	}
	if q := len(n.pending["peer"]); q != retryQueueMax-1 {
		t.Fatalf("queue holds %d: part of a message it could not hold whole was kept", q)
	}
	if a := ackOf(t, acks, "queue-full"); a["mid"] != mid {
		t.Fatalf("queue-full names mid %v, want %v", a["mid"], mid)
	}
}

// The link-dead path takes the same rule: a link that fails during the send
// loop queues every segment that did not go as one unit, or none of them.
func TestALinkThatFailsDuringTheSendQueuesTheRestAsOneUnit(t *testing.T) {
	n := bareNode()
	n.tun.retryMaxMS = 100000
	acks := n.AckListener()
	lk := stuckLink(t, n, "peer")
	// Every push now fails while the socket, and so the route, stays up. A
	// destroy would close the socket and let readLoop deregister the link
	// first, so the send would take the no-route branch instead of this one.
	lk.out.mu.Lock()
	lk.out.failPush = true
	lk.out.mu.Unlock()
	fill(t, n, "peer", retryQueueMax-1)
	p, _ := multi(t, 2)

	if _, ok := n.SendM("peer", p); ok {
		t.Fatal("a send on a dead link reported success")
	}
	if q := len(n.pending["peer"]); q != retryQueueMax-1 {
		t.Fatalf("queue holds %d: the dead-link path queued part of a message", q)
	}
	ackOf(t, acks, "queue-full")

	// And with room, all of it is queued.
	n.pending["peer"] = nil
	p3, k := multi(t, 3)
	n.SendM("peer", p3)
	if q := len(n.pending["peer"]); q != k {
		t.Fatalf("queue holds %d of a %d-segment message on the dead-link path", q, k)
	}
}

// A retry waits while its link is over the mark rather than adding to the
// backlog it is waiting on, and goes once the mark is lifted.
func TestARetryWaitsWhileItsLinkIsOverTheMark(t *testing.T) {
	n := bareNode()
	n.tun.retryMaxMS = 100000
	lk := stuckLink(t, n, "peer")
	overTheMark(t, n, lk)
	fill(t, n, "peer", 1)
	before := lk.out.queuedBytes()

	n.drainRetries(nowMillis() + 10000)
	if q := len(n.pending["peer"]); q != 1 {
		t.Fatal("a retry was drained onto a link over the mark")
	}
	if b := lk.out.queuedBytes(); b != before {
		t.Fatalf("a retry wrote %d bytes to a link over the mark", b-before)
	}

	n.tun.sendHWM = 0
	n.drainRetries(nowMillis() + 100000)
	if q := len(n.pending["peer"]); q != 0 {
		t.Fatal("a retry was not sent once its link was under the mark")
	}
}

// Relayed data is held to the mark too: the relay drops the segment and tells
// the origin which onward link was backed up. Asserted from both sides: the
// onward link got nothing, and the origin got the nak.
func TestRelayedDataOverTheMarkIsDroppedAndNakedCongested(t *testing.T) {
	n := bareNode()
	next := stuckLink(t, n, "next")
	fromOrigin := readLink(t, n, "origin")
	overTheMark(t, n, next)
	before := next.out.queuedBytes()

	mid := "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	n.handleData(message.Data(mid, "origin", "next", message.DefaultTTL, map[string]any{"x": 1}))

	if b := next.out.queuedBytes(); b != before {
		t.Fatalf("a relayed segment went onto a link over the mark (%d bytes)", b-before)
	}
	select {
	case got := <-fromOrigin:
		if got["type"] != "nak" || got["reason"] != "congested" || got["mid"] != mid || got["hop"] != "next" {
			t.Fatalf("want nak{congested, hop next, mid %s}, got %v", mid, got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the origin was not told its relayed message was dropped")
	}
}

// Below the mark a relay forwards as before (the control for the test above).
func TestRelayedDataBelowTheMarkIsForwarded(t *testing.T) {
	n := bareNode()
	n.tun.sendHWM = 1 << 20
	next := stuckLink(t, n, "next")
	readLink(t, n, "origin")
	n.handleData(message.Data("ffffffffffffffffffffffffffffffff", "origin", "next", message.DefaultTTL, map[string]any{"x": 1}))
	deadline := time.Now().Add(2 * time.Second)
	for next.out.queuedBytes() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if next.out.queuedBytes() == 0 {
		t.Fatal("a relayed segment below the mark was not forwarded")
	}
}

// Control frames bypass the mark, so a link over it still carries the acks,
// echoes and routing its peer is waiting on (D26).
func TestControlFramesBypassTheMark(t *testing.T) {
	n := bareNode()
	lk := stuckLink(t, n, "peer")
	overTheMark(t, n, lk)
	before := lk.out.queuedBytes()
	n.routeControl(message.AckTo("abababababababababababababababab", "self", "peer", message.DefaultTTL))
	if lk.out.queuedBytes() == before {
		t.Fatal("an ack was held back by the send mark")
	}
}

// The count falls as bytes are written, so a link that drains is admitted
// again: a mark that only ever rose would refuse a healthy link for good.
func TestTheMarkClearsAsTheBacklogIsWritten(t *testing.T) {
	n := bareNode()
	n.tun.retryMaxMS = 100000
	n.tun.sendHWM = 1
	got := readLink(t, n, "peer")
	if _, ok := n.SendM("peer", map[string]any{"x": 1}); !ok {
		t.Fatal("first send refused")
	}
	<-got
	n.mu.Lock()
	lk := n.links["peer"]
	n.mu.Unlock()
	deadline := time.Now().Add(2 * time.Second)
	for lk.out.queuedBytes() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if b := lk.out.queuedBytes(); b != 0 {
		t.Fatalf("%d bytes still counted after the backlog was written", b)
	}
	if _, ok := n.SendM("peer", map[string]any{"x": 2}); !ok {
		t.Fatal("a drained link was refused")
	}
}
