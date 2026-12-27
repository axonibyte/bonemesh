package node

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"forge.axonibyte.com/axonibyte/bonemesh/go/v3/frame"
	"forge.axonibyte.com/axonibyte/bonemesh/go/v3/message"
	"forge.axonibyte.com/axonibyte/bonemesh/go/v3/routing"
	"forge.axonibyte.com/axonibyte/bonemesh/go/v3/transport"
)

// D26: when both ends of a link send at once, neither may wedge the other.
//
// A send used to hold the link's lock across a blocking conn.Write, and the read
// loop needs that lock to open each frame and, through handleInner, to send the
// ack the peer waits for. net.Pipe has no buffer at all, so every write blocks
// until the far side reads -- the state a real socket reaches once its kernel
// buffer fills -- and two nodes sending to each other over it wedged within a
// handful of frames. The oracle is the payloads themselves: every one each side
// sent must arrive at the other, inside a deadline the old code never met.
//
// What this does not prove: anything about a cycle through a third node, or
// about memory -- the outbox is unbounded by design, as JS's and Python's
// socket buffers always were.
func TestBothEndsSendingAtOnceDoNotWedgeTheLink(t *testing.T) {
	const count = 300
	payload := strings.Repeat("x", 4000)

	node := func(label string) (*Node, chan map[string]any) {
		n := bareNode()
		n.cfg.Label = label
		n.table = routing.NewTable(label)
		n.dedup = routing.NewDedup(4096)
		n.reassembler = message.NewReassembler()
		// A refused send is retried below, as a caller does (D27); the node's
		// own retry queue is off so each payload is delivered exactly once.
		n.tun.retryMaxMS = 0
		got := make(chan map[string]any, count) // room for all: delivery never drops
		n.listeners = append(n.listeners, got)
		return n, got
	}
	a, gotA := node("a")
	b, gotB := node("b")
	ca, cb := net.Pipe()
	defer ca.Close()
	defer cb.Close()
	a.register("b", ca, bufio.NewReader(ca), dummySession("b"), true)
	b.register("a", cb, bufio.NewReader(cb), dummySession("a"), false)

	sent := make(chan string, 2)
	send := func(from *Node, to string) {
		for i := 0; i < count; i++ {
			// Over the send mark (D27) a send is refused rather than made to
			// wait; a caller backs off and sends again.
			for !from.Send(to, map[string]any{"i": i, "pad": payload}) {
				time.Sleep(5 * time.Millisecond)
			}
		}
		sent <- from.cfg.Label
	}
	go send(a, "b")
	go send(b, "a")

	deadline := time.After(20 * time.Second)
	senders, atA, atB := 0, 0, 0
	for senders < 2 || atA < count || atB < count {
		select {
		case <-sent:
			senders++
		case <-gotA:
			atA++
		case <-gotB:
			atB++
		case <-deadline:
			t.Fatalf("link wedged: %d of 2 senders finished; a received %d of %d, b received %d of %d",
				senders, atA, count, atB, count)
		}
	}
}

// A deliberate close must deliver what is already queued -- the bye above all --
// before the socket goes, now that a send no longer writes it in place (D26,
// the same property JS's closeAfterFlush has for D23). The peer reads nothing
// until after the close has been requested, so every frame is still queued at
// that moment; the oracle is all of them arriving, in order, bye last.
func TestCloseDeliversWhatIsQueuedFirst(t *testing.T) {
	n := bareNode()
	near, far := net.Pipe()
	defer far.Close()
	n.register("peer", near, bufio.NewReader(near), dummySession("peer"), true)
	lk := n.links["peer"]
	const queued = 20
	for i := 0; i < queued; i++ {
		if !n.sendToLink("peer", message.Probe(int64(i))) {
			t.Fatalf("probe %d was refused before any close", i)
		}
	}
	n.sendToLink("peer", message.Bye("shutdown"))
	n.deregister("peer", lk)
	if n.sendToLink("peer", message.Probe(-1)) {
		t.Fatal("a send after deregister was accepted")
	}
	// A sender that looked the link up before deregister removed it reaches the
	// outbox itself; it must hear that the frame will never be written (F2
	// queues a retry on false), not be told it was handed off.
	if lk.out.push([]byte("late\n")) {
		t.Fatal("the outbox accepted a frame after its close was requested")
	}

	r := bufio.NewReader(far)
	open := transport.New(dummySession("self"))
	for i := 0; i <= queued; i++ {
		_ = far.SetReadDeadline(time.Now().Add(5 * time.Second))
		carrier, err := frame.ReadFrame(r, frame.TransportCap)
		if err != nil {
			t.Fatalf("frame %d of %d never arrived: %v", i, queued+1, err)
		}
		inner, err := open.Open(carrier)
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		if i < queued && fmt.Sprint(inner["token"]) != fmt.Sprint(i) {
			t.Fatalf("frame %d out of order: %v", i, inner)
		}
		if i == queued && (inner["type"] != "bye" || inner["reason"] != "shutdown") {
			t.Fatalf("last frame was not the shutdown bye: %v", inner)
		}
	}
	_ = far.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := r.ReadByte(); err != io.EOF {
		t.Fatalf("socket was not closed after the flush: %v", err)
	}
}

// The flush is bounded: a peer that never reads cannot keep a closed link's
// socket open (and its writer goroutine alive) past flushDeadline.
func TestCloseGivesUpOnAPeerThatNeverReads(t *testing.T) {
	n := bareNode()
	near, far := net.Pipe()
	defer far.Close()
	n.register("peer", near, bufio.NewReader(near), dummySession("peer"), true)
	lk := n.links["peer"]
	n.sendToLink("peer", message.Bye("shutdown")) // blocks in Write: nobody reads
	start := time.Now()
	n.deregister("peer", lk)
	select {
	case <-lk.out.done:
	case <-time.After(flushDeadline + 3*time.Second):
		t.Fatalf("writer still alive %v after close; the flush deadline did not fire", time.Since(start))
	}
	if el := time.Since(start); el < flushDeadline-500*time.Millisecond {
		t.Fatalf("gave up after %v, before the %v deadline", el, flushDeadline)
	}
}

// Once closed, a link stops reading even while its flush is still running: a
// frame the peer sends after the close is never delivered, as with the old
// immediate close. Real TCP, the case that matters (a read-side shutdown would
// not do: Linux still delivers what arrives after SHUT_RD); staged with a
// backlog the peer never reads, so the flush is provably still running when
// that frame arrives.
func TestAClosedLinkStopsReadingDuringItsFlush(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	far, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer far.Close()
	near, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	n := bareNode()
	n.reassembler = message.NewReassembler()
	got := make(chan map[string]any, 4)
	n.listeners = append(n.listeners, got)
	n.register("peer", near, bufio.NewReader(near), dummySession("peer"), true)
	lk := n.links["peer"]
	pad := strings.Repeat("y", 30000)
	for i := 0; i < 200; i++ {
		n.sendToLink("peer", map[string]any{"type": "probe", "token": i, "pad": pad})
	}
	time.Sleep(200 * time.Millisecond)
	n.deregister("peer", lk)
	select {
	case <-lk.out.done:
		t.Fatal("the flush ended early; the test proves nothing")
	default:
	}

	seal := transport.New(dummySession("self"))
	late := message.Data(message.NewMID(), "peer", "self", 8, map[string]any{"late": true})
	_, _ = far.Write(frame.Encode(seal.Seal(late)))
	select {
	case m := <-got:
		t.Fatalf("a frame sent after close was delivered: %v", m)
	case <-time.After(1500 * time.Millisecond):
	}
}
