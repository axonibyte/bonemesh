package node

import (
	"net"
	"strings"
	"testing"
)

// Listen host (protocol.md §3.1): a literal IP address, never a name, refused
// before any socket is made; the empty string means unset. The same vectors
// are in every port's suite, written out rather than shared, so each port is
// checked against the spec's words and not against another port.
var (
	listenHostsAccepted = []string{"127.0.0.1", "0.0.0.0", "::", "::1", "2001:DB8::1", "1:2:3:4:5:6:1.2.3.4"}
	listenHostsRefused  = []string{
		"localhost", "peer.example", "127.1", "01.2.3.4", "1.2.3.256", "1.2.3.4.5",
		"[::1]", "fe80::1%1", "::ffff:127.0.0.1", " 127.0.0.1", "127.0.0.1 ",
	}
)

func TestListenHostIsALiteralAddress(t *testing.T) {
	for _, h := range listenHostsAccepted {
		if _, err := listenAddr(h); err != nil {
			t.Errorf("listen host %q refused: %v", h, err)
		}
	}
	for _, h := range listenHostsRefused {
		if a, err := listenAddr(h); err == nil {
			t.Errorf("listen host %q accepted as %v, want refused", h, a)
		}
	}
}

func TestListenHostRefusedBeforeAnySocket(t *testing.T) {
	for _, h := range listenHostsRefused {
		bound := false
		bind := func(string, int) (net.Listener, error) { bound = true; return fakeListener{}, nil }
		_, err := listenWith(h, 0, bind)
		if bound {
			t.Errorf("listen host %q: a bind was attempted, want a refusal before any socket", h)
		}
		if err == nil || !strings.Contains(err.Error(), "not a literal IP address") {
			t.Errorf("listen host %q: err = %v, want one naming it as not a literal IP address", h, err)
		}
	}
	// The real bind path refuses too, for a caller that reaches it directly.
	if _, err := bindTCP("localhost", 0); err == nil {
		t.Error("bindTCP bound localhost, want a refusal")
	}
}

func TestEmptyListenHostIsUnset(t *testing.T) {
	var tried []string
	bind := func(h string, _ int) (net.Listener, error) { tried = append(tried, h); return fakeListener{}, nil }
	if _, err := listenWith("", 0, bind); err != nil || len(tried) != 1 || tried[0] != "::" {
		t.Fatalf("empty listen host: bound %q, err %v; want [::] as for unset", tried, err)
	}
}

// fakeListener stands in for a bound listener behind the bind seam.
type fakeListener struct{ net.Listener }
