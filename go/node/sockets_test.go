//go:build unix

// Socket behavior (protocol.md §3.1): every implementation sets the same socket
// options explicitly rather than inheriting its runtime's defaults. Go's runtime
// turns on TCP_NODELAY and a 15 s keepalive on every connection, and its
// resolver dial divides the deadline between addresses and races families, so
// each of those is pinned here against real sockets wherever a real socket can
// show it, and through a seam only where it cannot (a host lacking IPv6, an
// interleaving of dial attempts).
//
// The listen backlog is backlog_test.go's.
// Unix-only because the oracles read options back with getsockopt.
package node

import (
	"context"
	"errors"
	"net"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// sockopt reads an integer socket option back from a live socket. BSDs report a
// set boolean option as its flag bit rather than 1, so callers compare with 0.
func sockopt(t *testing.T, sc syscall.Conn, level, opt int) int {
	t.Helper()
	rc, err := sc.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var v int
	var gerr error
	if err := rc.Control(func(fd uintptr) { v, gerr = syscall.GetsockoptInt(int(fd), level, opt) }); err != nil {
		t.Fatal(err)
	}
	if gerr != nil {
		t.Fatalf("getsockopt(%d, %d): %v", level, opt, gerr)
	}
	return v
}

// hostHasIPv6 reports whether this host can bind an IPv6 socket at all. It is
// probed independently of the code under test (a plain tcp6 listen on ::1), so
// the answer never comes from the predicate being checked.
func hostHasIPv6() bool {
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		return false
	}
	l.Close()
	return true
}

func startWithHost(t *testing.T, host string) (*Node, error) {
	t.Helper()
	rootPub, rootPriv := rootKeys(t)
	cfg := cfgFor(t, rootPub, rootPriv, "alpha")
	cfg.ListenHost = host
	return Start(cfg, 0)
}

func listenerAddr(n *Node) *net.TCPAddr { return n.listener.Addr().(*net.TCPAddr) }

func dialOK(t *testing.T, addr string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	c.Close()
}

// SO_REUSEADDR is on, on the listening socket, whatever host it binds.
func TestListenerSetsReuseAddr(t *testing.T) {
	for _, host := range []string{"", "127.0.0.1"} {
		n, err := startWithHost(t, host)
		if err != nil {
			t.Fatalf("listen host %q: %v", host, err)
		}
		if v := sockopt(t, n.listener.(*net.TCPListener), syscall.SOL_SOCKET, syscall.SO_REUSEADDR); v == 0 {
			t.Errorf("listen host %q: SO_REUSEADDR is off on the listening socket", host)
		}
		n.Kill()
	}
}

// The default listen host is the spec's whole rule for the host the test runs
// on: `::` with IPV6_V6ONLY cleared, accepting both families, where the host
// has IPv6; `0.0.0.0` where it has none. It never skips: each host gets the
// half of the rule that applies to it, and the log says which half ran.
func TestDefaultListenHostIsDualStackOrIPv4WithoutIPv6(t *testing.T) {
	n, err := startWithHost(t, "")
	if err != nil {
		t.Fatal(err)
	}
	defer n.Kill()
	a := listenerAddr(n)
	port := strconv.Itoa(a.Port)
	if hostHasIPv6() {
		t.Log("host has IPv6: asserting a dual-stack :: listener")
		if !a.IP.Equal(net.IPv6unspecified) || a.IP.To4() != nil {
			t.Fatalf("default listener bound %v, want ::", a.IP)
		}
		if v := sockopt(t, n.listener.(*net.TCPListener), syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY); v != 0 {
			t.Fatalf("IPV6_V6ONLY is %d on the default listener, want 0", v)
		}
		dialOK(t, net.JoinHostPort("127.0.0.1", port))
		dialOK(t, net.JoinHostPort("::1", port))
		return
	}
	t.Log("host has no IPv6: asserting the 0.0.0.0 fallback")
	if !a.IP.Equal(net.IPv4zero) {
		t.Fatalf("default listener bound %v on a host without IPv6, want 0.0.0.0", a.IP)
	}
	dialOK(t, net.JoinHostPort("127.0.0.1", port))
}

// An IPv4 listen host binds IPv4 only: the bound address is exactly that one,
// and where the host has IPv6 a dial to ::1 on the same port is refused.
func TestIPv4ListenHostBindsIPv4Only(t *testing.T) {
	n, err := startWithHost(t, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer n.Kill()
	a := listenerAddr(n)
	if !a.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("listener bound %v, want 127.0.0.1", a.IP)
	}
	port := strconv.Itoa(a.Port)
	dialOK(t, net.JoinHostPort("127.0.0.1", port))
	if hostHasIPv6() {
		_, err := net.DialTimeout("tcp", net.JoinHostPort("::1", port), 2*time.Second)
		if !errors.Is(err, syscall.ECONNREFUSED) {
			t.Fatalf("dial ::1 to an IPv4-only listener: got %v, want connection refused", err)
		}
	} else {
		t.Log("host has no IPv6: the ::1 refusal half is not observable here")
	}
}

// A listen host the caller set is bound as given or the start fails; it never
// falls back. 192.0.2.1 (TEST-NET-1) is assigned to no interface, so binding it
// fails with EADDRNOTAVAIL, the very errno that triggers the fallback for an
// unset host. On a host without IPv6 an explicit `::` must fail as well: Go's
// own "tcp" listen silently binds 0.0.0.0 for it, which is exactly the
// fallback the spec forbids for an address the caller chose.
func TestExplicitListenHostNeverFallsBack(t *testing.T) {
	hosts := []string{"192.0.2.1"}
	if !hostHasIPv6() {
		hosts = append(hosts, "::")
	}
	for _, host := range hosts {
		n, err := startWithHost(t, host)
		if err == nil {
			t.Errorf("listen host %q: started bound to %v, want a failed start", host, listenerAddr(n).IP)
			n.Kill()
			continue
		}
		// Listed here rather than asking isNoIPv6, so the oracle is not the
		// predicate under test.
		if !errors.Is(err, syscall.EADDRNOTAVAIL) && !errors.Is(err, syscall.EAFNOSUPPORT) &&
			!errors.Is(err, syscall.EPROTONOSUPPORT) {
			t.Errorf("listen host %q: failed with %v, want the bind error itself", host, err)
		}
	}
}

// The fallback decision, through the bind seam so the no-IPv6 case is testable
// on any host: only an unset host falls back, only to 0.0.0.0, and only when
// `::` fails for want of IPv6.
func TestListenFallbackOnlyWhenUnsetAndNoIPv6(t *testing.T) {
	noV6 := func(errno syscall.Errno) error {
		return &net.OpError{Op: "listen", Net: "tcp6", Err: os.NewSyscallError("bind", errno)}
	}
	cases := []struct {
		name     string
		host     string
		v6err    error // what binding the first host returns
		wantHost []string
		wantErr  bool
	}{
		{"unset, EAFNOSUPPORT", "", noV6(syscall.EAFNOSUPPORT), []string{"::", "0.0.0.0"}, false},
		{"unset, EADDRNOTAVAIL", "", noV6(syscall.EADDRNOTAVAIL), []string{"::", "0.0.0.0"}, false},
		{"unset, EPROTONOSUPPORT", "", noV6(syscall.EPROTONOSUPPORT), []string{"::", "0.0.0.0"}, false},
		{"unset, EADDRINUSE", "", noV6(syscall.EADDRINUSE), []string{"::"}, true},
		{"unset, EACCES", "", noV6(syscall.EACCES), []string{"::"}, true},
		{"unset, ok", "", nil, []string{"::"}, false},
		{"explicit ::, EAFNOSUPPORT", "::", noV6(syscall.EAFNOSUPPORT), []string{"::"}, true},
		{"explicit ::, EADDRNOTAVAIL", "::", noV6(syscall.EADDRNOTAVAIL), []string{"::"}, true},
		{"explicit ::, EPROTONOSUPPORT", "::", noV6(syscall.EPROTONOSUPPORT), []string{"::"}, true},
		{"explicit v4, EADDRNOTAVAIL", "192.0.2.1", noV6(syscall.EADDRNOTAVAIL), []string{"192.0.2.1"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var tried []string
			bind := func(host string, port int) (net.Listener, error) {
				tried = append(tried, host)
				if len(tried) == 1 && tc.v6err != nil {
					return nil, tc.v6err
				}
				return fakeListener{}, nil
			}
			_, err := listenWith(tc.host, 0, bind)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if len(tried) != len(tc.wantHost) {
				t.Fatalf("bound %q, want %q", tried, tc.wantHost)
			}
			for i := range tried {
				if tried[i] != tc.wantHost[i] {
					t.Fatalf("bound %q, want %q", tried, tc.wantHost)
				}
			}
		})
	}
}

// waitLink waits until n has a registered link to peer and returns its socket.
func waitLink(t *testing.T, n *Node, peer string) *net.TCPConn {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		n.mu.Lock()
		lk := n.links[peer]
		n.mu.Unlock()
		if lk != nil {
			return lk.conn.(*net.TCPConn)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s never registered a link to %s", n.cfg.Label, peer)
	return nil
}

// sessionPair connects alpha to beta through the real Connect and accept paths
// and returns alpha's dialed socket and beta's accepted one.
func sessionPair(t *testing.T) (dialed, accepted *net.TCPConn) {
	t.Helper()
	rootPub, rootPriv := rootKeys(t)
	alpha, err := Start(cfgFor(t, rootPub, rootPriv, "alpha"), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { alpha.Kill() })
	beta, err := Start(cfgFor(t, rootPub, rootPriv, "beta"), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { beta.Kill() })
	if _, err := alpha.Connect("127.0.0.1", beta.Port()); err != nil {
		t.Fatal(err)
	}
	return waitLink(t, alpha, "beta"), waitLink(t, beta, "alpha")
}

func assertNoDelayNoKeepalive(t *testing.T, c *net.TCPConn, which string) {
	t.Helper()
	if v := sockopt(t, c, syscall.IPPROTO_TCP, syscall.TCP_NODELAY); v == 0 {
		t.Errorf("%s socket: TCP_NODELAY is off", which)
	}
	if v := sockopt(t, c, syscall.SOL_SOCKET, syscall.SO_KEEPALIVE); v != 0 {
		t.Errorf("%s socket: SO_KEEPALIVE is on (%d)", which, v)
	}
}

func TestDialedSocketNoDelayNoKeepalive(t *testing.T) {
	dialed, _ := sessionPair(t)
	assertNoDelayNoKeepalive(t, dialed, "dialed")
}

func TestAcceptedSocketNoDelayNoKeepalive(t *testing.T) {
	_, accepted := sessionPair(t)
	assertNoDelayNoKeepalive(t, accepted, "accepted")
}

// fakeConnector records each dial attempt: its address, the deadline it was
// given, and how many attempts were in flight at once.
type fakeConnector struct {
	mu        sync.Mutex
	tried     []string
	deadlines []time.Time
	inflight  atomic.Int32
	maxIn     atomic.Int32
	succeed   string        // the address that connects; every other one fails
	hold      time.Duration // how long a failing attempt takes
	waitDone  string        // an address that blocks until its context ends
}

func (f *fakeConnector) connect(ctx context.Context, addr string) (net.Conn, error) {
	in := f.inflight.Add(1)
	defer f.inflight.Add(-1)
	for {
		m := f.maxIn.Load()
		if in <= m || f.maxIn.CompareAndSwap(m, in) {
			break
		}
	}
	d, _ := ctx.Deadline()
	f.mu.Lock()
	f.tried = append(f.tried, addr)
	f.deadlines = append(f.deadlines, d)
	f.mu.Unlock()
	if addr == f.waitDone {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	time.Sleep(f.hold)
	if addr == f.succeed {
		c, _ := net.Pipe()
		return c, nil
	}
	return nil, syscall.ECONNREFUSED
}

func fixedResolve(addrs ...string) resolveFunc {
	return func(context.Context, string) ([]string, error) { return addrs, nil }
}

// The dial order (§3.1) depends only on the set the resolver gave: duplicates
// removed, IPv6 first, then IPv4, each ascending by address bytes, so
// 192.0.2.2 comes before 192.0.2.10 where a text sort would not. The same set
// is in every port's suite, written out rather than shared. The dial tries
// that order one at a time, never two at once, and stops at the first that
// connects.
func TestDialTriesTheSpecOrderOneAtATime(t *testing.T) {
	f := &fakeConnector{succeed: "192.0.2.10:7", hold: 5 * time.Millisecond}
	c, err := dialWith("peer", 7, time.Second, fixedResolve(
		"192.0.2.2", "2001:db8::2", "192.0.2.10", "2001:db8::1", "192.0.2.2", "10.0.0.1", "2001:db8::1", "::1"),
		f.connect)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	want := []string{"[::1]:7", "[2001:db8::1]:7", "[2001:db8::2]:7", "10.0.0.1:7", "192.0.2.2:7", "192.0.2.10:7"}
	if !slices.Equal(f.tried, want) {
		t.Fatalf("tried %q, want %q", f.tried, want)
	}
	if m := f.maxIn.Load(); m != 1 {
		t.Fatalf("%d dial attempts were in flight at once, want 1", m)
	}
}

// One deadline covers the whole dial, resolve included, and every attempt may
// use all that remains of it: no attempt is given a divided share.
func TestDialGivesEveryAttemptTheWholeRemainingDeadline(t *testing.T) {
	f := &fakeConnector{succeed: "192.0.2.3:7", hold: 10 * time.Millisecond}
	var resolveDeadline time.Time
	resolve := func(ctx context.Context, _ string) ([]string, error) {
		resolveDeadline, _ = ctx.Deadline()
		return []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}, nil
	}
	before := time.Now()
	c, err := dialWith("peer", 7, dialTimeout, resolve, f.connect)
	after := time.Now()
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if resolveDeadline.Before(before.Add(dialTimeout)) || resolveDeadline.After(after.Add(dialTimeout)) {
		t.Fatalf("resolve deadline %v is not start+%v", resolveDeadline, dialTimeout)
	}
	if len(f.deadlines) != 3 {
		t.Fatalf("%d attempts, want 3", len(f.deadlines))
	}
	for i, d := range f.deadlines {
		if !d.Equal(resolveDeadline) {
			t.Fatalf("attempt %d deadline %v, want the dial's one deadline %v", i, d, resolveDeadline)
		}
	}
}

// Once the deadline has passed no further address is tried, and the dial fails.
func TestDialStopsWhenTheDeadlinePasses(t *testing.T) {
	f := &fakeConnector{waitDone: "192.0.2.1:7", succeed: "192.0.2.2:7"}
	_, err := dialWith("peer", 7, 50*time.Millisecond, fixedResolve("192.0.2.1", "192.0.2.2"), f.connect)
	if err == nil {
		t.Fatal("dial succeeded after its deadline had passed")
	}
	if len(f.tried) != 1 {
		t.Fatalf("tried %q after the deadline passed, want only the first", f.tried)
	}
}
