package node

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"
)

// Socket behavior, protocol.md §3.1: a peer must not be able to tell which
// language a node is written in from how its sockets behave, so every option
// below is set explicitly rather than inherited from Go's runtime, whose
// defaults differ from the spec's (it turns on a 15 s keepalive, and its
// resolver dial divides the deadline between addresses and races families).

// dialTimeout is the one deadline that covers a whole dial, resolve included.
const dialTimeout = 5 * time.Second

// listenBacklog is the backlog §3.1 requires every implementation to request;
// the kernel caps it at its own maximum (somaxconn, kern.ipc.soacceptqueue).
//
// Go's net package offers no way to pass a backlog. It requests the kernel
// maximum it reads from sysctl, truncated to 65535, falls back to
// syscall.SOMAXCONN (128) when it cannot read it, and on Windows always asks
// for SOMAXCONN (0x7fffffff, "a reasonable maximum"). So the listener is
// built here instead: socket, options, bind and listen(fd, 65535) through
// syscalls, then handed to net.FileListener, which gives an ordinary
// *net.TCPListener on the runtime's poller (Windows included since go1.26).
const listenBacklog = 65535

// listen binds the node's listener per §3.1: host as given when set, else `::`
// dual-stack, falling back to 0.0.0.0 only when the host has no IPv6.
func listen(host string, port int) (net.Listener, error) {
	return listenWith(host, port, bindTCP)
}

// listenWith is listen with the bind step as a seam, so the fallback decision
// is testable without a host that lacks IPv6.
func listenWith(host string, port int, bind func(host string, port int) (net.Listener, error)) (net.Listener, error) {
	if host != "" {
		// Refused before any socket is made: a listen host is a literal.
		if _, err := listenAddr(host); err != nil {
			return nil, err
		}
		return bind(host, port) // a caller's address never falls back
	}
	l, err := bind("::", port)
	if err != nil && isNoIPv6(err) {
		return bind("0.0.0.0", port)
	}
	return l, err
}

// listenAddr reads a listen host per §3.1: a literal IPv4 or IPv6 address,
// never a name, with no zone and not IPv4-mapped. netip.ParseAddr already
// refuses brackets, spaces, shorthand IPv4 (127.1) and leading zeros.
func listenAddr(host string) (netip.Addr, error) {
	a, err := netip.ParseAddr(host)
	if err != nil || a.Zone() != "" || a.Is4In6() {
		return netip.Addr{}, fmt.Errorf("listen host %q is not a literal IP address (protocol.md 3.1: a listen host is never resolved)", host)
	}
	return a, nil
}

// bindTCP binds one listening socket. The literal fixes the family, so `::` on
// a host without IPv6 fails rather than quietly binding 0.0.0.0, which would be
// a fallback the caller never asked for.
func bindTCP(host string, port int) (net.Listener, error) {
	a, err := listenAddr(host)
	if err != nil {
		return nil, err
	}
	return listenTCP(netip.AddrPortFrom(a, uint16(port)))
}

// tuneConn sets the two per-connection options on an accepted or dialed
// socket: TCP_NODELAY on (frames are whole lines written at once) and
// SO_KEEPALIVE off (liveness is the protocol's own probe, §7).
func tuneConn(c net.Conn) error {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return fmt.Errorf("socket options: %T is not a TCP connection", c)
	}
	if err := tc.SetNoDelay(true); err != nil {
		return err
	}
	return tc.SetKeepAlive(false)
}

type resolveFunc func(ctx context.Context, host string) ([]string, error)
type connectFunc func(ctx context.Context, addr string) (net.Conn, error)

// dialPeer dials host:port per §3.1.
func dialPeer(host string, port int) (net.Conn, error) {
	return dialWith(host, port, dialTimeout, resolveHost, connectAddr)
}

// dialWith resolves host, puts the answers in the §3.1 dial order, then tries
// each address one at a time, never racing two. One deadline covers the whole
// dial and each attempt is handed all that remains of it.
func dialWith(host string, port int, timeout time.Duration, resolve resolveFunc, connect connectFunc) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	addrs, err := resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	addrs = dialOrder(addrs)
	if len(addrs) == 0 {
		return nil, &net.DNSError{Err: "no addresses", Name: host, IsNotFound: true}
	}
	var firstErr error
	for _, a := range addrs {
		if err := ctx.Err(); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			break
		}
		c, err := connect(ctx, net.JoinHostPort(a, strconv.Itoa(port)))
		if err == nil {
			return c, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return nil, firstErr
}

// dialOrder is the §3.1 dial order, computed from the set alone: duplicates
// removed, IPv6 first, then IPv4, each group ascending by address bytes. The
// resolver's own order is not used (Go's pure-Go resolver sorts by its own RFC
// 6724 table, other runtimes by host policy), so every port dials alike.
// Addresses differing only in zone keep their relative order (a stable sort).
// Text that is not an address, which no resolver returns, goes last as given.
func dialOrder(addrs []string) []string {
	var ips []netip.Addr
	var rest []string
	seen := map[netip.Addr]bool{}
	for _, s := range addrs {
		a, err := netip.ParseAddr(s)
		if err != nil {
			rest = append(rest, s)
			continue
		}
		if !seen[a] {
			seen[a] = true
			ips = append(ips, a)
		}
	}
	slices.SortStableFunc(ips, func(x, y netip.Addr) int {
		if x.Is4() != y.Is4() {
			if x.Is4() {
				return 1 // IPv4 after IPv6
			}
			return -1
		}
		xb, yb := x.As16(), y.As16()
		return bytes.Compare(xb[:], yb[:])
	})
	out := make([]string, 0, len(ips)+len(rest))
	for _, a := range ips {
		out = append(out, a.String())
	}
	return append(out, rest...)
}

// resolveHost returns host's addresses as the resolver gave them; dialWith
// orders them. A literal address resolves to itself without a lookup.
func resolveHost(ctx context.Context, host string) ([]string, error) {
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = ip.String() // keeps an IPv6 zone
	}
	return out, nil
}

// connectAddr dials one literal address. With a single address Go's dialer
// neither races families nor divides the deadline, so the attempt gets all of
// ctx's remaining time. KeepAlive -1 stops the runtime enabling keepalive;
// tuneConn then sets both options explicitly.
func connectAddr(ctx context.Context, addr string) (net.Conn, error) {
	d := net.Dialer{KeepAlive: -1}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if err := tuneConn(c); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}
