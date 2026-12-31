package node

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"
)

// Socket behavior, protocol.md §3.1: a peer must not be able to tell which
// language a node is written in from how its sockets behave, so every option
// below is set explicitly rather than inherited from Go's runtime, whose
// defaults differ from the spec's (it turns on a 15 s keepalive, and its
// resolver dial divides the deadline between addresses and races families).

// dialTimeout is the one deadline that covers a whole dial, resolve included.
const dialTimeout = 5 * time.Second

// Listen backlog: §3.1 requires every implementation to request 65535. Go's
// net package offers no way to pass one: it always requests
// listenerBacklog(), which is the kernel's own maximum (kern.ipc.soacceptqueue
// on FreeBSD, net.core.somaxconn on Linux, kern.ipc.somaxconn on Darwin)
// truncated to 65535 (go1.26 net/sock_bsd.go and net/sock_linux.go,
// maxListenerBacklog). The kernel caps a 65535 request at that same maximum,
// so the queue Go ends with is the queue a 65535 request gets. The one
// divergence is Go's own fallback: if the sysctl cannot be read it requests
// syscall.SOMAXCONN (128). Not readable back from a socket portably, so the
// interop tier, not a unit test, is where it is observed.

// listen binds the node's listener per §3.1: host as given when set, else `::`
// dual-stack, falling back to 0.0.0.0 only when the host has no IPv6.
func listen(host string, port int) (net.Listener, error) {
	return listenWith(host, port, bindTCP)
}

// listenWith is listen with the bind step as a seam, so the fallback decision
// is testable without a host that lacks IPv6.
func listenWith(host string, port int, bind func(host string, port int) (net.Listener, error)) (net.Listener, error) {
	if host != "" {
		return bind(host, port) // a caller's address never falls back
	}
	l, err := bind("::", port)
	if err != nil && isNoIPv6(err) {
		return bind("0.0.0.0", port)
	}
	return l, err
}

// bindTCP binds one listening socket. An address literal fixes the family
// ("tcp4"/"tcp6"): Go's plain "tcp" listen silently binds 0.0.0.0 for `::` on
// a host without IPv6, which would be a fallback the caller never asked for.
func bindTCP(host string, port int) (net.Listener, error) {
	network := "tcp"
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Is4() || a.Is4In6() {
			network = "tcp4"
		} else {
			network = "tcp6"
		}
	}
	lc := net.ListenConfig{KeepAlive: -1, Control: listenerControl}
	return lc.Listen(context.Background(), network, net.JoinHostPort(host, strconv.Itoa(port)))
}

// listenerControl runs on the listening socket after it is created and before
// it is bound: SO_REUSEADDR on, and on an IPv6 socket IPV6_V6ONLY off (Go's
// "tcp6" sets it on, and FreeBSD defaults it on).
func listenerControl(network, _ string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		serr = setListenerSockopts(fd, network == "tcp6")
	})
	if err != nil {
		return err
	}
	if serr != nil {
		return fmt.Errorf("listener socket options: %w", serr)
	}
	return nil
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

// dialWith resolves host, then tries each address in the resolver's order, one
// at a time, never racing two. One deadline covers the whole dial and each
// attempt is handed all that remains of it.
func dialWith(host string, port int, timeout time.Duration, resolve resolveFunc, connect connectFunc) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	addrs, err := resolve(ctx, host)
	if err != nil {
		return nil, err
	}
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

// resolveHost returns host's addresses in the resolver's order. A literal
// address resolves to itself without a lookup.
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
