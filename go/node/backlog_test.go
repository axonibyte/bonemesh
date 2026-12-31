//go:build unix || windows

// Listen backlog (protocol.md §3.1): every implementation requests 65535 and
// lets the kernel cap it. Go's own listen requests what it reads from sysctl,
// or 128 when it cannot read it, or SOMAXCONN on Windows (#18), so the node
// builds its listener itself.
//
// Two oracles. The listen(2) seam shows the request itself, on every platform
// and whatever the host's maximum; the kernel's own record of the queue limit
// shows the request reached the socket, where a platform exposes it (FreeBSD's
// SO_LISTENQLIMIT, Linux's TCP_INFO on a listening socket). What the second
// does not prove alone: on a host whose maximum Go's sysctl read gets right,
// the stdlib listener ends with the same limit, so only the seam tells the
// two paths apart there.
package node

import "testing"

func TestListenRequestsBacklog65535(t *testing.T) {
	var asked []int
	real := sysListen
	sysListen = func(fd uintptr, n int) error {
		asked = append(asked, n)
		return real(fd, n)
	}
	t.Cleanup(func() { sysListen = real })

	for _, host := range []string{"", "127.0.0.1"} {
		asked = nil
		l, err := listen(host, 0)
		if err != nil {
			t.Fatalf("listen host %q: %v", host, err)
		}
		// The literal, not listenBacklog: the spec's number is the oracle.
		if len(asked) != 1 || asked[0] != 65535 {
			l.Close()
			t.Fatalf("listen host %q: listen(2) asked for backlogs %v, want exactly [65535]", host, asked)
		}
		limit, hostMax, why := listenQueueLimit(t, l)
		if why != "" {
			t.Logf("listen host %q: kernel queue limit not observable here: %s", host, why)
		} else if want := min(65535, hostMax); limit != want {
			t.Errorf("listen host %q: kernel queue limit %d, want min(65535, host maximum %d) = %d",
				host, limit, hostMax, want)
		}
		l.Close()
	}
}
