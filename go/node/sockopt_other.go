//go:build !unix && !windows

package node

import (
	"errors"
	"net"
	"net/netip"
)

// listenTCP: this platform exposes no socket calls to build a listener with,
// so the options and backlog protocol.md §3.1 requires cannot be set and a
// listen fails rather than quietly running with the runtime's defaults.
func listenTCP(ap netip.AddrPort) (net.Listener, error) {
	return nil, &net.OpError{Op: "listen", Net: "tcp", Addr: net.TCPAddrFromAddrPort(ap), Err: errors.ErrUnsupported}
}

func isNoIPv6(error) bool { return false }
