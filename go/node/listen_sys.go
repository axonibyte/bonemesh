//go:build unix || windows

package node

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
)

// sysListen is the listen(2) step, a seam so a test can see the backlog this
// package asks for, which no socket reports back on every platform.
var sysListen = socketListen

// listenTCP creates, configures, binds and listens one TCP socket at ap with
// the §3.1 options and backlog, and wraps it as a *net.TCPListener. Errors
// read as Go's own listen errors do, so isNoIPv6 and errors.Is see the errno.
func listenTCP(ap netip.AddrPort) (net.Listener, error) {
	v6 := ap.Addr().Is6()
	network := "tcp4"
	if v6 {
		network = "tcp6"
	}
	opErr := func(err error) error {
		return &net.OpError{Op: "listen", Net: network, Addr: net.TCPAddrFromAddrPort(ap), Err: err}
	}
	sa := sockaddr(ap)
	fd, err := socketOpen(v6)
	if err != nil {
		return nil, opErr(os.NewSyscallError("socket", err))
	}
	// f owns fd from here. net.FileListener takes a duplicate, so f is closed
	// whatever happens. On Windows that close is a CloseHandle rather than a
	// closesocket (os has no public way to mark a handle as a socket); with the
	// base Winsock provider a socket handle is an ordinary file handle, and the
	// duplicate keeps the listening socket open.
	f := os.NewFile(fd, "bonemesh-listener")
	defer f.Close()
	if err := setListenerSockopts(fd, v6); err != nil {
		return nil, opErr(fmt.Errorf("listener socket options: %w", err))
	}
	if err := socketBind(fd, sa); err != nil {
		return nil, opErr(os.NewSyscallError("bind", err))
	}
	if err := sysListen(fd, listenBacklog); err != nil {
		return nil, opErr(os.NewSyscallError("listen", err))
	}
	return net.FileListener(f)
}

// sockaddr is ap as a syscall address. A listen host never has a zone
// (listenAddr refuses one), so none is carried.
func sockaddr(ap netip.AddrPort) syscall.Sockaddr {
	a := ap.Addr()
	if a.Is4() {
		return &syscall.SockaddrInet4{Port: int(ap.Port()), Addr: a.As4()}
	}
	return &syscall.SockaddrInet6{Port: int(ap.Port()), Addr: a.As16()}
}
