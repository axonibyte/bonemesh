//go:build unix

package node

import (
	"errors"
	"syscall"
)

// setListenerSockopts sets SO_REUSEADDR on, and on an IPv6 socket clears
// IPV6_V6ONLY so it accepts IPv4 peers as v4-mapped (protocol.md §3.1).
func setListenerSockopts(fd uintptr, v6 bool) error {
	if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
		return err
	}
	if v6 {
		return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 0)
	}
	return nil
}

// socketOpen creates a TCP socket, close-on-exec, for listenTCP. The fork lock
// is held so no child started meanwhile inherits it (not every Unix has
// SOCK_CLOEXEC, so it is set after creation, as Go's own net does there).
func socketOpen(v6 bool) (uintptr, error) {
	family := syscall.AF_INET
	if v6 {
		family = syscall.AF_INET6
	}
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fd, err := syscall.Socket(family, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err != nil {
		return 0, err
	}
	syscall.CloseOnExec(fd)
	return uintptr(fd), nil
}

func socketBind(fd uintptr, sa syscall.Sockaddr) error { return syscall.Bind(int(fd), sa) }

func socketListen(fd uintptr, backlog int) error { return syscall.Listen(int(fd), backlog) }

// isNoIPv6 reports whether binding `::` failed because the host has no IPv6,
// the only condition under which an unset listen host falls back to 0.0.0.0
// (protocol.md §3.1): EAFNOSUPPORT, EADDRNOTAVAIL, or EPROTONOSUPPORT, which
// is what a FreeBSD jail without ip6 returns from socket(AF_INET6).
func isNoIPv6(err error) bool {
	return errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL) ||
		errors.Is(err, syscall.EPROTONOSUPPORT)
}
