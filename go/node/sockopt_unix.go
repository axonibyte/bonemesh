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

// isNoIPv6 reports whether binding `::` failed because the host has no IPv6,
// the only condition under which an unset listen host falls back to 0.0.0.0
// (protocol.md §3.1): EAFNOSUPPORT, EADDRNOTAVAIL, or EPROTONOSUPPORT, which
// is what a FreeBSD jail without ip6 returns from socket(AF_INET6).
func isNoIPv6(err error) bool {
	return errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL) ||
		errors.Is(err, syscall.EPROTONOSUPPORT)
}
