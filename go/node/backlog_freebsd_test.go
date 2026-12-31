package node

import (
	"net"
	"syscall"
	"testing"
)

// listenQueueLimit reads the listening socket's queue limit (so_qlimit, via
// SO_LISTENQLIMIT) and the host maximum it is capped at
// (kern.ipc.soacceptqueue).
func listenQueueLimit(t *testing.T, l net.Listener) (limit, hostMax int, why string) {
	t.Helper()
	max, err := syscall.SysctlUint32("kern.ipc.soacceptqueue")
	if err != nil {
		return 0, 0, "sysctl kern.ipc.soacceptqueue: " + err.Error()
	}
	return sockopt(t, l.(*net.TCPListener), syscall.SOL_SOCKET, syscall.SO_LISTENQLIMIT), int(max), ""
}
