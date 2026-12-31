//go:build (unix || windows) && !freebsd && !(linux && !386)

package node

import (
	"net"
	"testing"
)

// listenQueueLimit: this platform does not report a listening socket's queue
// limit to its owner (Darwin, the other BSDs, Windows), so only the listen(2)
// seam is checked here.
func listenQueueLimit(*testing.T, net.Listener) (int, int, string) {
	return 0, 0, "the platform does not report a listening socket's queue limit"
}
