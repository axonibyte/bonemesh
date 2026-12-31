//go:build !unix && !windows

package node

import "errors"

// setListenerSockopts: this platform exposes no setsockopt, so the options
// protocol.md §3.1 requires cannot be set and a listen fails rather than
// quietly running with the runtime's defaults.
func setListenerSockopts(uintptr, bool) error { return errors.ErrUnsupported }

func isNoIPv6(error) bool { return false }
