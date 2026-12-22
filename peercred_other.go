//go:build !linux

package gateway

import "net"

// peerUID is only known on Linux.
func peerUID(net.Conn) (uint32, bool) { return 0, false }
