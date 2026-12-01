//go:build !linux

package agent

import (
	"errors"
	"net"
)

// PeerUID needs SO_PEERCRED, which only Linux has.
func PeerUID(*net.UnixConn) (uint32, error) {
	return 0, errors.New("peer credentials need Linux")
}
