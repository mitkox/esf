//go:build linux

package factory

import (
	"net"
	"os"
	"syscall"
)

func init() {
	setOrderGatewayPeerCheck(checkV2GatewayPeerLinux)
}

// checkV2GatewayPeerLinux requires the connecting process to run as the same
// effective user as the coordinator. The kernel captures SO_PEERCRED when the
// peer connects, so the identity cannot be forged by the caller.
func checkV2GatewayPeerLinux(conn net.Conn) error {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return errV2GatewayPeerUnavailable
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return errV2GatewayPeer
	}
	var denied error
	if err = raw.Control(func(fd uintptr) {
		cred, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if err != nil {
			denied = errV2GatewayPeerUnavailable
			return
		}
		if int(cred.Uid) != os.Geteuid() {
			denied = errV2GatewayPeer
		}
	}); err != nil {
		return errV2GatewayPeer
	}
	return denied
}
