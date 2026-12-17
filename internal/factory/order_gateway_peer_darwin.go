//go:build darwin

package factory

import (
	"net"
	"os"

	"golang.org/x/sys/unix"
)

func init() {
	setOrderGatewayPeerCheck(checkV2GatewayPeerDarwin)
}

// checkV2GatewayPeerDarwin requires the connecting process to run as the same
// effective user as the coordinator. macOS reports the kernel-captured peer
// UID through LOCAL_PEERCRED, so the identity cannot be forged by the caller.
func checkV2GatewayPeerDarwin(conn net.Conn) error {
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
		cred, credErr := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if credErr != nil {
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
