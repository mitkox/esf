//go:build linux

package operator

import (
	"net"
	"os/user"
	"strconv"
	"syscall"
)

// resolvePeerIdentity reads the kernel-captured SO_PEERCRED credentials of one
// Unix socket peer. The UID and GID cannot be forged by the connecting
// process, and supplementary groups are read from the local account database
// so a group-owned operator socket works without a same-UID shortcut.
func resolvePeerIdentity(conn net.Conn) (PeerIdentity, error) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return PeerIdentity{}, errPeerIdentityUnavailable
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return PeerIdentity{}, errPeerIdentityUnavailable
	}
	var (
		identity PeerIdentity
		denied   error
	)
	if err = raw.Control(func(fd uintptr) {
		cred, credErr := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if credErr != nil {
			denied = errPeerIdentityUnavailable
			return
		}
		identity.UID, identity.GID = cred.Uid, cred.Gid
		identity.Groups = appendUniqueGID(identity.Groups, cred.Gid)
		account, lookupErr := user.LookupId(strconv.FormatUint(uint64(cred.Uid), 10))
		if lookupErr != nil {
			return
		}
		groupIDs, groupErr := account.GroupIds()
		if groupErr != nil {
			return
		}
		for _, value := range groupIDs {
			gid, parseErr := strconv.ParseUint(value, 10, 32)
			if parseErr != nil {
				continue
			}
			identity.Groups = appendUniqueGID(identity.Groups, uint32(gid))
		}
	}); err != nil {
		return PeerIdentity{}, errPeerIdentityUnavailable
	}
	if denied != nil {
		return PeerIdentity{}, denied
	}
	return identity, nil
}
