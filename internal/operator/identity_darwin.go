//go:build darwin

package operator

import (
	"net"
	"os/user"
	"strconv"

	"golang.org/x/sys/unix"
)

// resolvePeerIdentity reads the kernel-captured LOCAL_PEERCRED credentials of
// one Unix socket peer on macOS. The peer supplies its UID and group list; the
// local account database supplies the primary and supplementary groups used by
// the operator registry.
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
		cred, credErr := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if credErr != nil {
			denied = errPeerIdentityUnavailable
			return
		}
		identity.UID = cred.Uid
		for i := 0; i < int(cred.Ngroups) && i < len(cred.Groups); i++ {
			identity.Groups = appendUniqueGID(identity.Groups, cred.Groups[i])
		}
		account, lookupErr := user.LookupId(strconv.FormatUint(uint64(cred.Uid), 10))
		if lookupErr != nil {
			return
		}
		if gid, parseErr := strconv.ParseUint(account.Gid, 10, 32); parseErr == nil {
			identity.GID = uint32(gid)
			identity.Groups = appendUniqueGID(identity.Groups, uint32(gid))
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
