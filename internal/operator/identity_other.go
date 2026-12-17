//go:build !linux && !darwin

package operator

import "net"

// resolvePeerIdentity denies by default on platforms without kernel peer
// credentials. An explicit per-operator credential model can be layered in
// later without silently trusting an unverified local connection.
func resolvePeerIdentity(net.Conn) (PeerIdentity, error) {
	return PeerIdentity{}, errPeerIdentityUnavailable
}
