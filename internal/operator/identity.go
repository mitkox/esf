// Package operator implements the first-party local operator gateway. It
// authenticates distinct local principals over a group-owned private Unix
// socket, issues short-lived per-operator browser sessions, signs gateway
// artifacts with keys kept outside ESF, and proxies read-only console requests
// with fresh gateway-signed assertions.
package operator

import (
	"errors"
	"net"
	"strings"
	"unicode"

	"github.com/mitkox/esf/internal/factory"
)

// Operator socket peer-identity refusals. A refusal is reported to the CLI as
// a stable class and never carries a key, token, bearer or private byte.
var (
	errPeerIdentityUnavailable = errors.New("operator peer identity is unavailable")
	errPeerUnregistered        = errors.New("operator peer is not enrolled")
	errPeerWrongGroup          = errors.New("operator peer is not in the operator group")
	errPeerRefused             = errors.New("operator peer is not permitted")
)

// PeerIdentity is the kernel-attested local identity of one Unix socket peer.
// The Linux resolver reads SO_PEERCRED; tests inject a resolver returning
// distinct UIDs to prove distinct people authenticate separately.
type PeerIdentity struct {
	UID    uint32
	GID    uint32
	Groups []uint32
}

// InGroup reports whether the peer's primary or supplementary group set
// contains gid.
func (p PeerIdentity) InGroup(gid uint32) bool {
	if p.GID == gid {
		return true
	}
	for _, group := range p.Groups {
		if group == gid {
			return true
		}
	}
	return false
}

type peerResolverFunc func(net.Conn) (PeerIdentity, error)

// OperatorPrincipal is one local principal in the operator registry. The UID
// maps to exactly one policy person, project and set of read role classes.
type OperatorPrincipal struct {
	UID         uint32   `json:"uid"`
	Person      string   `json:"person"`
	Project     string   `json:"project"`
	Roles       []string `json:"roles"`
	TeamsUserID string   `json:"teams_user_id,omitempty"`
}

// OperatorRegistry is the owner-only operator registry document.
type OperatorRegistry struct {
	Schema     string              `json:"schema"`
	Principals []OperatorPrincipal `json:"principals"`
}

type operatorRegistry struct {
	byUID map[uint32]OperatorPrincipal
}

// authorize maps a kernel-attested peer onto one enrolled principal. Both the
// UID mapping and the operator group membership are required; a missing or
// shared identity fails closed.
func (r operatorRegistry) authorize(peer PeerIdentity, operatorGID uint32) (OperatorPrincipal, error) {
	principal, ok := r.byUID[peer.UID]
	if !ok {
		return OperatorPrincipal{}, errPeerUnregistered
	}
	if !peer.InGroup(operatorGID) {
		return OperatorPrincipal{}, errPeerWrongGroup
	}
	return principal, nil
}

// validReadRole reports whether role is one of the four read classes the
// console accepts.
func validReadRole(role string) bool {
	switch role {
	case factory.V2RoleReader, factory.V2RoleContributor, factory.V2RoleReviewer, factory.V2RoleTrial:
		return true
	default:
		return false
	}
}

// validPerson enforces the same bounded, trimmed, control-free shape the
// coordinator uses for binding values. The registry never invents a person.
func validPerson(person string) bool {
	if person == "" || strings.TrimSpace(person) != person || len(person) > 256 {
		return false
	}
	for _, r := range person {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// appendUniqueGID adds gid to the bounded peer group list.
func appendUniqueGID(groups []uint32, gid uint32) []uint32 {
	for _, existing := range groups {
		if existing == gid {
			return groups
		}
	}
	if len(groups) >= 128 {
		return groups
	}
	return append(groups, gid)
}
