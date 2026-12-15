package console

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/factory"
)

const (
	orderIdentityHeader   = "X-ESF-Order-Identity"
	orderHeadHeader       = "X-ESF-Order-Head"
	orderProjectionHeader = "X-ESF-Order-Projection"
	orderSubjectHeader    = "X-ESF-Order-Subject"
)

var (
	orderV2HeadExpr    = regexp.MustCompile(`^h2-[A-Za-z0-9_-]{24,64}$`)
	orderV2DigestExpr  = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	orderV2RoleClasses = []string{factory.V2RoleReader, factory.V2RoleContributor, factory.V2RoleReviewer, factory.V2RoleTrial}
)

// Keep this wire order stable. The gateway signs exactly one canonical
// object, distinct from a decision or an order journal entry.
type orderIdentity struct {
	Audience string `json:"aud"`
	Expires  int64  `json:"exp"`
	Issued   int64  `json:"iat"`
	Method   string `json:"method"`
	Path     string `json:"path"`
	Project  string `json:"project"`
	Role     string `json:"role"`
	Subject  string `json:"subject"`
	User     string `json:"user"`
}

func orderTransport(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	// Only the actual peer can establish loopback, never forwarding headers.
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	return err == nil && net.ParseIP(host).IsLoopback()
}

func verifyOrderIdentity(r *http.Request, key ed25519.PublicKey, now time.Time) (orderIdentity, bool) {
	values := r.Header.Values(orderIdentityHeader)
	if len(key) != ed25519.PublicKeySize || len(values) != 1 || r.URL.RawQuery != "" || r.URL.ForceQuery {
		return orderIdentity{}, false
	}
	payload, signature, ok := strings.Cut(values[0], ".")
	enc := base64.RawURLEncoding.Strict()
	if !ok || len(signature) != enc.EncodedLen(ed25519.SignatureSize) {
		return orderIdentity{}, false
	}
	raw, err := enc.DecodeString(payload)
	if err != nil {
		return orderIdentity{}, false
	}
	sig, err := enc.DecodeString(signature)
	if err != nil || !ed25519.Verify(key, append([]byte("esf.order.read.v1\n"), raw...), sig) {
		return orderIdentity{}, false
	}
	var identity orderIdentity
	if json.Unmarshal(raw, &identity) != nil {
		return orderIdentity{}, false
	}
	// Re-encoding rejects duplicate, case-aliased and unknown claim names.
	canonical, err := json.Marshal(identity)
	if err != nil || !bytes.Equal(raw, canonical) || identity.Audience != "esf.order.read.v1" ||
		identity.Method != r.Method || identity.Path != r.URL.EscapedPath() ||
		identity.Issued <= 0 || identity.Issued > now.Unix() || identity.Expires <= now.Unix() ||
		identity.Expires > identity.Issued+60 || identity.Subject == "" ||
		identity.User == "" || identity.Role == "" || identity.Project == "" {
		return orderIdentity{}, false
	}
	return identity, true
}

// v2OrderIdentity is the V2 detail or download request the operator gateway
// signs. Head is the opaque journal head shown in the index; Projection is the
// exact projection digest for a download; Subject is the immutable decision
// subject when the artifact belongs to one. Every field is bound by the
// signature, and the raw headers must agree with the signed values.
type v2OrderIdentity struct {
	Audience   string `json:"aud"`
	Expires    int64  `json:"exp"`
	Issued     int64  `json:"iat"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	Project    string `json:"project"`
	Role       string `json:"role"`
	User       string `json:"user"`
	Head       string `json:"head"`
	Projection string `json:"projection,omitempty"`
	Subject    string `json:"subject,omitempty"`
}

// verifyV2OrderIdentity authenticates one V2 read assertion. The audience and
// canonical field set are separate from the V1 domain so a V1 assertion can
// never read a V2 projection or the reverse.
func verifyV2OrderIdentity(r *http.Request, key ed25519.PublicKey, now time.Time) (v2OrderIdentity, bool) {
	var empty v2OrderIdentity
	values := r.Header.Values(orderIdentityHeader)
	if len(key) != ed25519.PublicKeySize || len(values) != 1 || r.URL.RawQuery != "" || r.URL.ForceQuery {
		return empty, false
	}
	payload, signature, ok := strings.Cut(values[0], ".")
	enc := base64.RawURLEncoding.Strict()
	if !ok || len(signature) != enc.EncodedLen(ed25519.SignatureSize) {
		return empty, false
	}
	raw, err := enc.DecodeString(payload)
	if err != nil {
		return empty, false
	}
	sig, err := enc.DecodeString(signature)
	if err != nil || !ed25519.Verify(key, append([]byte(factory.V2ReadAudience+"\n"), raw...), sig) {
		return empty, false
	}
	var identity v2OrderIdentity
	if json.Unmarshal(raw, &identity) != nil {
		return empty, false
	}
	// Re-encoding rejects duplicate, case-aliased and unknown claim names.
	canonical, err := json.Marshal(identity)
	if err != nil || !bytes.Equal(raw, canonical) ||
		identity.Audience != factory.V2ReadAudience || identity.Method != r.Method ||
		identity.Path != r.URL.EscapedPath() ||
		identity.Issued <= 0 || identity.Issued > now.Unix() || identity.Expires <= now.Unix() ||
		identity.Expires > identity.Issued+60 ||
		identity.Project == "" || identity.User == "" ||
		!slices.Contains(orderV2RoleClasses, identity.Role) ||
		!orderV2HeadExpr.MatchString(identity.Head) ||
		(identity.Projection != "" && !orderV2DigestExpr.MatchString(identity.Projection)) ||
		(identity.Subject != "" && !orderV2DigestExpr.MatchString(identity.Subject)) {
		return empty, false
	}
	// The browser-supplied headers are data the gateway bound. Anything that
	// disagrees with the signature is refused instead of being reconciled.
	heads := r.Header.Values(orderHeadHeader)
	if len(heads) != 1 || heads[0] != identity.Head {
		return empty, false
	}
	projections := r.Header.Values(orderProjectionHeader)
	if identity.Projection == "" {
		if len(projections) != 0 {
			return empty, false
		}
	} else if len(projections) != 1 || projections[0] != identity.Projection {
		return empty, false
	}
	subjects := r.Header.Values(orderSubjectHeader)
	if identity.Subject == "" {
		if len(subjects) != 0 {
			return empty, false
		}
	} else if len(subjects) != 1 || subjects[0] != identity.Subject {
		return empty, false
	}
	return identity, true
}
