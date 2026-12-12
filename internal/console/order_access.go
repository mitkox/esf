package console

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"time"
)

const orderIdentityHeader = "X-ESF-Order-Identity"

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
