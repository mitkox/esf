package chat

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"
)

// OrderBinding fixes one reviewer's assignment and the content shown for
// confirmation. The coordinator derives it from the frozen order and policy.
type OrderBinding struct {
	OrderID        string `json:"order_id"`
	Stage          string `json:"stage"`
	Scope          string `json:"scope"`
	Revision       uint64 `json:"revision"`
	Generation     uint64 `json:"generation"`
	SubjectDigest  string `json:"subject_digest"`
	PolicyDigest   string `json:"policy_digest"`
	ContentDigest  string `json:"content_digest"`
	TenantID       string `json:"tenant_id"`
	ConversationID string `json:"conversation_id"`
	UserID         string `json:"user_id"`
	Reviewer       string `json:"reviewer"`
	Role           string `json:"role"`
}

// OrderChallenge is a factory-signed invitation to decide one exact subject.
type OrderChallenge struct {
	Version   int          `json:"version"`
	Binding   OrderBinding `json:"binding"`
	Nonce     string       `json:"nonce"`
	IssuedAt  time.Time    `json:"issued_at"`
	ExpiresAt time.Time    `json:"expires_at"`
	Signature string       `json:"signature,omitempty"`
}

// OrderEvent carries the Teams identity and decision observed independently
// by the trusted gateway. Only the gateway holds the event signing key.
type OrderEvent struct {
	Challenge      OrderChallenge `json:"challenge"`
	TenantID       string         `json:"tenant_id"`
	ConversationID string         `json:"conversation_id"`
	UserID         string         `json:"user_id"`
	AccountType    string         `json:"account_type"`
	Verdict        string         `json:"verdict"`
	MessageID      string         `json:"message_id"`
	ConfirmedAt    time.Time      `json:"confirmed_at"`
	Signature      string         `json:"signature,omitempty"`
}

var orderDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

var orderVerdicts = map[string][]string{
	"draft":  {"resolve"},
	"spec":   {"authorize", "revise", "decline"},
	"review": {"attest", "return", "reject"},
}

func (c OrderChallenge) validate() error {
	b := c.Binding
	lifetime := c.ExpiresAt.Sub(c.IssuedAt)
	switch {
	case c.Version != 1 || !validNonce(c.Nonce):
		return fmt.Errorf("%w: invalid challenge version or nonce", ErrMalformedAction)
	case c.IssuedAt.IsZero() || lifetime < MinCardExpiry || lifetime > MaxCardExpiry:
		return fmt.Errorf("%w: invalid challenge lifetime", ErrMalformedAction)
	case orderVerdicts[b.Stage] == nil || b.Revision == 0:
		return fmt.Errorf("%w: invalid order stage or revision", ErrMalformedAction)
	case !orderDigest.MatchString(b.SubjectDigest) || !orderDigest.MatchString(b.PolicyDigest) || !orderDigest.MatchString(b.ContentDigest):
		return fmt.Errorf("%w: invalid subject, policy or content digest", ErrMalformedAction)
	case !tenantIDPattern.MatchString(b.TenantID):
		return fmt.Errorf("%w: invalid Teams tenant", ErrMalformedAction)
	}
	for _, field := range []struct{ name, value string }{
		{"order_id", b.OrderID}, {"scope", b.Scope}, {"conversation_id", b.ConversationID},
		{"user_id", b.UserID}, {"reviewer", b.Reviewer}, {"role", b.Role},
	} {
		if !utf8.ValidString(field.value) || validateRequiredBindingValue(field.name, field.value) != nil {
			return fmt.Errorf("%w: invalid %s", ErrMalformedAction, field.name)
		}
	}
	return nil
}

// NewOrderChallenge issues a fresh nonce even for a renewal against the same
// frozen content. The coordinator must replace the prior nonce on renewal.
func NewOrderChallenge(binding OrderBinding, now time.Time, lifetime time.Duration, signer ed25519.PrivateKey) (OrderChallenge, error) {
	if len(signer) != ed25519.PrivateKeySize {
		return OrderChallenge{}, ErrInvalidSignature
	}
	nonce, err := randomNonce()
	if err != nil {
		return OrderChallenge{}, err
	}
	c := OrderChallenge{
		Version: 1, Binding: binding, Nonce: nonce,
		IssuedAt: now.UTC(), ExpiresAt: now.UTC().Add(lifetime),
	}
	if err := c.validate(); err != nil {
		return OrderChallenge{}, err
	}
	payload, err := c.payload()
	if err != nil {
		return OrderChallenge{}, err
	}
	c.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(signer, payload))
	return c, nil
}

func (c OrderChallenge) payload() ([]byte, error) {
	c.Signature = ""
	body, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	return append([]byte("esf.order.challenge.v1\n"), body...), nil
}

// OrderEventPayload returns the gateway signing bytes, including the complete
// factory signature. Both protocols use fixed JSON field order and UTC times.
func OrderEventPayload(event OrderEvent) ([]byte, error) {
	event.Signature = ""
	event.ConfirmedAt = event.ConfirmedAt.UTC()
	body, err := json.Marshal(event)
	if err != nil {
		return nil, err
	}
	return append([]byte("esf.order.event.v1\n"), body...), nil
}

func validOrderSignature(key ed25519.PublicKey, payload []byte, signature string) bool {
	if len(key) != ed25519.PublicKeySize || len(signature) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return false
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(signature)
	return err == nil && ed25519.Verify(key, payload, sig)
}

// VerifyOrderEvent authenticates one provider fact against an outstanding
// challenge loaded independently by the caller. The coordinator must check
// the current account link, authority and subject, then claim the nonce
// atomically with the decision. Concurrent retries may all verify here.
func VerifyOrderEvent(event OrderEvent, expected OrderChallenge, issuer, gateway ed25519.PublicKey, now time.Time, replayWindow time.Duration) error {
	c := event.Challenge
	if c != expected {
		return ErrBindingMismatch
	}
	if err := c.validate(); err != nil {
		return err
	}
	payload, err := c.payload()
	if err != nil || !validOrderSignature(issuer, payload, c.Signature) {
		return ErrInvalidSignature
	}
	payload, err = OrderEventPayload(event)
	if err != nil || issuer.Equal(gateway) || !validOrderSignature(gateway, payload, event.Signature) {
		return ErrUnverifiedTransport
	}
	switch {
	case event.TenantID != c.Binding.TenantID:
		return ErrWrongTenant
	case event.AccountType != AccountTypeUser:
		return ErrNonHumanActor
	case event.UserID != c.Binding.UserID || event.ConversationID != c.Binding.ConversationID:
		return ErrBindingMismatch
	case !utf8.ValidString(event.MessageID) || validateRequiredBindingValue("message_id", event.MessageID) != nil:
		return fmt.Errorf("%w: invalid Teams message ID", ErrMalformedAction)
	case !slices.Contains(orderVerdicts[c.Binding.Stage], event.Verdict):
		return fmt.Errorf("%w: verdict not available at this stage", ErrMalformedAction)
	case !now.Before(c.ExpiresAt):
		return ErrExpiredCard
	case replayWindow < MinReplayWindow || replayWindow > MaxReplayWindow:
		return fmt.Errorf("%w: invalid replay window", ErrMalformedAction)
	case event.ConfirmedAt.Before(c.IssuedAt) || event.ConfirmedAt.After(now) || now.Sub(c.IssuedAt) > replayWindow:
		return ErrStaleAction
	}
	return nil
}
