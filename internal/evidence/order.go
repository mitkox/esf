package evidence

import (
	"crypto/ed25519"
	"encoding/json"
	"time"
)

// OrderBundle is a protected offline export. Its trust anchors and current
// checkpoint are supplied by the verifier, never by the exporting party.
type OrderBundle struct {
	Scope       OrderSeal         `json:"scope"`
	History     []OrderSeal       `json:"history,omitempty"` // signed returns, oldest first
	Candidate   OrderSeal         `json:"candidate"`
	Receipt     OrderSeal         `json:"receipt,omitzero"`
	Attachments map[string][]byte `json:"attachments"`
}

// OrderCandidate binds the assembled package, observations and review
// index to the scope. Returns includes superseded conditions for audit.
type OrderCandidate struct {
	ScopeDigest     string            `json:"scope_digest"`
	Generation      uint64            `json:"generation"`
	PreviousReceipt string            `json:"previous_receipt,omitempty"`
	Returns         []OrderCondition  `json:"returns,omitempty"`
	Results         []OrderResult     `json:"results"`
	Manifest        map[string]string `json:"manifest"` // relative name to sha256:<hex>
	Details         json.RawMessage   `json:"details"`
}

type OrderResult struct {
	ID      string          `json:"id"`
	Status  string          `json:"status"`
	Proof   string          `json:"proof,omitempty"` // manifest name
	Details json.RawMessage `json:"details,omitempty"`
}

// OrderReceipt records the decision on one immutable candidate. Details
// retains the counted votes. Only a return adds new conditions.
type OrderReceipt struct {
	OrderID         string           `json:"order_id"`
	Revision        uint64           `json:"revision"`
	Generation      uint64           `json:"generation"`
	CandidateDigest string           `json:"candidate_digest"`
	PreviousReceipt string           `json:"previous_receipt,omitempty"`
	Decision        string           `json:"decision"`
	Answers         map[string]bool  `json:"answers,omitempty"`
	Returns         []OrderCondition `json:"returns,omitempty"`
	Details         json.RawMessage  `json:"details"`
}

type OrderVerifyOptions struct {
	PublicKeys      []ed25519.PublicKey
	Revoked         map[string]bool // key IDs, nil if no revocation list is available
	AsOf            time.Time       // independently trusted checkpoint time
	CurrentDigest   string          // latest candidate at the checkpoint
	PreviousReceipt string          // independently retained return chain head, if available
}

// OrderVerdict separates the historical evidence from current authorization.
// An intact packet can record a failed check, a refusal, or no decision yet.
type OrderVerdict struct {
	Trusted      bool      `json:"trusted"`
	Integrity    bool      `json:"integrity"`
	Complete     bool      `json:"complete"`
	MachineReady bool      `json:"machine_ready"`
	Attested     bool      `json:"attested"`
	Decision     string    `json:"decision,omitempty"`
	Freshness    string    `json:"freshness"`
	Revocation   string    `json:"revocation"`
	AsOf         time.Time `json:"as_of,omitzero"`
}
