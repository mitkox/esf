package evidence

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// VerifyOrder authenticates the exported records, checks their links and
// rehashes the attachment bytes. A nil error alone is not a readiness claim.
func VerifyOrder(b OrderBundle, opts OrderVerifyOptions) (OrderVerdict, error) {
	v := OrderVerdict{Freshness: "unknown", Revocation: "unknown", AsOf: opts.AsOf}
	checkpoint := !opts.AsOf.IsZero()
	verify := func(seal OrderSeal, kind string, out any) error {
		if err := VerifyOrderSeal(seal, kind, opts.PublicKeys, out); err != nil {
			return fmt.Errorf("order %s: %w", kind, err)
		}
		if opts.Revoked[seal.KeyID] {
			v.Revocation = "revoked"
			return fmt.Errorf("%w: revoked order %s signer", ErrInvalidSignature, kind)
		}
		if seal.SignedAt.After(opts.AsOf) {
			checkpoint = false
		}
		return nil
	}
	var scope OrderScope
	if err := verify(b.Scope, "scope", &scope); err != nil {
		return v, err
	}
	var candidate OrderCandidate
	if err := verify(b.Candidate, "candidate", &candidate); err != nil {
		return v, err
	}
	history := make([]OrderReceipt, len(b.History))
	var previous string
	for i, seal := range b.History {
		if err := verify(seal, "receipt", &history[i]); err != nil {
			return v, err
		}
		if history[i].PreviousReceipt != previous {
			return v, fmt.Errorf("%w: broken return chain", ErrInvalidBundle)
		}
		previous = seal.Digest
	}
	var receipt OrderReceipt
	if !b.Receipt.IsZero() {
		if err := verify(b.Receipt, "receipt", &receipt); err != nil {
			return v, err
		}
	}
	v.Trusted = true
	if checkpoint && opts.Revoked != nil {
		v.Revocation = "not_revoked"
	}
	if checkpoint && opts.CurrentDigest != "" {
		v.Freshness = "current"
		if opts.CurrentDigest != b.Candidate.Digest {
			v.Freshness = "stale"
		}
	}
	if candidate.ScopeDigest != b.Scope.Digest || candidate.PreviousReceipt != previous || opts.PreviousReceipt != "" && previous != opts.PreviousReceipt {
		return v, fmt.Errorf("%w: scope or prior receipt mismatch", ErrInvalidBundle)
	}
	if len(candidate.Manifest) != len(b.Attachments) {
		return v, ErrAttachmentMismatch
	}
	for path, digest := range candidate.Manifest {
		if err := validateAttachmentPath(path); err != nil {
			return v, fmt.Errorf("%w: %v", ErrInvalidAttachmentPath, err)
		}
		data, ok := b.Attachments[path]
		if !ok || int64(len(data)) > MaxAttachmentBytes || digestOfBytes(data) != digest {
			return v, ErrAttachmentMismatch
		}
	}
	v.Integrity = true
	active, err := orderConditions(scope, candidate, history, receipt.Returns)
	if err != nil {
		return v, err
	}
	manual, err := v.checkResults(active, candidate.Results, b.Attachments)
	if err != nil {
		return v, err
	}
	if b.Receipt.IsZero() {
		return v, nil
	}
	if receipt.OrderID != scope.OrderID || receipt.Revision != scope.Revision || receipt.Generation != candidate.Generation ||
		receipt.CandidateDigest != b.Candidate.Digest || receipt.PreviousReceipt != candidate.PreviousReceipt || !orderDetails(receipt.Details) {
		return v, fmt.Errorf("%w: decision does not identify this review", ErrInvalidBundle)
	}
	if err := verifyOrderDecision(receipt, manual, v.MachineReady); err != nil {
		return v, err
	}
	v.Decision, v.Attested = receipt.Decision, receipt.Decision == "attest"
	return v, nil
}

// A zero seal may have passed through a journal where a nil raw payload
// round-trips as JSON null. A partially populated seal still needs verification.
func (s OrderSeal) IsZero() bool {
	return s.SchemaVersion == "" && s.Kind == "" && s.Digest == "" && s.KeyID == "" &&
		s.SignedAt.IsZero() && len(s.Signature) == 0 && (len(s.Payload) == 0 || bytes.Equal(s.Payload, []byte("null")))
}

// Details has already been canonicalized during signature verification.
func orderDetails(raw json.RawMessage) bool {
	return len(raw) > 2 && (raw[0] == '{' || raw[0] == '[')
}

// Derive the active set from the signed scope and return receipts. A
// candidate's summary can neither introduce obligations nor drop history.
func orderConditions(scope OrderScope, c OrderCandidate, history []OrderReceipt, additions []OrderCondition) (map[string]OrderCondition, error) {
	if validateToken("order", scope.OrderID) != nil || scope.Revision == 0 || len(scope.Criteria) == 0 || !orderDetails(scope.Details) {
		return nil, fmt.Errorf("%w: incomplete scope", ErrInvalidBundle)
	}
	active := make(map[string]OrderCondition)
	for _, row := range scope.Criteria {
		if validateToken("criterion", row.ID) != nil || active[row.ID].ID != "" {
			return nil, fmt.Errorf("%w: invalid or repeated criterion", ErrInvalidBundle)
		}
		active[row.ID] = row
	}
	returned := make(map[string]uint64)
	var revision, generation uint64
	for _, r := range history {
		if r.OrderID != scope.OrderID || r.Revision == 0 || r.Revision < revision || r.Revision > scope.Revision ||
			r.Generation <= generation || !digestPattern.MatchString(r.CandidateDigest) ||
			r.Decision != "return" || len(r.Returns) == 0 || !orderDetails(r.Details) {
			return nil, fmt.Errorf("%w: invalid order return chain", ErrInvalidBundle)
		}
		for _, row := range r.Returns {
			if validateToken("return", row.ID) != nil || active[row.ID].ID != "" || !orderDetails(row.Details) {
				return nil, fmt.Errorf("%w: invalid or repeated return", ErrInvalidBundle)
			}
			active[row.ID], returned[row.ID] = row, r.Revision
		}
		revision, generation = r.Revision, r.Generation
	}
	if c.Generation <= generation || len(c.Returns) != len(returned) || !orderDetails(c.Details) {
		return nil, fmt.Errorf("%w: incomplete review index or return history", ErrInvalidBundle)
	}
	seen := make(map[string]bool)
	for _, row := range c.Returns {
		want := active[row.ID]
		if seen[row.ID] || returned[row.ID] == 0 || row.Manual != want.Manual || !bytes.Equal(row.Details, want.Details) {
			return nil, fmt.Errorf("%w: candidate changed a confirmed return", ErrInvalidBundle)
		}
		seen[row.ID] = true
	}
	// A new return takes effect on the next generation. Reserve its IDs
	// against all conditions, even those retired by this authorization.
	for _, row := range additions {
		if seen[row.ID] || active[row.ID].ID != "" || validateToken("return", row.ID) != nil || !orderDetails(row.Details) {
			return nil, fmt.Errorf("%w: invalid or repeated return", ErrInvalidBundle)
		}
		seen[row.ID] = true
	}
	for _, s := range scope.Supersessions {
		if returned[s.ID] == 0 || returned[s.ID] >= scope.Revision || active[s.ID].ID == "" ||
			strings.TrimSpace(s.Authority) == "" || strings.TrimSpace(s.Reason) == "" {
			return nil, fmt.Errorf("%w: return requires explicit supersession in a newer scope", ErrInvalidBundle)
		}
		delete(active, s.ID)
	}
	return active, nil
}

func (v *OrderVerdict) checkResults(active map[string]OrderCondition, results []OrderResult, files map[string][]byte) (map[string]bool, error) {
	manual := make(map[string]bool)
	ready, complete := true, true
	for _, row := range results {
		condition, ok := active[row.ID]
		if !ok {
			return nil, fmt.Errorf("%w: duplicate or unexpected result", ErrInvalidBundle)
		}
		delete(active, row.ID)
		if row.Proof != "" && len(files[row.Proof]) == 0 {
			return nil, fmt.Errorf("%w: missing observation proof", ErrInvalidBundle)
		}
		if condition.Manual {
			if row.Status != "PENDING_HUMAN" {
				return nil, fmt.Errorf("%w: manual result requires a separate decision", ErrInvalidBundle)
			}
			manual[row.ID] = true
			continue
		}
		switch row.Status {
		case "PASS":
			if row.Proof == "" {
				return nil, fmt.Errorf("%w: unmeasured pass", ErrInvalidBundle)
			}
		case "MISSING":
			ready, complete = false, false
		case "FAIL", "STALE", "INCONCLUSIVE":
			ready = false
		default:
			return nil, fmt.Errorf("%w: invalid machine status", ErrInvalidBundle)
		}
	}
	if len(active) != 0 || len(results) == len(manual) {
		return nil, fmt.Errorf("%w: missing mandatory results", ErrInvalidBundle)
	}
	v.Complete, v.MachineReady = complete, ready
	return manual, nil
}

func verifyOrderDecision(r OrderReceipt, manual map[string]bool, ready bool) error {
	for id, passed := range r.Answers {
		if !manual[id] || r.Decision == "attest" && !passed {
			return fmt.Errorf("%w: unexpected or negative manual judgment", ErrInvalidBundle)
		}
	}
	switch r.Decision {
	case "attest":
		if !ready || len(r.Answers) != len(manual) || len(r.Returns) != 0 {
			return fmt.Errorf("%w: incomplete attestation", ErrInvalidBundle)
		}
	case "return":
		if len(r.Returns) == 0 {
			return fmt.Errorf("%w: missing feedback", ErrInvalidBundle)
		}
	case "reject":
		if len(r.Returns) != 0 {
			return fmt.Errorf("%w: refusal carries replacement conditions", ErrInvalidBundle)
		}
	default:
		return fmt.Errorf("%w: unknown decision", ErrInvalidBundle)
	}
	return nil
}
