package evidence

// V2 reviewer trial receipts (KTD9/U12).
//
// A trial receipt is the signed record of what one assigned reviewer actually
// did inside the isolated trial. It is deliberately separate from the
// candidate's machine proof: it binds the exact candidate, assignment,
// reviewer, session grant, instructions, allowed inputs and cleanup, but it
// never contributes to machine readiness and can never be written by the
// trial observer.
//
// The factory owns the session lifecycle (launch, access, teardown). This file
// owns the receipt contract so the factory, the offline verifier and a later
// disposition all derive the same bindings.

import (
	"crypto/ed25519"
	"time"
)

// ValidateOrderV2Trial checks one receipt against the sealed scope, the sealed
// candidate and the exact assignment. Signing time is supplied by the caller so
// a receipt can be re-validated later without trusting the wall clock. A
// receipt whose closure or usage predates the candidate signing time, or which
// uses an input outside its allowed set, is refused.
func ValidateOrderV2Trial(trial OrderV2Trial, signedAt time.Time, scope OrderV2Scope, scopeSeal, candidateSeal OrderSeal, candidate OrderV2Candidate) error {
	if signedAt.IsZero() {
		return orderV2Invalid("trial validation needs a signing time")
	}
	if scopeSeal.Kind != OrderKindScopeV2 || candidateSeal.Kind != OrderKindCandidateV2 {
		return orderV2Invalid("trial requires sealed scope and candidate subjects")
	}
	if candidate.ScopeDigest != scopeSeal.Digest {
		return orderV2Invalid("candidate does not bind the authorized scope")
	}
	if trial.Reviewer == "" || trial.Assignment == "" || trial.SessionGrant == "" {
		return orderV2Invalid("trial receipt has no assignment or session")
	}
	// Reuse the closed contract: this is the single authority for assignment,
	// instructions, usage, times and input separation.
	return trial.validate(scope, candidate, candidateSeal, OrderSeal{Kind: OrderKindTrialV2, SignedAt: signedAt.UTC()})
}

// openOrderV2TrialSubject verifies the two subject seals and decodes the
// documents the trial binds. The documents are never taken from the caller.
func openOrderV2TrialSubject(keys []ed25519.PublicKey, scopeSeal, candidateSeal OrderSeal) (OrderV2Scope, OrderV2Candidate, error) {
	var scope OrderV2Scope
	if err := VerifyOrderSeal(scopeSeal, OrderKindScopeV2, keys, &scope); err != nil {
		return OrderV2Scope{}, OrderV2Candidate{}, err
	}
	var candidate OrderV2Candidate
	if err := VerifyOrderSeal(candidateSeal, OrderKindCandidateV2, keys, &candidate); err != nil {
		return OrderV2Scope{}, OrderV2Candidate{}, err
	}
	if candidate.ScopeDigest != scopeSeal.Digest {
		return OrderV2Scope{}, OrderV2Candidate{}, orderV2Invalid("candidate does not bind the authorized scope")
	}
	return scope, candidate, nil
}

// SealOrderV2Trial authenticates the sealed scope and candidate under the
// signing key, validates one receipt against them and signs it under the
// trial_v2 domain. A receipt that records a closure after the signing time is
// refused rather than silently post-dated.
func SealOrderV2Trial(trial OrderV2Trial, scopeSeal, candidateSeal OrderSeal, key ed25519.PrivateKey) (OrderSeal, error) {
	if len(key) != ed25519.PrivateKeySize {
		return OrderSeal{}, ErrInvalidSigningKey
	}
	pub := key.Public().(ed25519.PublicKey)
	scope, candidate, err := openOrderV2TrialSubject([]ed25519.PublicKey{pub}, scopeSeal, candidateSeal)
	if err != nil {
		return OrderSeal{}, err
	}
	at := time.Now().UTC()
	if err := ValidateOrderV2Trial(trial, at, scope, scopeSeal, candidateSeal, candidate); err != nil {
		return OrderSeal{}, err
	}
	return SealOrder(OrderKindTrialV2, trial, key)
}

// VerifyOrderV2Trial authenticates one signed trial receipt and re-derives every
// binding from the externally trusted scope and candidate seals. A caller can
// supply only seals: the receipt, scope and candidate documents are decoded from
// their signed payloads.
func VerifyOrderV2Trial(seal OrderSeal, keys []ed25519.PublicKey, scopeSeal, candidateSeal OrderSeal) (OrderV2Trial, error) {
	var trial OrderV2Trial
	if err := VerifyOrderSeal(seal, OrderKindTrialV2, keys, &trial); err != nil {
		return trial, err
	}
	scope, candidate, err := openOrderV2TrialSubject(keys, scopeSeal, candidateSeal)
	if err != nil {
		return OrderV2Trial{}, err
	}
	if err := ValidateOrderV2Trial(trial, seal.SignedAt, scope, scopeSeal, candidateSeal, candidate); err != nil {
		return OrderV2Trial{}, err
	}
	return trial, nil
}
