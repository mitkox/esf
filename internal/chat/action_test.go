package chat

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Fixed verification clock and binding used by the deterministic signing
// vectors. They never depend on the host clock.
var (
	fixedIssuedAt  = time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	fixedExpiresAt = time.Date(2026, 12, 7, 11, 0, 0, 0, time.UTC)
	fixedNonce     = "nonce-0123456789abcdef"
)

const (
	fixedSecret    = "esf-teams-test-signing-key-0123456789abcdef"
	fixedCanonical = `{"version":1,"change_id":"change-001","artifact_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","approved_head":"0123456789abcdef0123456789abcdef01234567","spec_hash":"sha256:2222222222222222222222222222222222222222222222222222222222222222","policy_digest":"sha256:3333333333333333333333333333333333333333333333333333333333333333","deployment_target":"production","decision":"approve","nonce":"nonce-0123456789abcdef","issued_at":"2026-12-07T10:00:00Z","expires_at":"2026-12-07T11:00:00Z"}`
	fixedSignature = "hmac-sha256=0ca8fdf114d0df6b2d41dbe6324ef5876d90b5da2454b88808e5e2bd91bea94c"
)

func fixedBinding() Binding {
	return Binding{
		ChangeID:         "change-001",
		ArtifactDigest:   "sha256:1111111111111111111111111111111111111111111111111111111111111111",
		ApprovedHead:     "0123456789abcdef0123456789abcdef01234567",
		SpecHash:         "sha256:2222222222222222222222222222222222222222222222222222222222222222",
		PolicyDigest:     "sha256:3333333333333333333333333333333333333333333333333333333333333333",
		DeploymentTarget: "production",
	}
}

func fixedCardAction() CardAction {
	return CardAction{
		Version:   ActionVersion,
		Binding:   fixedBinding(),
		Decision:  DecisionApprove,
		Nonce:     fixedNonce,
		IssuedAt:  fixedIssuedAt,
		ExpiresAt: fixedExpiresAt,
	}
}

func TestBindingValidateAcceptsCompleteBinding(t *testing.T) {
	if err := fixedBinding().Validate(); err != nil {
		t.Fatalf("complete binding refused: %v", err)
	}
	withoutOptional := fixedBinding()
	withoutOptional.SpecHash = ""
	withoutOptional.DeploymentTarget = ""
	if err := withoutOptional.Validate(); err != nil {
		t.Fatalf("binding without optional spec and target refused: %v", err)
	}
}

func TestBindingValidateRefusesIncompleteOrUnsafeValues(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Binding)
	}{
		{"missing change id", func(b *Binding) { b.ChangeID = "" }},
		{"blank change id", func(b *Binding) { b.ChangeID = "   " }},
		{"missing artifact digest", func(b *Binding) { b.ArtifactDigest = "" }},
		{"missing approved head", func(b *Binding) { b.ApprovedHead = "" }},
		{"missing policy digest", func(b *Binding) { b.PolicyDigest = "" }},
		{"leading space", func(b *Binding) { b.ChangeID = " change-001" }},
		{"control character", func(b *Binding) { b.ApprovedHead = "abc\ndef" }},
		{"oversized", func(b *Binding) { b.PolicyDigest = strings.Repeat("a", 1024) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			binding := fixedBinding()
			tc.mutate(&binding)
			if err := binding.Validate(); err == nil {
				t.Fatalf("invalid binding accepted: %+v", binding)
			}
		})
	}
}

func TestDecisionValid(t *testing.T) {
	if !DecisionApprove.Valid() || !DecisionReject.Valid() {
		t.Fatal("approve and reject must be valid decisions")
	}
	for _, value := range []Decision{"", "maybe", "APPROVE", "approve "} {
		if value.Valid() {
			t.Fatalf("decision %q must not be valid", value)
		}
	}
}

func TestCanonicalActionBytesFixedVector(t *testing.T) {
	got, err := fixedCardAction().CanonicalBytes()
	if err != nil {
		t.Fatalf("canonical bytes: %v", err)
	}
	if string(got) != fixedCanonical {
		t.Fatalf("canonical payload changed\nwant: %s\n got: %s", fixedCanonical, got)
	}
}

func TestSignActionFixedVector(t *testing.T) {
	signature, err := SignAction([]byte(fixedSecret), fixedCardAction())
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if signature != fixedSignature {
		t.Fatalf("signature changed\nwant: %s\n got: %s", fixedSignature, signature)
	}
	if !VerifyActionSignature([]byte(fixedSecret), fixedCardAction(), signature) {
		t.Fatal("fixed-vector signature did not verify")
	}
}

func TestSignActionRefusesUnusableInput(t *testing.T) {
	if _, err := SignAction(nil, fixedCardAction()); err == nil {
		t.Fatal("signing with an empty secret must fail")
	}
	missingTimes := fixedCardAction()
	missingTimes.IssuedAt = time.Time{}
	if _, err := SignAction([]byte(fixedSecret), missingTimes); err == nil {
		t.Fatal("signing an action without issued_at must fail")
	}
}

func TestVerifyActionSignatureRefusesTampering(t *testing.T) {
	action := fixedCardAction()
	signature, err := SignAction([]byte(fixedSecret), action)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	action.Signature = signature
	if !VerifyActionSignature([]byte(fixedSecret), action, signature) {
		t.Fatal("untampered action did not verify")
	}
	cases := []struct {
		name   string
		mutate func(*CardAction)
	}{
		{"version", func(a *CardAction) { a.Version = 2 }},
		{"change id", func(a *CardAction) { a.Binding.ChangeID = "change-002" }},
		{"artifact digest", func(a *CardAction) { a.Binding.ArtifactDigest = "sha256:tampered" }},
		{"approved head", func(a *CardAction) { a.Binding.ApprovedHead = "deadbeef" }},
		{"spec hash", func(a *CardAction) { a.Binding.SpecHash = "sha256:tampered" }},
		{"policy digest", func(a *CardAction) { a.Binding.PolicyDigest = "sha256:tampered" }},
		{"deployment target", func(a *CardAction) { a.Binding.DeploymentTarget = "staging" }},
		{"decision", func(a *CardAction) { a.Decision = DecisionReject }},
		{"nonce", func(a *CardAction) { a.Nonce = "nonce-tampered" }},
		{"issued at", func(a *CardAction) { a.IssuedAt = a.IssuedAt.Add(time.Second) }},
		{"expires at", func(a *CardAction) { a.ExpiresAt = a.ExpiresAt.Add(time.Second) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tampered := action
			tc.mutate(&tampered)
			if VerifyActionSignature([]byte(fixedSecret), tampered, signature) {
				t.Fatalf("tampered %s still verified", tc.name)
			}
		})
	}
	if VerifyActionSignature(nil, action, signature) {
		t.Fatal("empty secret must never verify")
	}
	if VerifyActionSignature([]byte(fixedSecret), action, "") {
		t.Fatal("empty signature must never verify")
	}
	if VerifyActionSignature([]byte(fixedSecret), action, "hmac-sha256:nothex") {
		t.Fatal("malformed signature must never verify")
	}
	if VerifyActionSignature([]byte("another-secret-that-is-long-enough-123"), action, signature) {
		t.Fatal("a signature from another key must not verify")
	}
}

func TestMemoryNonceStoreSingleUse(t *testing.T) {
	now := fixedIssuedAt
	store := NewMemoryNonceStore(time.Hour)
	if err := store.Consume(fixedNonce, now); err != nil {
		t.Fatalf("first consume: %v", err)
	}
	if err := store.Consume(fixedNonce, now); !errors.Is(err, ErrActionReplay) {
		t.Fatalf("duplicate consume: want ErrActionReplay, got %v", err)
	}
	if err := store.Consume("another-nonce", now); err != nil {
		t.Fatalf("distinct nonce: %v", err)
	}
	for _, invalid := range []string{"", " ", "bad\nnonce", strings.Repeat("a", maxNonceBytes+1)} {
		if err := store.Consume(invalid, now); err == nil {
			t.Fatalf("invalid nonce %q was accepted", invalid)
		}
	}
}

func TestMemoryNonceStorePrunesAfterRetention(t *testing.T) {
	store := NewMemoryNonceStore(time.Minute)
	if err := store.Consume("n1", fixedIssuedAt); err != nil {
		t.Fatalf("first consume: %v", err)
	}
	if err := store.Consume("n1", fixedIssuedAt.Add(2*time.Minute)); err != nil {
		t.Fatalf("nonce after retention: %v", err)
	}
}

func TestFileNonceStoreSingleUseAndDurable(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nonces")
	store, err := NewFileNonceStore(dir, time.Hour)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	if err := store.Consume(fixedNonce, fixedIssuedAt); err != nil {
		t.Fatalf("first consume: %v", err)
	}
	if err := store.Consume(fixedNonce, fixedIssuedAt); !errors.Is(err, ErrActionReplay) {
		t.Fatalf("duplicate consume: want ErrActionReplay, got %v", err)
	}
	reopened, err := NewFileNonceStore(dir, time.Hour)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	if err := reopened.Consume(fixedNonce, fixedIssuedAt); !errors.Is(err, ErrActionReplay) {
		t.Fatalf("durable duplicate consume: want ErrActionReplay, got %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, nonceFileName(fixedNonce)))
	if err != nil {
		t.Fatalf("nonce marker: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("nonce marker mode = %04o, want 0600", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("nonce directory: %v", err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("nonce directory mode = %04o, want 0700", dirInfo.Mode().Perm())
	}
}

func TestFileNonceStoreHashesUntrustedNoncePath(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nonces")
	store, err := NewFileNonceStore(dir, time.Hour)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	traversal := "../../escape"
	// The traversal-shaped value is still stored under a hashed name, so it
	// cannot select a path outside the store and it remains single use.
	if err := store.Consume(traversal, fixedIssuedAt); err != nil {
		t.Fatalf("consume: %v", err)
	}
	if err := store.Consume(traversal, fixedIssuedAt); !errors.Is(err, ErrActionReplay) {
		t.Fatalf("duplicate consume: want ErrActionReplay, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "..", "..", "escape")); err == nil {
		t.Fatal("nonce created a path outside the store")
	}
}

func TestNewFileNonceStoreRequiresDirectory(t *testing.T) {
	if _, err := NewFileNonceStore("", time.Hour); err == nil {
		t.Fatal("empty directory must be refused")
	}
	if _, err := NewFileNonceStore(filepath.Join(t.TempDir(), "nonces"), 0); err == nil {
		t.Fatal("non-positive retention must be refused")
	}
}
