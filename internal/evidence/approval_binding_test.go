package evidence

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"
)

func TestGoldenApprovalBindingsRequiredForSigningAndVerification(t *testing.T) {
	key := testPrivateKey(0x01)
	path := writeTestPrivateKey(t, key)
	for _, tt := range []struct {
		name   string
		mutate func(*Bundle)
	}{
		{"same actor twice", func(b *Bundle) { b.Approvals[1].Actor.ID = "ALICE" }},
		{"same decision twice", func(b *Bundle) { b.Approvals[1].ApprovalID = b.Approvals[0].ApprovalID }},
		{"requester", func(b *Bundle) { b.WorkItem.Requester = " ALIce " }},
		{"sponsor", func(b *Bundle) { b.WorkItem.Sponsor = " BOB " }},
		{"other enforced tier", func(b *Bundle) { b.Approvals[1].Tier = "high" }},
		{"other change tier", func(b *Bundle) { b.Change.RiskTier = "low" }},
		{"wrong spec", func(b *Bundle) { b.Approvals[1].SpecHash = testDigest("other spec") }},
		{"missing spec", func(b *Bundle) { b.Approvals[1].SpecHash = "" }},
		{"wrong target", func(b *Bundle) { b.Approvals[1].DeploymentTarget = "preview" }},
		{"missing target", func(b *Bundle) { b.Approvals[1].DeploymentTarget = "" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := testBundle()
			b.Policy.RequiredApprovals = 2
			second := b.Approvals[0]
			second.ApprovalID, second.Actor.ID = "apr-0002", "bob"
			b.Approvals = append(b.Approvals, second)
			tt.mutate(&b)
			if _, _, err := Sign(b, SignOptions{PrivateKeyPath: path}); !errors.Is(err, ErrInvalidBundle) {
				t.Errorf("signing inconsistent approvals: %v", err)
			}
			// A valid signature from an older producer is insufficient.
			raw, err := json.Marshal(b)
			if err != nil {
				t.Fatal(err)
			}
			canonical, err := Canonicalize(raw)
			if err != nil {
				t.Fatal(err)
			}
			doc, _, err := sealDocument(canonical, key, "factory-evidence-test", at(20))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(doc, VerifyOptions{PublicKeys: []ed25519.PublicKey{testPublicKey(0x01)}}); !errors.Is(err, ErrInvalidBundle) {
				t.Errorf("verification accepted inconsistent approvals: %v", err)
			}
		})
	}
}

func TestGoldenApprovalCountIsDistinctForLegacyDocuments(t *testing.T) {
	b := testBundle()
	b.Policy.RequiredApprovals = 2
	repeated, other := b.Approvals[0], b.Approvals[0]
	repeated.ApprovalID, repeated.Actor.ID = "apr-0002", "ALICE"
	other.ApprovalID, other.Actor.ID = "apr-0003", "bob"
	b.Approvals = append(b.Approvals, repeated, other)
	doc, _ := signTestBundle(t, b)
	got, err := Verify(doc, VerifyOptions{PublicKeys: []ed25519.PublicKey{testPublicKey(0x01)}})
	if err != nil || got.CurrentApprovals != 2 || got.Approvals != 3 {
		t.Fatalf("total=%d current=%d err=%v", got.Approvals, got.CurrentApprovals, err)
	}
	// A historical invalidated decision can describe an older binding.
	invalidated := at(8)
	b.Approvals[1].InvalidatedAt = &invalidated
	b.Approvals[1].InvalidationReason = "replaced"
	b.Approvals[1].DeploymentTarget = "old-target"
	b.Approvals[1].Actor.ID = "earlier-reviewer"
	doc, _ = signTestBundle(t, b)
	got, err = Verify(doc, VerifyOptions{PublicKeys: []ed25519.PublicKey{testPublicKey(0x01)}})
	if err != nil || got.CurrentApprovals != 2 || got.Approvals != 3 {
		t.Fatalf("invalidated record total=%d current=%d err=%v", got.Approvals, got.CurrentApprovals, err)
	}
}
