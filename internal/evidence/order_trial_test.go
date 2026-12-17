package evidence

import (
	"crypto/ed25519"
	"testing"
	"time"
)

// orderV2TrialFixture builds one sealed scope and candidate with a single
// assigned reviewer. Receipts are varied per test.
type orderV2TrialFixture struct {
	pub           ed25519.PublicKey
	priv          ed25519.PrivateKey
	scope         OrderV2Scope
	scopeSeal     OrderSeal
	candidate     OrderV2Candidate
	candidateSeal OrderSeal
	instructions  []byte
	trial         OrderV2Trial
	seal          OrderSeal
}

func newOrderV2TrialFixture(t *testing.T) *orderV2TrialFixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	instructions := []byte("Select an approved site and read the exported rows.\n")
	input := digestOfBytes([]byte("approved-trial-input"))
	scope := OrderV2Scope{
		OrderID: "v2-trial-order", Revision: 3, Generation: 2,
		PolicyDigest:            digestOfBytes([]byte("policy")),
		Repositories:            map[string]OrderV2Repository{"api": {Base: "0123456789abcdef0123456789abcdef01234567"}},
		Checks:                  map[string]OrderV2Check{"rows": {Family: OrderV2FamilyProgrammatic, Expected: "A,B", Unit: "rows", Mandatory: true}},
		Obligations:             []OrderV2Obligation{{ID: "rows", Check: "rows", Task: "export"}},
		Programs:                OrderV2Programs{Builder: digestOfBytes([]byte("builder")), Installer: digestOfBytes([]byte("installer")), Verifier: digestOfBytes([]byte("verifier"))},
		Limits:                  OrderV2Limits{AttachmentBytes: 1 << 20, AttachmentFiles: 8, SpendMicros: 1000, TrialMinutes: 30},
		Phases:                  []string{OrderV2PhaseBuilder, OrderV2PhaseTarget, OrderV2PhaseVerifier},
		Files:                   []string{"package.bin", "trial.md"},
		Tasks:                   []OrderV2Task{{ID: "export", Repository: "api", Owner: "ana", WritePaths: []string{"src/export"}}},
		Trials:                  []OrderV2TrialAssignment{{ID: "trial-ana", Reviewer: "ana", Role: "reviewer"}},
		TrialInstructionsDigest: digestOfBytes(instructions),
	}
	scopeSeal, err := SealOrder(OrderKindScopeV2, scope, priv)
	if err != nil {
		t.Fatal(err)
	}
	packageDigest := digestOfBytes([]byte("candidate package bytes"))
	candidate := OrderV2Candidate{
		OrderID: "v2-trial-order", Revision: scope.Revision, ScopeDigest: scopeSeal.Digest,
		Generation: scope.Generation, Challenge: "trial-challenge",
		PackageDigest:     packageDigest,
		Manifest:          map[string]string{"package.bin": packageDigest, "trial.md": digestOfBytes(instructions)},
		ProofManifest:     map[string]string{},
		TrialInstructions: digestOfBytes(instructions),
	}
	candidateSeal, err := SealOrder(OrderKindCandidateV2, candidate, priv)
	if err != nil {
		t.Fatal(err)
	}
	opened := time.Now().UTC().Add(-4 * time.Minute)
	closed := opened.Add(3 * time.Minute)
	trial := OrderV2Trial{
		OrderID: "v2-trial-order", Revision: scope.Revision, Generation: scope.Generation,
		CandidateDigest: candidateSeal.Digest, Assignment: "trial-ana", Reviewer: "ana", Role: "reviewer",
		SessionGrant: digestOfBytes([]byte("grant")), AccessLog: digestOfBytes([]byte("access")),
		Teardown:      digestOfBytes([]byte("teardown")),
		AllowedInputs: []string{input}, InstructionsDigest: candidate.TrialInstructions,
		OpenedAt: opened, ClosedAt: closed,
		Usage:            OrderV2TrialUsage{Sessions: 1, Seconds: 120, Inputs: []string{input}},
		CleanupConfirmed: true,
	}
	seal, err := SealOrderV2Trial(trial, scopeSeal, candidateSeal, priv)
	if err != nil {
		t.Fatalf("seal trial receipt: %v", err)
	}
	return &orderV2TrialFixture{
		pub: pub, priv: priv, scope: scope, scopeSeal: scopeSeal,
		candidate: candidate, candidateSeal: candidateSeal, instructions: instructions,
		trial: trial, seal: seal,
	}
}

func (f *orderV2TrialFixture) verify(t *testing.T, seal OrderSeal) (OrderV2Trial, error) {
	t.Helper()
	return VerifyOrderV2Trial(seal, []ed25519.PublicKey{f.pub}, f.scopeSeal, f.candidateSeal)
}

func TestOrderV2TrialReceiptSealsAndVerifies(t *testing.T) {
	f := newOrderV2TrialFixture(t)
	trial, err := f.verify(t, f.seal)
	if err != nil {
		t.Fatalf("sealed trial receipt did not verify: %v", err)
	}
	if trial.SessionGrant != f.trial.SessionGrant || trial.CandidateDigest != f.trial.CandidateDigest ||
		trial.InstructionsDigest != f.trial.InstructionsDigest || !trial.OpenedAt.Equal(f.trial.OpenedAt) ||
		!trial.ClosedAt.Equal(f.trial.ClosedAt) || trial.Usage.Seconds != f.trial.Usage.Seconds {
		t.Fatalf("verified receipt differs from the sealed one: %+v", trial)
	}
	if err = ValidateOrderV2Trial(trial, f.seal.SignedAt, f.scope, f.scopeSeal, f.candidateSeal, f.candidate); err != nil {
		t.Fatalf("validate sealed receipt: %v", err)
	}
}

func TestOrderV2TrialReceiptRefusesSubstitution(t *testing.T) {
	f := newOrderV2TrialFixture(t)

	t.Run("another assignment", func(t *testing.T) {
		trial := f.trial
		trial.Assignment = "trial-bo"
		if err := ValidateOrderV2Trial(trial, f.seal.SignedAt, f.scope, f.scopeSeal, f.candidateSeal, f.candidate); err == nil {
			t.Fatal("receipt with an unassigned reviewer accepted")
		}
	})
	t.Run("mismatched reviewer", func(t *testing.T) {
		trial := f.trial
		trial.Reviewer = "bo"
		if err := ValidateOrderV2Trial(trial, f.seal.SignedAt, f.scope, f.scopeSeal, f.candidateSeal, f.candidate); err == nil {
			t.Fatal("receipt with a substituted reviewer accepted")
		}
	})
	t.Run("other instructions", func(t *testing.T) {
		trial := f.trial
		trial.InstructionsDigest = digestOfBytes([]byte("other instructions"))
		if err := ValidateOrderV2Trial(trial, f.seal.SignedAt, f.scope, f.scopeSeal, f.candidateSeal, f.candidate); err == nil {
			t.Fatal("receipt with changed instructions accepted")
		}
	})
	t.Run("other candidate", func(t *testing.T) {
		trial := f.trial
		trial.CandidateDigest = digestOfBytes([]byte("another candidate"))
		if err := ValidateOrderV2Trial(trial, f.seal.SignedAt, f.scope, f.scopeSeal, f.candidateSeal, f.candidate); err == nil {
			t.Fatal("receipt for another candidate accepted")
		}
	})
	t.Run("substituted scope seal", func(t *testing.T) {
		otherScope := f.scope
		otherScope.Revision++
		other, err := SealOrder(OrderKindScopeV2, otherScope, f.priv)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyOrderV2Trial(f.seal, []ed25519.PublicKey{f.pub}, other, f.candidateSeal); err == nil {
			t.Fatal("receipt bound to a substituted scope accepted")
		}
	})
	t.Run("tampered seal", func(t *testing.T) {
		tampered := f.seal
		tampered.Payload = append([]byte(nil), f.seal.Payload...)
		tampered.Payload[len(tampered.Payload)-2] ^= 1
		if _, err := f.verify(t, tampered); err == nil {
			t.Fatal("tampered trial seal accepted")
		}
	})
}

func TestOrderV2TrialInputStaysOutOfMachineProof(t *testing.T) {
	f := newOrderV2TrialFixture(t)
	t.Run("usage outside the allowed set", func(t *testing.T) {
		trial := f.trial
		trial.Usage.Inputs = []string{digestOfBytes([]byte("unapproved input"))}
		if err := ValidateOrderV2Trial(trial, f.seal.SignedAt, f.scope, f.scopeSeal, f.candidateSeal, f.candidate); err == nil {
			t.Fatal("request outside the approved trial input set accepted")
		}
	})
	t.Run("input overlaps machine evidence", func(t *testing.T) {
		candidate := f.candidate
		candidate.Manifest = map[string]string{"package.bin": candidate.PackageDigest, "trial.md": candidate.TrialInstructions}
		overlap := digestOfBytes([]byte("machine proof"))
		candidate.ProofManifest = map[string]string{"rows": overlap}
		candidateSeal, err := SealOrder(OrderKindCandidateV2, candidate, f.priv)
		if err != nil {
			t.Fatal(err)
		}
		trial := f.trial
		trial.AllowedInputs = []string{overlap}
		trial.Usage.Inputs = []string{overlap}
		if err := ValidateOrderV2Trial(trial, f.seal.SignedAt, f.scope, f.scopeSeal, candidateSeal, candidate); err == nil {
			t.Fatal("trial input overlapping machine proof accepted")
		}
	})
	t.Run("no recorded usage", func(t *testing.T) {
		trial := f.trial
		trial.Usage = OrderV2TrialUsage{}
		if err := ValidateOrderV2Trial(trial, f.seal.SignedAt, f.scope, f.scopeSeal, f.candidateSeal, f.candidate); err == nil {
			t.Fatal("receipt with no recorded access accepted")
		}
	})
	t.Run("closure before opening", func(t *testing.T) {
		trial := f.trial
		trial.ClosedAt = trial.OpenedAt
		if err := ValidateOrderV2Trial(trial, f.seal.SignedAt, f.scope, f.scopeSeal, f.candidateSeal, f.candidate); err == nil {
			t.Fatal("receipt with an inverted session window accepted")
		}
	})
	t.Run("post-dated closure refused at signing", func(t *testing.T) {
		trial := f.trial
		trial.ClosedAt = time.Now().UTC().Add(time.Hour)
		trial.OpenedAt = time.Now().UTC().Add(30 * time.Minute)
		trial.Usage.Seconds = 60
		if _, err := SealOrderV2Trial(trial, f.scopeSeal, f.candidateSeal, f.priv); err == nil {
			t.Fatal("receipt closed in the future was signed")
		}
	})
}

// TestOrderV2TrialIsNotCandidateEvidence proves a trial receipt can never be
// read as the verifier's evidence: the signing domains and kinds are distinct
// and a candidate seal cannot carry a trial payload.
func TestOrderV2TrialIsNotCandidateEvidence(t *testing.T) {
	f := newOrderV2TrialFixture(t)
	var candidate OrderV2Candidate
	if err := VerifyOrderSeal(f.seal, OrderKindCandidateV2, []ed25519.PublicKey{f.pub}, &candidate); err == nil {
		t.Fatal("trial receipt verified as candidate evidence")
	}
	if err := VerifyOrderSeal(f.candidateSeal, OrderKindTrialV2, []ed25519.PublicKey{f.pub}, nil); err == nil {
		t.Fatal("candidate seal verified as a trial receipt")
	}
	var receipt OrderV2Trial
	if err := VerifyOrderSeal(f.seal, OrderKindTrialV2, nil, &receipt); err == nil {
		t.Fatal("trial receipt verified without a trusted key")
	}
}

func TestOrderV2TrialRejectsUnknownKeys(t *testing.T) {
	f := newOrderV2TrialFixture(t)
	_, other, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = VerifyOrderV2Trial(f.seal, []ed25519.PublicKey{other.Public().(ed25519.PublicKey)}, f.scopeSeal, f.candidateSeal); err == nil {
		t.Fatal("trial receipt verified under a foreign key")
	}
}
