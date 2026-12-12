package factory

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/forge"
)

func TestChangeEvidenceProjectsOnlyAcceptedApprovals(t *testing.T) {
	f := newEvidenceDeployFixture(t, "change-distinct", "run-distinct", nil)
	f.writeTriage(t, func(triage *RiskTriageRecord) {
		triage.Enforced.RequiredApprovals = 2
		triage.Policy.Approvals[string(triage.Enforced.Tier)] = 2
	})
	result, err := f.deployWorkflowWith(t, func(in *LifecycleWorkflowInput) {
		in.EvidenceEnabled = true
		a := f.reviewFor("bob", forge.ReviewApprove)
		again := a
		again.ReviewID = "review-bob-again"
		f.forge.reviews = []forge.Review{a, again, f.reviewFor("carol", forge.ReviewApprove)}
	})
	if err != nil || result.State != LifecycleDeployed {
		t.Fatalf("two-human deployment = %s (%s), %v", result.State, result.Detail, err)
	}
	change := f.loadChange(t)
	bundle := requireVerifiedBundle(t, f, change)
	triage, err := f.triage.Load(f.changeID)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := f.approvals.List(f.changeID)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 3 || len(triage.AcceptedApprovals) != 2 || bundle.Policy.RequiredApprovals != 2 {
		t.Fatalf("stored=%d accepted=%d required=%d", len(stored), len(triage.AcceptedApprovals), bundle.Policy.RequiredApprovals)
	}
	if len(bundle.Approvals) != 2 {
		t.Errorf("signed %d decisions, want two accepted IDs", len(bundle.Approvals))
	}
	for _, approval := range bundle.Approvals {
		if !containsAcceptedApproval(triage.AcceptedApprovals, approval.ApprovalID) {
			t.Errorf("unaccepted decision %q in bundle", approval.ApprovalID)
		}
	}
	attachments := make(map[string]bool)
	for _, file := range bundle.Attachments {
		attachments[file.Path] = true
	}
	for _, record := range stored {
		path, err := f.approvals.recordPath(f.changeID, record.ApprovalID)
		if err != nil {
			t.Fatal(err)
		}
		relative, err := filepath.Rel(f.root, path)
		if err != nil || !attachments[filepath.ToSlash(relative)] {
			t.Errorf("historical attempt %q lacks an attachment digest", record.ApprovalID)
		}
	}
	verdict, err := evidence.VerifyFile(change.Lifecycle.Evidence.Path, evidence.VerifyOptions{PublicKeyPath: f.publicKeyPath})
	if err != nil || verdict.CurrentApprovals != 2 {
		t.Fatalf("verified approvals = %d, error %v", verdict.CurrentApprovals, err)
	}
}

func TestChangeEvidenceFailsOnUnreadableInvalidation(t *testing.T) {
	f := newEvidenceDeployFixture(t, "change-invalid-marker", "run-invalid-marker", nil)
	if _, err := f.deployWithEvidence(t); err != nil {
		t.Fatal(err)
	}
	bundle := requireVerifiedBundle(t, f, f.loadChange(t))
	marker, err := f.approvals.markerPath(f.changeID, bundle.Approvals[0].ApprovalID, ".invalidated")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(marker, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := f.acts.buildChangeEvidence(f.changeID); err == nil {
		t.Fatal("unreadable invalidation treated as a current approval")
	}
}

func TestChangeEvidenceRetryRejectsAlteredBundleBeforeWriteback(t *testing.T) {
	f := newEvidenceDeployFixture(t, "change-verify-retry", "run-verify-retry", nil)
	if _, err := f.deployWithEvidence(t); err != nil {
		t.Fatal(err)
	}
	change := f.loadChange(t)
	path := change.Lifecycle.Evidence.Path
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"changed state", func(doc map[string]any) { doc["change"].(map[string]any)["final_state"] = "FAILED" }},
		{"missing signature value", func(doc map[string]any) { delete(doc["signature"].(map[string]any), "value") }},
		{"changed signature", func(doc map[string]any) { doc["signature"].(map[string]any)["value"] = strings.Repeat("x", 88) }},
		{"removed signature", func(doc map[string]any) { delete(doc, "signature") }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal(original, &doc); err != nil {
				t.Fatal(err)
			}
			tt.mutate(doc)
			body, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, body, 0600); err != nil {
				t.Fatal(err)
			}
			publication := f.publicationRecord(t)
			publication.BundleWritten = false
			if err := writeLifecyclePublication(f.root, publication); err != nil {
				t.Fatal(err)
			}
			before := len(f.forge.writebacks)
			output, err := f.acts.FinalizeChangeEvidence(t.Context(), LifecycleEvidenceInput{ChangeID: f.changeID})
			if err == nil || output.Written || output.AlreadyWritten || len(f.forge.writebacks) != before {
				t.Errorf("tampered retry written=%v reused=%v writebacks=%d error=%v", output.Written, output.AlreadyWritten, len(f.forge.writebacks)-before, err)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(after, body) {
				t.Fatalf("tampered bundle overwritten, %v", err)
			}
		})
	}
}

func TestChangeEvidenceRetryBindsRecordedFacts(t *testing.T) {
	f := newEvidenceDeployFixture(t, "change-bound-retry", "run-bound-retry", nil)
	if _, err := f.deployWithEvidence(t); err != nil {
		t.Fatal(err)
	}
	original := f.loadChange(t)
	for _, tt := range []struct {
		name   string
		mutate func(*ChangeLifecycle)
	}{
		{"key ID", func(l *ChangeLifecycle) { l.Evidence.KeyID = "sha256:" + strings.Repeat("a", 64) }},
		{"key reference", func(l *ChangeLifecycle) { l.Evidence.KeyRef = "other" }},
		{"signed time", func(l *ChangeLifecycle) { l.Evidence.SignedAt = timePointer(l.Evidence.SignedAt.Add(time.Minute)) }},
		{"digest", func(l *ChangeLifecycle) { l.Evidence.BundleDigest = "sha256:" + strings.Repeat("1", 64) }},
		{"merge revision", func(l *ChangeLifecycle) { l.Merge.Revision = strings.Repeat("f", 40) }},
		{"deployment target", func(l *ChangeLifecycle) { l.Deploy.Target = "other" }},
		{"deployment generation", func(l *ChangeLifecycle) { l.Deploy.Generation = "9999" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			changed := f.loadChange(t)
			tt.mutate(changed.Lifecycle)
			if err := f.changes.Save(changed); err != nil {
				t.Fatal(err)
			}
			out, err := f.acts.FinalizeChangeEvidence(t.Context(), LifecycleEvidenceInput{ChangeID: f.changeID})
			if err == nil || out.Written || out.AlreadyWritten {
				t.Errorf("inconsistent receipt reused: %+v, %v", out, err)
			}
			if err := f.changes.Save(original); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestChangeEvidenceRetryRespectsRetainedKeys(t *testing.T) {
	f := newEvidenceDeployFixture(t, "change-retained", "run-retained", nil)
	if _, err := f.deployWithEvidence(t); err != nil {
		t.Fatal(err)
	}
	private, public := writeLifecycleEvidenceKeyPair(t)
	cfg := Config{Lifecycle: LifecycleConfig{Enabled: true}, Evidence: EvidenceConfig{
		Enabled: true, SigningKeyFile: private, KeyRef: "rotated", VerificationKeyFile: public, RetentionDays: 365,
	}}
	for _, retained := range []bool{false, true} {
		if retained {
			cfg.Evidence.PublicKeyFiles = []string{f.publicKeyPath}
		}
		options, err := buildLifecycleEvidenceOptions(cfg, f.root)
		if err != nil {
			t.Fatal(err)
		}
		f.delivery.Evidence = options
		f.rebuildActs(t)
		out, err := f.acts.FinalizeChangeEvidence(t.Context(), LifecycleEvidenceInput{ChangeID: f.changeID})
		if (err == nil) != retained || out.AlreadyWritten != retained || out.Written != retained {
			t.Errorf("retained=%v reused=%v written=%v err=%v", retained, out.AlreadyWritten, out.Written, err)
		}
	}
}

func TestChangeEvidencePreservesVerifiedPriorBundle(t *testing.T) {
	f := newEvidenceDeployFixture(t, "change-evidence-prior", "run-evidence-prior", nil)
	result, err := f.deployWorkflowWith(t, func(in *LifecycleWorkflowInput) {
		in.EvidenceEnabled = true
		f.forge.reviews = []forge.Review{f.reviewFor("bob", forge.ReviewReject)}
	})
	if err != nil || result.State != LifecycleRejected {
		t.Fatalf("rejection = %s, %v", result.State, err)
	}
	record := f.loadChange(t).Lifecycle.Evidence
	original, err := os.ReadFile(record.Path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.changes.ReopenLifecycle(f.changeID, "owner", "retry", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.changes.AdvanceLifecycle(f.changeID, LifecycleCancelled, "owner", "cancel", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	altered := bytes.Replace(original, []byte(`"final_state":"REJECTED"`), []byte(`"final_state":"FAILED"`), 1)
	if err := os.WriteFile(record.Path, altered, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.acts.FinalizeChangeEvidence(t.Context(), LifecycleEvidenceInput{ChangeID: f.changeID}); err == nil {
		t.Fatal("an altered prior bundle was archived and replaced")
	}
	if got, err := os.ReadFile(record.Path); err != nil || !bytes.Equal(got, altered) {
		t.Fatalf("unverified prior bundle overwritten: %v", err)
	}
	if err := os.WriteFile(record.Path, original, 0600); err != nil {
		t.Fatal(err)
	}
	out, err := f.acts.FinalizeChangeEvidence(t.Context(), LifecycleEvidenceInput{ChangeID: f.changeID})
	if err != nil || !out.Written || out.AlreadyWritten || out.BundleDigest == record.BundleDigest {
		t.Fatalf("new finalization = %+v, %v", out, err)
	}
	archived := filepath.Join(filepath.Dir(record.Path), "archive", strings.TrimPrefix(record.BundleDigest, "sha256:")+".json")
	if got, err := os.ReadFile(archived); err != nil || !bytes.Equal(got, original) {
		t.Fatalf("previous evidence lost: %v", err)
	}
	if got := requireVerifiedBundle(t, f, f.loadChange(t)); got.Change.FinalState != evidence.FinalStateCancelled {
		t.Fatalf("unexpected current state %q", got.Change.FinalState)
	}
}

func TestChangeEvidenceRetryRecoversPublishedDocumentBeforeReference(t *testing.T) {
	f := newEvidenceDeployFixture(t, "change-recover-ref", "run-recover-ref", nil)
	if _, err := f.deployWithEvidence(t); err != nil {
		t.Fatal(err)
	}
	change := f.loadChange(t)
	ref := change.Lifecycle.Evidence
	change.Lifecycle.Evidence = nil
	if err := f.changes.Save(change); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		out, err := f.acts.FinalizeChangeEvidence(t.Context(), LifecycleEvidenceInput{ChangeID: f.changeID})
		if err != nil || !out.AlreadyWritten || out.BundleDigest != ref.BundleDigest || !out.SignedAt.Equal(*ref.SignedAt) {
			t.Fatalf("retry %d did not recover original signature: %+v, %v", i, out, err)
		}
	}
	requireVerifiedBundle(t, f, f.loadChange(t))
}
