package factory

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/deploy"
)

func TestDeployVerifiedReceiptMustMatchOperation(t *testing.T) {
	fixture, _ := newMergedDeployFixture(t, "change-verify-binding", "run-verify-binding")
	prepared := fixture.preparedDispatch(t)
	fixture.advanceToDeploying(t)
	ctx := context.Background()
	result, err := fixture.acts.DeployMergedChange(ctx, LifecycleDeployInput{
		ChangeID: fixture.changeID, OperationID: prepared.OperationID,
	})
	if err != nil || result.Outcome != DeployOutcomeDeployed {
		t.Fatalf("setup deploy = %+v, error %v", result, err)
	}
	record, err := fixture.store.ReadDeployment(fixture.changeID, prepared.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*deploy.DeploymentReceipt){
		"operation": func(r *deploy.DeploymentReceipt) {
			r.OperationID = deploy.DeployOperationID("staging", testDeployAltSHA)
		},
		"provider":    func(r *deploy.DeploymentReceipt) { r.Provider = "other" },
		"target":      func(r *deploy.DeploymentReceipt) { r.Target.Name = "other" },
		"environment": func(r *deploy.DeploymentReceipt) { r.Target.Environment, r.Environment = "prod", "prod" },
		"revision":    func(r *deploy.DeploymentReceipt) { r.Revision, r.ObservedRevision = testDeployAltSHA, testDeployAltSHA },
		"baseline":    func(r *deploy.DeploymentReceipt) { r.PriorRevision = testDeployAltSHA },
		"generation":  func(r *deploy.DeploymentReceipt) { r.PriorGeneration-- },
		"artifact":    func(r *deploy.DeploymentReceipt) { r.ArtifactDigest = testHelmImageDigest },
		"evidence":    func(r *deploy.DeploymentReceipt) { r.EvidenceDigest = testHelmImageDigest },
		"policy":      func(r *deploy.DeploymentReceipt) { r.PolicyDigest = testHelmImageDigest },
		"approver":    func(r *deploy.DeploymentReceipt) { r.Approver = "other" },
		"external id": func(r *deploy.DeploymentReceipt) { r.ExternalDeployID = "another-deployment" },
	} {
		t.Run(name, func(t *testing.T) {
			altered, receipt := record, *record.Receipt
			edit(&receipt)
			if err := receipt.Validate(); err != nil {
				t.Fatalf("fixture receipt was independently invalid: %v", err)
			}
			altered.Receipt = &receipt
			if err := altered.Validate(); err == nil {
				t.Fatal("accepted a receipt for a different deployment")
			}
		})
	}
	path, err := fixture.store.deploymentRecordPath("receipts", fixture.changeID, prepared.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	record.ChangeID = "change-unrelated"
	wrongChange, err := encodeDeployRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, wrongChange, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.store.ReadDeployment(fixture.changeID, prepared.OperationID); err == nil {
		t.Error("loaded a deployment belonging to another change")
	}
	record.ChangeID = fixture.changeID
	record.Receipt.OperationID = deploy.DeployOperationID("staging", testDeployAltSHA)
	data, err := encodeDeployRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	fixture.rebuildActs(t)
	if _, err := fixture.acts.RecordVerifiedDeployment(ctx, LifecycleDeployCompletionInput{
		ChangeID: fixture.changeID, OperationID: prepared.OperationID,
	}); err == nil || fixture.state(t) == LifecycleDeployed {
		t.Error("completed a change from a mismatched persisted receipt")
	}
	if _, err := fixture.store.CurrentDeployment(fixture.delivery.Deploy.Targets["staging"], "next-change"); err == nil {
		t.Error("used an unrelated persisted receipt as the baseline")
	}
}

func TestDeployUsesVerifiedRollbackAsCurrentBaseline(t *testing.T) {
	fixture, fake := newMergedDeployFixture(t, "change-next", "run-next")
	saveVerifiedDeploymentForAnotherChange(t, fixture, "change-original", testDeployAltSHA, 1)

	// A second change failed at generation 2. The rollback restored the
	// original revision at a new generation, which is now live on the target.
	previous, err := fixture.store.LatestDeployment("change-original")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	failedID := deploy.DeployOperationID(previous.Target.Name, testDeployPriorSHA)
	failed := DeploymentOperationRecord{
		ChangeID: "change-failed", Stage: DeployStage, State: DeployOperationFailed, OperationID: failedID,
		Target: previous.Target, Environment: previous.Environment, Revision: testDeployPriorSHA,
		PriorRevision: testDeployAltSHA, PriorGeneration: 1, CreatedAt: now,
	}
	if err := fixture.store.SaveDeployment(failed); err != nil {
		t.Fatal(err)
	}
	rollback := RollbackOperationRecord{
		ChangeID: failed.ChangeID, Stage: DeployStage, State: RollbackOperationVerified,
		OperationID: deploy.RollbackOperationID(failedID), FailedOperationID: failedID,
		FailedRevision: failed.Revision, FailedGeneration: 2, Target: failed.Target, Environment: failed.Environment,
		ArtifactDigest: previous.ArtifactDigest, EvidenceDigest: previous.EvidenceDigest, PolicyDigest: previous.PolicyDigest,
		Revision: testDeployAltSHA, PriorRevision: testDeployAltSHA, PriorGeneration: 1, RollbackClass: deploy.RollbackSafe,
		CreatedAt: now, DispatchedAt: &now,
	}
	fake.current = deploy.Observation{
		Revision: testDeployAltSHA, Generation: 3, State: deploy.OperationRolledBack,
		Health: deploy.HealthHealthy, ObservedAt: now, OperationID: rollback.OperationID,
	}
	receipt := verifiedRollbackReceipt(rollback, fake.current, now)
	rollback.Receipt = &receipt
	if err := fixture.store.SaveRollback(rollback); err != nil {
		t.Fatal(err)
	}
	// A newer receipt for the same target name in another environment
	// cannot replace the staging observation.
	rollback.ChangeID = "change-production"
	rollback.Environment, rollback.Target.Environment = "production", "production"
	receipt.Environment, receipt.Target = rollback.Environment, rollback.Target
	receipt.FinishedAt, receipt.ObservedGeneration = now.Add(time.Second), 9
	if err := fixture.store.SaveRollback(rollback); err != nil {
		t.Fatal(err)
	}
	fixture.rebuildActs(t)
	prepared := fixture.preparedDispatch(t)
	fixture.advanceToDeploying(t)
	result, err := fixture.acts.DeployMergedChange(context.Background(), LifecycleDeployInput{
		ChangeID: fixture.changeID, OperationID: prepared.OperationID,
		PriorRevision: prepared.PriorRevision, PriorGeneration: prepared.PriorGeneration,
	})
	if err != nil || result.Outcome != DeployOutcomeDeployed || prepared.PriorRevision != testDeployAltSHA || prepared.PriorGeneration != 3 {
		t.Fatalf("prepared %s/%d, deploy %s (%s), error %v", prepared.PriorRevision, prepared.PriorGeneration, result.Outcome, result.Reason, err)
	}
	if obs, ok := fake.observation(prepared.OperationID); !ok || obs.Generation != 4 {
		t.Fatalf("next deployment = %+v, want generation 4", obs)
	}
}

func TestRollbackCompletionRequiresCurrentLink(t *testing.T) {
	fixture, fake := newDeployFixture(t, "change-stale-link", "run-stale-link")
	fake.setDeployFn(failedDeployment)
	if result, err := fixture.deployWorkflow(t); err != nil || result.State != LifecycleReconciling {
		t.Fatalf("setup rollback = %+v, error %v", result, err)
	}
	rollback, err := fixture.store.LatestRollback(fixture.changeID)
	if err != nil {
		t.Fatal(err)
	}
	path, err := fixture.store.changeRecordPath("reverts", fixture.changeID)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(*DeploymentRevertRecord)
	}{
		{"empty", nil},
		{"invalid block", func(r *DeploymentRevertRecord) { r.DeployBlockID = "bad block" }},
		{"other change", func(r *DeploymentRevertRecord) { r.ChangeID = "change-other" }},
		{"other target", func(r *DeploymentRevertRecord) { r.Target = "production" }},
		{"prior rollback", func(r *DeploymentRevertRecord) { r.RollbackOperationID = deploy.RollbackOperationID("prior") }},
		{"other revision", func(r *DeploymentRevertRecord) { r.Revision = testDeployAltSHA }},
		{"other baseline", func(r *DeploymentRevertRecord) { r.PriorRevision = testDeployAltSHA }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			link := DeploymentRevertRecord{
				ChangeID: fixture.changeID, RollbackOperationID: rollback.OperationID, Target: rollback.Target.Name,
				Revision: rollback.Revision, PriorRevision: rollback.PriorRevision, DeployBlockID: "freeze-42",
				Attestation: DeploymentRevertAttestationOperator, CreatedAt: time.Now().UTC(),
			}
			data := []byte("{}")
			if tc.edit != nil {
				tc.edit(&link)
				encoded, err := encodeDeployRecord(link)
				if err != nil {
					t.Fatal(err)
				}
				data = encoded
			}
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			completed, err := fixture.acts.CompleteRollback(context.Background(), LifecycleRollbackCompletionInput{ChangeID: fixture.changeID})
			if completed.Completed || fixture.state(t) != LifecycleReconciling || (err == nil && completed.Reason == "") {
				t.Fatalf("invalid link completed rollback: %+v, error %v", completed, err)
			}
		})
	}
	result, err := fixture.acts.RecordDeploymentRevert(context.Background(), LifecycleDeploymentRevertInput{
		ChangeID: fixture.changeID, DeployBlockID: "freeze-42", Actor: "operator",
	})
	if err != nil || !result.Completed || result.State != LifecycleRolledBack {
		t.Fatalf("valid replacement link = %+v, error %v", result, err)
	}
}

func TestRollbackCompletionRejectsMismatchedReceipt(t *testing.T) {
	fixture, fake := newDeployFixture(t, "change-stale-receipt", "run-stale-receipt")
	fake.setDeployFn(failedDeployment)
	if result, err := fixture.deployWorkflow(t); err != nil || result.State != LifecycleReconciling {
		t.Fatalf("setup rollback = %+v, error %v", result, err)
	}
	rollback, err := fixture.store.LatestRollback(fixture.changeID)
	if err != nil {
		t.Fatal(err)
	}
	mismatch := rollback
	mismatch.EvidenceDigest = testHelmImageDigest
	if err := mismatch.Validate(); err == nil {
		t.Error("accepted a rollback whose receipt refers to different evidence")
	}
	rollback.Receipt.OperationID = deploy.RollbackOperationID("prior")
	data, err := encodeDeployRecord(rollback)
	if err != nil {
		t.Fatal(err)
	}
	path, err := fixture.store.rollbackRecordPath(fixture.changeID, rollback.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := fixture.acts.RecordDeploymentRevert(context.Background(), LifecycleDeploymentRevertInput{
		ChangeID: fixture.changeID, DeployBlockID: "freeze-42", Actor: "operator",
	})
	if err == nil || result.Recorded || result.Completed || fixture.state(t) != LifecycleReconciling {
		t.Errorf("rollback using another operation's receipt = %+v, error %v", result, err)
	}
	if _, err := fixture.store.CurrentDeployment(fixture.delivery.Deploy.Targets["staging"], "next-change"); err == nil {
		t.Fatal("a receipt for another operation became the baseline")
	}
}

func TestRollbackActivityChecksTargetAndForce(t *testing.T) {
	fixture, fake := newMergedDeployFixture(t, "change-force", "run-force")
	prepared := fixture.preparedDispatch(t)
	fixture.advanceToDeploying(t)
	ctx := context.Background()
	dispatched, err := fixture.acts.DeployMergedChange(ctx, LifecycleDeployInput{
		ChangeID: fixture.changeID, OperationID: prepared.OperationID,
	})
	if err != nil || dispatched.Outcome != DeployOutcomeDeployed {
		t.Fatalf("deployment = %+v, error %v", dispatched, err)
	}
	in := LifecycleRollbackInput{ChangeID: fixture.changeID, OperationID: prepared.OperationID, Reason: "operator request"}
	assertRefused := func() {
		t.Helper()
		result, err := fixture.acts.RollbackDeployment(ctx, in)
		if _, calls, _, _ := fake.counts(); err != nil || calls != 0 || result.Outcome != RollbackOutcomeRefused {
			t.Fatalf("rollback = %+v, calls %d, error %v", result, calls, err)
		}
	}
	assertRefused()
	in.Force = true
	target := fixture.delivery.Deploy.Targets["staging"]
	target.Target.Environment = "production"
	fixture.delivery.Deploy.Targets["staging"] = target
	fixture.rebuildActs(t)
	assertRefused()
}
