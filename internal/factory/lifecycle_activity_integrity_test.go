package factory

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/deploy"
	"github.com/mitkox/esf/internal/forge"
)

func verifiedDeployBeforeCompletion(t *testing.T, class deploy.RollbackClass) (*deployFixture, string) {
	t.Helper()
	f, _ := newMergedDeployFixtureWith(t, "change-completion", "run-completion", class, nil)
	prepared := f.preparedDispatch(t)
	f.advanceToDeploying(t)
	result, err := f.acts.DeployMergedChange(context.Background(), LifecycleDeployInput{
		ChangeID: f.changeID, OperationID: prepared.OperationID,
	})
	if err != nil || result.Outcome != DeployOutcomeDeployed {
		t.Fatalf("deploy = %+v, error %v", result, err)
	}
	return f, prepared.OperationID
}

func TestDeployForceRollbackPreventsStaleCompletion(t *testing.T) {
	f, id := verifiedDeployBeforeCompletion(t, deploy.RollbackSafe)
	ctx := context.Background()
	rollback, err := f.acts.RollbackDeployment(ctx, LifecycleRollbackInput{
		ChangeID: f.changeID, OperationID: id, Force: true, Reason: "restore staging",
	})
	if err != nil || rollback.Outcome != RollbackOutcomeRolledBack {
		t.Fatalf("force rollback = %+v, error %v", rollback, err)
	}
	if _, err := f.acts.AdvanceLifecycle(ctx, LifecycleAdvanceInput{
		ChangeID: f.changeID, Path: []ChangeState{LifecycleDeploying, LifecycleReconciling},
		Actor: LifecycleSystemActor, Reason: "awaiting linked revert",
	}); err != nil {
		t.Fatal(err)
	}
	f.rebuildActs(t)
	dispatched, dispatchErr := f.acts.DeployMergedChange(ctx, LifecycleDeployInput{ChangeID: f.changeID, OperationID: id})
	verified, verifyErr := f.acts.VerifyDeployment(ctx, LifecycleDeployVerifyInput{ChangeID: f.changeID, OperationID: id})
	reconciled, reconcileErr := f.acts.ReconcileDeployment(ctx, LifecycleDeployReconcileInput{ChangeID: f.changeID, OperationID: id})
	if (dispatchErr == nil && dispatched.Outcome == DeployOutcomeDeployed) ||
		(verifyErr == nil && verified.Outcome == DeployOutcomeDeployed) ||
		(reconcileErr == nil && reconciled.Outcome == DeployOutcomeDeployed) {
		t.Errorf("rolled back deployment reported as live: dispatch %s, verify %s, reconcile %s", dispatched.Outcome, verified.Outcome, reconciled.Outcome)
	}
	if _, err := f.acts.RecordVerifiedDeployment(ctx, LifecycleDeployCompletionInput{ChangeID: f.changeID, OperationID: id}); err == nil {
		t.Error("certified a deployment whose rollback has already been verified")
	}
	if got := f.loadChange(t).Lifecycle; got.State != LifecycleReconciling || got.Deploy != nil || got.Evidence != nil {
		t.Fatalf("rollback still awaiting its link advanced to %s", got.State)
	}
	if deployments, rollbacks, _, _ := f.fake.counts(); deployments != 1 || rollbacks != 1 {
		t.Fatalf("deployed %d times, rolled back %d times", deployments, rollbacks)
	}
	// A prior worker could already have written the stale completion.
	// Signing that state must still fail against the durable rollback.
	stale := f.loadChange(t)
	stale.Lifecycle.State = LifecycleDeployed
	stale.Lifecycle.Deploy = &ChangeDeploy{OperationID: id}
	if _, _, err := f.acts.lifecycleDeployEvidence(stale); err == nil {
		t.Fatal("rolled back deployment became DEPLOYED evidence")
	}
}

// Done is evaluated when the target lock is contended. Signal the test
// there so the durable update happens between the optimistic and locked reads.
type deployLockWaitContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (c *deployLockWaitContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func duringDeployLockWait(t *testing.T, f *deployFixture, call func(context.Context), update func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	release, err := acquireDeployTargetLock(ctx, f.root, "staging")
	if err != nil {
		t.Fatal(err)
	}
	unlock := sync.OnceFunc(release)
	defer unlock()
	wait := &deployLockWaitContext{Context: ctx, waiting: make(chan struct{})}
	done := make(chan struct{})
	go func() { defer close(done); call(wait) }()
	select {
	case <-done:
		t.Fatal("activity did not wait for the deployment target lock")
	case <-wait.waiting:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	update()
	unlock()
	<-done
}

func TestDeployCompletionAndForceRollbackSerialize(t *testing.T) {
	t.Run("rollback wins", func(t *testing.T) {
		f, id := verifiedDeployBeforeCompletion(t, deploy.RollbackSafe)
		var completionErr error
		duringDeployLockWait(t, f, func(ctx context.Context) {
			_, completionErr = f.acts.RecordVerifiedDeployment(ctx, LifecycleDeployCompletionInput{ChangeID: f.changeID, OperationID: id})
		}, func() {
			if err := f.store.SaveRollback(RollbackOperationRecord{
				ChangeID: f.changeID, OperationID: deploy.RollbackOperationID(id), FailedOperationID: id,
				Stage: DeployStage, State: RollbackOperationPrepared, CreatedAt: time.Now().UTC(),
				Target: f.delivery.Deploy.Targets["staging"].Target,
			}); err != nil {
				t.Fatal(err)
			}
		})
		if completionErr == nil || f.state(t) == LifecycleDeployed {
			t.Fatalf("rollback in flight, deployment completion error %v, state %s", completionErr, f.state(t))
		}
	})
	for _, class := range []deploy.RollbackClass{deploy.RollbackSafe, deploy.RollbackForwardOnly} {
		t.Run("completion wins/"+string(class), func(t *testing.T) {
			f, id := verifiedDeployBeforeCompletion(t, class)
			var out LifecycleRollbackOutput
			var rollbackErr error
			duringDeployLockWait(t, f, func(ctx context.Context) {
				out, rollbackErr = f.acts.RollbackDeployment(ctx, LifecycleRollbackInput{
					ChangeID: f.changeID, OperationID: id, Force: true, Reason: "restore staging",
				})
			}, func() {
				record, err := f.store.ReadDeployment(f.changeID, id)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.changes.RecordVerifiedDeployment(f.changeID, id, record.Target.Name, record.Environment, record.Revision,
					record.ExternalDeployID, record.Receipt.ObservedGeneration, record.PriorRevision, time.Now().UTC()); err != nil {
					t.Fatal(err)
				}
			})
			if _, calls, _, _ := f.fake.counts(); calls != 0 || (rollbackErr == nil && out.Outcome != RollbackOutcomeRefused) {
				t.Fatalf("completed deployment rolled back %d times, outcome %s, error %v", calls, out.Outcome, rollbackErr)
			}
			if got := f.rollbackRecords(t); len(got) != 0 {
				t.Fatalf("rollback was recorded after completion: %+v", got)
			}
		})
	}
}

func TestDeployAndEvidenceRejectUnverifiedMergeReceipt(t *testing.T) {
	f, fake := newMergedDeployFixture(t, "change-merge-verified", "run-merge-verified")
	change := f.loadChange(t)
	prepared := f.preparedDispatch(t)
	record, err := ReadMergeOperation(f.root, f.changeID, change.Lifecycle.Merge.OperationID)
	if err != nil || !record.VerifiedMerge() {
		t.Fatalf("fixture merge is not verified: %v", err)
	}
	record.Receipt.Verified = false
	path, err := mergeOperationPath(f.root, f.changeID, record.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	writeActivityFixture(t, path, record)
	ctx := context.Background()
	if out, err := f.acts.PrepareDeployment(ctx, LifecycleDeployPrepareInput{ChangeID: f.changeID}); err != nil || out.FailureClass != DeployBlockNoMergeEvidence {
		t.Errorf("prepare = %+v, error %v", out, err)
	}
	triage, err := f.triage.Load(f.changeID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.acts.lifecycleMergeEvidence(change, triage, f.repository); err == nil {
		t.Error("projected an unverified merge into the change bundle")
	}
	f.advanceToDeploying(t)
	result, err := f.acts.DeployMergedChange(ctx, LifecycleDeployInput{ChangeID: f.changeID, OperationID: prepared.OperationID})
	if calls, _, _, _ := fake.counts(); calls != 0 || err != nil || result.FailureClass != DeployBlockNoMergeEvidence {
		t.Fatalf("deploy calls %d, outcome %s, error %v", calls, result.Outcome, err)
	}
}

func writeActivityFixture(t *testing.T, path string, record any) {
	t.Helper()
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestChangeEvidenceRetentionRechecksLockedCandidate(t *testing.T) {
	for _, changed := range []string{"reference", "file"} {
		t.Run(changed, func(t *testing.T) {
			root := t.TempDir()
			store, err := NewChangeStore(root)
			if err != nil {
				t.Fatal(err)
			}
			dir, err := ChangeEvidenceDir(root, true)
			if err != nil {
				t.Fatal(err)
			}
			signed := time.Now().UTC().Add(-time.Hour)
			for _, id := range []string{"first", "second"} {
				path := filepath.Join(dir, id+".json")
				writeActivityFixture(t, path, "expired")
				lifecycle := NewChangeLifecycle(signed)
				lifecycle.State = LifecycleDeployed
				lifecycle.Evidence = &ChangeEvidence{BundleDigest: digestOfBytes([]byte("expired")), Path: path, SignedAt: &signed}
				writeActivityFixture(t, filepath.Join(store.Root(), id+".json"), Change{ChangeID: id, Lifecycle: &lifecycle})
			}
			items, err := ScanExpiredChangeEvidence(root, time.Now())
			if err != nil || len(items) != 2 {
				t.Fatalf("preview = %+v, error %v", items, err)
			}
			release, err := store.lockChange("second")
			if err != nil {
				t.Fatal(err)
			}
			unlock := sync.OnceFunc(release)
			defer unlock()
			done := make(chan error, 1)
			go func() { done <- ApplyExpiredChangeEvidence(root, items) }()
			// Deletion of the first file proves the batch precheck completed.
			deadline := time.Now().Add(5 * time.Second)
			for {
				if _, err := os.Stat(filepath.Join(root, items[0].Path)); errors.Is(err, os.ErrNotExist) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("retention did not reach the first deletion")
				}
				time.Sleep(time.Millisecond)
			}
			path := filepath.Join(root, items[1].Path)
			if changed == "file" {
				writeActivityFixture(t, path, "renewed")
			} else {
				change, err := store.Load("second")
				if err != nil {
					t.Fatal(err)
				}
				change.Lifecycle.Evidence.BundleDigest = digestOfBytes([]byte("renewed"))
				writeActivityFixture(t, filepath.Join(store.Root(), "second.json"), change)
			}
			unlock()
			if err := <-done; err == nil {
				t.Error("applied stale evidence preview")
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("replacement was removed: %v", err)
			}
		})
	}
}

type teamsPermissionQuery struct {
	forge.Forge
	minimum string
}

func (p *teamsPermissionQuery) ReadPermission(ctx context.Context, query forge.PermissionQuery) (forge.PermissionFact, error) {
	p.minimum = query.MinimumPermission
	return p.Forge.ReadPermission(ctx, query)
}

func TestLifecycleTeamsIneligibleActorLeavesCardAvailable(t *testing.T) {
	for _, invalid := range []string{"policy", "connector", "requester", "sponsor"} {
		t.Run(invalid, func(t *testing.T) {
			f := newLifecycleForgeFixture(t, "change-teams-eligibility", "run-teams-eligibility")
			f.advanceToReview(t)
			f.publish(t)
			firstActor, minimum := "carol", PermissionWrite
			switch invalid {
			case "policy":
				f.writeTriage(t, func(r *RiskTriageRecord) { r.Policy.RequiredPermission = PermissionAdmin })
				minimum = PermissionAdmin
			case "connector":
				f.delivery.RequiredPermission = PermissionAdmin
				minimum = PermissionAdmin
			case "requester":
				firstActor = "alice"
			case "sponsor":
				if _, err := f.changes.updateLifecycle(f.changeID, time.Now(), func(l *ChangeLifecycle) error {
					l.Sponsor = firstActor
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			query := &teamsPermissionQuery{Forge: f.forge}
			f.delivery.Forge = query
			f.rebuildActs(t)
			decide := func(actor string) LifecycleChatDecisionOutput {
				t.Helper()
				out, err := f.acts.RecordChatDecision(context.Background(), LifecycleChatDecisionInput{
					ChangeID: f.changeID, Decision: f.chatDecision(t, actor),
				})
				if err != nil {
					t.Fatal(err)
				}
				return out
			}
			first := decide(firstActor)
			if first.Recorded || !first.Refused || query.minimum != minimum || len(f.signaler.signaled()) != 0 {
				t.Errorf("ineligible actor decision = %+v, minimum %s, signals %v", first, query.minimum, f.signaler.signaled())
			}
			f.forge.permissions["bob"] = forge.PermissionFact{
				Provider: forge.ProviderGitHub, Repository: f.repository, Actor: "bob", AccountType: ApprovalAccountUser,
				Permission: PermissionAdmin, Verified: true, MeetsRequirement: true,
			}
			f.rebuildActs(t)
			second := decide("bob")
			records, err := f.approvals.List(f.changeID)
			if err != nil || !second.Recorded || len(records) != 1 || records[0].Actor.ID != "bob" || len(f.signaler.signaled()) != 1 {
				t.Fatalf("eligible reviewer on same card = %+v, records %d, error %v", second, len(records), err)
			}
		})
	}
}

func TestDeployInterruptedSecondAttemptOnlyReconciles(t *testing.T) {
	for _, state := range []string{DeployOperationPrepared, DeployOperationDispatched} {
		t.Run(state, func(t *testing.T) {
			f, fake := newMergedDeployFixture(t, "change-redispatch", "run-redispatch")
			prepared := f.preparedDispatch(t)
			f.advanceToDeploying(t)
			fake.setDeployFn(func(deploy.DeployRequest, *fakeDeployer) (deploy.DeploymentReceipt, error) {
				return deploy.DeploymentReceipt{}, deploy.ErrAmbiguous
			})
			ctx := context.Background()
			dispatch := func() string {
				out, err := f.acts.DeployMergedChange(ctx, LifecycleDeployInput{ChangeID: f.changeID, OperationID: prepared.OperationID})
				if err != nil {
					t.Fatal(err)
				}
				return out.Outcome
			}
			reconcile := func() string {
				out, err := f.acts.ReconcileDeployment(ctx, LifecycleDeployReconcileInput{ChangeID: f.changeID, OperationID: prepared.OperationID})
				if err != nil {
					t.Fatal(err)
				}
				return out.Outcome
			}
			if dispatch() != DeployOutcomeAmbiguous || reconcile() != DeployOutcomeNotApplied || dispatch() != DeployOutcomeAmbiguous {
				t.Fatal("expected one authorized redispatch after an absent operation")
			}
			record, err := f.store.ReadDeployment(f.changeID, prepared.OperationID)
			if err != nil || record.Attempts != 2 {
				t.Fatalf("recorded attempts %d, error %v", record.Attempts, err)
			}
			record.State = state
			if err := f.store.SaveDeployment(record); err != nil {
				t.Fatal(err)
			}
			f.rebuildActs(t)
			outcome := dispatch()
			if calls, _, _, _ := fake.counts(); calls != 2 || outcome != DeployOutcomeReconcile || reconcile() != DeployOutcomeAmbiguous {
				t.Fatalf("restarted worker dispatched %d times, outcome %s", calls, outcome)
			}
		})
	}
}

func TestRollbackReconciliationUsesLockedReceipt(t *testing.T) {
	for _, change := range []string{"refusal", "invalid receipt", "changed baseline"} {
		t.Run(change, func(t *testing.T) {
			f, fake := newMergedDeployFixture(t, "change-rollback-lock", "run-rollback-lock")
			_, id := f.stageInFlightRollback(t, deploy.OperationRolledBack)
			record, err := f.store.ReadRollback(f.changeID, id)
			if err != nil {
				t.Fatal(err)
			}
			_, _, before, _ := fake.counts()
			var out LifecycleRollbackOutput
			var reconcileErr error
			duringDeployLockWait(t, f, func(ctx context.Context) {
				out, reconcileErr = f.acts.ReconcileRollback(ctx, LifecycleRollbackReconcileInput{ChangeID: f.changeID, OperationID: id})
			}, func() {
				switch change {
				case "refusal":
					record.State = RollbackOperationRefused
					record.FailureClass = deploy.FailureSuperseded
				case "invalid receipt":
					record.State = RollbackOperationVerified
					path, err := f.store.rollbackRecordPath(f.changeID, id)
					if err != nil {
						t.Fatal(err)
					}
					writeActivityFixture(t, path, record)
					return
				case "changed baseline":
					record.PriorRevision, record.Revision = testDeployAltSHA, testDeployAltSHA
				}
				if err := f.store.SaveRollback(record); err != nil {
					t.Fatal(err)
				}
			})
			_, _, after, _ := fake.counts()
			switch change {
			case "refusal":
				saved, err := f.store.ReadRollback(f.changeID, id)
				if err != nil || reconcileErr != nil || after != before || out.Outcome != RollbackOutcomeSuperseded || saved.State != RollbackOperationRefused {
					t.Fatalf("refusal became %s, outcome %s, status reads %d, errors %v %v", saved.State, out.Outcome, after-before, reconcileErr, err)
				}
			case "invalid receipt":
				if reconcileErr == nil || after != before {
					t.Fatalf("unreadable locked receipt, status reads %d, error %v", after-before, reconcileErr)
				}
			case "changed baseline":
				if reconcileErr != nil || out.Outcome != RollbackOutcomeFailed || out.FailureClass != deploy.FailureObservedMismatch {
					t.Fatalf("provider observation checked against stale baseline: %+v, error %v", out, reconcileErr)
				}
			}
		})
	}
}
