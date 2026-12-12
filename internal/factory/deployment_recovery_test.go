package factory

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"

	"github.com/mitkox/esf/internal/deploy"
	"github.com/mitkox/esf/internal/forge"
)

func recoveryWorkflowEnv(t *testing.T, fixture *lifecycleForgeFixture) *testsuite.TestWorkflowEnvironment {
	t.Helper()
	fixture.withoutCI(t)
	fixture.forge.reviews = []forge.Review{fixture.reviewFor("bob", forge.ReviewApprove)}
	env := fixture.newWorkflowEnv()
	fixture.mockChildSucceeds(t, env)
	return env
}

func TestChangeEvidenceRequiresFinalizationAfterRestart(t *testing.T) {
	for _, mode := range []string{"disabled worker", "empty legacy reply", "missing digest", "invalid skip"} {
		t.Run(mode, func(t *testing.T) {
			fixture := newEvidenceDeployFixture(t, "change-evidence-restart", "run-evidence-restart", nil)
			env := recoveryWorkflowEnv(t, fixture.lifecycleForgeFixture)
			// Preflight still runs on the original configured worker.
			finalize := env.OnActivity("FinalizeChangeEvidence", mock.Anything, mock.Anything)
			switch mode {
			case "disabled worker":
				fixture.delivery.Evidence = nil
				fixture.rebuildActs(t)
				finalize.Return(fixture.acts.FinalizeChangeEvidence)
			case "empty legacy reply":
				finalize.Return(LifecycleEvidenceOutput{}, nil)
			case "missing digest":
				finalize.Return(LifecycleEvidenceOutput{Configured: true}, nil)
			case "invalid skip":
				finalize.Return(LifecycleEvidenceOutput{Configured: true, Skipped: true, SkipReason: "no bundle"}, nil)
			}
			in := fixture.input()
			in.EvidenceEnabled = true
			result, err := fixture.run(env, in)
			if err == nil || !strings.Contains(err.Error(), "evidence") {
				t.Fatalf("unsigned completion returned %+v, error %v", result, err)
			}
			change := fixture.loadChange(t)
			if change.Lifecycle.State != LifecycleDeployed || change.Lifecycle.Evidence != nil {
				t.Fatalf("expected a recorded deployment with no evidence, got %+v", change.Lifecycle)
			}
		})
	}
}

func TestChangeEvidenceRequiresBundleAfterCapture(t *testing.T) {
	fixture := newEvidenceDeployFixture(t, "change-evidence-after", "run-evidence-after", nil)
	fixture.advanceToReview(t)
	fixture.writeTriage(t, func(triage *RiskTriageRecord) {
		triage.Enforced.RequiresSpec = true
		triage.SpecDigest = ""
	})
	if _, err := fixture.changes.AdvanceLifecycle(fixture.changeID, LifecycleCancelled, LifecycleSystemActor, "cancel after capture", time.Now()); err != nil {
		t.Fatal(err)
	}
	out, err := fixture.acts.FinalizeChangeEvidence(context.Background(), LifecycleEvidenceInput{ChangeID: fixture.changeID})
	if err == nil || !strings.Contains(err.Error(), "spec") || out.Skipped {
		t.Fatalf("missing spec after capture was treated as a pre-capture limit: %+v, %v", out, err)
	}
}

func TestLifecyclePolicyRefusalAfterGate(t *testing.T) {
	fixture, provider := newMergeForgeFixture(t, "change-late-rejection", "run-late-rejection")
	env := recoveryWorkflowEnv(t, fixture)
	env.OnActivity("MergeApprovedChange", mock.Anything, mock.Anything).Return(
		func(ctx context.Context, in LifecycleMergeDispatchInput) (LifecycleMergeDispatchOutput, error) {
			rejection := fixture.reviewFor("carol", forge.ReviewReject)
			fixture.forge.mu.Lock()
			fixture.forge.reviews = append(fixture.forge.reviews, rejection)
			fixture.forge.mu.Unlock()
			return fixture.acts.MergeApprovedChange(ctx, in)
		})
	result, err := fixture.run(env, fixture.input())
	if err != nil {
		t.Fatal(err)
	}
	history := fixture.historyHas(t, LifecycleMerging, LifecycleNeedsHuman)
	if provider.calls() != 0 || result.State != LifecycleNeedsHuman || !strings.Contains(result.Detail, "carol") ||
		!strings.Contains(result.Detail, "requests changes") || len(history) != 1 || history[0].Reason != result.Detail {
		t.Fatalf("late rejection: %d merge calls, result %+v, history %+v", provider.calls(), result, history)
	}
}

func ambiguousDeployment(request deploy.DeployRequest, fake *fakeDeployer) (deploy.DeploymentReceipt, error) {
	receipt := fake.defaultDeploy(request)
	receipt.Status = deploy.StatusAmbiguous
	receipt.Completion = ""
	receipt.FailureClass = deploy.FailureAmbiguous
	return receipt, &deploy.AmbiguousError{
		OperationID: request.OperationID, Kind: deploy.OperationDeploy, Cause: errors.New("response lost"),
	}
}

func failedDeployment(request deploy.DeployRequest, _ *fakeDeployer) (deploy.DeploymentReceipt, error) {
	return failedDeploymentReceiptFor(request, deploy.FailureTargetError), deploy.ErrDeploymentFailed
}

func TestDeployReceiptRetry(t *testing.T) {
	for _, stage := range []string{"ambiguous dispatch", "failed dispatch", "superseded dispatch", "failed reconciliation", "prior history"} {
		t.Run(stage, func(t *testing.T) {
			fixture, fake := newDeployFixture(t, "change-deploy-retry", "run-deploy-retry")
			env := recoveryWorkflowEnv(t, fixture.lifecycleForgeFixture)
			original := fixture.acts
			fixture.rebuildActs(t)
			fake.setDeployFn(ambiguousDeployment)
			if stage == "prior history" {
				// Old histories already scheduled the terminal write after an
				// ambiguous retry. Replaying must not add another activity.
				env.OnGetVersion("change-lifecycle-deployment-recovery", workflow.DefaultVersion, workflow.Version(1)).
					Return(func(string, workflow.Version, workflow.Version) workflow.Version { return workflow.DefaultVersion })
			}
			// Lose the activity response after its receipt reaches disk. Temporal
			// retries on a new worker over the same store and provider.
			if stage == "failed reconciliation" {
				fake.setStatusFn(func(query deploy.StatusQuery, fake *fakeDeployer) (deploy.Observation, error) {
					observed, err := fake.defaultStatus(query)
					if strings.HasPrefix(query.OperationID, "deploy-") {
						observed.State = deploy.OperationFailed
					}
					return observed, err
				})
				env.OnActivity("ReconcileDeployment", mock.Anything, mock.Anything).Return(
					func(ctx context.Context, in LifecycleDeployReconcileInput) (LifecycleDeployReconcileOutput, error) {
						out, err := original.ReconcileDeployment(ctx, in)
						return out, errors.Join(err, errors.New("lost reconciliation response"))
					}).Once()
				env.OnActivity("ReconcileDeployment", mock.Anything, mock.Anything).Return(fixture.acts.ReconcileDeployment)
			} else {
				switch stage {
				case "failed dispatch":
					fake.setDeployFn(failedDeployment)
				case "superseded dispatch":
					fake.setDeployFn(func(request deploy.DeployRequest, _ *fakeDeployer) (deploy.DeploymentReceipt, error) {
						return failedDeploymentReceiptFor(request, deploy.FailureSuperseded), deploy.ErrSuperseded
					})
				}
				env.OnActivity("DeployMergedChange", mock.Anything, mock.Anything).Return(
					func(ctx context.Context, in LifecycleDeployInput) (LifecycleDeployOutput, error) {
						out, err := original.DeployMergedChange(ctx, in)
						return out, errors.Join(err, errors.New("lost dispatch response"))
					}).Once()
				env.OnActivity("DeployMergedChange", mock.Anything, mock.Anything).Return(fixture.acts.DeployMergedChange)
			}
			result, err := fixture.run(env, fixture.input())
			if err != nil {
				t.Fatal(err)
			}
			wantState, wantRollbacks := LifecycleReconciling, 1
			switch stage {
			case "ambiguous dispatch":
				wantState, wantRollbacks = LifecycleDeployed, 0
			case "superseded dispatch":
				wantState, wantRollbacks = LifecycleBlocked, 0
			case "prior history":
				wantState, wantRollbacks = LifecycleNeedsHuman, 0
			}
			calls, rollbacks, _, _ := fake.counts()
			if result.State != wantState || fixture.state(t) != wantState || calls != 1 || rollbacks != wantRollbacks {
				t.Fatalf("result %+v, durable %s, deploys %d, rollbacks %d", result, fixture.state(t), calls, rollbacks)
			}
			if wantRollbacks == 1 {
				records := fixture.rollbackRecords(t)
				if len(records) != 1 || records[0].State != RollbackOperationVerified {
					t.Fatalf("expected one verified rollback: %+v", records)
				}
			}
		})
	}
}

func TestDeployRechecksPendingRollback(t *testing.T) {
	for _, state := range []string{RollbackOperationPending, RollbackOperationAmbiguous, RollbackOperationUnverified} {
		t.Run(state, func(t *testing.T) {
			fixture, fake := newMergedDeployFixture(t, "change-reobserve", "run-reobserve")
			_, id := fixture.stageInFlightRollback(t, deploy.OperationRolledBack)
			record, err := fixture.store.ReadRollback(fixture.changeID, id)
			if err != nil {
				t.Fatal(err)
			}
			record.State = state
			if err := fixture.store.SaveRollback(record); err != nil {
				t.Fatal(err)
			}
			fixture.rebuildActs(t)
			out, err := fixture.acts.ReconcileRollback(context.Background(), LifecycleRollbackReconcileInput{
				ChangeID: fixture.changeID, OperationID: id,
			})
			if _, calls, _, _ := fake.counts(); err != nil || calls != 0 || out.Outcome != RollbackOutcomeRolledBack {
				t.Fatalf("re-observation = %+v, calls=%d, err=%v", out, calls, err)
			}
		})
	}
}

func TestDeployRefusesUnrelatedOperation(t *testing.T) {
	fixture, fake := newMergedDeployFixture(t, "change-dispatch-id", "run-dispatch-id")
	fixture.preparedDispatch(t)
	fixture.advanceToDeploying(t)
	out, err := fixture.acts.DeployMergedChange(context.Background(), LifecycleDeployInput{
		ChangeID: fixture.changeID, OperationID: "deploy-0123456789abcdef",
	})
	if calls, _, _, _ := fake.counts(); err != nil || calls != 0 || out.Outcome != DeployOutcomeRefused {
		t.Fatalf("wrong operation = %+v, calls=%d, err=%v", out, calls, err)
	}
}

func TestDeployReceiptRetryOfInFlightRollback(t *testing.T) {
	fixture, fake := newMergedDeployFixture(t, "change-rollback-retry", "run-rollback-retry")
	failed, rollback := fixture.stageInFlightRollback(t, deploy.OperationRolledBack)
	fixture.rebuildActs(t)
	out, err := fixture.acts.RollbackDeployment(context.Background(), LifecycleRollbackInput{
		ChangeID: fixture.changeID, OperationID: failed, Reason: "deployment failed",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, calls, _, _ := fake.counts(); calls != 0 || out.Outcome != RollbackOutcomeRolledBack || out.OperationID != rollback {
		t.Fatalf("recovered %+v with %d additional rollback calls", out, calls)
	}
}

func TestDeployRollbackRefusal(t *testing.T) {
	for _, tc := range []struct {
		name        string
		err         error
		wantState   ChangeState
		wantReceipt string
		wantAudit   string
	}{
		{"unauthorized", deploy.ErrUnauthorized, LifecycleRollbackFailed, RollbackOperationFailed, "FAILED"},
		{"superseded", deploy.ErrSuperseded, LifecycleNeedsHuman, RollbackOperationRefused, "REFUSED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture, fake := newDeployFixture(t, "change-rollback-refused", "run-rollback-refused")
			fake.setDeployFn(failedDeployment)
			fake.setRollbackFn(func(deploy.RollbackRequest, *fakeDeployer) (deploy.RollbackReceipt, error) {
				return deploy.RollbackReceipt{}, tc.err
			})
			result, err := fixture.deployWorkflow(t)
			if err != nil {
				t.Fatal(err)
			}
			records := fixture.rollbackRecords(t)
			if result.State != tc.wantState || fixture.state(t) != tc.wantState || len(records) != 1 || records[0].State != tc.wantReceipt {
				t.Fatalf("result %+v, durable %s, rollback records %+v", result, fixture.state(t), records)
			}
			audit, err := ReadChangeAudit(fixture.root, fixture.changeID)
			if err != nil {
				t.Fatal(err)
			}
			var outcomes []string
			for _, entry := range audit {
				if entry.Action == AuditRollback {
					outcomes = append(outcomes, entry.Outcome)
				}
			}
			if len(outcomes) != 1 || outcomes[0] != tc.wantAudit {
				t.Fatalf("rollback audit %v, want %s", outcomes, tc.wantAudit)
			}
		})
	}
}

func TestDeployCancellationAfterEffect(t *testing.T) {
	for _, stage := range []string{"verified", "pending", "reconciled", "recording", "verification timer"} {
		t.Run(stage, func(t *testing.T) {
			fixture, fake := newDeployFixture(t, "change-deploy-cancel", "run-deploy-cancel")
			env := recoveryWorkflowEnv(t, fixture.lifecycleForgeFixture)
			if stage == "reconciled" {
				fake.setDeployFn(ambiguousDeployment)
			}
			if stage == "pending" || stage == "verification timer" {
				fake.setStatusFn(func(query deploy.StatusQuery, fake *fakeDeployer) (deploy.Observation, error) {
					observed, err := fake.defaultStatus(query)
					if query.OperationID != "" {
						observed.State = deploy.OperationPending
					}
					return observed, err
				})
			}
			switch stage {
			case "recording":
				env.OnActivity("RecordVerifiedDeployment", mock.Anything, mock.Anything).
					After(20 * time.Second).Return(fixture.acts.RecordVerifiedDeployment).Once()
				env.OnActivity("RecordVerifiedDeployment", mock.Anything, mock.Anything).Return(fixture.acts.RecordVerifiedDeployment)
			case "verification timer":
				// The receipt remains pending until cancellation wakes the timer.
			default:
				toVerify := mock.MatchedBy(func(in LifecycleAdvanceInput) bool {
					return in.Path[len(in.Path)-1] == LifecyclePostDeployVerify
				})
				env.OnActivity("AdvanceLifecycle", mock.Anything, toVerify).
					After(20 * time.Second).Return(fixture.acts.AdvanceLifecycle).Once()
				env.OnActivity("AdvanceLifecycle", mock.Anything, mock.Anything).Return(fixture.acts.AdvanceLifecycle)
			}
			fixture.rebuildActs(t)
			env.OnActivity("ReconcileDeployment", mock.Anything, mock.Anything).Return(fixture.acts.ReconcileDeployment)
			in := fixture.input()
			// The first provider review poll occurs after one interval.
			env.RegisterDelayedCallback(func() {
				fake.setStatusFn(nil)
				env.CancelWorkflow()
			}, in.PollInterval+5*time.Second)
			result, err := fixture.run(env, in)
			if err != nil {
				t.Fatal(err)
			}
			change := fixture.loadChange(t)
			receipts := fixture.deployReceipts(t)
			if result.State != LifecycleDeployed || !strings.Contains(result.Detail, "cancel") || change.Lifecycle.State != result.State ||
				len(receipts) != 1 || receipts[0].State != DeployOperationVerified || change.Lifecycle.Deploy == nil ||
				change.Lifecycle.Deploy.OperationID != receipts[0].OperationID {
				t.Fatalf("result %+v, durable %+v, receipts %+v", result, change.Lifecycle, receipts)
			}
			if calls, rollbacks, _, effects := fake.counts(); calls != 1 || effects != 1 || rollbacks != 0 {
				t.Fatalf("deploy calls %d, effects %d, rollbacks %d", calls, effects, rollbacks)
			}
		})
	}
}
