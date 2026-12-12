package factory

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/workflow"

	"github.com/mitkox/esf/internal/forge"
)

func TestMergeGateRejectsChangedApprovalBindings(t *testing.T) {
	for _, field := range []string{"artifact", "head", "spec"} {
		t.Run(field, func(t *testing.T) {
			f, provider := newMergeForgeFixture(t, "change-bound", "run-bound")
			f.reachMergeReady(t)
			f.writeTriage(t, func(r *RiskTriageRecord) {
				switch field {
				case "artifact":
					r.ArtifactDigest = "sha256:" + strings.Repeat("3", 64)
				case "head":
					r.Head = testOtherHead
				case "spec":
					r.SpecDigest = "sha256:" + strings.Repeat("4", 64)
				}
			})
			gate, err := f.acts.EvaluateMergeGate(t.Context(), LifecycleMergeGateInput{ChangeID: f.changeID})
			if err != nil || gate.Satisfied || gate.State != LifecycleNeedsHuman || gate.Outcome != MergeGateStaleApproval || provider.calls() != 0 {
				t.Fatalf("changed %s: gate %+v, calls %d, error %v", field, gate, provider.calls(), err)
			}
		})
	}
}

func TestLifecycleWorkflowCancellationDuringGateRead(t *testing.T) {
	for _, mode := range []string{"active", "dry run", "prior history"} {
		t.Run(mode, func(t *testing.T) {
			f, provider := newMergeForgeFixture(t, "change-gate-cancel", "run-gate-cancel")
			f.withoutCI(t)
			f.forge.reviews = []forge.Review{f.reviewFor("bob", forge.ReviewApprove)}
			env := f.newWorkflowEnv()
			f.mockChildSucceeds(t, env)
			in := f.input()
			in.DryRun = mode == "dry run"
			if mode == "prior history" {
				env.OnGetVersion("change-lifecycle-merge-gate-cancellation", workflow.DefaultVersion, workflow.Version(1)).
					Return(func(string, workflow.Version, workflow.Version) workflow.Version { return workflow.DefaultVersion })
			}
			// Cancellation can interrupt the gate response before the workflow
			// learns the operation ID, even if a success status was sent.
			env.OnActivity("EvaluateMergeGate", mock.Anything, mock.Anything).
				After(time.Minute).Return(LifecycleMergeGateOutput{Satisfied: true}, nil)
			const reason = "cancelled gate reconciled before dispatch"
			env.OnActivity("ReconcileMergeCancellation", mock.Anything, LifecycleMergeCancelInput{ChangeID: f.changeID}).
				Return(LifecycleMergeCancelOutput{Outcome: MergeOutcomeCancelled, Reason: reason}, nil).Once()
			env.RegisterDelayedCallback(env.CancelWorkflow, in.PollInterval+time.Second)
			result, err := f.run(env, in)
			if err != nil || result.State != LifecycleCancelled || provider.calls() != 0 {
				t.Fatalf("gate cancellation: %+v, error %v, merge calls %d", result, err, provider.calls())
			}
			if mode == "dry run" {
				// No gate exists yet. The live cancellation activity would
				// create one and publish a withdrawal through the outbox.
				env.AssertActivityNumberOfCalls(t, "ReconcileMergeCancellation", 0)
				for _, status := range provider.statusPublishes() {
					if status.State != forge.StatusPending {
						t.Fatalf("dry-run cancellation published %+v", status)
					}
				}
			}
			history := f.historyHas(t, LifecycleMergeReady, LifecycleCancelled)
			if len(history) != 1 || history[0].Reason != result.Detail ||
				strings.Contains(result.Detail, reason) != (mode == "active") {
				t.Fatalf("cancellation: %+v, history %+v", result, history)
			}
		})
	}
}

func TestLifecycleWorkflowDispatchRefusal(t *testing.T) {
	for _, tc := range []struct {
		name, outcome, reason string
		want                  ChangeState
		legacy                bool
	}{
		{"stale approval", MergeGateStaleApproval, "reviewer lost write permission", LifecycleNeedsHuman, false},
		{"candidate unavailable", MergeGateCandidateUnavailable, "provider read unavailable", LifecycleMergeReady, false},
		{"prior history", MergeGateCandidateUnavailable, "provider read unavailable", LifecycleNeedsHuman, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, provider := newMergeForgeFixture(t, "change-dispatch-refused", "run-dispatch-refused")
			f.withoutCI(t)
			f.forge.reviews = []forge.Review{f.reviewFor("bob", forge.ReviewApprove)}
			env := f.newWorkflowEnv()
			f.mockChildSucceeds(t, env)
			if tc.legacy {
				env.OnGetVersion("change-lifecycle-merge-candidate-unavailable", workflow.DefaultVersion, workflow.Version(1)).
					Return(func(string, workflow.Version, workflow.Version) workflow.Version { return workflow.DefaultVersion })
			}
			env.OnActivity("MergeApprovedChange", mock.Anything, mock.Anything).Return(
				LifecycleMergeDispatchOutput{Outcome: tc.outcome, Reason: tc.reason}, nil)
			result, err := f.run(env, f.input())
			if err != nil || result.State != tc.want || provider.calls() != 0 {
				t.Fatalf("dispatch refusal: %+v, error %v, merge calls %d", result, err, provider.calls())
			}
			history := f.historyHas(t, LifecycleMerging, tc.want)
			if len(history) != 1 || history[0].Reason != result.Detail || (!tc.legacy && !strings.Contains(result.Detail, tc.reason)) {
				t.Fatalf("dispatch refusal: %+v, history %+v", result, history)
			}
		})
	}
}
