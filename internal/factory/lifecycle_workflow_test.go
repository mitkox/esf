package factory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	artifacts "github.com/mitkox/esf/internal/factoryartifacts"
	"github.com/mitkox/esf/internal/identity"
	"github.com/mitkox/esf/internal/verification"
	"github.com/stretchr/testify/mock"
	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/testsuite"
)

// lifecycleFixture is one durable change at READY plus the stores and activity
// set a lifecycle workflow uses. It keeps every workflow test exercising the
// real activity code and the real change/action files.
type lifecycleFixture struct {
	root      string
	changes   *ChangeStore
	actions   *LifecycleActionStore
	approvals *ApprovalStore
	triage    *RiskTriageStore
	artifacts artifacts.Factory
	acts      *ChangeLifecycleActivities
	changeID  string
	runID     string
	policy    RiskPolicySnapshot
}

// lifecycleSourcePatch touches a source path outside the docs and test
// allowlist, so the enforceable tier is human-approval.
const lifecycleSourcePatch = `diff --git a/internal/factory/workflow.go b/internal/factory/workflow.go
--- a/internal/factory/workflow.go
+++ b/internal/factory/workflow.go
@@ -1 +1 @@
-old
+new
`

// lifecycleDocsPatch touches only the docs allowlist, so policy may take the
// unattended path.
const lifecycleDocsPatch = `diff --git a/docs/guide.md b/docs/guide.md
--- a/docs/guide.md
+++ b/docs/guide.md
@@ -1 +1 @@
-old
+new
`

// lifecycleDeployPatch touches a built-in always-human class from a work type
// whose provisional tier is low, so the post-gate evaluation re-tiers it to
// high and newly requires a spec.
const lifecycleDeployPatch = `diff --git a/deploy/production.yaml b/deploy/production.yaml
--- a/deploy/production.yaml
+++ b/deploy/production.yaml
@@ -1 +1 @@
-old
+new
`

func newLifecycleFixture(t *testing.T, changeID, runID string) *lifecycleFixture {
	t.Helper()
	root := t.TempDir()

	changes, err := NewChangeStore(root)
	if err != nil {
		t.Fatalf("NewChangeStore: %v", err)
	}
	actions, err := NewLifecycleActionStore(root)
	if err != nil {
		t.Fatalf("NewLifecycleActionStore: %v", err)
	}
	approvals, err := NewApprovalStore(root)
	if err != nil {
		t.Fatalf("NewApprovalStore: %v", err)
	}
	triageStore, err := NewRiskTriageStore(root)
	if err != nil {
		t.Fatalf("NewRiskTriageStore: %v", err)
	}
	artifactFactory, err := artifacts.NewLocal(root)
	if err != nil {
		t.Fatalf("artifacts.NewLocal: %v", err)
	}
	acts, err := NewChangeLifecycleActivities(ChangeLifecycleActivitiesOptions{
		Changes:   changes,
		Actions:   actions,
		Artifacts: artifactFactory,
		Redactor:  NewRedactor(),
	})
	if err != nil {
		t.Fatalf("NewChangeLifecycleActivities: %v", err)
	}

	now := time.Now().UTC()
	lifecycle := NewChangeLifecycle(now)
	for _, state := range []ChangeState{LifecycleTriaged, LifecycleReady} {
		if err := lifecycle.Advance(state, "intake", "fixture", now); err != nil {
			t.Fatalf("fixture transition to %s: %v", state, err)
		}
	}
	lifecycle.WorkType = "maintenance"
	lifecycle.RiskTier = string(RiskTierLow)
	lifecycle.Source = &ChangeSource{Kind: "github", ID: "WI-1", Requester: "alice"}
	lifecycle.Sponsor = "platform-owner"
	if err := changes.Save(Change{
		ChangeID:          changeID,
		Repository:        "local",
		RequestedRevision: testSHA,
		Task:              "lifecycle fixture task",
		TaskHash:          "fixture-task-hash",
		CreatedAt:         now,
		UpdatedAt:         now,
		Status:            ChangeOpen,
		Lifecycle:         &lifecycle,
	}); err != nil {
		t.Fatalf("save fixture change: %v", err)
	}

	fixture := &lifecycleFixture{
		root:      root,
		changes:   changes,
		actions:   actions,
		approvals: approvals,
		triage:    triageStore,
		artifacts: artifactFactory,
		acts:      acts,
		changeID:  changeID,
		runID:     runID,
		policy:    riskTestConfig().RiskPolicySnapshot("standard"),
	}
	if fixture.policy.FailClosedReason != "" {
		t.Fatalf("fixture policy is unusable: %s", fixture.policy.FailClosedReason)
	}
	triage := RiskTriageRecord{
		ChangeID:     changeID,
		WorkType:     "maintenance",
		Scope:        DefaultScope,
		Environment:  "staging",
		PolicyName:   fixture.policy.Name,
		PolicyDigest: fixture.policy.Digest,
		Policy:       fixture.policy.Policy,
		Provisional:  fixture.policy.Provisional("maintenance", DefaultScope, "staging"),
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := triageStore.Save(triage); err != nil {
		t.Fatalf("save fixture triage: %v", err)
	}
	// Register the operator policy in force for this artifact root, exactly as
	// Config.Validate does in a worker process.
	cfg := riskTestConfig()
	cfg.Storage.DataDir = root
	registerOperatorRiskPolicies(cfg)
	fixture.writePatch(t, lifecycleSourcePatch)
	return fixture
}

func (f *lifecycleFixture) input() LifecycleWorkflowInput {
	return LifecycleWorkflowInput{
		ChangeID: f.changeID,
		RunID:    f.runID,
		Request: RunRequest{
			RunID:               f.runID,
			Repository:          "local",
			RepositoryKind:      "local",
			Revision:            testSHA,
			Task:                "lifecycle fixture task",
			AgentHarness:        "test-agent",
			VerificationProfile: "default",
		},
		FactoryTaskQueue:    "factory",
		AgentTimeout:        time.Minute,
		VerificationTimeout: time.Minute,
		TotalTimeout:        time.Hour,
		ApprovalTimeout:     time.Hour,
	}
}

func (f *lifecycleFixture) newWorkflowEnv() *testsuite.TestWorkflowEnvironment {
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(ChangeLifecycleWorkflow)
	env.RegisterActivity(f.acts)
	return env
}

func (f *lifecycleFixture) run(env *testsuite.TestWorkflowEnvironment, in LifecycleWorkflowInput) (LifecycleResult, error) {
	env.ExecuteWorkflow(ChangeLifecycleWorkflow, in)
	if !env.IsWorkflowCompleted() {
		return LifecycleResult{}, errors.New("lifecycle workflow did not complete")
	}
	var result LifecycleResult
	err := env.GetWorkflowResult(&result)
	return result, err
}

func (f *lifecycleFixture) loadChange(t *testing.T) Change {
	t.Helper()
	change, err := f.changes.Load(f.changeID)
	if err != nil {
		t.Fatalf("load change: %v", err)
	}
	return change
}

func (f *lifecycleFixture) state(t *testing.T) ChangeState {
	t.Helper()
	return f.loadChange(t).EffectiveState()
}

func (f *lifecycleFixture) appendAction(t *testing.T, action LifecycleActionName, actionID string, expected ChangeState) LifecycleActionRecord {
	t.Helper()
	record := LifecycleActionRecord{
		ActionID:         actionID,
		ChangeID:         f.changeID,
		Action:           action,
		Actor:            identity.Actor{ID: "alice@example.org", Source: identity.SourceForge, Verified: true},
		Role:             identity.RoleOperator,
		Channel:          "forge",
		ArtifactDigest:   "sha256:artifact",
		PolicyDigest:     "sha256:policy",
		ExpectedState:    expected,
		ExpectedRevision: testSHA,
		Reason:           "reviewed in the forge",
		CreatedAt:        time.Now().UTC(),
	}
	if err := f.actions.Append(record); err != nil {
		t.Fatalf("append lifecycle action: %v", err)
	}
	return record
}

func (f *lifecycleFixture) historyHas(t *testing.T, from, to ChangeState) []LifecycleTransition {
	t.Helper()
	change := f.loadChange(t)
	if change.Lifecycle == nil {
		t.Fatal("change has no lifecycle record")
	}
	var matches []LifecycleTransition
	for _, transition := range change.Lifecycle.History {
		if transition.From == from && transition.To == to {
			matches = append(matches, transition)
		}
	}
	return matches
}

func writeLifecycleRunManifest(t *testing.T, factory artifacts.Factory, runID string, manifest RunManifest) {
	t.Helper()
	store, err := factory.ForRun(runID)
	if err != nil {
		t.Fatalf("artifact store for run: %v", err)
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("encode manifest: %v", err)
	}
	if err := store.Write(ArtifactRun, data); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
}

func writeLifecycleVerificationResult(t *testing.T, factory artifacts.Factory, runID string, result verification.Result) {
	t.Helper()
	store, err := factory.ForRun(runID)
	if err != nil {
		t.Fatalf("artifact store for run: %v", err)
	}
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("encode verification result: %v", err)
	}
	if err := store.Write(ArtifactVerificationResult, data); err != nil {
		t.Fatalf("write verification result: %v", err)
	}
}

// writePatch stores the captured patch the post-gate evaluation reads.
func (f *lifecycleFixture) writePatch(t *testing.T, patch string) {
	t.Helper()
	store, err := f.artifacts.ForRun(f.runID)
	if err != nil {
		t.Fatalf("artifact store for run: %v", err)
	}
	if err := store.Write(ArtifactPatch, []byte(patch)); err != nil {
		t.Fatalf("write captured patch: %v", err)
	}
}

// patchDigest returns the content digest the approval must bind.
func (f *lifecycleFixture) patchDigest(t *testing.T) string {
	t.Helper()
	data, err := ReadArtifact(f.artifacts, f.runID, ArtifactPatch)
	if err != nil {
		t.Fatalf("read captured patch: %v", err)
	}
	return digestOfBytes(data)
}

// writeTriage mutates the fixture's durable triage record.
func (f *lifecycleFixture) writeTriage(t *testing.T, mutate func(*RiskTriageRecord)) {
	t.Helper()
	record, err := f.triage.Load(f.changeID)
	if err != nil {
		t.Fatalf("load fixture triage: %v", err)
	}
	mutate(&record)
	record.UpdatedAt = time.Now().UTC()
	if err := f.triage.Save(record); err != nil {
		t.Fatalf("save fixture triage: %v", err)
	}
}

// approvalRecord builds one approval bound to the fixture's current patch,
// head and policy. The caller may mutate it before appending.
func (f *lifecycleFixture) approvalRecord(t *testing.T) ApprovalRecord {
	t.Helper()
	now := time.Now().UTC()
	return ApprovalRecord{
		ApprovalID:         "approval-wf",
		ChangeID:           f.changeID,
		Decision:           ApprovalDecisionApprove,
		Actor:              identity.Actor{ID: "bob@example.org", Source: identity.SourceForge, Verified: true},
		AccountType:        ApprovalAccountUser,
		Permission:         PermissionWrite,
		PermissionVerified: true,
		Channel:            "forge",
		ArtifactDigest:     f.patchDigest(t),
		ApprovedHead:       testSHA,
		PolicyDigest:       f.policy.Digest,
		Tier:               RiskTierHumanApproval,
		Nonce:              "nonce-wf",
		CreatedAt:          now,
		ApprovedAt:         now,
		ExpiresAt:          now.Add(time.Hour),
	}
}

func (f *lifecycleFixture) appendApproval(t *testing.T, record ApprovalRecord) {
	t.Helper()
	if err := f.approvals.Append(record); err != nil {
		t.Fatalf("append fixture approval: %v", err)
	}
}

// successManifest is the child result a passed implementation run produces.
func (f *lifecycleFixture) successManifest() RunManifest {
	return RunManifest{
		RunID:              f.runID,
		ChangeID:           f.changeID,
		FactoryResult:      StateSucceeded,
		VerificationResult: OutcomeSuccess,
		ResultingSHA:       testSHA,
		Patch:              ArtifactPatch,
	}
}

// mockChildSucceeds stubs the child workflow and writes the durable manifest the
// post-gate evaluation reads, exactly as a real child run would.
func (f *lifecycleFixture) mockChildSucceeds(t *testing.T, env *testsuite.TestWorkflowEnvironment) {
	t.Helper()
	manifest := f.successManifest()
	writeLifecycleRunManifest(t, f.artifacts, f.runID, manifest)
	env.OnWorkflow(SoftwareChangeWorkflow, mock.Anything, mock.Anything).Return(manifest, nil)
}

func TestLifecycleWorkflowIDRoundTrip(t *testing.T) {
	t.Parallel()

	id := LifecycleWorkflowIDForChange("chg-abc")
	if id != "factory-change-chg-abc" {
		t.Fatalf("LifecycleWorkflowIDForChange = %q", id)
	}
	changeID, ok := ChangeIDFromLifecycleWorkflowID(id)
	if !ok || changeID != "chg-abc" {
		t.Fatalf("ChangeIDFromLifecycleWorkflowID = %q, %v", changeID, ok)
	}
	if _, ok := ChangeIDFromLifecycleWorkflowID("factory-run-run-abc"); ok {
		t.Fatal("a run workflow id must not decode as a lifecycle change id")
	}
	if _, ok := RunIDFromWorkflowID(id); ok {
		t.Fatal("a lifecycle workflow id must not decode as a run id")
	}
}

func TestLifecycleWorkerIsOptedInByConfiguration(t *testing.T) {
	cfg := Default()
	queue, enabled := lifecycleWorkerSettings(cfg)
	if enabled || queue != "" {
		t.Fatalf("disabled lifecycle started a worker: queue=%q enabled=%v", queue, enabled)
	}
	cfg.Lifecycle.Enabled = true
	queue, enabled = lifecycleWorkerSettings(cfg)
	if !enabled || queue != DefaultLifecycleTaskQueue {
		t.Fatalf("enabled lifecycle worker = %q, %v", queue, enabled)
	}
}

func TestLifecycleChildInvocationOptions(t *testing.T) {
	t.Parallel()

	in := LifecycleWorkflowInput{
		ChangeID:            "chg-1",
		RunID:               "run-1",
		FactoryTaskQueue:    "factory",
		AgentTimeout:        30 * time.Minute,
		VerificationTimeout: 15 * time.Minute,
		TotalTimeout:        90 * time.Minute,
		Request: RunRequest{
			RunID:      "run-1",
			Repository: "local",
			Revision:   testSHA,
			Task:       "task",
		},
	}
	options := lifecycleChildWorkflowOptions(in)
	if options.WorkflowID != WorkflowIDForRun("run-1") {
		t.Fatalf("child workflow id = %q", options.WorkflowID)
	}
	if options.TaskQueue != "factory" {
		t.Fatalf("child task queue = %q", options.TaskQueue)
	}
	if !options.WaitForCancellation {
		t.Fatal("child must wait for cancellation so its cleanup path completes")
	}
	if options.WorkflowIDReusePolicy != enumspb.WORKFLOW_ID_REUSE_POLICY_REJECT_DUPLICATE {
		t.Fatalf("child reuse policy = %v", options.WorkflowIDReusePolicy)
	}

	req := in.childRequest()
	if req.ChangeID != "chg-1" || req.RunID != "run-1" {
		t.Fatalf("child request identity = %q, %q", req.ChangeID, req.RunID)
	}
	if req.Review == nil || *req.Review {
		t.Fatal("lifecycle child must run with the review gate disabled")
	}
	if req.AgentTimeout != in.AgentTimeout || req.VerificationTimeout != in.VerificationTimeout || req.TotalTimeout != in.TotalTimeout {
		t.Fatalf("child timeouts = %v, %v, %v", req.AgentTimeout, req.VerificationTimeout, req.TotalTimeout)
	}
}

func TestLifecycleApprovalMovesChangeToMergeReady(t *testing.T) {
	fixture := newLifecycleFixture(t, "change-happy", "run-happy")
	approval := fixture.approvalRecord(t)
	fixture.appendApproval(t, approval)

	env := fixture.newWorkflowEnv()
	writeLifecycleRunManifest(t, fixture.artifacts, fixture.runID, fixture.successManifest())
	env.OnWorkflow(SoftwareChangeWorkflow, mock.Anything, mock.MatchedBy(func(req RunRequest) bool {
		return req.ChangeID == fixture.changeID &&
			req.RunID == fixture.runID &&
			req.Review != nil && !*req.Review
	})).Return(fixture.successManifest(), nil)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(LifecycleSignalName, LifecycleActionSignal{ActionID: approval.ApprovalID})
	}, time.Minute)

	result, err := fixture.run(env, fixture.input())
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleMergeReady {
		t.Fatalf("result state = %q, want MERGE_READY (detail: %s)", result.State, result.Detail)
	}
	if result.ActionID != approval.ApprovalID {
		t.Fatalf("result action id = %q", result.ActionID)
	}
	if state := fixture.state(t); state != LifecycleMergeReady {
		t.Fatalf("change state = %q, want MERGE_READY", state)
	}
	consumed, err := fixture.approvals.Consumed(fixture.changeID, approval.ApprovalID)
	if err != nil {
		t.Fatalf("approval consumed check: %v", err)
	}
	if !consumed {
		t.Fatal("applied approval was not marked consumed")
	}
	transitions := fixture.historyHas(t, LifecycleReview, LifecycleMergeReady)
	if len(transitions) != 1 {
		t.Fatalf("REVIEW -> MERGE_READY transitions = %d, want 1", len(transitions))
	}
	if transitions[0].Actor != approval.Actor.ID {
		t.Fatalf("approval actor = %q, want the verified human", transitions[0].Actor)
	}
	if !strings.Contains(transitions[0].Reason, "forge") || !strings.Contains(transitions[0].Reason, "policy") {
		t.Fatalf("approval reason = %q", transitions[0].Reason)
	}

	// The lifecycle state is authoritative: the child run completion update is
	// derived evidence and must never be read as the lifecycle state.
	change := fixture.loadChange(t)
	if !change.HasLifecycle() || change.EffectiveState() != LifecycleMergeReady {
		t.Fatalf("effective state = %q", change.EffectiveState())
	}
	if change.Lifecycle.State == LifecycleLegacyInReview || change.Lifecycle.State == LifecycleLegacyDone {
		t.Fatalf("lifecycle record was overwritten with legacy %q", change.Lifecycle.State)
	}
	if change.Lifecycle.RiskTier != string(RiskTierHumanApproval) {
		t.Fatalf("recorded risk tier = %q, want %q after re-evaluation from the patch", change.Lifecycle.RiskTier, RiskTierHumanApproval)
	}
	if len(change.Lifecycle.Approvals) != 1 {
		t.Fatalf("recorded approvals = %d, want 1", len(change.Lifecycle.Approvals))
	}
	recorded := change.Lifecycle.Approvals[0]
	if recorded.ArtifactDigest != approval.ArtifactDigest || recorded.PolicyDigest != approval.PolicyDigest ||
		recorded.ApprovedHead != approval.ApprovedHead || recorded.Actor != "bob@example.org" {
		t.Fatalf("recorded approval bindings = %+v", recorded)
	}
}

func TestLifecycleChildVerificationFailureStopsBeforeReview(t *testing.T) {
	fixture := newLifecycleFixture(t, "change-failed", "run-failed")
	writeLifecycleRunManifest(t, fixture.artifacts, fixture.runID, RunManifest{
		RunID:              fixture.runID,
		ChangeID:           fixture.changeID,
		FactoryResult:      StateVerificationFailed,
		VerificationResult: OutcomeFailed,
		CleanupResult:      CleanupResult{Outcome: OutcomeSuccess, Verified: true},
	})
	writeLifecycleVerificationResult(t, fixture.artifacts, fixture.runID, verification.Result{
		Profile: "default",
		Passed:  false,
		Steps: []verification.StepResult{{
			ID: "build", Argv: []string{"./build.sh"}, Mandatory: true, ExitCode: 1, Passed: false,
		}},
	})

	env := fixture.newWorkflowEnv()
	env.OnWorkflow(SoftwareChangeWorkflow, mock.Anything, mock.Anything).Return(
		RunManifest{}, errors.New("verification failed: gates [build] did not pass"))

	result, err := fixture.run(env, fixture.input())
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleVerificationFailed {
		t.Fatalf("result state = %q, want VERIFICATION_FAILED (detail: %s)", result.State, result.Detail)
	}
	if state := fixture.state(t); state != LifecycleVerificationFailed {
		t.Fatalf("change state = %q, want VERIFICATION_FAILED", state)
	}
	if got := fixture.historyHas(t, LifecycleReview, LifecycleMergeReady); len(got) != 0 {
		t.Fatal("a failed verification reached MERGE_READY")
	}
	transitions := fixture.historyHas(t, LifecycleImplementing, LifecycleVerificationFailed)
	if len(transitions) != 1 {
		t.Fatalf("IMPLEMENTING -> VERIFICATION_FAILED transitions = %d, want 1", len(transitions))
	}
	if !strings.Contains(transitions[0].Reason, "build") {
		t.Fatalf("failure reason %q does not record the failing gate", transitions[0].Reason)
	}
}

func TestLifecycleRunFailureClassification(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		outcome LifecycleRunInspectOutput
		want    ChangeState
		detail  string
	}{
		{
			name:    "missing durable record fails closed",
			outcome: LifecycleRunInspectOutput{Found: false},
			want:    LifecycleNeedsHuman,
		},
		{
			name: "verification failure records the failing gates",
			outcome: LifecycleRunInspectOutput{
				Found: true, Result: StateVerificationFailed, FailingGates: []string{"build", "lint"},
			},
			want:   LifecycleVerificationFailed,
			detail: "build, lint",
		},
		{
			name:    "infrastructure failure needs a human",
			outcome: LifecycleRunInspectOutput{Found: true, Result: StateInfrastructureFailed},
			want:    LifecycleNeedsHuman,
		},
		{
			name:    "an inconsistent success needs a human",
			outcome: LifecycleRunInspectOutput{Found: true, Result: StateSucceeded},
			want:    LifecycleNeedsHuman,
		},
		{
			name:    "a child cancellation is recorded as cancelled",
			outcome: LifecycleRunInspectOutput{Found: true, Result: StateCancelled},
			want:    LifecycleCancelled,
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			state, detail := classifyLifecycleRunFailure(tc.outcome)
			if state != tc.want {
				t.Fatalf("state = %q, want %q", state, tc.want)
			}
			if tc.detail != "" && !strings.Contains(detail, tc.detail) {
				t.Fatalf("detail %q does not mention %q", detail, tc.detail)
			}
		})
	}
}

func TestLifecycleDirectSignalWithoutActionRecordIsIgnored(t *testing.T) {
	fixture := newLifecycleFixture(t, "change-direct", "run-direct")

	env := fixture.newWorkflowEnv()
	fixture.mockChildSucceeds(t, env)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(LifecycleSignalName, LifecycleActionSignal{ActionID: "no-such-action"})
	}, time.Minute)

	result, err := fixture.run(env, fixture.input())
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleNeedsHuman {
		t.Fatalf("result state = %q, want NEEDS_HUMAN after the approval timer", result.State)
	}
	if got := fixture.historyHas(t, LifecycleReview, LifecycleMergeReady); len(got) != 0 {
		t.Fatal("a direct Temporal signal without an action record moved the change to MERGE_READY")
	}
	if got := fixture.historyHas(t, LifecycleReview, LifecycleNeedsHuman); len(got) != 1 {
		t.Fatalf("REVIEW -> NEEDS_HUMAN transitions = %d, want 1", len(got))
	}
}

func TestLifecycleActionIsSingleUse(t *testing.T) {
	fixture := newLifecycleFixture(t, "change-consume", "run-consume")
	ctx := context.Background()
	if _, err := fixture.acts.StartImplementation(ctx, LifecycleStartInput{
		ChangeID: fixture.changeID,
		RunID:    fixture.runID,
		Task:     "lifecycle fixture task",
		Scope:    "default",
		Reason:   "start fixture run",
	}); err != nil {
		t.Fatalf("StartImplementation: %v", err)
	}
	if _, err := fixture.acts.AdvanceLifecycle(ctx, LifecycleAdvanceInput{
		ChangeID: fixture.changeID,
		Path:     []ChangeState{LifecycleImplementing, LifecycleVerifying, LifecycleReview},
		Actor:    LifecycleSystemActor,
		Reason:   "fixture verification passed",
	}); err != nil {
		t.Fatalf("AdvanceLifecycle: %v", err)
	}
	action := fixture.appendAction(t, LifecycleActionCancel, "action-single-use", LifecycleReview)

	first, err := fixture.acts.ApplyAction(ctx, LifecycleActionInput{
		ChangeID:      fixture.changeID,
		ActionID:      action.ActionID,
		ExpectedState: LifecycleReview,
	})
	if err != nil {
		t.Fatalf("first ApplyAction: %v", err)
	}
	if !first.Applied || first.AlreadyApplied {
		t.Fatalf("first ApplyAction = %+v", first)
	}
	second, err := fixture.acts.ApplyAction(ctx, LifecycleActionInput{
		ChangeID:      fixture.changeID,
		ActionID:      action.ActionID,
		ExpectedState: LifecycleReview,
	})
	if err != nil {
		t.Fatalf("second ApplyAction: %v", err)
	}
	if !second.AlreadyApplied {
		t.Fatalf("second ApplyAction = %+v, want an idempotent replay", second)
	}
	if state := fixture.state(t); state != LifecycleCancelled {
		t.Fatalf("change state = %q, want CANCELLED", state)
	}
	if got := fixture.historyHas(t, LifecycleReview, LifecycleCancelled); len(got) != 1 {
		t.Fatalf("REVIEW -> CANCELLED transitions = %d, want exactly one", len(got))
	}
}

func TestLifecycleApprovalTimeoutEndsNeedsHuman(t *testing.T) {
	fixture := newLifecycleFixture(t, "change-timeout", "run-timeout")

	env := fixture.newWorkflowEnv()
	fixture.mockChildSucceeds(t, env)

	in := fixture.input()
	in.ApprovalTimeout = 30 * time.Minute
	result, err := fixture.run(env, in)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleNeedsHuman {
		t.Fatalf("result state = %q, want NEEDS_HUMAN", result.State)
	}
	if state := fixture.state(t); state != LifecycleNeedsHuman {
		t.Fatalf("change state = %q, want NEEDS_HUMAN", state)
	}
	transitions := fixture.historyHas(t, LifecycleReview, LifecycleNeedsHuman)
	if len(transitions) != 1 {
		t.Fatalf("REVIEW -> NEEDS_HUMAN transitions = %d, want 1", len(transitions))
	}
	if !strings.Contains(transitions[0].Reason, "timeout") {
		t.Fatalf("timeout reason %q does not record the timeout", transitions[0].Reason)
	}
	entries, err := ReadChangeAudit(fixture.root, fixture.changeID)
	if err != nil {
		t.Fatalf("ReadChangeAudit: %v", err)
	}
	deadMan := false
	for _, entry := range entries {
		if entry.Action == AuditDeadMan && entry.Outcome == AuditOutcomeDeadMan {
			deadMan = true
		}
	}
	if !deadMan {
		t.Fatalf("approval timeout left no dead-man audit entry: %+v", entries)
	}
}

func TestLifecycleAutoApprovesADocsOnlyPatchUnderPolicy(t *testing.T) {
	fixture := newLifecycleFixture(t, "change-auto", "run-auto")
	fixture.writePatch(t, lifecycleDocsPatch)

	env := fixture.newWorkflowEnv()
	fixture.mockChildSucceeds(t, env)

	result, err := fixture.run(env, fixture.input())
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleMergeReady {
		t.Fatalf("result state = %q, want MERGE_READY (detail: %s)", result.State, result.Detail)
	}
	transitions := fixture.historyHas(t, LifecycleReview, LifecycleMergeReady)
	if len(transitions) != 1 {
		t.Fatalf("REVIEW -> MERGE_READY transitions = %d, want 1", len(transitions))
	}
	if transitions[0].Actor != LifecyclePolicyActor {
		t.Fatalf("auto-approval actor = %q, want %q: an auto-approval is never a human", transitions[0].Actor, LifecyclePolicyActor)
	}
	if !strings.Contains(transitions[0].Reason, fixture.policy.Digest) {
		t.Fatalf("auto-approval reason %q does not record the policy digest", transitions[0].Reason)
	}
	change := fixture.loadChange(t)
	if change.Lifecycle.RiskTier != string(RiskTierLow) {
		t.Fatalf("recorded risk tier = %q, want low", change.Lifecycle.RiskTier)
	}
	if len(change.Lifecycle.Approvals) != 1 || change.Lifecycle.Approvals[0].Decision != "auto-approve" {
		t.Fatalf("auto-approval not recorded with the policy digest: %+v", change.Lifecycle.Approvals)
	}
	if change.Lifecycle.Approvals[0].PolicyDigest != fixture.policy.Digest {
		t.Fatalf("auto-approval policy digest = %q", change.Lifecycle.Approvals[0].PolicyDigest)
	}
	views, err := ReadApprovalViews(fixture.root, fixture.changeID)
	if err != nil {
		t.Fatalf("ReadApprovalViews: %v", err)
	}
	if len(views) != 0 {
		t.Fatalf("an auto-approval minted a human approval record: %+v", views)
	}
	triage, err := fixture.triage.Load(fixture.changeID)
	if err != nil {
		t.Fatalf("load triage: %v", err)
	}
	if !triage.AutoApproved || triage.Enforced == nil || !triage.Enforced.AutoApprove {
		t.Fatalf("triage record does not show the policy path: %+v", triage)
	}
}

func TestLifecycleStaleApprovalDoesNotAuthorizeANewCommit(t *testing.T) {
	fixture := newLifecycleFixture(t, "change-stale", "run-stale")
	approval := fixture.approvalRecord(t)
	approval.ApprovedHead = "head-after-a-new-commit"
	fixture.appendApproval(t, approval)

	env := fixture.newWorkflowEnv()
	fixture.mockChildSucceeds(t, env)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(LifecycleSignalName, LifecycleActionSignal{ActionID: approval.ApprovalID})
	}, time.Minute)

	in := fixture.input()
	in.ApprovalTimeout = 30 * time.Minute
	result, err := fixture.run(env, in)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleNeedsHuman {
		t.Fatalf("result state = %q, want NEEDS_HUMAN for a stale approval (detail: %s)", result.State, result.Detail)
	}
	if state := fixture.state(t); state != LifecycleNeedsHuman {
		t.Fatalf("change state = %q, want NEEDS_HUMAN", state)
	}
	if got := fixture.historyHas(t, LifecycleReview, LifecycleMergeReady); len(got) != 0 {
		t.Fatal("a stale approval moved the change to MERGE_READY")
	}
	consumed, err := fixture.approvals.Consumed(fixture.changeID, approval.ApprovalID)
	if err != nil {
		t.Fatalf("consumed check: %v", err)
	}
	if consumed {
		t.Fatal("a stale approval was consumed instead of being invalidated")
	}
	state, _, err := fixture.approvals.State(fixture.changeID, approval.ApprovalID, time.Now().UTC())
	if err != nil {
		t.Fatalf("approval state: %v", err)
	}
	if state != ApprovalStateStale {
		t.Fatalf("approval state = %q, want stale", state)
	}
}

func TestLifecycleExpiredApprovalRecordsApprovalExpired(t *testing.T) {
	fixture := newLifecycleFixture(t, "change-expired", "run-expired")
	approval := fixture.approvalRecord(t)
	approval.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	fixture.appendApproval(t, approval)

	env := fixture.newWorkflowEnv()
	fixture.mockChildSucceeds(t, env)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(LifecycleSignalName, LifecycleActionSignal{ActionID: approval.ApprovalID})
	}, time.Minute)

	result, err := fixture.run(env, fixture.input())
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleApprovalExpired {
		t.Fatalf("result state = %q, want APPROVAL_EXPIRED (detail: %s)", result.State, result.Detail)
	}
	if state := fixture.state(t); state != LifecycleApprovalExpired {
		t.Fatalf("change state = %q, want APPROVAL_EXPIRED", state)
	}
	if got := fixture.historyHas(t, LifecycleReview, LifecycleMergeReady); len(got) != 0 {
		t.Fatal("an expired approval moved the change to MERGE_READY")
	}
}

func TestLifecycleRejectionRoutesToRejected(t *testing.T) {
	fixture := newLifecycleFixture(t, "change-reject", "run-reject")
	approval := fixture.approvalRecord(t)
	approval.Decision = ApprovalDecisionReject
	fixture.appendApproval(t, approval)

	env := fixture.newWorkflowEnv()
	fixture.mockChildSucceeds(t, env)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(LifecycleSignalName, LifecycleActionSignal{ActionID: approval.ApprovalID})
	}, time.Minute)

	result, err := fixture.run(env, fixture.input())
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleRejected {
		t.Fatalf("result state = %q, want REJECTED (detail: %s)", result.State, result.Detail)
	}
	if state := fixture.state(t); state != LifecycleRejected {
		t.Fatalf("change state = %q, want REJECTED", state)
	}
	change := fixture.loadChange(t)
	if len(change.Lifecycle.Approvals) != 1 || change.Lifecycle.Approvals[0].Decision != "reject" {
		t.Fatalf("rejection not recorded: %+v", change.Lifecycle.Approvals)
	}
}

func TestLifecycleFeatureWithoutASpecApprovalStaysInReview(t *testing.T) {
	fixture := newLifecycleFixture(t, "change-nospec", "run-nospec")
	fixture.writeTriage(t, func(triage *RiskTriageRecord) {
		triage.WorkType = "feature"
	})
	fixture.writePatch(t, lifecycleDocsPatch)
	approval := fixture.approvalRecord(t)
	// The feature tier needs a spec-bound approval; this record names none.
	approval.SpecHash = ""
	fixture.appendApproval(t, approval)

	env := fixture.newWorkflowEnv()
	fixture.mockChildSucceeds(t, env)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(LifecycleSignalName, LifecycleActionSignal{ActionID: approval.ApprovalID})
	}, time.Minute)

	in := fixture.input()
	in.ApprovalTimeout = 30 * time.Minute
	result, err := fixture.run(env, in)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleNeedsHuman {
		t.Fatalf("result state = %q, want NEEDS_HUMAN (detail: %s)", result.State, result.Detail)
	}
	if got := fixture.historyHas(t, LifecycleReview, LifecycleMergeReady); len(got) != 0 {
		t.Fatal("a feature change without its required spec approval reached MERGE_READY")
	}
	triage, err := fixture.triage.Load(fixture.changeID)
	if err != nil {
		t.Fatalf("load triage: %v", err)
	}
	if triage.Enforced == nil || !triage.Enforced.FailClosed || triage.Enforced.RequiredApprovals == 0 {
		t.Fatalf("enforced decision = %+v, want a fail-closed human decision", triage.Enforced)
	}
}

func TestLifecycleCancellationRecordsCancelledState(t *testing.T) {
	fixture := newLifecycleFixture(t, "change-cancel", "run-cancel")

	env := fixture.newWorkflowEnv()
	env.OnWorkflow(SoftwareChangeWorkflow, mock.Anything, mock.Anything).After(10*time.Minute).Return(RunManifest{
		RunID: fixture.runID, ChangeID: fixture.changeID, FactoryResult: StateSucceeded,
	}, nil)
	env.RegisterDelayedCallback(func() {
		env.CancelWorkflow()
	}, time.Minute)

	result, err := fixture.run(env, fixture.input())
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleCancelled {
		t.Fatalf("result state = %q, want CANCELLED", result.State)
	}
	if state := fixture.state(t); state != LifecycleCancelled {
		t.Fatalf("change state = %q, want CANCELLED", state)
	}
	change := fixture.loadChange(t)
	last := change.Lifecycle.History[len(change.Lifecycle.History)-1]
	if last.To != LifecycleCancelled {
		t.Fatalf("last transition = %+v, want CANCELLED", last)
	}
	if !strings.Contains(last.Reason, "cancel") {
		t.Fatalf("cancellation reason %q does not record what happened", last.Reason)
	}
}

// lifecycleRecordingSignaler records the transport call and proves the durable
// action record already exists when the signal is sent.
type lifecycleRecordingSignaler struct {
	t        *testing.T
	actions  *LifecycleActionStore
	changeID string
	record   LifecycleActionRecord
	signal   LifecycleActionSignal
	err      error
}

func (s *lifecycleRecordingSignaler) SignalWorkflow(_ context.Context, workflowID, runID, signalName string, arg interface{}) error {
	s.t.Helper()
	if workflowID != LifecycleWorkflowIDForChange(s.changeID) {
		s.t.Fatalf("signal workflow id = %q", workflowID)
	}
	if signalName != LifecycleSignalName {
		s.t.Fatalf("signal name = %q", signalName)
	}
	payload, ok := arg.(LifecycleActionSignal)
	if !ok {
		s.t.Fatalf("signal payload type = %T", arg)
	}
	durable, err := s.actions.Load(s.changeID, payload.ActionID)
	if err != nil {
		s.t.Fatalf("signal was sent before the action record was durable: %v", err)
	}
	s.record = durable
	s.signal = payload
	return s.err
}

func TestSubmitLifecycleActionRecordsBeforeSignaling(t *testing.T) {
	fixture := newLifecycleFixture(t, "change-submit", "run-submit")
	signaler := &lifecycleRecordingSignaler{t: t, actions: fixture.actions, changeID: fixture.changeID}

	record, err := SubmitLifecycleAction(context.Background(), fixture.actions, signaler, LifecycleActionRecord{
		ChangeID:         fixture.changeID,
		Action:           LifecycleActionApprove,
		Actor:            identity.Actor{ID: "alice@example.org", Source: identity.SourceForge, Verified: true},
		Role:             identity.RoleOperator,
		Channel:          "forge",
		ArtifactDigest:   "sha256:artifact",
		PolicyDigest:     "sha256:policy",
		ExpectedState:    LifecycleReview,
		ExpectedRevision: testSHA,
		Reason:           "approved in the forge",
	})
	if err != nil {
		t.Fatalf("SubmitLifecycleAction: %v", err)
	}
	if record.ActionID == "" {
		t.Fatal("action core did not assign an action id")
	}
	if signaler.signal.ActionID != record.ActionID {
		t.Fatalf("signal action id = %q, want %q", signaler.signal.ActionID, record.ActionID)
	}
	if signaler.record.ActionID != record.ActionID || signaler.record.ChangeID != fixture.changeID {
		t.Fatalf("durable record = %+v", signaler.record)
	}
	if signaler.record.CreatedAt.IsZero() {
		t.Fatal("action core did not timestamp the durable record")
	}

	// A failed transport must not erase the record: the operator can retry the
	// signal without creating a second authorization.
	signaler.err = errors.New("temporal unavailable")
	if _, err := SubmitLifecycleAction(context.Background(), fixture.actions, signaler, LifecycleActionRecord{
		ActionID:         "action-retry",
		ChangeID:         fixture.changeID,
		Action:           LifecycleActionCancel,
		Actor:            identity.Actor{ID: "operator@example.org", Source: identity.SourceForge, Verified: true},
		Role:             identity.RoleOperator,
		Channel:          "forge",
		ExpectedState:    LifecycleReview,
		ExpectedRevision: testSHA,
	}); err == nil {
		t.Fatal("SubmitLifecycleAction hid a transport failure")
	}
	if _, err := fixture.actions.Load(fixture.changeID, "action-retry"); err != nil {
		t.Fatalf("action record was not durable after a transport failure: %v", err)
	}
}

func TestLifecycleIgnoresSignalsWithoutAUsableActionID(t *testing.T) {
	fixture := newLifecycleFixture(t, "change-badsignal", "run-badsignal")

	env := fixture.newWorkflowEnv()
	fixture.mockChildSucceeds(t, env)
	env.RegisterDelayedCallback(func() {
		// A payload of the wrong shape, an empty action id and an id with no
		// durable record all authorize nothing. None may fail the workflow or
		// stall it past the approval timer.
		env.SignalWorkflow(LifecycleSignalName, "not-a-lifecycle-action")
		env.SignalWorkflow(LifecycleSignalName, LifecycleActionSignal{ActionID: ""})
		env.SignalWorkflow(LifecycleSignalName, LifecycleActionSignal{ActionID: "no-such-approval"})
	}, time.Minute)

	in := fixture.input()
	in.ApprovalTimeout = 30 * time.Minute
	result, err := fixture.run(env, in)
	if err != nil {
		t.Fatalf("a signal without a usable action id failed the workflow: %v", err)
	}
	if result.State != LifecycleNeedsHuman {
		t.Fatalf("result state = %q, want NEEDS_HUMAN after the approval timer (detail: %s)", result.State, result.Detail)
	}
	if state := fixture.state(t); state != LifecycleNeedsHuman {
		t.Fatalf("change state = %q, want NEEDS_HUMAN", state)
	}
	if got := fixture.historyHas(t, LifecycleReview, LifecycleMergeReady); len(got) != 0 {
		t.Fatal("a signal without a usable action id moved the change to MERGE_READY")
	}
}

func TestLifecyclePostGateHighTierGeneratesTheSpecAnApprovalBinds(t *testing.T) {
	fixture := newLifecycleFixture(t, "change-postgate", "run-postgate")
	fixture.writePatch(t, lifecycleDeployPatch)

	var setupErr error
	var specDigest string
	env := fixture.newWorkflowEnv()
	fixture.mockChildSucceeds(t, env)
	env.RegisterDelayedCallback(func() {
		triage, err := fixture.triage.Load(fixture.changeID)
		if err != nil {
			setupErr = err
			return
		}
		if triage.Enforced == nil || triage.Enforced.Tier != RiskTierHigh || !triage.Enforced.RequiresSpec {
			setupErr = fmt.Errorf("enforced decision = %+v, want high requiring a spec", triage.Enforced)
			return
		}
		if triage.SpecVersion < 1 || triage.SpecDigest == "" {
			setupErr = fmt.Errorf("post-gate spec = version %d digest %q", triage.SpecVersion, triage.SpecDigest)
			return
		}
		specDigest = triage.SpecDigest

		first := fixture.approvalRecord(t)
		first.Tier = RiskTierHigh
		first.SpecHash = specDigest
		fixture.appendApproval(t, first)

		second := fixture.approvalRecord(t)
		second.ApprovalID = "approval-postgate-second"
		second.Actor = identity.Actor{ID: "dave@example.org", Source: identity.SourceForge, Verified: true}
		second.Nonce = "nonce-postgate-second"
		second.Tier = RiskTierHigh
		second.SpecHash = specDigest
		fixture.appendApproval(t, second)

		env.SignalWorkflow(LifecycleSignalName, LifecycleActionSignal{ActionID: first.ApprovalID})
		env.SignalWorkflow(LifecycleSignalName, LifecycleActionSignal{ActionID: second.ApprovalID})
	}, time.Minute)

	result, err := fixture.run(env, fixture.input())
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if setupErr != nil {
		t.Fatalf("post-gate setup: %v", setupErr)
	}
	if result.State != LifecycleMergeReady {
		t.Fatalf("result state = %q, want MERGE_READY (detail: %s)", result.State, result.Detail)
	}
	if state := fixture.state(t); state != LifecycleMergeReady {
		t.Fatalf("change state = %q, want MERGE_READY", state)
	}

	triage, err := fixture.triage.Load(fixture.changeID)
	if err != nil {
		t.Fatalf("load triage: %v", err)
	}
	if triage.Enforced == nil || triage.Enforced.Tier != RiskTierHigh || triage.Enforced.RequiredApprovals != 2 {
		t.Fatalf("enforced decision = %+v", triage.Enforced)
	}
	if triage.SpecDigest != specDigest || triage.SpecVersion != 1 {
		t.Fatalf("spec = v%d %s, want v1 %s", triage.SpecVersion, triage.SpecDigest, specDigest)
	}
	path, err := riskSpecPath(fixture.root, fixture.changeID, triage.SpecVersion, triage.SpecDigest)
	if err != nil {
		t.Fatalf("riskSpecPath: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("post-gate spec artifact is missing: %v", err)
	}
	if len(triage.AcceptedApprovals) != 2 {
		t.Fatalf("accepted approvals = %d, want 2", len(triage.AcceptedApprovals))
	}
	for _, accepted := range triage.AcceptedApprovals {
		if accepted.SpecHash != specDigest {
			t.Fatalf("accepted approval spec hash = %q, want the generated %q", accepted.SpecHash, specDigest)
		}
	}
	change := fixture.loadChange(t)
	if got := len(change.Lifecycle.Approvals); got != 2 {
		t.Fatalf("recorded approvals = %d, want 2", got)
	}
}
