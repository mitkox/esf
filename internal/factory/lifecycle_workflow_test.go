package factory

import (
	"context"
	"encoding/json"
	"errors"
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
	artifacts artifacts.Factory
	acts      *ChangeLifecycleActivities
	changeID  string
	runID     string
}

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

	return &lifecycleFixture{
		root:      root,
		changes:   changes,
		actions:   actions,
		artifacts: artifactFactory,
		acts:      acts,
		changeID:  changeID,
		runID:     runID,
	}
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
	action := fixture.appendAction(t, LifecycleActionApprove, "action-approve-happy", LifecycleReview)

	env := fixture.newWorkflowEnv()
	env.OnWorkflow(SoftwareChangeWorkflow, mock.Anything, mock.MatchedBy(func(req RunRequest) bool {
		return req.ChangeID == fixture.changeID &&
			req.RunID == fixture.runID &&
			req.Review != nil && !*req.Review
	})).Return(RunManifest{
		RunID:         fixture.runID,
		ChangeID:      fixture.changeID,
		FactoryResult: StateSucceeded,
	}, nil)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow(LifecycleSignalName, LifecycleActionSignal{ActionID: action.ActionID})
	}, time.Minute)

	result, err := fixture.run(env, fixture.input())
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleMergeReady {
		t.Fatalf("result state = %q, want MERGE_READY (detail: %s)", result.State, result.Detail)
	}
	if result.ActionID != action.ActionID {
		t.Fatalf("result action id = %q", result.ActionID)
	}
	if state := fixture.state(t); state != LifecycleMergeReady {
		t.Fatalf("change state = %q, want MERGE_READY", state)
	}
	consumed, err := fixture.actions.Consumed(fixture.changeID, action.ActionID)
	if err != nil {
		t.Fatalf("action consumed check: %v", err)
	}
	if !consumed {
		t.Fatal("applied approval was not marked consumed")
	}
	transitions := fixture.historyHas(t, LifecycleReview, LifecycleMergeReady)
	if len(transitions) != 1 {
		t.Fatalf("REVIEW -> MERGE_READY transitions = %d, want 1", len(transitions))
	}
	if transitions[0].Actor != "alice@example.org" {
		t.Fatalf("approval actor = %q, want the verified human", transitions[0].Actor)
	}
	if !strings.Contains(transitions[0].Reason, "reviewed in the forge") {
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
	env.OnWorkflow(SoftwareChangeWorkflow, mock.Anything, mock.Anything).Return(RunManifest{
		RunID: fixture.runID, ChangeID: fixture.changeID, FactoryResult: StateSucceeded,
	}, nil)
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
	action := fixture.appendAction(t, LifecycleActionApprove, "action-single-use", LifecycleReview)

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
	if state := fixture.state(t); state != LifecycleMergeReady {
		t.Fatalf("change state = %q, want MERGE_READY", state)
	}
	if got := fixture.historyHas(t, LifecycleReview, LifecycleMergeReady); len(got) != 1 {
		t.Fatalf("REVIEW -> MERGE_READY transitions = %d, want exactly one", len(got))
	}
}

func TestLifecycleApprovalTimeoutEndsNeedsHuman(t *testing.T) {
	fixture := newLifecycleFixture(t, "change-timeout", "run-timeout")

	env := fixture.newWorkflowEnv()
	env.OnWorkflow(SoftwareChangeWorkflow, mock.Anything, mock.Anything).Return(RunManifest{
		RunID: fixture.runID, ChangeID: fixture.changeID, FactoryResult: StateSucceeded,
	}, nil)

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
