package factory

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/api/serviceerror"
	workflowpb "go.temporal.io/api/workflow/v1"
	workflowservice "go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/client"

	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/identity"
	"github.com/mitkox/esf/internal/tomlx"
)

type fakeLifecycleStarter struct {
	calls     []client.StartWorkflowOptions
	inputs    []LifecycleWorkflowInput
	workflow  interface{}
	err       error
	status    enumspb.WorkflowExecutionStatus
	describe  error
	described []string
}

func (f *fakeLifecycleStarter) ExecuteWorkflow(_ context.Context, options client.StartWorkflowOptions, workflow interface{}, args ...interface{}) (client.WorkflowRun, error) {
	f.calls = append(f.calls, options)
	f.workflow = workflow
	if len(args) > 0 {
		if input, ok := args[0].(LifecycleWorkflowInput); ok {
			f.inputs = append(f.inputs, input)
		}
	}
	if f.err != nil {
		return nil, f.err
	}
	return nil, nil
}

func (f *fakeLifecycleStarter) DescribeWorkflowExecution(_ context.Context, workflowID, runID string) (*workflowservice.DescribeWorkflowExecutionResponse, error) {
	f.described = append(f.described, workflowID+"/"+runID)
	if f.describe != nil {
		return nil, f.describe
	}
	return &workflowservice.DescribeWorkflowExecutionResponse{
		WorkflowExecutionInfo: &workflowpb.WorkflowExecutionInfo{Status: f.status},
	}, nil
}

func lifecycleIntakeTestConfig(t *testing.T) Config {
	t.Helper()
	cfg := Config{
		Storage:  StorageConfig{DataDir: t.TempDir()},
		Temporal: TemporalConfig{TaskQueue: "factory"},
		Limits: LimitsConfig{
			AgentTimeout:        tomlx.FromStd(time.Minute),
			VerificationTimeout: tomlx.FromStd(time.Minute),
			TotalTimeout:        tomlx.FromStd(time.Hour),
		},
		Lifecycle: LifecycleConfig{
			Enabled:         true,
			TaskQueue:       DefaultLifecycleTaskQueue,
			ApprovalTimeout: tomlx.FromStd(time.Hour),
		},
		Forge: forge.Config{Enabled: true},
	}
	cfg.Cube.TemplateID = "tpl-test"
	return cfg
}

func lifecycleIntakeFixture(t *testing.T) (Config, *ChangeStore, *fakeLifecycleStarter, LifecycleIntakeRequest) {
	t.Helper()
	cfg := lifecycleIntakeTestConfig(t)
	changes, err := NewChangeStore(cfg.Storage.DataDir)
	if err != nil {
		t.Fatalf("NewChangeStore: %v", err)
	}
	starter := &fakeLifecycleStarter{status: enumspb.WORKFLOW_EXECUTION_STATUS_RUNNING}
	now := time.Now().UTC()
	intake := LifecycleIntakeRequest{
		ChangeID:            "forge-0123456789abcdef0123456789abcdef",
		Source:              ChangeSource{Kind: "github", ID: "WI-1", Requester: "alice"},
		Actor:               identity.Actor{ID: "alice", Source: identity.SourceForge, Verified: true},
		Sponsor:             "platform-owner@example.org",
		WorkType:            "maintenance",
		InputDigest:         "sha256:0123456789abcdef",
		DeliveryID:          "delivery-1",
		Repository:          "https://github.com/acme/service",
		BaseBranch:          "main",
		Revision:            strings.Repeat("a", 40),
		Harness:             "opencode2",
		VerificationProfile: "default",
		Scope:               "default",
		DeployTarget:        "staging",
		Environment:         "staging",
		RiskPolicy:          "default",
		Task:                "Fix the flaky test",
	}
	_ = now
	return cfg, changes, starter, intake
}

func TestSubmitLifecycleIntakeCreatesReadyChangeAndStartsLifecycle(t *testing.T) {
	cfg, changes, starter, intake := lifecycleIntakeFixture(t)
	change, err := SubmitLifecycleIntake(context.Background(), cfg, changes, starter, intake, time.Now().UTC())
	if err != nil {
		t.Fatalf("SubmitLifecycleIntake: %v", err)
	}
	if change.Lifecycle.State != LifecycleReady {
		t.Fatalf("state = %q, want %q", change.Lifecycle.State, LifecycleReady)
	}
	if change.Lifecycle.Sponsor != intake.Sponsor || change.Lifecycle.WorkType != intake.WorkType {
		t.Fatalf("lifecycle provenance = %+v", change.Lifecycle)
	}
	if change.Lifecycle.Source == nil || change.Lifecycle.Source.Kind != "github" ||
		change.Lifecycle.Source.ID != "WI-1" || change.Lifecycle.Source.Requester != "alice" {
		t.Fatalf("source = %+v", change.Lifecycle.Source)
	}
	if len(change.Activations) != 0 {
		t.Fatalf("activations = %d before the workflow starts", len(change.Activations))
	}
	if len(change.Lifecycle.History) != 3 {
		t.Fatalf("history = %+v, want INTAKE, TRIAGED, READY", change.Lifecycle.History)
	}
	if len(starter.calls) != 1 {
		t.Fatalf("workflow starts = %d, want 1", len(starter.calls))
	}
	if starter.calls[0].ID != LifecycleWorkflowIDForChange(intake.ChangeID) {
		t.Fatalf("workflow id = %q", starter.calls[0].ID)
	}
	if starter.calls[0].TaskQueue != cfg.Lifecycle.TaskQueue {
		t.Fatalf("task queue = %q, want %q", starter.calls[0].TaskQueue, cfg.Lifecycle.TaskQueue)
	}
	if starter.workflow == nil {
		t.Fatal("started workflow is nil")
	}
	if len(starter.inputs) != 1 {
		t.Fatalf("workflow inputs = %d", len(starter.inputs))
	}
	input := starter.inputs[0]
	if input.ChangeID != intake.ChangeID || input.FactoryTaskQueue != cfg.Temporal.TaskQueue {
		t.Fatalf("workflow input = %+v", input)
	}
	if input.Request.Repository != intake.Repository || input.Request.Revision != intake.Revision ||
		input.Request.AgentHarness != intake.Harness || input.Request.VerificationProfile != intake.VerificationProfile {
		t.Fatalf("child request did not carry the operator mapping: %+v", input.Request)
	}
	if input.ApprovalTimeout != cfg.Lifecycle.ApprovalTimeout.Std() {
		t.Fatalf("approval timeout = %s", input.ApprovalTimeout)
	}

	// The change-scoped audit trail records the actor and delivery provenance.
	entries, err := ReadChangeAudit(cfg.Storage.DataDir, intake.ChangeID)
	if err != nil {
		t.Fatalf("ReadChangeAudit: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(entries))
	}
	entry := entries[0]
	if entry.Action != AuditSubmit || entry.Outcome != "SUCCESS" || entry.ActorID != "alice" ||
		entry.ActorSource != identity.SourceForge || !entry.Verified || entry.Channel != "github" {
		t.Fatalf("audit entry = %+v", entry)
	}
}

func TestSubmitLifecycleIntakeIsGatedByLifecycleEnabled(t *testing.T) {
	cfg, changes, starter, intake := lifecycleIntakeFixture(t)
	cfg.Lifecycle.Enabled = false
	_, err := SubmitLifecycleIntake(context.Background(), cfg, changes, starter, intake, time.Now().UTC())
	if !errors.Is(err, ErrLifecycleDisabled) {
		t.Fatalf("error = %v, want ErrLifecycleDisabled", err)
	}
	if len(starter.calls) != 0 {
		t.Fatalf("workflow starts = %d while the lifecycle is disabled", len(starter.calls))
	}
	if _, err := changes.Load(intake.ChangeID); !errors.Is(err, ErrChangeNotFound) {
		t.Fatalf("a change was written while the lifecycle is disabled: %v", err)
	}
}

func TestSubmitLifecycleIntakeRecordsStartFailure(t *testing.T) {
	cfg, changes, starter, intake := lifecycleIntakeFixture(t)
	starter.err = serviceerror.NewInvalidArgument("invalid task queue")
	starter.describe = serviceerror.NewNotFound("no workflow")
	change, err := SubmitLifecycleIntake(context.Background(), cfg, changes, starter, intake, time.Now().UTC())
	if err == nil {
		t.Fatal("start failure was reported as success")
	}
	if change.Lifecycle.State != LifecycleFailed {
		t.Fatalf("state = %q, want %q", change.Lifecycle.State, LifecycleFailed)
	}
	last := change.Lifecycle.History[len(change.Lifecycle.History)-1]
	if last.To != LifecycleFailed || !strings.Contains(last.Reason, "start failed") {
		t.Fatalf("last transition = %+v", last)
	}
	entries, err := ReadChangeAudit(cfg.Storage.DataDir, intake.ChangeID)
	if err != nil {
		t.Fatalf("ReadChangeAudit: %v", err)
	}
	entry := entries[len(entries)-1]
	if entry.Outcome != "FAILED" || !strings.Contains(entry.Error, "invalid task queue") {
		t.Fatalf("audit entry = %+v", entry)
	}
	// A resubmission does not silently claim a second start.
	if _, err := SubmitLifecycleIntake(context.Background(), cfg, changes, starter, intake, time.Now().UTC()); err == nil {
		t.Fatal("resubmitting a failed start was accepted without an operator reopen")
	}
}

func TestSubmitLifecycleIntakeResolvesLostStartResponse(t *testing.T) {
	for _, unavailable := range []bool{false, true} {
		cfg, changes, starter, intake := lifecycleIntakeFixture(t)
		starter.err = context.DeadlineExceeded
		if unavailable {
			starter.describe = serviceerror.NewNotFound("no execution observed yet")
		}
		change, err := SubmitLifecycleIntake(context.Background(), cfg, changes, starter, intake, time.Now())
		if (err != nil) != unavailable || change.Lifecycle.State != LifecycleReady ||
			len(starter.described) != 1 || starter.described[0] != LifecycleWorkflowIDForChange(change.ChangeID)+"/" {
			t.Fatalf("unavailable=%v, state=%v, error=%v, reads=%v", unavailable, change.Lifecycle.State, err, starter.described)
		}
		if unavailable {
			starter.err, starter.describe = nil, nil
			if _, err := SubmitLifecycleIntake(context.Background(), cfg, changes, starter, intake, time.Now()); err != nil {
				t.Fatal(err)
			}
			if len(starter.calls) != 2 || starter.calls[0].ID != starter.calls[1].ID {
				t.Fatal("retry did not use the same workflow ID")
			}
		}
	}
}

func TestSubmitLifecycleIntakeConvergesOnAnExistingActiveChange(t *testing.T) {
	cfg, changes, starter, intake := lifecycleIntakeFixture(t)
	now := time.Now().UTC()
	change, err := SubmitLifecycleIntake(context.Background(), cfg, changes, starter, intake, now)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate the workflow activity having recorded the first activation.
	change = AppendActivation(change, LifecycleRunIDForChange(change.ChangeID), "", ActivationInitial, intake.Task, intake.Scope, now)
	if err := changes.Save(change); err != nil {
		t.Fatal(err)
	}
	if _, err := changes.AdvanceLifecycle(change.ChangeID, LifecycleImplementing, LifecycleSystemActor, "test", now); err != nil {
		t.Fatal(err)
	}
	again, err := SubmitLifecycleIntake(context.Background(), cfg, changes, starter, intake, now)
	if err != nil {
		t.Fatalf("duplicate intake: %v", err)
	}
	if again.Lifecycle.State != LifecycleImplementing {
		t.Fatalf("state = %q", again.Lifecycle.State)
	}
	if len(starter.calls) != 1 {
		t.Fatalf("a duplicate intake started %d workflows, want 1", len(starter.calls))
	}
}

func TestSubmitLifecycleIntakeRequiresSponsor(t *testing.T) {
	cfg, changes, starter, intake := lifecycleIntakeFixture(t)
	intake.Sponsor = "  "
	if _, err := SubmitLifecycleIntake(context.Background(), cfg, changes, starter, intake, time.Now().UTC()); err == nil {
		t.Fatal("intake without a sponsor was accepted")
	}
	if len(starter.calls) != 0 {
		t.Fatalf("workflow starts = %d without a sponsor", len(starter.calls))
	}
	if _, err := changes.Load(intake.ChangeID); !errors.Is(err, ErrChangeNotFound) {
		t.Fatalf("a change was written for an intake with no sponsor: %v", err)
	}
}

func TestSubmitLifecycleIntakeRequiresForgeIntakeEnabled(t *testing.T) {
	cfg, changes, starter, intake := lifecycleIntakeFixture(t)
	cfg.Forge.Enabled = false
	_, err := SubmitLifecycleIntake(context.Background(), cfg, changes, starter, intake, time.Now().UTC())
	if !errors.Is(err, ErrForgeIntakeDisabled) {
		t.Fatalf("error = %v, want ErrForgeIntakeDisabled", err)
	}
	if len(starter.calls) != 0 {
		t.Fatalf("workflow starts = %d while forge intake is disabled", len(starter.calls))
	}
	if _, err := changes.Load(intake.ChangeID); !errors.Is(err, ErrChangeNotFound) {
		t.Fatalf("a change was written while forge intake is disabled: %v", err)
	}
}

// TestSubmitLifecycleIntakeFailsAClosedPriorWorkflow covers the masked-start
// window: the Temporal client returns the existing execution handle (no error)
// for a deterministic workflow id whose prior run is closed, so intake must
// observe the status instead of claiming a successful start.
func TestSubmitLifecycleIntakeFailsAClosedPriorWorkflow(t *testing.T) {
	cfg, changes, starter, intake := lifecycleIntakeFixture(t)
	starter.status = enumspb.WORKFLOW_EXECUTION_STATUS_COMPLETED
	change, err := SubmitLifecycleIntake(context.Background(), cfg, changes, starter, intake, time.Now().UTC())
	if err == nil {
		t.Fatal("a closed prior lifecycle workflow was reported as a successful start")
	}
	if !strings.Contains(err.Error(), "closed") {
		t.Fatalf("error = %v, want a closed-workflow failure", err)
	}
	if change.Lifecycle.State != LifecycleFailed {
		t.Fatalf("state = %q, want %q", change.Lifecycle.State, LifecycleFailed)
	}
	wantID := LifecycleWorkflowIDForChange(intake.ChangeID) + "/"
	if len(starter.described) != 1 || starter.described[0] != wantID {
		t.Fatalf("described executions = %v, want [%s]", starter.described, wantID)
	}
	entries, err := ReadChangeAudit(cfg.Storage.DataDir, intake.ChangeID)
	if err != nil {
		t.Fatalf("ReadChangeAudit: %v", err)
	}
	for _, entry := range entries {
		if entry.Outcome == "SUCCESS" {
			t.Fatalf("a closed prior run left a success audit entry: %+v", entry)
		}
	}
	last := entries[len(entries)-1]
	if last.Outcome != "FAILED" || !strings.Contains(last.Error, "closed") {
		t.Fatalf("audit entry = %+v, want a failed closed-workflow record", last)
	}
}

// TestSubmitLifecycleIntakeKeepsARunningDuplicateIdempotent proves the status
// observation does not turn a duplicate delivery against a running execution
// into a failure.
func TestSubmitLifecycleIntakeKeepsARunningDuplicateIdempotent(t *testing.T) {
	cfg, changes, starter, intake := lifecycleIntakeFixture(t)
	starter.status = enumspb.WORKFLOW_EXECUTION_STATUS_RUNNING
	first, err := SubmitLifecycleIntake(context.Background(), cfg, changes, starter, intake, time.Now().UTC())
	if err != nil {
		t.Fatalf("first intake: %v", err)
	}
	second, err := SubmitLifecycleIntake(context.Background(), cfg, changes, starter, intake, time.Now().UTC())
	if err != nil {
		t.Fatalf("duplicate intake against a running workflow: %v", err)
	}
	if first.ChangeID != second.ChangeID {
		t.Fatalf("change ids = %q and %q", first.ChangeID, second.ChangeID)
	}
	if second.Lifecycle.State == LifecycleFailed {
		t.Fatalf("a running prior workflow was recorded as %q", second.Lifecycle.State)
	}
	if len(starter.calls) != 2 || len(starter.described) != 2 {
		t.Fatalf("starts = %d, describes = %d; want both duplicate attempts observed", len(starter.calls), len(starter.described))
	}
}

// TestSubmitLifecycleIntakeRecordsIgnoredSelectorsInChangeAudit asserts the
// ignored-selector evidence is durable, not just computed.
func TestSubmitLifecycleIntakeRecordsIgnoredSelectorsInChangeAudit(t *testing.T) {
	cfg, changes, starter, intake := lifecycleIntakeFixture(t)
	intake.IgnoredSelectors = []string{"repository", "revision"}
	if _, err := SubmitLifecycleIntake(context.Background(), cfg, changes, starter, intake, time.Now().UTC()); err != nil {
		t.Fatalf("SubmitLifecycleIntake: %v", err)
	}
	entries, err := ReadChangeAudit(cfg.Storage.DataDir, intake.ChangeID)
	if err != nil {
		t.Fatalf("ReadChangeAudit: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(entries))
	}
	raw, ok := entries[0].Detail["ignored_selectors"]
	if !ok {
		t.Fatalf("audit detail has no ignored_selectors: %+v", entries[0].Detail)
	}
	values, ok := raw.([]any)
	if !ok {
		t.Fatalf("ignored_selectors = %#v, want a JSON array", raw)
	}
	got := make([]string, 0, len(values))
	for _, value := range values {
		text, ok := value.(string)
		if !ok {
			t.Fatalf("ignored selector %#v is not a string", value)
		}
		got = append(got, text)
	}
	if len(got) != 2 || got[0] != "repository" || got[1] != "revision" {
		t.Fatalf("ignored_selectors = %v, want [repository revision]", got)
	}
}
