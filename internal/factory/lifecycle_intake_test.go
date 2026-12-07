package factory

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"go.temporal.io/sdk/client"

	"github.com/mitkox/esf/internal/identity"
	"github.com/mitkox/esf/internal/tomlx"
)

type fakeLifecycleStarter struct {
	calls    []client.StartWorkflowOptions
	inputs   []LifecycleWorkflowInput
	workflow interface{}
	err      error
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
	starter := &fakeLifecycleStarter{}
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
	starter.err = errors.New("temporal unavailable for worker identity")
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
	if entry.Outcome != "FAILED" || !strings.Contains(entry.Error, "temporal unavailable") {
		t.Fatalf("audit entry = %+v", entry)
	}
	// A resubmission does not silently claim a second start.
	if _, err := SubmitLifecycleIntake(context.Background(), cfg, changes, starter, intake, time.Now().UTC()); err == nil {
		t.Fatal("resubmitting a failed start was accepted without an operator reopen")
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
