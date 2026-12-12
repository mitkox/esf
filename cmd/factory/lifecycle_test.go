package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/mitkox/esf/internal/console"
	"github.com/mitkox/esf/internal/factory"
)

// fakeLifecycleBackend records every action and audit entry so the command
// tests can assert ordering, attribution and refusals without Temporal, Cube or
// a provider.
type fakeLifecycleBackend struct {
	change    factory.Change
	audits    []factory.AuditEntry
	calls     []string
	cancelled bool

	gate                factory.LifecycleMergeGateOutput
	merge               factory.LifecycleMergeDispatchOutput
	mergeReconcile      factory.LifecycleMergeReconcileOutput
	prepare             factory.LifecycleDeployPrepareOutput
	deploy              factory.LifecycleDeployOutput
	verify              factory.LifecycleDeployOutput
	deployReconcile     factory.LifecycleDeployOutput
	rollback            factory.LifecycleRollbackOutput
	rollbackReconcile   factory.LifecycleRollbackOutput
	completion          factory.LifecycleRollbackCompletionOutput
	latestDeployment    factory.DeploymentOperationRecord
	hasLatestDeployment bool
	latestRollback      factory.RollbackOperationRecord
	prepareOperator     bool
	evidenceError       error
}

func (f *fakeLifecycleBackend) Load(string) (factory.Change, error) {
	f.calls = append(f.calls, "load")
	if f.change.ChangeID == "" {
		return factory.Change{}, errors.New("no such change")
	}
	return f.change, nil
}

func (f *fakeLifecycleBackend) advanceState(target factory.ChangeState, actor, reason string) factory.Change {
	from := f.change.Lifecycle.State
	f.change.Lifecycle.State = target
	f.change.Lifecycle.Stage = target.Stage()
	f.change.Lifecycle.UpdatedAt = time.Now().UTC()
	f.change.Lifecycle.History = append(f.change.Lifecycle.History, factory.LifecycleTransition{
		From: from, To: target, Action: factory.LifecycleActionAdvance, Actor: actor, Reason: reason,
	})
	return f.change
}

func (f *fakeLifecycleBackend) Reopen(changeID, actor, reason string) (factory.Change, error) {
	f.calls = append(f.calls, "reopen")
	f.change.Lifecycle.Prior = &factory.LifecyclePrior{State: f.change.Lifecycle.State, Reason: reason, Actor: actor}
	f.change.Lifecycle.State = factory.LifecycleReady
	f.change.Lifecycle.History = append(f.change.Lifecycle.History, factory.LifecycleTransition{
		From: factory.LifecycleRejected, To: factory.LifecycleReady, Action: factory.LifecycleActionReopen, Actor: actor, Reason: reason,
	})
	return f.change, nil
}

func (f *fakeLifecycleBackend) Supersede(changeID, supersededBy, revision, actor, reason string) (factory.Change, error) {
	f.calls = append(f.calls, "supersede")
	f.change.Lifecycle.SupersededBy = supersededBy
	f.change.Lifecycle.SupersededRevision = revision
	f.change.Lifecycle.State = factory.LifecycleSuperseded
	return f.change, nil
}

func (f *fakeLifecycleBackend) Abandon(changeID, actor, reason string) (factory.Change, error) {
	f.calls = append(f.calls, "abandon")
	return f.advanceState(factory.LifecycleAbandoned, actor, reason), nil
}

func (f *fakeLifecycleBackend) Advance(changeID string, to factory.ChangeState, actor, reason string) (factory.Change, error) {
	f.calls = append(f.calls, "advance:"+string(to))
	return f.advanceState(to, actor, reason), nil
}

func (f *fakeLifecycleBackend) EvaluateMergeGate(context.Context, string, bool) (factory.LifecycleMergeGateOutput, error) {
	f.calls = append(f.calls, "evaluate-merge-gate")
	return f.gate, nil
}

func (f *fakeLifecycleBackend) Merge(context.Context, string, string) (factory.LifecycleMergeDispatchOutput, error) {
	f.calls = append(f.calls, "merge")
	return f.merge, nil
}

func (f *fakeLifecycleBackend) ReconcileMerge(context.Context, string, string) (factory.LifecycleMergeReconcileOutput, error) {
	f.calls = append(f.calls, "reconcile-merge")
	return f.mergeReconcile, nil
}

func (f *fakeLifecycleBackend) RecordVerifiedMerge(_ context.Context, changeID, operationID string) (factory.ChangeState, error) {
	f.calls = append(f.calls, "record-verified-merge")
	if f.change.Lifecycle.Merge == nil {
		f.change.Lifecycle.Merge = &factory.ChangeMerge{OperationID: operationID, Commit: strings.Repeat("a", 40)}
	}
	f.change.Lifecycle.State = factory.LifecycleMerged
	return factory.LifecycleMerged, nil
}

func (f *fakeLifecycleBackend) PrepareDeployment(_ context.Context, _ string, operator bool) (factory.LifecycleDeployPrepareOutput, error) {
	f.calls = append(f.calls, "prepare-deploy")
	f.prepareOperator = operator
	return f.prepare, nil
}

func (f *fakeLifecycleBackend) Deploy(context.Context, string, string) (factory.LifecycleDeployOutput, error) {
	f.calls = append(f.calls, "deploy")
	return f.deploy, nil
}

func (f *fakeLifecycleBackend) VerifyDeployment(context.Context, string, string) (factory.LifecycleDeployOutput, error) {
	f.calls = append(f.calls, "verify-deploy")
	return f.verify, nil
}

func (f *fakeLifecycleBackend) ReconcileDeployment(context.Context, string, string) (factory.LifecycleDeployOutput, error) {
	f.calls = append(f.calls, "reconcile-deploy")
	return f.deployReconcile, nil
}

func (f *fakeLifecycleBackend) ReconcileRollback(context.Context, string, string) (factory.LifecycleRollbackOutput, error) {
	f.calls = append(f.calls, "reconcile-rollback")
	return f.rollbackReconcile, nil
}

func (f *fakeLifecycleBackend) RecordVerifiedDeployment(_ context.Context, changeID, operationID string) (factory.ChangeState, error) {
	f.calls = append(f.calls, "record-verified-deploy")
	f.change.Lifecycle.State = factory.LifecycleDeployed
	return factory.LifecycleDeployed, nil
}

func (f *fakeLifecycleBackend) RecordMergedNoDeploy(context.Context, string) (factory.ChangeState, error) {
	f.calls = append(f.calls, "record-merged-no-deploy")
	f.change.Lifecycle.State = factory.LifecycleMergedNoDeploy
	return factory.LifecycleMergedNoDeploy, nil
}

func (f *fakeLifecycleBackend) FinalizeEvidence(context.Context, string) error {
	f.calls = append(f.calls, "finalize-evidence")
	return f.evidenceError
}

func (f *fakeLifecycleBackend) Rollback(context.Context, string, string, string, string, bool) (factory.LifecycleRollbackOutput, error) {
	f.calls = append(f.calls, "rollback")
	return f.rollback, nil
}

func (f *fakeLifecycleBackend) CompleteRollback(context.Context, string) (factory.LifecycleRollbackCompletionOutput, error) {
	f.calls = append(f.calls, "complete-rollback")
	return f.completion, nil
}

func (f *fakeLifecycleBackend) RecordRevert(context.Context, string, string, string, string, string) (factory.LifecycleDeploymentRevertOutput, error) {
	f.calls = append(f.calls, "record-revert")
	return factory.LifecycleDeploymentRevertOutput{Recorded: true}, nil
}

func (f *fakeLifecycleBackend) LatestDeployment(string) (factory.DeploymentOperationRecord, bool, error) {
	f.calls = append(f.calls, "latest-deployment")
	return f.latestDeployment, f.hasLatestDeployment, nil
}

func (f *fakeLifecycleBackend) LatestRollback(string) (factory.RollbackOperationRecord, bool, error) {
	f.calls = append(f.calls, "latest-rollback")
	return f.latestRollback, f.latestRollback.OperationID != "", nil
}

func (f *fakeLifecycleBackend) CancelWorkflow(context.Context, string) error {
	f.calls = append(f.calls, "cancel-workflow")
	f.cancelled = true
	return nil
}

func (f *fakeLifecycleBackend) Audit(changeID string, entry factory.AuditEntry) error {
	f.audits = append(f.audits, entry)
	return nil
}

func lifecycleTestConfig(t *testing.T) factory.Config {
	t.Helper()
	cfg := factory.Default()
	cfg.Storage.DataDir = t.TempDir()
	cfg.Lifecycle.Enabled = true
	return cfg
}

func lifecycleFakeChange(state factory.ChangeState) factory.Change {
	lifecycle := factory.NewChangeLifecycle(time.Now().UTC())
	lifecycle.State = state
	lifecycle.Stage = state.Stage()
	return factory.Change{
		ChangeID: "change-test", Repository: "github.com/acme/api", Status: factory.ChangeOpen,
		CreatedAt: time.Now().UTC().Add(-time.Hour), UpdatedAt: time.Now().UTC(), Lifecycle: &lifecycle,
	}
}

// executeLifecycle runs one lifecycle command with the fake backend and
// returns its combined output.
func executeLifecycle(t *testing.T, backend lifecycleBackend, cfg factory.Config, args ...string) (string, error) {
	t.Helper()
	previousConfig := lifecycleLoadConfig
	previousBackend := newLifecycleBackend
	previousOut := cmdOut
	previousActor := lifecycleActorFlag
	t.Cleanup(func() {
		lifecycleLoadConfig = previousConfig
		newLifecycleBackend = previousBackend
		cmdOut = previousOut
		lifecycleActorFlag = previousActor
	})
	lifecycleLoadConfig = func(string) (factory.Config, error) { return cfg, nil }
	newLifecycleBackend = func(context.Context, factory.Config) (lifecycleBackend, func(), error) {
		return backend, func() {}, nil
	}
	lifecycleActorFlag = ""
	var out bytes.Buffer
	cmdOut = &out
	root := rootCommand()
	root.SetOut(&out)
	root.SetErr(io.Discard)
	root.SetArgs(append([]string{"lifecycle"}, args...))
	err := root.Execute()
	return out.String(), err
}

func TestLifecycleCommandsRefuseWithoutConfirm(t *testing.T) {
	cases := [][]string{
		{"reopen", "change-test", "--reason", "because"},
		{"supersede", "change-test", "--by", "change-next", "--reason", "because"},
		{"cancel", "change-test", "--reason", "because"},
		{"merge", "change-test"},
		{"deploy", "change-test"},
		{"retry-deploy", "change-test"},
		{"rollback", "change-test", "--reason", "because"},
		{"force-rollback", "change-test", "--reason", "because"},
		{"reconcile", "change-test", "--kind", "deploy", "--operation", "deploy-0123456789abcdef"},
		{"abandon", "change-test", "--reason", "because"},
	}
	for _, args := range cases {
		t.Run(args[0], func(t *testing.T) {
			backend := &fakeLifecycleBackend{change: lifecycleFakeChange(factory.LifecycleReview)}
			_, err := executeLifecycle(t, backend, lifecycleTestConfig(t), args...)
			if err == nil || !strings.Contains(err.Error(), "--confirm") {
				t.Fatalf("%v error = %v, want a --confirm refusal", args, err)
			}
			if len(backend.calls) != 0 || len(backend.audits) != 0 {
				t.Fatalf("%v touched the backend without confirmation: calls=%v audits=%v", args, backend.calls, backend.audits)
			}
		})
	}
}

func TestLifecycleRefusesWhileDisabled(t *testing.T) {
	cfg := lifecycleTestConfig(t)
	cfg.Lifecycle.Enabled = false
	backend := &fakeLifecycleBackend{change: lifecycleFakeChange(factory.LifecycleReview)}
	_, err := executeLifecycle(t, backend, cfg, "reopen", "change-test", "--reason", "because", "--confirm")
	if err == nil || !errors.Is(err, factory.ErrLifecycleDisabled) {
		t.Fatalf("error = %v, want ErrLifecycleDisabled", err)
	}
	if len(backend.audits) != 0 {
		t.Fatalf("a disabled lifecycle wrote an audit entry: %+v", backend.audits)
	}
}

func TestLifecycleReopenIsAuditedAndAttributed(t *testing.T) {
	t.Setenv("FACTORY_ACTOR", "alice@example.com")
	backend := &fakeLifecycleBackend{change: lifecycleFakeChange(factory.LifecycleRejected)}
	out, err := executeLifecycle(t, backend, lifecycleTestConfig(t), "reopen", "change-test", "--reason", "retry after the fix", "--confirm")
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if len(backend.audits) != 2 {
		t.Fatalf("audit entries = %d, want ATTEMPTED and SUCCESS: %+v", len(backend.audits), backend.audits)
	}
	attempt, result := backend.audits[0], backend.audits[1]
	if attempt.Action != factory.AuditReopen || attempt.Outcome != factory.AuditOutcomeAttempted {
		t.Fatalf("attempt entry = %+v", attempt)
	}
	if result.Outcome != string(factory.OutcomeSuccess) {
		t.Fatalf("result entry = %+v", result)
	}
	for _, entry := range backend.audits {
		// The CLI actor is local OS attribution, not a provider-verified
		// identity: it stays in Actor and is labelled unverified. ActorID, the
		// field a verified identity occupies, must stay empty.
		if entry.Actor != "alice@example.com" || entry.ActorID != "" || entry.Verified ||
			entry.ActorSource != "cli" || entry.Channel != "cli" {
			t.Fatalf("audit attribution = %+v", entry)
		}
		if entry.Detail["attribution"] != "local-os" || entry.Detail["actor_verified"] != false {
			t.Fatalf("audit attribution label = %+v", entry.Detail)
		}
	}
	history := backend.change.Lifecycle.History
	if len(history) == 0 || history[len(history)-1].Actor != "alice@example.com" {
		t.Fatalf("change history does not record the operator: %+v", history)
	}
	if backend.change.Lifecycle.State != factory.LifecycleReady {
		t.Fatalf("state = %s, want READY", backend.change.Lifecycle.State)
	}
	if !strings.Contains(out, "alice@example.com") {
		t.Fatalf("output does not name the actor: %q", out)
	}
}

func TestLifecycleAbandonAndSupersedePaths(t *testing.T) {
	backend := &fakeLifecycleBackend{change: lifecycleFakeChange(factory.LifecycleReview)}
	if _, err := executeLifecycle(t, backend, lifecycleTestConfig(t), "abandon", "change-test", "--reason", "superseded by a different approach", "--confirm"); err != nil {
		t.Fatalf("abandon: %v", err)
	}
	if backend.change.Lifecycle.State != factory.LifecycleAbandoned {
		t.Fatalf("abandon state = %s", backend.change.Lifecycle.State)
	}

	backend = &fakeLifecycleBackend{change: lifecycleFakeChange(factory.LifecycleRejected)}
	if _, err := executeLifecycle(t, backend, lifecycleTestConfig(t), "supersede", "change-test", "--by", "change-next", "--revision", "abcdef", "--reason", "replaced", "--confirm"); err != nil {
		t.Fatalf("supersede: %v", err)
	}
	if backend.change.Lifecycle.State != factory.LifecycleSuperseded || backend.change.Lifecycle.SupersededBy != "change-next" {
		t.Fatalf("supersede result = %+v", backend.change.Lifecycle)
	}
}

func TestLifecycleCancelSignalsTheWorkflow(t *testing.T) {
	backend := &fakeLifecycleBackend{change: lifecycleFakeChange(factory.LifecycleReview)}
	_, err := executeLifecycle(t, backend, lifecycleTestConfig(t), "cancel", "change-test", "--reason", "stop this change", "--confirm")
	if err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if !backend.cancelled {
		t.Fatalf("workflow was not cancelled: %v", backend.calls)
	}
	if len(backend.audits) != 2 || backend.audits[0].Action != factory.AuditCancel {
		t.Fatalf("cancel audit = %+v", backend.audits)
	}
}

func TestLifecycleReconcileDeployRecordsTheReconciledOutcome(t *testing.T) {
	backend := &fakeLifecycleBackend{
		change:          lifecycleFakeChange(factory.LifecycleReconciling),
		deployReconcile: factory.LifecycleDeployOutput{Outcome: factory.DeployOutcomeDeployed, OperationID: "deploy-0123456789abcdef"},
	}
	_, err := executeLifecycle(t, backend, lifecycleTestConfig(t),
		"reconcile", "change-test", "--kind", "deploy", "--operation", "deploy-0123456789abcdef", "--confirm")
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	want := []string{"load", "reconcile-deploy", "load", "advance:DEPLOYING", "advance:POST_DEPLOY_VERIFY", "record-verified-deploy"}
	if !containsOrdered(backend.calls, want) {
		t.Fatalf("calls = %v, want ordered %v", backend.calls, want)
	}
	if backend.audits[0].Action != factory.AuditReconcile {
		t.Fatalf("audit = %+v", backend.audits)
	}
}

// TestLifecycleReconcileRollbackUsesTheRollbackOperation proves the CLI accepts
// --kind rollback for an ambiguous rollback and reconciles the rollback
// operation id, never the failed deploy operation.
func TestLifecycleReconcileRollbackUsesTheRollbackOperation(t *testing.T) {
	backend := &fakeLifecycleBackend{
		change: lifecycleFakeChange(factory.LifecycleReconciling),
		rollbackReconcile: factory.LifecycleRollbackOutput{
			Outcome: factory.RollbackOutcomeRolledBack, OperationID: "rollback-0123456789abcdef",
		},
		completion: factory.LifecycleRollbackCompletionOutput{Completed: true, State: factory.LifecycleRolledBack},
	}
	out, err := executeLifecycle(t, backend, lifecycleTestConfig(t),
		"reconcile", "change-test", "--kind", "rollback", "--operation", "rollback-0123456789abcdef", "--confirm")
	if err != nil {
		t.Fatalf("reconcile rollback: %v", err)
	}
	if containsOrdered(backend.calls, []string{"reconcile-deploy"}) {
		t.Fatalf("--kind rollback reconciled the deploy operation: %v", backend.calls)
	}
	if !containsOrdered(backend.calls, []string{"load", "reconcile-rollback", "complete-rollback"}) {
		t.Fatalf("calls = %v, want the rollback operation reconciled", backend.calls)
	}
	if len(backend.audits) == 0 || backend.audits[0].Detail["kind"] != "rollback" ||
		backend.audits[0].Detail["operation_id"] != "rollback-0123456789abcdef" {
		t.Fatalf("reconcile audit = %+v", backend.audits)
	}
	if !strings.Contains(out, "rollback") {
		t.Fatalf("reconcile output does not name the rollback: %q", out)
	}
}

func TestLifecycleRetryDeployReconcilesBeforeDispatching(t *testing.T) {
	backend := &fakeLifecycleBackend{
		change:              lifecycleFakeChange(factory.LifecycleReconciling),
		hasLatestDeployment: true,
		latestDeployment: factory.DeploymentOperationRecord{
			ChangeID: "change-test", OperationID: "deploy-0123456789abcdef", State: factory.DeployOperationAmbiguous,
		},
		deployReconcile: factory.LifecycleDeployOutput{Outcome: factory.DeployOutcomeNotApplied, OperationID: "deploy-0123456789abcdef"},
		deploy:          factory.LifecycleDeployOutput{Outcome: factory.DeployOutcomeDeployed, OperationID: "deploy-0123456789abcdef"},
	}
	_, err := executeLifecycle(t, backend, lifecycleTestConfig(t), "retry-deploy", "change-test", "--confirm")
	if err != nil {
		t.Fatalf("retry deploy: %v", err)
	}
	want := []string{"load", "latest-deployment", "reconcile-deploy", "advance:DEPLOYING", "deploy", "advance:POST_DEPLOY_VERIFY", "record-verified-deploy"}
	if !containsOrdered(backend.calls, want) {
		t.Fatalf("calls = %v, want ordered %v", backend.calls, want)
	}
	if backend.audits[0].Action != lifecycleAuditRetryDeploy {
		t.Fatalf("audit = %+v", backend.audits)
	}
}

func TestLifecycleRetryDeployRejectsUnrelatedOperation(t *testing.T) {
	backend := &fakeLifecycleBackend{
		change:              lifecycleFakeChange(factory.LifecycleReconciling),
		hasLatestDeployment: true,
		latestDeployment: factory.DeploymentOperationRecord{
			ChangeID: "change-test", OperationID: "deploy-0123456789abcdef", State: factory.DeployOperationNotApplied,
		},
	}
	_, err := executeLifecycle(t, backend, lifecycleTestConfig(t), "retry-deploy", "change-test",
		"--operation", "deploy-0123456789abcdee", "--confirm")
	if err == nil || containsOrdered(backend.calls, []string{"deploy"}) || backend.change.Lifecycle.State != factory.LifecycleReconciling {
		t.Fatalf("unrelated operation: error %v, calls %v", err, backend.calls)
	}
}

func TestLifecycleHasNoApproveOrRejectCommand(t *testing.T) {
	root := rootCommand()
	lifecycle, _, err := root.Find([]string{"lifecycle"})
	if err != nil {
		t.Fatalf("find lifecycle: %v", err)
	}
	names := map[string]bool{}
	for _, command := range lifecycle.Commands() {
		names[command.Name()] = true
	}
	for _, name := range []string{"approve", "reject"} {
		if names[name] {
			t.Fatalf("factory lifecycle %s exists; approvals must stay on the provider-verified path", name)
		}
	}
	// An unknown decision verb is an error, not help text with a success exit.
	unknown := rootCommand()
	unknown.SetOut(io.Discard)
	unknown.SetErr(io.Discard)
	unknown.SetArgs([]string{"lifecycle", "approve", "change-test"})
	if err := unknown.Execute(); err == nil {
		t.Fatal("factory lifecycle approve was accepted as a command")
	}
}

// TestConsoleRenderedLifecycleCommandParsesAndRuns proves the copyable command
// rendered by the console is the command the CLI actually accepts, and that
// running it attributes the action to the invoking operator.
func TestConsoleRenderedLifecycleCommandParsesAndRuns(t *testing.T) {
	root := t.TempDir()
	changes, err := factory.NewChangeStore(root)
	if err != nil {
		t.Fatalf("change store: %v", err)
	}
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	lifecycle := factory.NewChangeLifecycle(now.Add(-time.Hour))
	lifecycle.State = factory.LifecycleRejected
	lifecycle.Stage = factory.LifecycleRejected.Stage()
	if err := changes.Save(factory.Change{
		ChangeID: "change-console", Repository: "github.com/acme/api", Status: factory.ChangeAbandoned,
		CreatedAt: now.Add(-time.Hour), UpdatedAt: now, Lifecycle: &lifecycle,
	}); err != nil {
		t.Fatalf("save change: %v", err)
	}
	server, err := console.New(console.Config{
		DataDir:   root,
		ReadToken: strings.Repeat("a", 32),
		Version:   "test",
		Now:       func() time.Time { return now },
		Static:    fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("<!doctype html>")}},
		Factory:   factory.Default(),
	})
	if err != nil {
		t.Fatalf("console: %v", err)
	}
	defer server.Close()
	httpServer := httptest.NewServer(server.Handler())
	defer httpServer.Close()

	req, err := http.NewRequest(http.MethodGet, httpServer.URL+"/api/v1/console/lifecycle/change-console", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+strings.Repeat("a", 32))
	response, err := httpServer.Client().Do(req)
	if err != nil {
		t.Fatalf("console request: %v", err)
	}
	defer response.Body.Close()
	var detail console.LifecycleDetailResponse
	if err := json.NewDecoder(response.Body).Decode(&detail); err != nil {
		t.Fatalf("decode console response: %v", err)
	}
	command := ""
	for _, action := range detail.Change.Actions {
		if action.ID == "reopen" {
			command = action.Command
		}
	}
	if command == "" {
		t.Fatalf("console rendered no reopen command: %+v", detail.Change.Actions)
	}
	argv, err := splitShellCommand(command)
	if err != nil {
		t.Fatalf("split %q: %v", command, err)
	}
	if len(argv) < 2 || argv[0] != "factory" {
		t.Fatalf("command argv = %v", argv)
	}

	t.Setenv("FACTORY_ACTOR", "console-reader")
	backend := &fakeLifecycleBackend{change: factory.Change{
		ChangeID: "change-console", Repository: "github.com/acme/api", Status: factory.ChangeAbandoned,
		CreatedAt: now.Add(-time.Hour), UpdatedAt: now, Lifecycle: &lifecycle,
	}}
	cfg := lifecycleTestConfig(t)
	cfg.Storage.DataDir = root
	previousConfig := lifecycleLoadConfig
	previousBackend := newLifecycleBackend
	previousOut := cmdOut
	t.Cleanup(func() {
		lifecycleLoadConfig = previousConfig
		newLifecycleBackend = previousBackend
		cmdOut = previousOut
	})
	lifecycleLoadConfig = func(string) (factory.Config, error) { return cfg, nil }
	newLifecycleBackend = func(context.Context, factory.Config) (lifecycleBackend, func(), error) {
		return backend, func() {}, nil
	}
	cmdOut = io.Discard
	rootCmd := rootCommand()
	rootCmd.SetOut(io.Discard)
	rootCmd.SetErr(io.Discard)
	rootCmd.SetArgs(argv[1:])
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("execute console-rendered command %q: %v", command, err)
	}
	if backend.change.Lifecycle.State != factory.LifecycleReady {
		t.Fatalf("command did not reopen the change: %s", backend.change.Lifecycle.State)
	}
	if len(backend.audits) == 0 || backend.audits[0].Actor != "console-reader" ||
		backend.audits[0].ActorID != "" || backend.audits[0].Verified {
		t.Fatalf("command was not attributed to the running actor: %+v", backend.audits)
	}
}

// splitShellCommand splits a rendered command into argv. The console only emits
// single-quoted values and plain words, so a small POSIX-quote reader is
// sufficient and keeps the test independent of the host shell.
func splitShellCommand(line string) ([]string, error) {
	var (
		argv    []string
		current strings.Builder
		inWord  bool
		quote   rune
	)
	flush := func() {
		if inWord {
			argv = append(argv, current.String())
			current.Reset()
			inWord = false
		}
	}
	for _, char := range line {
		switch {
		case quote != 0:
			if char == quote {
				quote = 0
				continue
			}
			current.WriteRune(char)
			inWord = true
		case char == '\'' || char == '"':
			quote = char
			inWord = true
		case char == ' ' || char == '\t':
			flush()
		default:
			current.WriteRune(char)
			inWord = true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated quote in %q", line)
	}
	flush()
	return argv, nil
}

func containsOrdered(values, want []string) bool {
	next := 0
	for _, value := range values {
		if next < len(want) && value == want[next] {
			next++
		}
	}
	return next == len(want)
}

// TestLifecycleVerifyEvidenceFailsClosed pins the read-only evidence command:
// a change with no bundle, or no configured public key, never reports success.
func TestLifecycleVerifyEvidenceFailsClosed(t *testing.T) {
	cfg := lifecycleTestConfig(t)
	changes, err := factory.NewChangeStore(cfg.Storage.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle := factory.NewChangeLifecycle(time.Now().UTC())
	lifecycle.State = factory.LifecycleDeployed
	if err := changes.Save(factory.Change{ChangeID: "change-no-bundle", Lifecycle: &lifecycle}); err != nil {
		t.Fatal(err)
	}
	if err := verifyChangeEvidence(cfg, "change-no-bundle", ""); err == nil || !strings.Contains(err.Error(), "no signed evidence bundle") {
		t.Fatalf("error = %v, want a missing-bundle refusal", err)
	}

	lifecycle.Evidence = &factory.ChangeEvidence{BundleDigest: "sha256:" + strings.Repeat("a", 64)}
	if err := changes.Save(factory.Change{ChangeID: "change-bundle-no-key", Lifecycle: &lifecycle}); err != nil {
		t.Fatal(err)
	}
	if err := verifyChangeEvidence(cfg, "change-bundle-no-key", ""); err == nil || !strings.Contains(err.Error(), "public key") {
		t.Fatalf("error = %v, want a fail-closed key refusal", err)
	}
}

// TestLifecycleEvidenceCommandIsRegistered pins the copyable evidence command.
func TestLifecycleEvidenceCommandIsRegistered(t *testing.T) {
	root := rootCommand()
	lifecycle, _, err := root.Find([]string{"lifecycle"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := lifecycle.Find([]string{"verify-evidence"}); err != nil {
		t.Fatalf("verify-evidence is not registered: %v", err)
	}
}

var _ = os.Stdout
var _ = filepath.Join

func TestLifecycleMergeDispatchesTheGateAndRecordsTheReceipt(t *testing.T) {
	backend := &fakeLifecycleBackend{
		change: lifecycleFakeChange(factory.LifecycleMergeReady),
		gate: factory.LifecycleMergeGateOutput{
			Satisfied: true, OperationID: "merge-0123456789abcdef",
		},
		merge: factory.LifecycleMergeDispatchOutput{
			Outcome: factory.MergeOutcomeMerged, OperationID: "merge-0123456789abcdef", MergeCommit: strings.Repeat("b", 40),
		},
	}
	_, err := executeLifecycle(t, backend, lifecycleTestConfig(t), "merge", "change-test", "--confirm")
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	want := []string{"load", "evaluate-merge-gate", "advance:MERGING", "merge", "record-verified-merge"}
	if !containsOrdered(backend.calls, want) {
		t.Fatalf("calls = %v, want ordered %v", backend.calls, want)
	}
	if backend.audits[0].Action != factory.AuditMerge || backend.audits[1].Outcome != string(factory.OutcomeSuccess) {
		t.Fatalf("merge audit = %+v", backend.audits)
	}
}

func TestLifecycleRecoveryRequiresCurrentAuthority(t *testing.T) {
	const op = "merge-0123456789abcdef"
	for _, kind := range []string{"merge", "deploy", "rollback"} {
		t.Run("dry-run/"+kind, func(t *testing.T) {
			cfg := lifecycleTestConfig(t)
			cfg.Lifecycle.DryRun = true
			cfg.Evidence.Enabled = true
			id := kind + "-0123456789abcdef"
			backend := &fakeLifecycleBackend{
				change:            lifecycleFakeChange(factory.LifecycleReconciling),
				deployReconcile:   factory.LifecycleDeployOutput{Outcome: factory.DeployOutcomeDeployed, OperationID: id},
				rollbackReconcile: factory.LifecycleRollbackOutput{Outcome: factory.RollbackOutcomeRolledBack, OperationID: id},
			}
			_, err := executeLifecycle(t, backend, cfg, "reconcile", "change-test", "--kind", kind, "--operation", id, "--confirm")
			if err == nil || !strings.Contains(err.Error(), "dry_run") || len(backend.calls) != 0 {
				t.Fatalf("reconcile calls=%v err=%v", backend.calls, err)
			}
		})
	}
	t.Run("interrupted final deploy attempt", func(t *testing.T) {
		const id = "deploy-0123456789abcdef"
		backend := &fakeLifecycleBackend{
			change:              lifecycleFakeChange(factory.LifecycleDeploying),
			hasLatestDeployment: true,
			latestDeployment:    factory.DeploymentOperationRecord{OperationID: id, State: factory.DeployOperationPrepared, Attempts: 2},
			deploy:              factory.LifecycleDeployOutput{OperationID: id, Outcome: factory.DeployOutcomeReconcile},
		}
		_, err := executeLifecycle(t, backend, lifecycleTestConfig(t), "retry-deploy", "change-test", "--confirm")
		if err != nil || backend.change.Lifecycle.State != factory.LifecycleReconciling {
			t.Fatalf("calls=%v err=%v", backend.calls, err)
		}
	})
	t.Run("refused redispatch", func(t *testing.T) {
		backend := &fakeLifecycleBackend{change: lifecycleFakeChange(factory.LifecycleReconciling),
			mergeReconcile: factory.LifecycleMergeReconcileOutput{Outcome: factory.MergeOutcomeRefused, State: factory.LifecycleReconciling, Reason: "base drift"}}
		_, err := executeLifecycle(t, backend, lifecycleTestConfig(t), "reconcile", "change-test", "--kind", "merge", "--operation", op, "--confirm")
		if err == nil || !strings.Contains(err.Error(), "base drift") || backend.change.Lifecycle.State != factory.LifecycleReconciling {
			t.Fatalf("calls=%v err=%v", backend.calls, err)
		}
	})
	t.Run("transient candidate read", func(t *testing.T) {
		backend := &fakeLifecycleBackend{change: lifecycleFakeChange(factory.LifecycleMergeReady),
			gate:  factory.LifecycleMergeGateOutput{Satisfied: true, OperationID: op},
			merge: factory.LifecycleMergeDispatchOutput{Outcome: factory.MergeGateCandidateUnavailable, Reason: "unreachable"}}
		_, err := executeLifecycle(t, backend, lifecycleTestConfig(t), "merge", "change-test", "--confirm")
		if backend.change.Lifecycle.State != factory.LifecycleMergeReady {
			t.Fatalf("calls=%v err=%v", backend.calls, err)
		}
	})
	t.Run("rollback awaiting link", func(t *testing.T) {
		const deploy = "deploy-0123456789abcdef"
		backend := &fakeLifecycleBackend{change: lifecycleFakeChange(factory.LifecyclePostDeployVerify), hasLatestDeployment: true,
			latestDeployment: factory.DeploymentOperationRecord{OperationID: deploy, State: factory.DeployOperationVerified},
			latestRollback:   factory.RollbackOperationRecord{OperationID: "rollback-0123456789abcdef", FailedOperationID: deploy, State: factory.RollbackOperationVerified}}
		_, err := executeLifecycle(t, backend, lifecycleTestConfig(t), "retry-deploy", "change-test", "--operation", deploy, "--confirm")
		if err == nil || !strings.Contains(err.Error(), "rollback") || backend.change.Lifecycle.State != factory.LifecyclePostDeployVerify {
			t.Fatalf("calls=%v err=%v", backend.calls, err)
		}
	})
}

func TestLifecycleMergeRefusesAnUnsatisfiedGate(t *testing.T) {
	backend := &fakeLifecycleBackend{
		change: lifecycleFakeChange(factory.LifecycleMergeReady),
		gate:   factory.LifecycleMergeGateOutput{Satisfied: false, Reason: "a required approval is stale"},
	}
	_, err := executeLifecycle(t, backend, lifecycleTestConfig(t), "merge", "change-test", "--confirm")
	if err == nil || !strings.Contains(err.Error(), "merge gate is not satisfied") {
		t.Fatalf("error = %v, want a refused gate", err)
	}
	for _, call := range backend.calls {
		if call == "merge" || call == "advance:MERGING" {
			t.Fatalf("a refused gate still dispatched: %v", backend.calls)
		}
	}
	if backend.audits[len(backend.audits)-1].Outcome != string(factory.OutcomeFailed) {
		t.Fatalf("refused gate audit = %+v", backend.audits)
	}
}

func TestLifecycleDeployRunsOneVerifiedPass(t *testing.T) {
	backend := &fakeLifecycleBackend{
		change:  lifecycleFakeChange(factory.LifecycleMerged),
		prepare: factory.LifecycleDeployPrepareOutput{Outcome: factory.DeployOutcomeDeploy, OperationID: "deploy-0123456789abcdef", State: factory.LifecycleMerged},
		deploy:  factory.LifecycleDeployOutput{Outcome: factory.DeployOutcomeDeployed, OperationID: "deploy-0123456789abcdef"},
	}
	_, err := executeLifecycle(t, backend, lifecycleTestConfig(t), "deploy", "change-test", "--confirm")
	if err != nil {
		t.Fatalf("deploy: %v", err)
	}
	want := []string{"load", "prepare-deploy", "advance:DEPLOYING", "deploy", "load", "advance:POST_DEPLOY_VERIFY", "record-verified-deploy"}
	if !containsOrdered(backend.calls, want) {
		t.Fatalf("calls = %v, want ordered %v", backend.calls, want)
	}
}

func TestLifecycleOperatorDeployRetriesOnlyEvidence(t *testing.T) {
	for _, outcome := range []string{factory.DeployOutcomeDeploy, factory.DeployOutcomeMergedNoDeploy} {
		t.Run(outcome, func(t *testing.T) {
			backend := &fakeLifecycleBackend{
				change:        lifecycleFakeChange(factory.LifecycleMerged),
				prepare:       factory.LifecycleDeployPrepareOutput{Outcome: outcome, State: factory.LifecycleMerged},
				deploy:        factory.LifecycleDeployOutput{Outcome: factory.DeployOutcomeDeployed},
				evidenceError: errors.New("signing unavailable"),
			}
			cfg := lifecycleTestConfig(t)
			cfg.Evidence.Enabled = true
			if _, err := executeLifecycle(t, backend, cfg, "deploy", "change-test", "--confirm"); err == nil || !strings.Contains(err.Error(), "signing unavailable") {
				t.Fatalf("reported success without signed evidence: %v", err)
			}
			backend.calls, backend.evidenceError = nil, nil
			if _, err := executeLifecycle(t, backend, cfg, "deploy", "change-test", "--confirm"); err != nil {
				t.Fatal(err)
			}
			if !containsOrdered(backend.calls, []string{"finalize-evidence"}) || containsOrdered(backend.calls, []string{"deploy"}) {
				t.Fatalf("retry calls = %v", backend.calls)
			}
		})
	}
}

func TestLifecycleRollbackRecordsVerifiedCompletion(t *testing.T) {
	backend := &fakeLifecycleBackend{
		hasLatestDeployment: true,
		latestDeployment: factory.DeploymentOperationRecord{
			OperationID: "deploy-0123456789abcdef", State: factory.DeployOperationFailed,
		},
		change:     lifecycleFakeChange(factory.LifecycleDeploying),
		rollback:   factory.LifecycleRollbackOutput{Outcome: factory.RollbackOutcomeRolledBack, OperationID: "rollback-0123456789abcdef"},
		completion: factory.LifecycleRollbackCompletionOutput{Completed: true, State: factory.LifecycleRolledBack},
	}
	_, err := executeLifecycle(t, backend, lifecycleTestConfig(t), "rollback", "change-test", "--operation", "deploy-0123456789abcdef", "--reason", "deploy failed", "--confirm")
	if err != nil {
		t.Fatalf("rollback: %v", err)
	}
	want := []string{"load", "rollback", "complete-rollback"}
	if !containsOrdered(backend.calls, want) {
		t.Fatalf("calls = %v, want ordered %v", backend.calls, want)
	}
	if backend.audits[0].Action != factory.AuditRollback {
		t.Fatalf("audit = %+v", backend.audits)
	}
}

// TestLifecycleForceRollbackRefusesTerminalStates proves force-rollback states
// its supported active deploy states and refuses a DEPLOYED or ROLLBACK_FAILED
// change without dispatching anything.
func TestLifecycleForceRollbackRefusesTerminalStates(t *testing.T) {
	for _, state := range []factory.ChangeState{factory.LifecycleDeployed, factory.LifecycleRollbackFailed} {
		state := state
		t.Run(string(state), func(t *testing.T) {
			backend := &fakeLifecycleBackend{
				change:              lifecycleFakeChange(state),
				hasLatestDeployment: true,
				latestDeployment: factory.DeploymentOperationRecord{
					OperationID: "deploy-0123456789abcdef", State: factory.DeployOperationVerified,
				},
			}
			_, err := executeLifecycle(t, backend, lifecycleTestConfig(t),
				"force-rollback", "change-test", "--reason", "undo the deployment", "--confirm")
			if err == nil {
				t.Fatal("force-rollback accepted a terminal change")
			}
			for _, want := range []string{"DEPLOYING", "POST_DEPLOY_VERIFY", "RECONCILING"} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("error %q does not state the supported state %q", err, want)
				}
			}
			for _, call := range backend.calls {
				if call == "rollback" {
					t.Fatalf("a terminal change reached the rollback activity: %v", backend.calls)
				}
			}
		})
	}
}

// TestLifecycleOperatorCommandsSuggestSupportedActions proves the describe
// suggestions match what the CLI actually accepts: an ambiguous change offers a
// rollback reconcile, and a terminal ROLLBACK_FAILED change is never offered a
// force-rollback the command would refuse.
func TestLifecycleOperatorCommandsSuggestSupportedActions(t *testing.T) {
	rollbackFailed := lifecycleOperatorCommands(lifecycleFakeChange(factory.LifecycleRollbackFailed))
	for _, command := range rollbackFailed {
		if strings.Contains(command, "force-rollback") {
			t.Fatalf("describe suggests a force-rollback that the CLI refuses: %v", rollbackFailed)
		}
	}
	reopened := false
	for _, command := range rollbackFailed {
		if strings.HasPrefix(command, "factory lifecycle reopen ") {
			reopened = true
		}
	}
	if !reopened {
		t.Fatalf("describe does not suggest the supported reopen action: %v", rollbackFailed)
	}

	reconciling := lifecycleOperatorCommands(lifecycleFakeChange(factory.LifecycleReconciling))
	found := false
	for _, command := range reconciling {
		if strings.HasPrefix(command, "factory lifecycle reconcile ") &&
			strings.Contains(command, "--kind <merge|deploy|rollback>") {
			found = true
		}
	}
	if !found {
		t.Fatalf("describe does not suggest the supported rollback reconcile: %v", reconciling)
	}
}

func TestLifecycleRollbackRefusesVerifiedDeploymentWithoutForce(t *testing.T) {
	backend := &fakeLifecycleBackend{
		change:              lifecycleFakeChange(factory.LifecyclePostDeployVerify),
		hasLatestDeployment: true,
		latestDeployment: factory.DeploymentOperationRecord{
			OperationID: "deploy-0123456789abcdef", State: factory.DeployOperationVerified,
		},
	}
	_, err := executeLifecycle(t, backend, lifecycleTestConfig(t), "rollback", "change-test", "--reason", "too late", "--confirm")
	if err == nil || !strings.Contains(err.Error(), "force-rollback") {
		t.Fatalf("error = %v, want a force-rollback guidance refusal", err)
	}
	_, err = executeLifecycle(t, backend, lifecycleTestConfig(t), "rollback", "change-test", "--operation",
		backend.latestDeployment.OperationID, "--reason", "too late", "--confirm")
	if err == nil || !strings.Contains(err.Error(), "force-rollback") {
		t.Fatalf("explicit operation error = %v, want a force-rollback refusal", err)
	}
	for _, call := range backend.calls {
		if call == "rollback" {
			t.Fatalf("a verified deployment was rolled back without force: %v", backend.calls)
		}
	}
}
