package factory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/ordertest"
	"github.com/mitkox/esf/internal/sandbox"
)

// ── V2 attempt settlement (U8) ──────────────────────────────────────────────

// v2LocalSandbox runs the trusted repository operations against a local Git
// fixture. It mirrors the Cube file transport without a network.
type v2LocalSandbox struct{ sandbox.Sandbox }

func (s v2LocalSandbox) Execute(ctx context.Context, command sandbox.Command) (sandbox.Execution, error) {
	cmd := ordertest.LocalCommand(ctx, command.Argv)
	cmd.Dir = command.Dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if _, ok := err.(*exec.ExitError); ok {
		err = nil
	}
	return sandbox.Execution{Stdout: stdout.String(), Stderr: stderr.String(), ExitCode: cmd.ProcessState.ExitCode()}, err
}

func (s v2LocalSandbox) WriteFile(_ context.Context, name string, data []byte) error {
	return os.WriteFile(name, data, 0600)
}

func (s v2LocalSandbox) ReadFile(_ context.Context, name string) ([]byte, error) {
	return os.ReadFile(name)
}

type v2AttemptFixture struct {
	*v2DecisionFixture
	probeDigest string
}

// v2AttemptFixtureFor freezes the proposal, binds the sample fixture and probe,
// authorizes the scope and starts the order. Only the U8-owned policy fields
// are changed; the frozen envelope and decision packets stay as the fixture
// produced them.
func v2AttemptFixtureFor(t *testing.T) *v2AttemptFixture {
	t.Helper()
	base := v2DecisionFixtureFor(t)
	probeDigest := discoveryDigest("sample-probe")
	base.desk.policy.Runtime.SampleProbe = OrderProgram{Path: "/opt/esf/sample-probe", Digest: probeDigest}
	fixture := &v2AttemptFixture{v2DecisionFixture: base, probeDigest: probeDigest}
	fixture.bindSampleFixture(t)
	base.authorizeScope(t, base.scopeRoute(t, "route-scope"))
	base.startRunning(t)
	return fixture
}

func (f *v2AttemptFixture) bindSampleFixture(t *testing.T) {
	t.Helper()
	event := f.event(t, "fixture", "bind-sample-fixture")
	if _, err := f.desk.Update(f.order.ID, event, func(order *V2Order) (string, error) {
		var stored V2ProposalState
		if err := order.Unit(v2ProposalUnit, &stored); err != nil {
			return "", err
		}
		binding, ok := stored.Frozen.Checks["sample"]
		if !ok {
			return "", errors.New("the frozen sample check is missing")
		}
		binding.FixtureDigest = discoveryDigest("sample-fixture")
		stored.Frozen.Checks["sample"] = binding
		stored.Frozen.Seal()
		stored.Draft.Checks["sample"] = binding
		stored.Draft.Seal()
		return "sample-fixture", order.PutUnit(v2ProposalUnit, stored)
	}); err != nil {
		t.Fatal(err)
	}
}

func (f *v2AttemptFixture) admit(t *testing.T, id string) ([]V2Attempt, error) {
	t.Helper()
	return f.desk.V2AdmitAttempts(f.order.ID, f.event(t, "admit", id))
}

func (f *v2AttemptFixture) run(t *testing.T, attemptID, repositoryName string, executor V2AttemptExecutor) (V2AttemptSettlement, error) {
	t.Helper()
	return f.desk.V2RunAttempt(t.Context(), f.order.ID, attemptID, f.stager(t, repositoryName), executor)
}

func (f *v2AttemptFixture) source(t *testing.T, repositoryName string) string {
	t.Helper()
	repo, ok := f.desk.policy.Repositories[repositoryName]
	if !ok {
		t.Fatalf("fixture repository %q is not enrolled", repositoryName)
	}
	return strings.TrimPrefix(repo.Source, "local:")
}

func (f *v2AttemptFixture) stager(t *testing.T, repositoryName string) V2SandboxStager {
	t.Helper()
	return V2SandboxStager{Sandbox: v2LocalSandbox{}, Directory: v2Clone(t, f.source(t, repositoryName))}
}

func (f *v2AttemptFixture) patch(t *testing.T, repositoryName string, files map[string]string) []byte {
	t.Helper()
	return v2PatchFiles(t, f.source(t, repositoryName), files)
}

func (f *v2AttemptFixture) status(t *testing.T) V2ExecutionStatus {
	t.Helper()
	status, err := f.desk.V2ExecutionStatusFor(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	return status
}

func (f *v2AttemptFixture) attempt(t *testing.T, task string) V2Attempt {
	t.Helper()
	var found V2Attempt
	for _, attempt := range f.status(t).Attempts {
		if attempt.Task == task {
			found = attempt
		}
	}
	if found.ID == "" {
		t.Fatalf("fixture has no attempt for task %q", task)
	}
	return found
}

func v2Clone(t *testing.T, source string) string {
	t.Helper()
	dir := t.TempDir()
	cmd := exec.Command("git", "clone", "-q", source, ".")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("clone %s: %v: %s", source, err, out)
	}
	return dir
}

func v2PatchFiles(t *testing.T, source string, files map[string]string) []byte {
	t.Helper()
	dir := v2Clone(t, source)
	for name, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("git", "-C", dir, "diff", "--binary", "--full-index", "HEAD")
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		t.Fatalf("build patch: %v", err)
	}
	return out
}

type v2ExecutorFunc func(context.Context, V2AttemptExecution) (V2AttemptResult, error)

func (f v2ExecutorFunc) V2Execute(ctx context.Context, req V2AttemptExecution) (V2AttemptResult, error) {
	return f(ctx, req)
}

func v2TestUsage() V2AttemptUsage {
	return V2AttemptUsage{Micros: 250_000, Receipt: digestOfBytes([]byte("metered-usage"))}
}

func v2Observed(phase string) V2AttemptObservation {
	return V2AttemptObservation{Receipt: digestOfBytes([]byte("observed/" + phase)), Phases: []string{phase}, Cleanup: true}
}

func v2ChangeExecutor(patch []byte) V2AttemptExecutor {
	return v2ExecutorFunc(func(_ context.Context, req V2AttemptExecution) (V2AttemptResult, error) {
		return V2AttemptResult{
			Outcome: V2OutcomeChange, Packet: req.Packet.Digest, Patch: patch,
			Observation: v2Observed("agent"), Usage: v2TestUsage(),
		}, nil
	})
}

// v2FakeSampleProbe stands in for the pinned sample program. It echoes the
// private producer tree and fixture it was given.
type v2FakeSampleProbe struct{}

func (v2FakeSampleProbe) V2ProbeSample(_ context.Context, req V2SampleProbeRequest) (V2SampleProbeResult, error) {
	return V2SampleProbeResult{
		Sample:       digestOf([]string{req.ProducerTree, req.Fixture, "csv,sample"}),
		Fixture:      req.Fixture,
		ProducerTree: req.ProducerTree,
		Probe:        req.Probe,
	}, nil
}

func (f *v2AttemptFixture) sampleExecutor() V2AttemptExecutor {
	probe := v2FakeSampleProbe{}
	return v2ExecutorFunc(func(ctx context.Context, req V2AttemptExecution) (V2AttemptResult, error) {
		if req.Sample == nil {
			return V2AttemptResult{}, errors.New("sample attempt has no probe request")
		}
		result, err := probe.V2ProbeSample(ctx, *req.Sample)
		if err != nil {
			return V2AttemptResult{}, err
		}
		return V2AttemptResult{
			Outcome: V2OutcomeSample, Packet: req.Packet.Digest, Sample: &result,
			Observation: v2Observed("sample"), Usage: v2TestUsage(),
		}, nil
	})
}

const (
	v2ReplayTacticOne = `package ingest

// Replay applies a device backlog after a restart and keeps one row per site,
// device and sequence even when the legacy event has no identifier.
func Replay(events []Event, store Store) error {
	seen := map[string]bool{}
	for _, event := range events {
		if seen[event.Key] {
			continue
		}
		seen[event.Key] = true
		if err := store.Put(event); err != nil {
			return err
		}
	}
	return nil
}
`
	v2ReplayTacticTwo = `package ingest

// Replay applies a device backlog after a restart. It looks the event key up
// before writing so a duplicate row can never be stored twice.
func Replay(events []Event, store Store) error {
	for _, event := range events {
		if _, found, err := store.Lookup(event.Key); err != nil {
			return err
		} else if found {
			continue
		}
		if err := store.Put(event); err != nil {
			return err
		}
	}
	return nil
}
`
	v2ClientSiteTactic = `import { useState } from "react";

export function SiteSelector({ siteId, onChange }) {
  return <select value={siteId} onChange={(event) => onChange(event.target.value)} />;
}
// The selected site is threaded into the export request.
`
	v2ClientExportTactic = `export function exportReadings(siteId, from, to) { return { siteId, from, to }; }
`
)

func TestV2ExecutionAdmitsAndSettlesIndependentAttempts(t *testing.T) {
	f := v2AttemptFixtureFor(t)
	admitted, err := f.admit(t, "admit-1")
	if err != nil {
		t.Fatalf("admit: %v", err)
	}
	if len(admitted) != 2 {
		t.Fatalf("expected two independent attempts, got %+v", admitted)
	}
	byTask := map[string]V2Attempt{}
	for _, attempt := range admitted {
		if attempt.Status != V2AttemptAdmitted || attempt.Lease == "" || attempt.Cancel == "" || len(attempt.Writes) == 0 {
			t.Fatalf("attempt is not individually bound: %+v", attempt)
		}
		if _, duplicate := byTask[attempt.Task]; duplicate {
			t.Fatalf("two attempts claimed task %q", attempt.Task)
		}
		byTask[attempt.Task] = attempt
	}
	for _, task := range []string{"client-site", "service-replay"} {
		if _, ok := byTask[task]; !ok {
			t.Fatalf("admission did not start %q: %+v", task, admitted)
		}
	}
	// The same admission event recovers the same attempt IDs.
	again, err := f.desk.V2AdmitAttempts(f.order.ID, f.event(t, "admit", "admit-1"))
	if err != nil || len(again) != 2 || again[0].ID != admitted[0].ID || again[1].ID != admitted[1].ID {
		t.Fatalf("replayed admission changed attempts: %+v %v", again, err)
	}

	serviceAttempt := byTask["service-replay"]
	settled, err := f.run(t, serviceAttempt.ID, "service", v2ChangeExecutor(f.patch(t, "service", map[string]string{"internal/ingest/replay.go": v2ReplayTacticOne})))
	if err != nil || !settled.Credited || settled.Status != V2AttemptSucceeded {
		t.Fatalf("service attempt was not credited: %+v %v", settled, err)
	}
	clientAttempt := byTask["client-site"]
	settled, err = f.run(t, clientAttempt.ID, "client", v2ChangeExecutor(f.patch(t, "client", map[string]string{"web/src/site-selector.jsx": v2ClientSiteTactic})))
	if err != nil || !settled.Credited {
		t.Fatalf("client attempt was not credited: %+v %v", settled, err)
	}

	status := f.status(t)
	if status.Spend.Attempts != 2 || status.Spend.AttemptReserved != 0 || status.Spend.AttemptSettled != 500_000 {
		t.Fatalf("attempt ledger is unbalanced: %+v", status.Spend)
	}
	if len(status.Outputs) != 2 {
		t.Fatalf("expected two credited outputs: %+v", status.Outputs)
	}
	// The recaptured delta must replay against the staged base, stay inside the
	// allowed writes and match the recorded patch bytes.
	task, _ := findV2Task(f.frozen.Tasks, "service-replay")
	delta, err := f.desk.V2TaskDelta(f.order.ID, "service-replay")
	if err != nil {
		t.Fatal(err)
	}
	settledAttempt := f.attempt(t, "service-replay")
	if delta.InputTree != settledAttempt.InputTree || !slices.Equal(delta.AllowedPaths, task.Writes) ||
		!slices.Equal(delta.Paths, []string{"internal/ingest/replay.go"}) ||
		digestOfBytes(delta.Patch) != "sha256:"+delta.PatchSHA256 {
		t.Fatalf("captured delta does not agree with the recorded inputs: %+v", delta)
	}
	// A settled attempt cannot be claimed or settled twice.
	if _, err = f.run(t, serviceAttempt.ID, "service", v2ChangeExecutor(f.patch(t, "service", map[string]string{"internal/ingest/replay.go": v2ReplayTacticTwo}))); err == nil {
		t.Fatal("a settled attempt was claimed again")
	}
}

func TestV2AttemptInterruptsSiblingAfterSuccess(t *testing.T) {
	f := v2AttemptFixtureFor(t)
	admitted, err := f.admit(t, "admit-1")
	if err != nil || len(admitted) != 2 {
		t.Fatalf("admit: %+v %v", admitted, err)
	}
	byTask := map[string]V2Attempt{}
	for _, attempt := range admitted {
		byTask[attempt.Task] = attempt
	}
	service := byTask["service-replay"]
	if _, err = f.run(t, service.ID, "service", v2ChangeExecutor(f.patch(t, "service", map[string]string{"internal/ingest/replay.go": v2ReplayTacticOne}))); err != nil {
		t.Fatal(err)
	}
	sibling := byTask["client-site"]
	// A sibling's cancellation handle cannot interrupt another attempt.
	if _, err = f.desk.V2CancelAttempt(f.order.ID, f.event(t, "cancel", "cancel-wrong"), V2AttemptCancellation{
		Attempt: sibling.ID, Cancel: service.Cancel, Reason: "wrong handle",
	}); err == nil {
		t.Fatal("another attempt's cancellation handle was accepted")
	}
	cancelled, err := f.desk.V2CancelAttempt(f.order.ID, f.event(t, "cancel", "cancel-sibling"), V2AttemptCancellation{
		Attempt: sibling.ID, Cancel: sibling.Cancel, Reason: "worker interrupted after the sibling finished",
		Usage: V2AttemptUsage{Micros: 100_000, Receipt: digestOfBytes([]byte("cancelled-usage"))},
	})
	if err != nil || cancelled.Status != V2AttemptCancelled {
		t.Fatalf("cancel: %+v %v", cancelled, err)
	}
	status := f.status(t)
	var killed V2Attempt
	for _, attempt := range status.Attempts {
		if attempt.ID == sibling.ID {
			killed = attempt
		}
	}
	if !killed.Uncertain || killed.Observation.Cleanup {
		t.Fatalf("an unconfirmed cancel did not stay uncertain: %+v", killed)
	}
	if len(status.Outputs) != 1 || status.Outputs[0].Task != "service-replay" {
		t.Fatalf("confirmed sibling output was lost: %+v", status.Outputs)
	}
	if status.Spend.AttemptSettled != 350_000 {
		t.Fatalf("outstanding spend was not accounted: %+v", status.Spend)
	}
	// The uncertain task blocks duplicate work. Independent work downstream of
	// the confirmed sibling may still start.
	if next, nextErr := f.admit(t, "admit-2"); nextErr == nil {
		for _, attempt := range next {
			if attempt.Task == "client-site" {
				t.Fatal("an uncertain attempt was admitted again")
			}
		}
	}
	if _, err = f.run(t, sibling.ID, "client", v2ChangeExecutor(f.patch(t, "client", map[string]string{"web/src/site-selector.jsx": v2ClientSiteTactic}))); err == nil {
		t.Fatal("a cancelled attempt was claimed again")
	}
	if _, err = f.desk.V2ReconcileAttempt(f.order.ID, f.event(t, "reconcile", "reconcile-sibling"), sibling.ID, true); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	fresh, err := f.admit(t, "admit-3")
	if err != nil || len(fresh) != 1 || fresh[0].Task != "client-site" || fresh[0].ID == sibling.ID {
		t.Fatalf("a reconciled task did not return in a fresh attempt: %+v %v", fresh, err)
	}
}

func TestV2AttemptSanitizedFailureChangesTactics(t *testing.T) {
	f := v2AttemptFixtureFor(t)
	admitted, err := f.admit(t, "admit-1")
	if err != nil || len(admitted) != 2 {
		t.Fatalf("admit: %+v %v", admitted, err)
	}
	var first V2Attempt
	for _, attempt := range admitted {
		if attempt.Task == "service-replay" {
			first = attempt
		}
	}
	private := []string{"private-expectation-2f9c", strings.Repeat("b", 64)}
	var firstPacket V2WorkerPacket
	settled, err := f.run(t, first.ID, "service", v2ExecutorFunc(func(_ context.Context, req V2AttemptExecution) (V2AttemptResult, error) {
		firstPacket = req.Packet
		return V2AttemptResult{
			Outcome: V2OutcomeFailure, Packet: req.Packet.Digest, Failure: "product-check-failed",
			FailureDetail: "the replay still duplicated a row; expected " + private[0] + " from fixture " + private[1],
			Observation:   v2Observed("agent"), Usage: v2TestUsage(),
		}, nil
	}))
	if err != nil || settled.Credited || settled.Status != V2AttemptFailed {
		t.Fatalf("failure settlement: %+v %v", settled, err)
	}
	status := f.status(t)
	if len(status.Failures) != 1 || status.Failures[0].Class != "product-check-failed" {
		t.Fatalf("sanitized failure was not recorded: %+v", status.Failures)
	}
	for _, secret := range private {
		if strings.Contains(status.Failures[0].Detail, secret) {
			t.Fatalf("private expectation leaked into progress: %+v", status.Failures[0])
		}
	}
	if !strings.Contains(status.Failures[0].Detail, "[redacted]") {
		t.Fatalf("failure detail was not redacted: %+v", status.Failures[0])
	}
	if len(status.Outputs) != 0 {
		t.Fatalf("a failed attempt was credited: %+v", status.Outputs)
	}
	// The next attempt is independent, carries the sanitized failure and can
	// choose another tactic.
	repair, err := f.admit(t, "admit-2")
	if err != nil || len(repair) != 1 || repair[0].Task != "service-replay" || repair[0].ID == first.ID {
		t.Fatalf("failure did not return a fresh attempt: %+v %v", repair, err)
	}
	var secondPacket V2WorkerPacket
	settled, err = f.run(t, repair[0].ID, "service", v2ExecutorFunc(func(_ context.Context, req V2AttemptExecution) (V2AttemptResult, error) {
		secondPacket = req.Packet
		if len(req.Packet.Failures) != 1 || req.Packet.Failures[0].Class != "product-check-failed" {
			return V2AttemptResult{}, errors.New("packet lost the sanitized failure")
		}
		for _, secret := range private {
			raw, _ := json.Marshal(req.Packet)
			if strings.Contains(string(raw), secret) {
				return V2AttemptResult{}, errors.New("packet leaked a private expectation")
			}
		}
		return V2AttemptResult{
			Outcome: V2OutcomeChange, Packet: req.Packet.Digest,
			Patch:       f.patch(t, "service", map[string]string{"internal/ingest/replay.go": v2ReplayTacticTwo}),
			Observation: v2Observed("agent"), Usage: v2TestUsage(),
		}, nil
	}))
	if err != nil || !settled.Credited {
		t.Fatalf("tactic change was not credited: %+v %v", settled, err)
	}
	if firstPacket.Digest == secondPacket.Digest {
		t.Fatal("the next attempt received an identical packet")
	}
	if status = f.status(t); len(status.Outputs) != 1 || status.Outputs[0].Task != "service-replay" {
		t.Fatalf("repaired task was not credited: %+v", status.Outputs)
	}
}

// v2CleanupErrorStager stages normally but cannot confirm teardown. It proves
// that a failed or blocked attempt records the observed cleanup result.
type v2CleanupErrorStager struct{ V2SandboxStager }

func (v2CleanupErrorStager) V2Cleanup(context.Context, V2StageResult) error {
	return errors.New("cleanup refused")
}

func TestV2AttemptFailureAndBlockerRecordUnconfirmedCleanup(t *testing.T) {
	for _, tc := range []struct {
		outcome string
		status  string
	}{
		{V2OutcomeFailure, V2AttemptFailed},
		{V2OutcomeBlocker, V2AttemptBlocked},
	} {
		t.Run(tc.outcome, func(t *testing.T) {
			f := v2AttemptFixtureFor(t)
			admitted, err := f.admit(t, "admit-1")
			if err != nil || len(admitted) != 2 {
				t.Fatalf("admit: %+v %v", admitted, err)
			}
			target := v2AttemptByTask(t, admitted, "service-replay")
			executor := v2ExecutorFunc(func(_ context.Context, req V2AttemptExecution) (V2AttemptResult, error) {
				result := V2AttemptResult{
					Outcome: tc.outcome, Packet: req.Packet.Digest,
					Observation: v2Observed("agent"), Usage: v2TestUsage(),
				}
				if tc.outcome == V2OutcomeFailure {
					result.Failure = "product-check-failed"
				} else {
					result.Blocker = &V2AttemptBlocker{Question: "Which event key should legacy readings use?", Options: []string{"site-device-sequence", "refuse-legacy"}}
				}
				return result, nil
			})
			stager := v2CleanupErrorStager{V2SandboxStager: f.stager(t, "service")}
			settled, err := f.desk.V2RunAttempt(t.Context(), f.order.ID, target.ID, stager, executor)
			if err != nil || settled.Status != tc.status || settled.Credited {
				t.Fatalf("settlement: %+v %v", settled, err)
			}
			attempt := f.attempt(t, "service-replay")
			if attempt.Status != tc.status || attempt.Observation.Cleanup || !attempt.Uncertain {
				t.Fatalf("unconfirmed cleanup was not recorded as uncertain: %+v", attempt)
			}
		})
	}
}

func TestV2AttemptRefusesUnprovenOutput(t *testing.T) {
	t.Run("out of scope", func(t *testing.T) {
		f := v2AttemptFixtureFor(t)
		admitted, err := f.admit(t, "admit-1")
		if err != nil {
			t.Fatal(err)
		}
		attempt := v2AttemptByTask(t, admitted, "service-replay")
		settled, err := f.run(t, attempt.ID, "service", v2ChangeExecutor(f.patch(t, "service", map[string]string{"docs/event-contract.md": "moved outside the task\n"})))
		if err != nil || settled.Status != V2AttemptFailed {
			t.Fatalf("out-of-scope change: %+v %v", settled, err)
		}
		status := f.status(t)
		if len(status.Outputs) != 0 || len(status.Failures) != 1 || status.Failures[0].Class != "out-of-scope" {
			t.Fatalf("out-of-scope change earned credit: %+v", status)
		}
	})
	t.Run("empty patch", func(t *testing.T) {
		f := v2AttemptFixtureFor(t)
		admitted, _ := f.admit(t, "admit-1")
		attempt := v2AttemptByTask(t, admitted, "service-replay")
		settled, err := f.run(t, attempt.ID, "service", v2ExecutorFunc(func(_ context.Context, req V2AttemptExecution) (V2AttemptResult, error) {
			return V2AttemptResult{Outcome: V2OutcomeChange, Packet: req.Packet.Digest, Observation: v2Observed("agent"), Usage: v2TestUsage()}, nil
		}))
		if err != nil || settled.Credited || settled.Status != V2AttemptFailed {
			t.Fatalf("empty patch: %+v %v", settled, err)
		}
		if failures := f.status(t).Failures; len(failures) != 1 || failures[0].Class != "empty-patch" {
			t.Fatalf("empty patch was not classified: %+v", failures)
		}
	})
	t.Run("malformed patch", func(t *testing.T) {
		f := v2AttemptFixtureFor(t)
		admitted, _ := f.admit(t, "admit-1")
		attempt := v2AttemptByTask(t, admitted, "service-replay")
		patch := f.patch(t, "service", map[string]string{"internal/ingest/replay.go": v2ReplayTacticOne})
		settled, err := f.run(t, attempt.ID, "service", v2ChangeExecutor(patch[:len(patch)/2]))
		if err != nil || settled.Credited || settled.Status != V2AttemptFailed {
			t.Fatalf("truncated patch: %+v %v", settled, err)
		}
		if failures := f.status(t).Failures; len(failures) != 1 || failures[0].Class != "malformed-output" {
			t.Fatalf("truncated patch was not classified: %+v", failures)
		}
	})
	t.Run("wrong packet", func(t *testing.T) {
		f := v2AttemptFixtureFor(t)
		admitted, _ := f.admit(t, "admit-1")
		attempt := v2AttemptByTask(t, admitted, "service-replay")
		_, err := f.run(t, attempt.ID, "service", v2ExecutorFunc(func(_ context.Context, req V2AttemptExecution) (V2AttemptResult, error) {
			return V2AttemptResult{
				Outcome: V2OutcomeChange, Packet: "sha256:" + strings.Repeat("f", 64),
				Patch:       f.patch(t, "service", map[string]string{"internal/ingest/replay.go": v2ReplayTacticOne}),
				Observation: v2Observed("agent"), Usage: v2TestUsage(),
			}, nil
		}))
		if err == nil || !strings.Contains(err.Error(), "bound packet") {
			t.Fatalf("wrong packet was not refused: %v", err)
		}
		if len(f.status(t).Outputs) != 0 {
			t.Fatal("wrong packet earned credit")
		}
	})
	t.Run("missing observation", func(t *testing.T) {
		f := v2AttemptFixtureFor(t)
		admitted, _ := f.admit(t, "admit-1")
		attempt := v2AttemptByTask(t, admitted, "service-replay")
		_, err := f.run(t, attempt.ID, "service", v2ExecutorFunc(func(_ context.Context, req V2AttemptExecution) (V2AttemptResult, error) {
			return V2AttemptResult{
				Outcome: V2OutcomeChange, Packet: req.Packet.Digest,
				Patch: f.patch(t, "service", map[string]string{"internal/ingest/replay.go": v2ReplayTacticOne}), Usage: v2TestUsage(),
			}, nil
		}))
		if err == nil || len(f.status(t).Outputs) != 0 {
			t.Fatalf("missing observation earned credit: %v", err)
		}
	})
	t.Run("unconfirmed cleanup", func(t *testing.T) {
		f := v2AttemptFixtureFor(t)
		admitted, _ := f.admit(t, "admit-1")
		attempt := v2AttemptByTask(t, admitted, "service-replay")
		_, err := f.run(t, attempt.ID, "service", v2ExecutorFunc(func(_ context.Context, req V2AttemptExecution) (V2AttemptResult, error) {
			observation := v2Observed("agent")
			observation.Cleanup = false
			return V2AttemptResult{
				Outcome: V2OutcomeChange, Packet: req.Packet.Digest,
				Patch:       f.patch(t, "service", map[string]string{"internal/ingest/replay.go": v2ReplayTacticOne}),
				Observation: observation, Usage: v2TestUsage(),
			}, nil
		}))
		if err == nil || len(f.status(t).Outputs) != 0 {
			t.Fatalf("unconfirmed cleanup earned credit: %v", err)
		}
	})
	t.Run("stale task generation", func(t *testing.T) {
		f := v2AttemptFixtureFor(t)
		admitted, _ := f.admit(t, "admit-1")
		attempt := v2AttemptByTask(t, admitted, "service-replay")
		if _, err := f.desk.V2ReopenTask(f.order.ID, f.event(t, "reopen", "reopen-before-settle"), "service-replay", "verification failed"); err != nil {
			t.Fatal(err)
		}
		// The repair fences the old attempt and its generation is stale.
		if _, err := f.run(t, attempt.ID, "service", v2ChangeExecutor(f.patch(t, "service", map[string]string{"internal/ingest/replay.go": v2ReplayTacticOne}))); err == nil {
			t.Fatal("a fenced attempt was claimed")
		}
		_, err := f.desk.V2SettleAttempt(f.order.ID, f.event(t, "stale-settle", "stale-settle"), V2AttemptResult{
			Attempt: attempt.ID, Outcome: V2OutcomeFailure, Failure: "product-check-failed",
			Observation: v2Observed("agent"), Usage: V2AttemptUsage{Micros: 0},
		})
		if err == nil || !strings.Contains(err.Error(), "stale") {
			t.Fatalf("stale attempt settled: %v", err)
		}
		if len(f.status(t).Outputs) != 0 {
			t.Fatal("stale attempt earned credit")
		}
	})
}

func v2AttemptByTask(t *testing.T, attempts []V2Attempt, task string) V2Attempt {
	t.Helper()
	for _, attempt := range attempts {
		if attempt.Task == task {
			return attempt
		}
	}
	t.Fatalf("no attempt for task %q", task)
	return V2Attempt{}
}

func TestV2AttemptBlockerReturnsInFreshAttempt(t *testing.T) {
	f := v2AttemptFixtureFor(t)
	admitted, err := f.admit(t, "admit-1")
	if err != nil || len(admitted) != 2 {
		t.Fatalf("admit: %+v %v", admitted, err)
	}
	client := v2AttemptByTask(t, admitted, "client-site")
	if _, err = f.run(t, client.ID, "client", v2ChangeExecutor(f.patch(t, "client", map[string]string{"web/src/site-selector.jsx": v2ClientSiteTactic}))); err != nil {
		t.Fatal(err)
	}
	service := v2AttemptByTask(t, admitted, "service-replay")
	blocker := &V2AttemptBlocker{
		Question: "Which key identifies a legacy reading without an event identifier?",
		Options:  []string{"site-device-sequence", "refuse-legacy"}, Recommendation: "Use site, device and sequence.",
	}
	settled, err := f.run(t, service.ID, "service", v2ExecutorFunc(func(_ context.Context, req V2AttemptExecution) (V2AttemptResult, error) {
		return V2AttemptResult{Outcome: V2OutcomeBlocker, Packet: req.Packet.Digest, Blocker: blocker, Observation: v2Observed("agent"), Usage: v2TestUsage()}, nil
	}))
	if err != nil || settled.Question == nil || settled.Status != V2AttemptBlocked {
		t.Fatalf("blocker settlement: %+v %v", settled, err)
	}
	status := f.status(t)
	if len(status.Outputs) != 1 || status.Spend.AttemptSettled != 500_000 {
		t.Fatalf("blocker did not settle usage or released a dependent: %+v", status)
	}
	questions := 0
	for _, attempt := range status.Attempts {
		if attempt.Blocker != nil && attempt.Status == V2AttemptBlocked {
			questions++
		}
	}
	if questions != 1 {
		t.Fatalf("expected exactly one open question, got %d", questions)
	}
	// Dependents wait while the question is open; independent work already
	// finished, so nothing is ready.
	if _, err = f.admit(t, "admit-2"); err == nil {
		t.Fatal("a blocked task's dependents were admitted")
	}
	resolved, err := f.desk.V2ResolveBlocker(f.order.ID, f.event(t, "resolve", "resolve-blocker"), service.ID, "Use site, device and sequence.")
	if err != nil || resolved.Status != V2AttemptResolved || resolved.Blocker.Resolution == "" {
		t.Fatalf("resolve: %+v %v", resolved, err)
	}
	fresh, err := f.admit(t, "admit-3")
	if err != nil || len(fresh) != 1 || fresh[0].Task != "service-replay" || fresh[0].ID == service.ID {
		t.Fatalf("resolution did not return a fresh attempt: %+v %v", fresh, err)
	}
	var packet V2WorkerPacket
	if _, err = f.run(t, fresh[0].ID, "service", v2ExecutorFunc(func(_ context.Context, req V2AttemptExecution) (V2AttemptResult, error) {
		packet = req.Packet
		return V2AttemptResult{
			Outcome: V2OutcomeChange, Packet: req.Packet.Digest,
			Patch:       f.patch(t, "service", map[string]string{"internal/ingest/replay.go": v2ReplayTacticOne}),
			Observation: v2Observed("agent"), Usage: v2TestUsage(),
		}, nil
	})); err != nil {
		t.Fatal(err)
	}
	if len(packet.Guidance) != 1 || !strings.Contains(packet.Guidance[0], "site, device and sequence") {
		t.Fatalf("resolution did not reach the fresh attempt: %+v", packet.Guidance)
	}
	// With the service output confirmed the sample task becomes ready; the
	// client export still waits for the sample checkpoint.
	ready, err := f.admit(t, "admit-4")
	if err != nil || len(ready) != 1 || ready[0].Task != "sample-export" {
		t.Fatalf("dependents were not released correctly: %+v %v", ready, err)
	}
}

func TestV2AttemptSampleProducerChangeRetiresDecision(t *testing.T) {
	f := v2AttemptFixtureFor(t)
	admitted, err := f.admit(t, "admit-1")
	if err != nil || len(admitted) != 2 {
		t.Fatalf("admit: %+v %v", admitted, err)
	}
	for _, attempt := range admitted {
		var patch []byte
		repositoryName := "service"
		files := map[string]string{"internal/ingest/replay.go": v2ReplayTacticOne}
		if attempt.Task == "client-site" {
			repositoryName, files = "client", map[string]string{"web/src/site-selector.jsx": v2ClientSiteTactic}
		}
		patch = f.patch(t, repositoryName, files)
		if _, err = f.run(t, attempt.ID, repositoryName, v2ChangeExecutor(patch)); err != nil {
			t.Fatal(err)
		}
	}
	ready, err := f.admit(t, "admit-2")
	if err != nil || len(ready) != 1 || ready[0].Task != "sample-export" {
		t.Fatalf("sample task was not admitted after its prerequisite: %+v %v", ready, err)
	}
	sampleAttempt := ready[0]
	if _, err = f.run(t, sampleAttempt.ID, "service", f.sampleExecutor()); err != nil {
		t.Fatalf("produce sample: %v", err)
	}
	subject, err := f.desk.V2SampleSubject(f.order.ID, "sample-gate")
	if err != nil {
		t.Fatalf("sample subject: %v", err)
	}
	route, err := f.desk.V2Route(t.Context(), f.access, f.order.ID, f.event(t, v2DecisionRoutes, "route-sample-1"), V2DecisionTarget{Purpose: chat.V2DecisionCheckpoint, Checkpoint: subject})
	if err != nil {
		t.Fatalf("route checkpoint: %v", err)
	}
	f.reload(t)
	assignment := v2RouteAssignment(t, route, "operator")
	approve := V2DecisionAnswer{Verdict: "approve", Answers: map[string]bool{"sample": true}}
	challenge := f.issue(t, "issue-sample-1", assignment.ID, assignment.Owner, approve)
	if _, err = f.decide(t, challenge, approve); err != nil {
		t.Fatalf("approve sample: %v", err)
	}
	f.reload(t)
	if ok, record, err := f.desk.V2CheckpointReady(f.order.ID, "sample-gate"); err != nil || !ok || record.Sample != subject.Sample {
		t.Fatalf("approved sample is not ready: %v %+v", err, record)
	}
	blocked, err := f.admit(t, "admit-3")
	if err != nil || len(blocked) != 1 || blocked[0].Task != "client-export" {
		t.Fatalf("checkpoint did not release the client export: %+v %v", blocked, err)
	}
	// Changing the producer retires the sample and its approved decision.
	reopened, err := f.desk.V2ReopenTask(f.order.ID, f.event(t, "reopen", "reopen-service"), "service-replay", "independent verification failed")
	if err != nil || len(reopened) == 0 {
		t.Fatalf("reopen: %+v %v", reopened, err)
	}
	if ok, _, err := f.desk.V2CheckpointReady(f.order.ID, "sample-gate"); err != nil || ok {
		t.Fatalf("a stale sample checkpoint stayed approved: %v", err)
	}
	status := f.status(t)
	if len(status.Samples) != 0 {
		t.Fatalf("stale sample survived the producer change: %+v", status.Samples)
	}
	decisions, err := f.desk.V2DecisionStatusFor(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, stored := range decisions.Assignments {
		if stored.Purpose == chat.V2DecisionCheckpoint && stored.Retired == "" {
			t.Fatalf("checkpoint decision survived the sample retirement: %+v", stored)
		}
	}
	only, err := f.admit(t, "admit-4")
	if err != nil || len(only) != 1 || only[0].Task != "service-replay" {
		t.Fatalf("dependent export started without a fresh sample: %+v %v", only, err)
	}
	if _, err = f.run(t, only[0].ID, "service", v2ChangeExecutor(f.patch(t, "service", map[string]string{"internal/ingest/replay.go": v2ReplayTacticTwo}))); err != nil {
		t.Fatal(err)
	}
	freshSample, err := f.admit(t, "admit-5")
	if err != nil || len(freshSample) != 1 || freshSample[0].Task != "sample-export" || freshSample[0].ID == sampleAttempt.ID {
		t.Fatalf("a fresh sample was not requested: %+v %v", freshSample, err)
	}
	if _, err = f.run(t, freshSample[0].ID, "service", f.sampleExecutor()); err != nil {
		t.Fatal(err)
	}
	freshSubject, err := f.desk.V2SampleSubject(f.order.ID, "sample-gate")
	if err != nil || freshSubject.Sample == subject.Sample {
		t.Fatalf("replacement sample did not change the subject: %+v %v", freshSubject, err)
	}
	if ok, _, err := f.desk.V2CheckpointReady(f.order.ID, "sample-gate"); err != nil || ok {
		t.Fatalf("an unapproved replacement sample released integration: %v", err)
	}
	if _, err = f.admit(t, "admit-6"); err == nil {
		t.Fatal("the client export started before the fresh sample was approved")
	}
}

func TestV2AttemptRiskHoldsBeforeCredit(t *testing.T) {
	t.Run("attempt", func(t *testing.T) {
		f := v2AttemptFixtureFor(t)
		policy := riskTestConfig().Policies["standard"]
		policy.AlwaysHumanPaths = append(policy.AlwaysHumanPaths, "internal/ingest/")
		f.desk.cfg.Policies["standard"] = policy
		admitted, err := f.admit(t, "admit-1")
		if err != nil {
			t.Fatal(err)
		}
		service := v2AttemptByTask(t, admitted, "service-replay")
		settled, err := f.run(t, service.ID, "service", v2ChangeExecutor(f.patch(t, "service", map[string]string{"internal/ingest/replay.go": v2ReplayTacticOne})))
		if err != nil {
			t.Fatal(err)
		}
		if settled.Credited || settled.Status != V2AttemptHeld || !strings.HasPrefix(settled.Hold, "risk:") {
			t.Fatalf("a path above the grant did not hold: %+v", settled)
		}
		status := f.status(t)
		if len(status.Outputs) != 0 {
			t.Fatalf("risk hold earned credit: %+v", status.Outputs)
		}
		if status.Stage != V2StageHeld || !strings.HasPrefix(status.Hold, "risk:") {
			t.Fatalf("the order did not pause: %s %q", status.Stage, status.Hold)
		}
		if status.Spend.AttemptSettled != 250_000 {
			t.Fatalf("risk-held attempt did not settle usage: %+v", status.Spend)
		}
		if _, err = f.admit(t, "admit-2"); err == nil {
			t.Fatal("a risk-held order admitted more work")
		}
		if count := len(f.status(t).Attempts); count != 2 {
			t.Fatalf("a risk hold started an automatic repair: %d attempts", count)
		}
	})
	t.Run("join even when a product check fails", func(t *testing.T) {
		f := v2AttemptFixtureFor(t)
		admitted, err := f.admit(t, "admit-1")
		if err != nil {
			t.Fatal(err)
		}
		service := v2AttemptByTask(t, admitted, "service-replay")
		if _, err = f.run(t, service.ID, "service", v2ChangeExecutor(f.patch(t, "service", map[string]string{"internal/ingest/replay.go": v2ReplayTacticOne}))); err != nil {
			t.Fatal(err)
		}
		evidence, err := f.desk.V2JoinEvidence(f.order.ID)
		if err != nil || len(evidence.Paths) == 0 {
			t.Fatalf("join evidence: %+v %v", evidence, err)
		}
		admission, err := f.desk.V2JoinRisk(evidence)
		if err != nil || !admission.Admitted {
			t.Fatalf("ordinary combined change was refused: %+v %v", admission, err)
		}
		policy := riskTestConfig().Policies["standard"]
		policy.AlwaysHumanPaths = append(policy.AlwaysHumanPaths, "internal/ingest/")
		f.desk.cfg.Policies["standard"] = policy
		failed := evidence
		failed.ChecksPassed = false
		held, err := f.desk.V2JoinRisk(failed)
		if err != nil || held.Admitted || !strings.Contains(held.Hold, "exceeds the granted") {
			t.Fatalf("failed product check skipped the path hold: %+v %v", held, err)
		}
		passed := evidence
		passed.ChecksPassed = true
		again, err := f.desk.V2JoinRisk(passed)
		if err != nil || again.Admitted || again.Decision.Tier != held.Decision.Tier {
			t.Fatalf("passing product checks changed the path decision: %+v %v", again, err)
		}
	})
}

func TestV2AttemptPacketKeepsPrivateData(t *testing.T) {
	f := v2AttemptFixtureFor(t)
	admitted, err := f.admit(t, "admit-1")
	if err != nil {
		t.Fatal(err)
	}
	service := v2AttemptByTask(t, admitted, "service-replay")
	var captured V2WorkerPacket
	if _, err = f.run(t, service.ID, "service", v2ExecutorFunc(func(_ context.Context, req V2AttemptExecution) (V2AttemptResult, error) {
		captured = req.Packet
		return V2AttemptResult{Outcome: V2OutcomeFailure, Packet: req.Packet.Digest, Failure: "product-check-failed", Observation: v2Observed("agent"), Usage: v2TestUsage()}, nil
	})); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(captured)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, secret := range []string{"private-expectation-2f9c", strings.Repeat("b", 64), strings.Repeat("a", 64), "local:", "/workspace"} {
		if strings.Contains(text, secret) {
			t.Fatalf("worker packet disclosed %q: %s", secret, text)
		}
	}
	for _, want := range []string{"Retain each reading once when a backlog is replayed after restart", "internal/ingest/replay.go", "site-device-sequence"} {
		if !strings.Contains(text, want) {
			t.Fatalf("worker packet is missing %q: %s", want, text)
		}
	}
	if !slices.Equal(captured.Writes, []string{"internal/ingest/replay.go"}) || !slices.Equal(captured.Reads, []string{"internal/ingest/replay.go"}) {
		t.Fatalf("packet advertised unapproved paths: %+v", captured)
	}
	if strings.Contains(text, "docs/event-contract.md") {
		t.Fatalf("packet advertised an excluded read: %s", text)
	}
	if !pinnedOrderRevision.MatchString(captured.Base) || captured.Lease == "" || captured.Attempt != service.ID {
		t.Fatalf("packet did not bind its attempt: %+v", captured)
	}
}

func TestV2AttemptAdmissionRequiresCurrentGrant(t *testing.T) {
	t.Run("before authorization", func(t *testing.T) {
		base := v2DecisionFixtureFor(t)
		if _, err := base.desk.V2AdmitAttempts(base.order.ID, base.event(t, "admit", "admit-early")); err == nil {
			t.Fatal("an unauthorized order admitted attempts")
		}
	})
	t.Run("expired grant", func(t *testing.T) {
		f := v2AttemptFixtureFor(t)
		f.advance(2 * time.Hour)
		if _, err := f.admit(t, "admit-late"); err == nil {
			t.Fatal("an expired grant admitted attempts")
		}
	})
}

// A creation claim that never crossed BeginFirstUse provably started nothing.
// The safe crash state closes with a signed no-start; without that evidence the
// ceiling stays held.
func TestV2ReconcileCreationAcceptsClaimedNeverBegun(t *testing.T) {
	desk, fixture := v2BudgetDesk(t, v2Policy(nil))
	order := v2ApprovedOrder(t, desk, "claimed-never-begun")
	admission := v2CreationReservation(t, desk, order.ID, "effect-claimed", 40)
	claim, err := desk.ClaimFirstUse(order.ID, v2CreationRequest("effect-claimed"))
	if err != nil || claim.Status != V2FirstUseClaimed {
		t.Fatalf("claim: %v %+v", err, claim)
	}
	// No signed no-start means the ceiling must stay held.
	if _, err := desk.ReconcileCreation(order.ID, "effect-claimed", nil, nil); err == nil {
		t.Fatal("the claimed-never-begun state was released without evidence")
	}
	noStart := v2NoStartEvidence(t, fixture, order.ID, admission.Reservation, V2ClaimCreation)
	closed, err := desk.ReconcileCreation(order.ID, "effect-claimed", nil, noStart)
	if err != nil || closed.Status != V2FirstUseClosed {
		t.Fatalf("reconcile claimed-never-begun: %v %+v", err, closed)
	}
	status := v2MustBudget(t, desk)
	if status.OpenMicros != 0 || status.SettledMicros != 0 {
		t.Fatalf("no-start left the reservation open: %+v", status)
	}
	// A guessed or mismatched no-start is still refused on a current claim.
	other := v2ApprovedOrder(t, desk, "wrong-no-start")
	otherAdmission := v2CreationReservation(t, desk, other.ID, "effect-wrong", 40)
	if _, err := desk.ClaimFirstUse(other.ID, v2CreationRequest("effect-wrong")); err != nil {
		t.Fatal(err)
	}
	wrong := v2NoStartEvidence(t, fixture, other.ID, otherAdmission.Reservation, V2ClaimMetering)
	if _, err := desk.ReconcileCreation(other.ID, "effect-wrong", nil, wrong); err == nil {
		t.Fatal("a metering no-start closed a creation claim")
	}
	if held, err := desk.FirstUseStatus(other.ID, V2ClaimCreation, "effect-wrong"); err != nil || held.Status != V2FirstUseClaimed {
		t.Fatalf("a refused no-start changed the claim: %v %+v", err, held)
	}
}
