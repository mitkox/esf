package factory

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/factoryartifacts"
)

func TestConcurrentRunCompletionsRetainAllActivations(t *testing.T) {
	store, factory := newChangeFixture(t)
	var manifests []RunManifest
	for i := range 8 {
		manifest := RunManifest{RunID: fmt.Sprintf("concurrent-%d", i), ChangeID: "shared", FactoryResult: StateSucceeded, CompletedAt: time.Now().UTC()}
		writeManifest(t, factory, manifest)
		manifests = append(manifests, manifest)
	}
	var wg sync.WaitGroup
	for _, manifest := range manifests {
		wg.Go(func() {
			// Separate stores model different worker and operator processes.
			other, err := NewChangeStore(factory.Root())
			if err != nil {
				t.Error(err)
				return
			}
			if _, err := other.RecordRun(manifest); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	change, err := store.Load("shared")
	if err != nil {
		t.Fatal(err)
	}
	if change.Attempts != 8 || len(change.Activations) != 8 {
		t.Fatalf("lost completed activations: %+v", change)
	}
	if err := store.Abandon("shared", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	change, err = store.Load("shared")
	if err != nil || change.Status != ChangeAbandoned || len(change.Activations) != 8 {
		t.Fatal("abandon lost activations")
	}
}

// mustJSON marshals a value or fails the test.
func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return data
}

// These tests cover the durable Change (work item) — the AX-inspired parent of
// runs. The properties that matter:
//
//   - a change is idempotent by run ID, so a retried activity cannot inflate
//     attempts or spend;
//   - aggregates are recomputed from the durable manifests, never estimated;
//   - a terminal human decision is not overwritten by a later run;
//   - a change cannot be saved without an activation, because that would list
//     work that never ran.

// newChangeFixture returns a change store plus an artifact factory sharing one
// root, mirroring production layout.
func newChangeFixture(t *testing.T) (*ChangeStore, artifacts.Factory) {
	t.Helper()
	root := t.TempDir()
	factory, err := artifacts.NewLocal(root)
	if err != nil {
		t.Fatalf("NewLocal: %v", err)
	}
	store, err := NewChangeStore(root)
	if err != nil {
		t.Fatalf("NewChangeStore: %v", err)
	}
	return store, factory
}

// writeManifest persists a minimal manifest so aggregates have a durable source.
func writeManifest(t *testing.T, factory artifacts.Factory, manifest RunManifest) {
	t.Helper()
	store, err := factory.ForRun(manifest.RunID)
	if err != nil {
		t.Fatalf("ForRun: %v", err)
	}
	if err := store.Write(ArtifactRun, mustJSON(t, manifest)); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
}

func TestChangeStoreSaveLoadRoundTrip(t *testing.T) {
	store, _ := newChangeFixture(t)
	now := time.Now().UTC().Truncate(time.Second)
	change := Change{
		ChangeID:          "change-1",
		Scope:             "payments",
		Repository:        "https://github.com/acme/payments",
		RequestedRevision: "abc",
		Task:              "fix the rounding bug",
		TaskHash:          "hash",
		CreatedAt:         now,
		UpdatedAt:         now,
		Status:            ChangeOpen,
		Activations:       []Activation{{RunID: "run-1", Reason: ActivationInitial, CreatedAt: now}},
		Attempts:          1,
	}
	if err := store.Save(change); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := store.Load("change-1")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.ChangeID != change.ChangeID || loaded.Repository != change.Repository {
		t.Fatalf("loaded = %+v, want %+v", loaded, change)
	}
	if loaded.Status != ChangeOpen {
		t.Fatalf("status = %s, want OPEN", loaded.Status)
	}
}

func TestChangeStoreRejectsUnsafeIdentifiers(t *testing.T) {
	store, _ := newChangeFixture(t)
	for _, id := range []string{"", "../escape", "a/b", ".", ".."} {
		if _, err := store.Load(id); err == nil {
			t.Errorf("Load(%q) succeeded, want a rejection", id)
		}
	}
}

func TestChangeStoreRefusesChangeWithoutActivations(t *testing.T) {
	store, _ := newChangeFixture(t)
	if err := store.Save(Change{ChangeID: "empty", Status: ChangeOpen}); err == nil {
		t.Fatal("Save accepted a change with no activations")
	}
}

// TestRecordRunIsIdempotentByRunID proves a retried activity cannot inflate
// attempts or spend.
func TestRecordRunIsIdempotentByRunID(t *testing.T) {
	store, factory := newChangeFixture(t)
	cost := 1.25
	tokensIn := int64(100)
	tokensOut := int64(50)
	manifest := RunManifest{
		RunID:         "run-1",
		ChangeID:      "change-1",
		Repository:    "https://github.com/acme/payments",
		FactoryResult: StateSucceeded,
		StartedAt:     time.Now().UTC().Add(-time.Minute),
		CompletedAt:   time.Now().UTC(),
		InferenceCost: &cost,
		TokensIn:      &tokensIn,
		TokensOut:     &tokensOut,
	}
	writeManifest(t, factory, manifest)

	for i := 0; i < 3; i++ {
		change, err := store.RecordRun(manifest)
		if err != nil {
			t.Fatalf("RecordRun attempt %d: %v", i, err)
		}
		if change.Attempts != 1 {
			t.Fatalf("attempts = %d after %d records, want 1", change.Attempts, i+1)
		}
		if change.TotalCostUSD != cost {
			t.Fatalf("total cost = %v after %d records, want %v", change.TotalCostUSD, i+1, cost)
		}
		if change.TotalTokens != tokensIn+tokensOut {
			t.Fatalf("total tokens = %d after %d records, want %d", change.TotalTokens, i+1, tokensIn+tokensOut)
		}
	}
}

// TestRecordRunAggregatesAcrossActivations proves rework spend accumulates on
// the parent rather than being lost with the previous run.
func TestRecordRunAggregatesAcrossActivations(t *testing.T) {
	store, factory := newChangeFixture(t)
	cost1, cost2 := 1.0, 2.5
	tokens1, tokens2 := int64(10), int64(20)

	first := RunManifest{
		RunID: "run-1", ChangeID: "change-1", Repository: "https://github.com/acme/payments",
		FactoryResult: StateVerificationFailed, StartedAt: time.Now().UTC(), CompletedAt: time.Now().UTC(),
		InferenceCost: &cost1, TokensIn: &tokens1,
	}
	second := RunManifest{
		RunID: "run-2", ChangeID: "change-1", ParentRunID: "run-1", Repository: "https://github.com/acme/payments",
		FactoryResult: StateSucceeded, StartedAt: time.Now().UTC(), CompletedAt: time.Now().UTC(),
		InferenceCost: &cost2, TokensOut: &tokens2,
	}
	writeManifest(t, factory, first)
	writeManifest(t, factory, second)

	if _, err := store.RecordRun(first); err != nil {
		t.Fatalf("RecordRun first: %v", err)
	}
	change, err := store.RecordRun(second)
	if err != nil {
		t.Fatalf("RecordRun second: %v", err)
	}
	if change.Attempts != 2 {
		t.Fatalf("attempts = %d, want 2", change.Attempts)
	}
	if change.TotalCostUSD != cost1+cost2 {
		t.Fatalf("total cost = %v, want %v", change.TotalCostUSD, cost1+cost2)
	}
	if change.TotalTokens != tokens1+tokens2 {
		t.Fatalf("total tokens = %d, want %d", change.TotalTokens, tokens1+tokens2)
	}
	// The second activation's lineage is recorded.
	last := change.Activations[len(change.Activations)-1]
	if last.ParentRunID != "run-1" || last.Reason != ActivationRework {
		t.Fatalf("last activation = %+v, want a rework of run-1", last)
	}
	if change.Status != ChangeInReview {
		t.Fatalf("status = %s, want IN_REVIEW after a successful activation", change.Status)
	}
}

// TestChangeStatusFollowsHumanDecision proves approval closes a change and
// rejection returns it to OPEN without falsifying anything.
func TestChangeStatusFollowsHumanDecision(t *testing.T) {
	store, factory := newChangeFixture(t)
	manifest := RunManifest{
		RunID: "run-1", ChangeID: "change-1", Repository: "https://github.com/acme/x",
		FactoryResult: StateSucceeded, HumanResult: HumanResultRejected, ReviewNote: "please use the formal greeting",
		StartedAt: time.Now().UTC(), CompletedAt: time.Now().UTC(),
	}
	writeManifest(t, factory, manifest)
	change, err := store.RecordRun(manifest)
	if err != nil {
		t.Fatalf("RecordRun: %v", err)
	}
	if change.Status != ChangeOpen {
		t.Fatalf("status = %s, want OPEN after rejection", change.Status)
	}
	if change.ReworkNote != manifest.ReviewNote {
		t.Fatalf("rework_note = %q, want %q", change.ReworkNote, manifest.ReviewNote)
	}

	manifest.HumanResult = HumanResultApproved
	writeManifest(t, factory, manifest)
	change, err = store.RecordRun(manifest)
	if err != nil {
		t.Fatalf("RecordRun: %v", err)
	}
	if change.Status != ChangeDone {
		t.Fatalf("status = %s, want DONE after approval", change.Status)
	}
}

// TestAppendActivationIsIdempotent proves rework submission cannot double-count.
func TestAppendActivationIsIdempotent(t *testing.T) {
	now := time.Now().UTC()
	change := Change{ChangeID: "change-1", Activations: []Activation{{RunID: "run-1"}}, Attempts: 1}
	for i := 0; i < 3; i++ {
		change = AppendActivation(change, "run-2", "run-1", ActivationRework, "task", "default", now)
	}
	if change.Attempts != 2 || len(change.Activations) != 2 {
		t.Fatalf("attempts = %d activations = %d, want 2", change.Attempts, len(change.Activations))
	}
}

// TestChangeWithoutManifestUsageContributesZero proves aggregates never invent
// a number when a harness reported nothing.
func TestChangeWithoutManifestUsageContributesZero(t *testing.T) {
	store, factory := newChangeFixture(t)
	manifest := RunManifest{
		RunID: "run-1", ChangeID: "change-1", Repository: "https://github.com/acme/x",
		FactoryResult: StateSucceeded, StartedAt: time.Now().UTC(), CompletedAt: time.Now().UTC(),
	}
	writeManifest(t, factory, manifest)
	change, err := store.RecordRun(manifest)
	if err != nil {
		t.Fatalf("RecordRun: %v", err)
	}
	if change.TotalCostUSD != 0 || change.TotalTokens != 0 {
		t.Fatalf("aggregates = %v/%d, want zero when nothing was reported", change.TotalCostUSD, change.TotalTokens)
	}
}

func TestRecomputeTotalsDoesNotCreateMissingRunDirectory(t *testing.T) {
	store, factory := newChangeFixture(t)
	if _, err := store.recomputeTotals(Change{Activations: []Activation{{RunID: "missing-run"}}}); err != nil {
		t.Fatalf("recomputeTotals: %v", err)
	}
	path := filepath.Join(factory.Root(), "runs", "missing-run")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("missing manifest probe created %s", path)
	}
}

// TestLegacyDoneChangeLoadsAndRoundTrips proves a change written before the
// lifecycle existed stays readable: its status is its state, it reports as
// legacy, and re-encoding it invents no lifecycle block.
func TestLegacyDoneChangeLoadsAndRoundTrips(t *testing.T) {
	store, _ := newChangeFixture(t)
	legacy := `{
  "change_id": "legacy-1",
  "scope": "default",
  "repository": "https://github.com/acme/api",
  "requested_revision": "abc",
  "task": "a change from before the lifecycle",
  "task_hash": "hash",
  "created_at": "2026-12-01T10:00:00Z",
  "updated_at": "2026-12-01T11:00:00Z",
  "status": "DONE",
  "activations": [{"run_id": "run-1", "reason": "initial", "task": "a change from before the lifecycle", "created_at": "2026-12-01T10:00:00Z"}],
  "attempts": 1,
  "last_run_id": "run-1"
}`
	if err := os.WriteFile(filepath.Join(store.Root(), "legacy-1.json"), []byte(legacy), 0o600); err != nil {
		t.Fatalf("write legacy change: %v", err)
	}
	change, err := store.Load("legacy-1")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if change.Status != ChangeDone {
		t.Fatalf("status = %q, want DONE", change.Status)
	}
	if change.HasLifecycle() {
		t.Fatalf("lifecycle = %+v, want no lifecycle record on a legacy change", change.Lifecycle)
	}
	if got := change.EffectiveState(); got != LifecycleLegacyDone {
		t.Fatalf("effective state = %q, want DONE", got)
	}
	if got := change.EffectiveStage(); got != StageLegacy {
		t.Fatalf("effective stage = %q, want LEGACY", got)
	}
	encoded, err := json.Marshal(change)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(encoded), `"lifecycle"`) {
		t.Fatalf("re-encoded legacy change grew a lifecycle block: %s", encoded)
	}
}

// TestChangeStoreSavesPreActivationLifecycle proves a change can exist before
// its first activation, which is when intake, triage and spec happen.
func TestChangeStoreSavesPreActivationLifecycle(t *testing.T) {
	store, _ := newChangeFixture(t)
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	lifecycle := NewChangeLifecycle(now)
	change, created, err := store.OpenChange(Change{
		ChangeID:          "intake-1",
		Repository:        "https://github.com/acme/api",
		RequestedRevision: "main",
		Task:              "add a maintenance change",
		TaskHash:          "hash",
		CreatedAt:         now,
		UpdatedAt:         now,
		Status:            ChangeOpen,
		Lifecycle:         &lifecycle,
	})
	if err != nil {
		t.Fatalf("OpenChange: %v", err)
	}
	if !created || change.Lifecycle == nil || change.Lifecycle.State != LifecycleIntake {
		t.Fatalf("opened change = %+v, want a new INTAKE change", change)
	}

	for i, step := range []struct {
		to     ChangeState
		actor  string
		reason string
	}{
		{LifecycleTriaged, "operator@example.com", "triaged"},
		{LifecycleSpecReview, "operator@example.com", "spec review"},
		{LifecycleReady, "operator@example.com", "ready for an activation"},
	} {
		change, err = store.AdvanceLifecycle("intake-1", step.to, step.actor, step.reason, now.Add(time.Duration(i+1)*time.Minute))
		if err != nil {
			t.Fatalf("AdvanceLifecycle(%q): %v", step.to, err)
		}
	}
	loaded, err := store.Load("intake-1")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Lifecycle == nil || loaded.Lifecycle.State != LifecycleReady {
		t.Fatalf("lifecycle = %+v, want READY", loaded.Lifecycle)
	}
	if len(loaded.Lifecycle.History) != 4 {
		t.Fatalf("history = %+v, want creation plus three transitions", loaded.Lifecycle.History)
	}
	if loaded.Status != ChangeOpen {
		t.Fatalf("legacy status = %q, want OPEN when no run has completed", loaded.Status)
	}

	// The pre-activation record may not jump into implementation: an active
	// state without an activation would claim work that never ran.
	if _, err := store.AdvanceLifecycle("intake-1", LifecycleImplementing, "operator@example.com", "start", now.Add(time.Hour)); err == nil {
		t.Fatal("AdvanceLifecycle(READY -> IMPLEMENTING) without an activation succeeded, want a rejection")
	}
	loaded, err = store.Load("intake-1")
	if err != nil {
		t.Fatalf("Load after refused advance: %v", err)
	}
	if loaded.Lifecycle == nil || loaded.Lifecycle.State != LifecycleReady {
		t.Fatalf("refused advance mutated the stored lifecycle: %+v", loaded.Lifecycle)
	}
}

// TestChangeStoreRefusesZeroActivationsOutsidePreActivation keeps the original
// safety property: a record that never ran cannot be stored as if it had.
func TestChangeStoreRefusesZeroActivationsOutsidePreActivation(t *testing.T) {
	store, _ := newChangeFixture(t)
	lifecycle := ChangeLifecycle{State: LifecycleImplementing, Stage: StageActive}
	if err := store.Save(Change{ChangeID: "active-no-runs", Lifecycle: &lifecycle}); err == nil {
		t.Fatal("Save accepted an IMPLEMENTING change with no activations")
	}
	if err := store.Save(Change{ChangeID: "empty", Status: ChangeOpen}); err == nil {
		t.Fatal("Save accepted a change with no activations and no lifecycle record")
	}
}

// TestChangeStoreSavesPreActivationTerminalOutcomes proves a change can be
// rejected, abandoned, cancelled, blocked or failed before its first run. Those
// are real outcomes with no activation, and they must not be discarded by the
// zero-activation guard.
func TestChangeStoreSavesPreActivationTerminalOutcomes(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	for i, target := range []ChangeState{
		LifecycleRejected,
		LifecycleAbandoned,
		LifecycleCancelled,
		LifecycleBlocked,
		LifecycleFailed,
	} {
		t.Run(string(target), func(t *testing.T) {
			store, _ := newChangeFixture(t)
			lifecycle := NewChangeLifecycle(now)
			id := "pre-activation-" + string(target)
			_, created, err := store.OpenChange(Change{
				ChangeID: id, Repository: "https://github.com/acme/api",
				RequestedRevision: "main", Task: "withdraw before the first run",
				TaskHash: "hash", CreatedAt: now, UpdatedAt: now,
				Status: ChangeOpen, Lifecycle: &lifecycle,
			})
			if err != nil || !created {
				t.Fatalf("OpenChange: created=%v err=%v", created, err)
			}
			_, err = store.AdvanceLifecycle(id, target, "operator@example.com", "closed before implementation", now.Add(time.Duration(i+1)*time.Minute))
			if err != nil {
				t.Fatalf("AdvanceLifecycle(%q): %v", target, err)
			}
			loaded, err := store.Load(id)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if loaded.Lifecycle == nil || loaded.Lifecycle.State != target {
				t.Fatalf("lifecycle = %+v, want state %q", loaded.Lifecycle, target)
			}
			if len(loaded.Activations) != 0 {
				t.Fatalf("activations = %d, want zero", len(loaded.Activations))
			}
		})
	}
}

// TestChangeStoreAbandonLifecycle proves the legacy Abandon path cannot close a
// lifecycle change silently, and the audited path can.
func TestChangeStoreAbandonLifecycle(t *testing.T) {
	store, _ := newChangeFixture(t)
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	lifecycle := NewChangeLifecycle(now)
	_, created, err := store.OpenChange(Change{
		ChangeID: "abandon-lifecycle", Repository: "https://github.com/acme/api",
		RequestedRevision: "main", Task: "close me", TaskHash: "hash",
		CreatedAt: now, UpdatedAt: now, Status: ChangeOpen, Lifecycle: &lifecycle,
	})
	if err != nil || !created {
		t.Fatalf("OpenChange: created=%v err=%v", created, err)
	}
	if err := store.Abandon("abandon-lifecycle", now); err == nil {
		t.Fatal("legacy Abandon closed a lifecycle change")
	}
	loaded, err := store.Load("abandon-lifecycle")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Lifecycle == nil || loaded.Lifecycle.State != LifecycleIntake {
		t.Fatalf("legacy Abandon changed lifecycle state: %+v", loaded.Lifecycle)
	}
	if _, err := store.AbandonLifecycle("abandon-lifecycle", "operator@example.com", "duplicate request", now.Add(time.Minute)); err != nil {
		t.Fatalf("AbandonLifecycle: %v", err)
	}
	loaded, err = store.Load("abandon-lifecycle")
	if err != nil {
		t.Fatalf("Load after audited abandon: %v", err)
	}
	if loaded.Lifecycle == nil || loaded.Lifecycle.State != LifecycleAbandoned {
		t.Fatalf("lifecycle = %+v, want ABANDONED", loaded.Lifecycle)
	}
}

// TestRecordRunDoesNotOverwriteLifecycle is the compatibility guard: a child
// run completion derives the legacy status but never rewrites the authoritative
// lifecycle record with IN_REVIEW or DONE.
func TestRecordRunDoesNotOverwriteLifecycle(t *testing.T) {
	store, factory := newChangeFixture(t)
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	lifecycle := NewChangeLifecycle(now)
	for i, to := range []ChangeState{LifecycleTriaged, LifecycleSpecReview, LifecycleReady} {
		if err := lifecycle.Advance(to, "intake", "pre-activation", now.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatalf("Advance(%q): %v", to, err)
		}
	}
	beforeHistory := len(lifecycle.History)
	beforeUpdated := lifecycle.UpdatedAt
	change := Change{
		ChangeID:          "lifecycle-1",
		Repository:        "https://github.com/acme/api",
		RequestedRevision: "abc",
		Task:              "a lifecycle change",
		TaskHash:          "hash",
		CreatedAt:         now,
		UpdatedAt:         now,
		Status:            ChangeOpen,
		Lifecycle:         &lifecycle,
		Activations:       []Activation{{RunID: "run-1", Reason: ActivationInitial, CreatedAt: now}},
		Attempts:          1,
		LastRunID:         "run-1",
	}
	if err := store.Save(change); err != nil {
		t.Fatalf("Save: %v", err)
	}

	manifest := RunManifest{
		RunID: "run-1", ChangeID: "lifecycle-1", Repository: "https://github.com/acme/api",
		FactoryResult: StateSucceeded, StartedAt: now, CompletedAt: now.Add(time.Hour),
	}
	writeManifest(t, factory, manifest)
	recorded, err := store.RecordRun(manifest)
	if err != nil {
		t.Fatalf("RecordRun: %v", err)
	}
	if recorded.Status != ChangeInReview {
		t.Fatalf("legacy status = %q, want IN_REVIEW from the manifest", recorded.Status)
	}
	if recorded.Lifecycle == nil || recorded.Lifecycle.State != LifecycleReady {
		t.Fatalf("lifecycle = %+v, want READY untouched by the run", recorded.Lifecycle)
	}
	if len(recorded.Lifecycle.History) != beforeHistory || !recorded.Lifecycle.UpdatedAt.Equal(beforeUpdated) {
		t.Fatalf("lifecycle history/updated_at changed on RecordRun: %+v", recorded.Lifecycle)
	}

	manifest.HumanResult = HumanResultApproved
	writeManifest(t, factory, manifest)
	recorded, err = store.RecordRun(manifest)
	if err != nil {
		t.Fatalf("RecordRun approved: %v", err)
	}
	if recorded.Status != ChangeDone {
		t.Fatalf("legacy status = %q, want DONE after human approval", recorded.Status)
	}
	if recorded.Lifecycle == nil || recorded.Lifecycle.State != LifecycleReady {
		t.Fatalf("lifecycle = %+v, want READY untouched by the human decision", recorded.Lifecycle)
	}
}

// TestUnknownLifecycleStateIsPreserved proves a state written by a newer
// binary is carried through instead of being dropped or rejected.
func TestUnknownLifecycleStateIsPreserved(t *testing.T) {
	store, _ := newChangeFixture(t)
	raw := `{
  "change_id": "future-1",
  "repository": "https://github.com/acme/api",
  "requested_revision": "abc",
  "task": "a change from a newer binary",
  "task_hash": "hash",
  "created_at": "2026-12-01T10:00:00Z",
  "updated_at": "2026-12-01T11:00:00Z",
  "status": "OPEN",
  "activations": [{"run_id": "run-1", "reason": "initial", "created_at": "2026-12-01T10:00:00Z"}],
  "attempts": 1,
  "last_run_id": "run-1",
  "lifecycle": {
    "stage": "FUTURE_PHASE",
    "state": "AWAITING_QUORUM",
    "work_type": "feature",
    "risk_tier": "high",
    "updated_at": "2026-12-01T11:00:00Z"
  }
}`
	if err := os.WriteFile(filepath.Join(store.Root(), "future-1.json"), []byte(raw), 0o600); err != nil {
		t.Fatalf("write future change: %v", err)
	}
	change, err := store.Load("future-1")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if change.Lifecycle == nil || change.Lifecycle.State != ChangeState("AWAITING_QUORUM") {
		t.Fatalf("lifecycle = %+v, want the unknown state preserved", change.Lifecycle)
	}
	if got := change.EffectiveState(); got != ChangeState("AWAITING_QUORUM") {
		t.Fatalf("effective state = %q, want the unknown state surfaced", got)
	}
	if got := change.EffectiveStage(); got != StageUnknown {
		t.Fatalf("effective stage = %q, want UNKNOWN", got)
	}
	if change.EffectiveState().Valid() {
		t.Fatal("an unknown state must report as not known")
	}

	if err := store.Save(change); err != nil {
		t.Fatalf("Save unknown state: %v", err)
	}
	roundTripped, err := store.Load("future-1")
	if err != nil {
		t.Fatalf("Load after Save: %v", err)
	}
	if roundTripped.Lifecycle == nil || roundTripped.Lifecycle.State != ChangeState("AWAITING_QUORUM") ||
		roundTripped.Lifecycle.Stage != ChangeStage("FUTURE_PHASE") {
		t.Fatalf("unknown lifecycle data was not preserved: %+v", roundTripped.Lifecycle)
	}
	if _, err := store.AdvanceLifecycle("future-1", LifecycleReady, "operator", "impossible", time.Now().UTC()); err == nil {
		t.Fatal("AdvanceLifecycle from an unknown state succeeded, want a rejection")
	}
}

// TestChangeStoreReopenAndSupersede proves the audited operator transitions are
// persisted with their prior state, actor and reason.
func TestChangeStoreReopenAndSupersede(t *testing.T) {
	store, _ := newChangeFixture(t)
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	terminal := func(changeID string, state ChangeState, stage ChangeStage) Change {
		return Change{
			ChangeID:          changeID,
			Repository:        "https://github.com/acme/api",
			RequestedRevision: "abc",
			Task:              "a terminal change",
			TaskHash:          "hash",
			CreatedAt:         now,
			UpdatedAt:         now,
			Status:            ChangeOpen,
			Lifecycle: &ChangeLifecycle{
				Stage:     stage,
				State:     state,
				UpdatedAt: now,
				Approvals: []ChangeApproval{{Actor: "approver@example.com", Decision: "approved"}},
				History:   []LifecycleTransition{{To: state, Action: LifecycleActionAdvance, At: now}},
			},
			Activations: []Activation{{RunID: "run-" + changeID, Reason: ActivationInitial, CreatedAt: now}},
			Attempts:    1,
			LastRunID:   "run-" + changeID,
		}
	}

	if err := store.Save(terminal("reopen-1", LifecycleDeployed, StageSuccessfulTerminal)); err != nil {
		t.Fatalf("Save: %v", err)
	}
	reopened, err := store.ReopenLifecycle("reopen-1", "operator@example.com", "deployment reverted", now.Add(time.Hour))
	if err != nil {
		t.Fatalf("ReopenLifecycle: %v", err)
	}
	if reopened.Lifecycle == nil || reopened.Lifecycle.State != LifecycleReady || reopened.Lifecycle.Stage != StagePreActivation {
		t.Fatalf("reopened lifecycle = %+v, want READY/PRE_ACTIVATION", reopened.Lifecycle)
	}
	if reopened.Lifecycle.Prior == nil || reopened.Lifecycle.Prior.State != LifecycleDeployed || reopened.Lifecycle.Prior.Actor != "operator@example.com" {
		t.Fatalf("prior = %+v, want the deployed state and the operator recorded", reopened.Lifecycle.Prior)
	}
	if !reopened.UpdatedAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("change updated_at = %s, want the transition time", reopened.UpdatedAt)
	}

	if err := store.Save(terminal("supersede-1", LifecycleNeedsHuman, StageRecoveryTerminal)); err != nil {
		t.Fatalf("Save: %v", err)
	}
	_, err = store.SupersedeLifecycle("supersede-1", "change-2", "revision-9", "operator@example.com", "replaced by a newer change", now.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("SupersedeLifecycle: %v", err)
	}
	persisted, err := store.Load("supersede-1")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if persisted.Lifecycle == nil || persisted.Lifecycle.State != LifecycleSuperseded ||
		persisted.Lifecycle.SupersededBy != "change-2" || persisted.Lifecycle.SupersededRevision != "revision-9" {
		t.Fatalf("superseded lifecycle = %+v", persisted.Lifecycle)
	}
	if len(persisted.Lifecycle.Approvals) != 1 || persisted.Lifecycle.Approvals[0].InvalidatedAt == nil {
		t.Fatalf("approval was not invalidated: %+v", persisted.Lifecycle.Approvals)
	}
	if persisted.Lifecycle.Prior == nil || persisted.Lifecycle.Prior.State != LifecycleNeedsHuman ||
		persisted.Lifecycle.Prior.Reason != "replaced by a newer change" {
		t.Fatalf("prior = %+v, want the prior state and reason preserved", persisted.Lifecycle.Prior)
	}
}
