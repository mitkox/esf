package console

import (
	"testing"
	"time"

	"github.com/mitkox/esf/internal/factory"
)

// These tests pin the console's compatibility projection: a lifecycle change
// reports its authoritative lifecycle state, a legacy change keeps its legacy
// status, and an unknown state is surfaced rather than hidden.

func TestSummarizeChangePrefersLifecycleState(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	lifecycle := factory.NewChangeLifecycle(now)
	lifecycle.State = factory.LifecycleDeployed
	lifecycle.Stage = factory.StageSuccessfulTerminal
	lifecycle.WorkType = "maintenance"
	lifecycle.RiskTier = "low"
	lifecycle.Sponsor = "sponsor@example.com"
	lifecycle.Source = &factory.ChangeSource{Kind: "webhook", ID: "issue-42"}
	lifecycle.SupersededBy = ""

	change := factory.Change{
		ChangeID:    "change-1",
		Repository:  "github.com/acme/api",
		Task:        "a lifecycle change",
		Status:      factory.ChangeDone,
		Lifecycle:   &lifecycle,
		CreatedAt:   now,
		UpdatedAt:   now,
		Attempts:    1,
		LastRunID:   "run-1",
		Activations: []factory.Activation{{RunID: "run-1", Reason: factory.ActivationInitial, CreatedAt: now}},
	}
	summary := summarizeChange(change)
	if summary.Status != string(factory.LifecycleDeployed) {
		t.Fatalf("status = %q, want DEPLOYED", summary.Status)
	}
	if summary.Status == string(factory.ChangeDone) {
		t.Fatal("lifecycle change was reported with the legacy DONE status")
	}
	if summary.LegacyStatus != string(factory.ChangeDone) {
		t.Fatalf("legacy_status = %q, want DONE", summary.LegacyStatus)
	}
	if summary.Lifecycle == nil {
		t.Fatal("lifecycle summary is missing")
	}
	if summary.Lifecycle.State != string(factory.LifecycleDeployed) ||
		summary.Lifecycle.Stage != string(factory.StageSuccessfulTerminal) ||
		!summary.Lifecycle.Known || !summary.Lifecycle.Terminal || !summary.Lifecycle.Reopenable {
		t.Fatalf("lifecycle summary = %+v", summary.Lifecycle)
	}
	if summary.Lifecycle.WorkType != "maintenance" || summary.Lifecycle.RiskTier != "low" ||
		summary.Lifecycle.Sponsor != "sponsor@example.com" ||
		summary.Lifecycle.SourceKind != "webhook" || summary.Lifecycle.SourceID != "issue-42" {
		t.Fatalf("lifecycle metadata lost: %+v", summary.Lifecycle)
	}
}

func TestSummarizeChangeKeepsLegacyRecordUnchanged(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	change := factory.Change{
		ChangeID: "legacy-1", Repository: "github.com/acme/api", Task: "a legacy change",
		Status: factory.ChangeDone, CreatedAt: now, UpdatedAt: now, Attempts: 1, LastRunID: "run-1",
	}
	summary := summarizeChange(change)
	if summary.Status != string(factory.ChangeDone) {
		t.Fatalf("status = %q, want DONE", summary.Status)
	}
	if summary.LegacyStatus != "" {
		t.Fatalf("legacy_status = %q, want it omitted for a legacy-only record", summary.LegacyStatus)
	}
	if summary.Lifecycle != nil {
		t.Fatalf("lifecycle = %+v, want none for a legacy change", summary.Lifecycle)
	}
}

func TestSummarizeChangeSurfacesUnknownLifecycleState(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	lifecycle := factory.ChangeLifecycle{
		Stage:     factory.StageUnknown,
		State:     factory.ChangeState("AWAITING_QUORUM"),
		UpdatedAt: now,
	}
	summary := summarizeChange(factory.Change{
		ChangeID: "future-1", Repository: "github.com/acme/api", Task: "a newer state",
		Status: factory.ChangeOpen, Lifecycle: &lifecycle, UpdatedAt: now,
	})
	if summary.Status != "AWAITING_QUORUM" {
		t.Fatalf("status = %q, want the unknown state surfaced verbatim", summary.Status)
	}
	if summary.Lifecycle == nil || summary.Lifecycle.Known || summary.Lifecycle.Stage != string(factory.StageUnknown) {
		t.Fatalf("lifecycle summary = %+v, want an unknown state marked unknown", summary.Lifecycle)
	}
}

// TestChangeAwaitsLegacyReview proves a lifecycle change never counts as a
// durable legacy review, even though its run-derived status may be IN_REVIEW.
func TestChangeAwaitsLegacyReview(t *testing.T) {
	lifecycle := factory.NewChangeLifecycle(time.Now().UTC())
	lifecycle.State = factory.LifecycleReview
	lifecycle.Stage = factory.StageActive
	lifecycleChange := factory.Change{ChangeID: "lifecycle-1", Status: factory.ChangeInReview, Lifecycle: &lifecycle}
	if changeAwaitsLegacyReview(lifecycleChange) {
		t.Fatal("lifecycle change counted as a legacy IN_REVIEW record")
	}
	legacyReview := factory.Change{ChangeID: "legacy-1", Status: factory.ChangeInReview}
	if !changeAwaitsLegacyReview(legacyReview) {
		t.Fatal("legacy IN_REVIEW change is not counted")
	}
	if changeAwaitsLegacyReview(factory.Change{ChangeID: "legacy-2", Status: factory.ChangeOpen}) {
		t.Fatal("OPEN change counted as a pending review")
	}
}
