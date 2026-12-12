package factory

import (
	"strings"
	"testing"
	"time"
)

// These tests pin the change lifecycle state machine: the legal edges, which
// states are terminal, which terminal states an operator may reopen, and the
// audit record a reopen or supersede leaves. The lifecycle record is the
// authority; the legacy Change.Status is only a run-derived view.

func TestNewChangeLifecycleStartsAtIntake(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	lifecycle := NewChangeLifecycle(now)
	if lifecycle.State != LifecycleIntake {
		t.Fatalf("state = %q, want INTAKE", lifecycle.State)
	}
	if lifecycle.Stage != StagePreActivation {
		t.Fatalf("stage = %q, want PRE_ACTIVATION", lifecycle.Stage)
	}
	if lifecycle.UpdatedAt != now {
		t.Fatalf("updated_at = %s, want %s", lifecycle.UpdatedAt, now)
	}
	if len(lifecycle.History) != 1 || lifecycle.History[0].To != LifecycleIntake {
		t.Fatalf("history = %+v, want one creation entry", lifecycle.History)
	}
}

// TestLifecycleTransitionTable is the table-driven guard: every edge the
// lifecycle may take is explicit, and everything else is refused.
func TestLifecycleTransitionTable(t *testing.T) {
	cases := []struct {
		from ChangeState
		to   ChangeState
		want bool
	}{
		{LifecycleIntake, LifecycleTriaged, true},
		{LifecycleIntake, LifecycleReady, false},
		{LifecycleIntake, LifecycleRejected, true},
		{LifecycleIntake, LifecycleAbandoned, true},
		{LifecycleTriaged, LifecycleSpecReview, true},
		{LifecycleTriaged, LifecycleReady, true},
		{LifecycleSpecReview, LifecycleReady, true},
		{LifecycleSpecReview, LifecycleImplementing, false},
		{LifecycleReady, LifecycleImplementing, true},
		{LifecycleReady, LifecycleMerging, false},
		{LifecycleImplementing, LifecycleVerifying, true},
		{LifecycleImplementing, LifecycleAbandoned, true},
		{LifecycleVerifying, LifecycleReview, true},
		{LifecycleVerifying, LifecycleAbandoned, true},
		{LifecycleReview, LifecycleMergeReady, true},
		{LifecycleReview, LifecycleRejected, true},
		{LifecycleReview, LifecycleApprovalExpired, true},
		{LifecycleReview, LifecycleAbandoned, true},
		{LifecycleMergeReady, LifecycleMerging, true},
		{LifecycleMergeReady, LifecycleReview, true},
		{LifecycleMergeReady, LifecycleAbandoned, true},
		{LifecycleMerging, LifecycleMerged, true},
		{LifecycleMerging, LifecycleAbandoned, false},
		{LifecycleMerging, LifecycleMergeReady, true},
		{LifecycleMerging, LifecycleReconciling, true},
		{LifecycleMerged, LifecycleDeploying, true},
		{LifecycleMerged, LifecycleMergedNoDeploy, true},
		{LifecycleMerged, LifecycleAbandoned, false},
		{LifecycleDeploying, LifecyclePostDeployVerify, true},
		{LifecycleDeploying, LifecycleDeployed, false},
		{LifecycleDeploying, LifecycleRolledBack, true},
		{LifecyclePostDeployVerify, LifecycleDeployed, true},
		{LifecyclePostDeployVerify, LifecycleRollbackFailed, true},
		{LifecycleReconciling, LifecycleMerged, true},
		{LifecycleReconciling, LifecycleDeployed, true},
		{LifecycleReconciling, LifecycleCancelled, true},
		// Terminal states are not advanced by the normal table: reopening and
		// superseding are bespoke audited operator transitions.
		{LifecycleDeployed, LifecycleImplementing, false},
		{LifecycleRolledBack, LifecycleDeployed, false},
		{LifecycleSuperseded, LifecycleReady, false},
		{LifecycleAbandoned, LifecycleIntake, false},
		// Legacy display states never take lifecycle transitions.
		{LifecycleLegacyDone, LifecycleReady, false},
		{LifecycleLegacyInReview, LifecycleTriaged, false},
		// Unknown states from a newer binary are never silently transitioned.
		{ChangeState("AWAITING_QUORUM"), LifecycleReady, false},
		{LifecycleReady, ChangeState("AWAITING_QUORUM"), false},
	}
	for _, tc := range cases {
		t.Run(string(tc.from)+"->"+string(tc.to), func(t *testing.T) {
			if got := ValidLifecycleTransition(tc.from, tc.to); got != tc.want {
				t.Fatalf("ValidLifecycleTransition(%q, %q) = %v, want %v", tc.from, tc.to, got, tc.want)
			}
		})
	}
}

// TestLifecycleTransitionRecordsActorAndTime proves a legal pre-activation
// path is accepted and each edge is recorded with its actor and timestamp.
func TestLifecycleTransitionRecordsActorAndTime(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	lifecycle := NewChangeLifecycle(now)
	steps := []struct {
		to     ChangeState
		actor  string
		reason string
		at     time.Time
		from   ChangeState
	}{
		{LifecycleTriaged, "operator@example.com", "triaged as maintenance", now.Add(time.Minute), LifecycleIntake},
		{LifecycleSpecReview, "spec-bot", "spec review requested", now.Add(2 * time.Minute), LifecycleTriaged},
		{LifecycleReady, "operator@example.com", "spec approved", now.Add(3 * time.Minute), LifecycleSpecReview},
	}
	for _, step := range steps {
		if err := lifecycle.Advance(step.to, step.actor, step.reason, step.at); err != nil {
			t.Fatalf("Advance(%q): %v", step.to, err)
		}
	}
	if lifecycle.State != LifecycleReady {
		t.Fatalf("state = %q, want READY", lifecycle.State)
	}
	if lifecycle.Stage != StagePreActivation {
		t.Fatalf("stage = %q, want PRE_ACTIVATION", lifecycle.Stage)
	}
	if len(lifecycle.History) != len(steps)+1 {
		t.Fatalf("history = %+v, want a creation entry plus %d transitions", lifecycle.History, len(steps))
	}
	// The creation entry is unchanged; the three transitions carry the actor
	// and reason of each edge.
	for i, step := range steps {
		entry := lifecycle.History[i+1]
		if entry.From != step.from || entry.To != step.to || entry.Actor != step.actor ||
			entry.Reason != step.reason || !entry.At.Equal(step.at) {
			t.Fatalf("history[%d] = %+v, want from=%q to=%q actor=%q reason=%q at=%s",
				i+1, entry, step.from, step.to, step.actor, step.reason, step.at)
		}
		if entry.Action != LifecycleActionAdvance {
			t.Fatalf("history[%d].action = %q, want %q", i+1, entry.Action, LifecycleActionAdvance)
		}
	}
}

// TestLifecycleRejectsIllegalTransitionWithoutMutation proves a refused edge
// leaves the record exactly as it was, so a partial transition is impossible.
func TestLifecycleRejectsIllegalTransitionWithoutMutation(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	lifecycle := NewChangeLifecycle(now)
	before := lifecycle
	if err := lifecycle.Advance(LifecycleDeployed, "operator", "skip the pipeline", now); err == nil {
		t.Fatal("Advance(INTAKE -> DEPLOYED) succeeded, want a rejection")
	}
	assertLifecycleEqual(t, &lifecycle, &before)
	if err := lifecycle.Advance(ChangeState("AWAITING_QUORUM"), "operator", "unknown", now); err == nil {
		t.Fatal("Advance to an unknown state succeeded, want a rejection")
	}
	assertLifecycleEqual(t, &lifecycle, &before)
}

func TestLifecycleTerminalClassification(t *testing.T) {
	cases := []struct {
		state      ChangeState
		terminal   bool
		reopenable bool
	}{
		{LifecycleIntake, false, false},
		{LifecycleTriaged, false, false},
		{LifecycleSpecReview, false, false},
		{LifecycleReady, false, false},
		{LifecycleImplementing, false, false},
		{LifecycleVerifying, false, false},
		{LifecycleReview, false, false},
		{LifecycleMergeReady, false, false},
		{LifecycleMerging, false, false},
		{LifecycleMerged, false, false},
		{LifecycleDeploying, false, false},
		{LifecyclePostDeployVerify, false, false},
		{LifecycleReconciling, false, false},
		{LifecycleDeployed, true, true},
		{LifecycleMergedNoDeploy, true, true},
		{LifecycleRolledBack, true, true},
		{LifecycleRollbackFailed, true, true},
		{LifecycleVerificationFailed, true, true},
		{LifecycleNeedsHuman, true, true},
		{LifecycleBlocked, true, true},
		{LifecycleRejected, true, true},
		{LifecycleApprovalExpired, true, true},
		{LifecycleSuperseded, true, false},
		{LifecycleAbandoned, true, true},
		{LifecycleCancelled, true, true},
		{LifecycleFailed, true, true},
	}
	for _, tc := range cases {
		t.Run(string(tc.state), func(t *testing.T) {
			if !tc.state.Valid() {
				t.Fatalf("%q is not a valid state", tc.state)
			}
			if got := tc.state.Terminal(); got != tc.terminal {
				t.Fatalf("Terminal() = %v, want %v", got, tc.terminal)
			}
			if got := tc.state.Reopenable(); got != tc.reopenable {
				t.Fatalf("Reopenable() = %v, want %v", got, tc.reopenable)
			}
			if tc.terminal && tc.state.Stage() != StageSuccessfulTerminal && tc.state.Stage() != StageRecoveryTerminal {
				t.Fatalf("terminal state %q has stage %q", tc.state, tc.state.Stage())
			}
		})
	}
	if LifecycleLegacyDone.Terminal() {
		t.Fatal("legacy DONE must not be treated as a lifecycle terminal state")
	}
	if ChangeState("AWAITING_QUORUM").Stage() != StageUnknown {
		t.Fatal("an unknown state must surface as an unknown stage")
	}
}

func TestLifecycleReopenPreservesPriorStateAndReason(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	lifecycle := ChangeLifecycle{
		Evidence:  &ChangeEvidence{BundleDigest: "prior"},
		Stage:     StageSuccessfulTerminal,
		State:     LifecycleDeployed,
		UpdatedAt: now.Add(-time.Hour),
		History:   []LifecycleTransition{{To: LifecycleDeployed, Action: LifecycleActionAdvance, At: now.Add(-time.Hour)}},
	}
	if err := lifecycle.Reopen("operator@example.com", "reverting the deployment for rework", now); err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	if lifecycle.Evidence != nil || lifecycle.Prior.Evidence == nil || lifecycle.Prior.Evidence.BundleDigest != "prior" ||
		lifecycle.History[len(lifecycle.History)-1].PriorEvidence != lifecycle.Prior.Evidence {
		t.Fatal("a reopened change still claims the previous activation's evidence")
	}
	if lifecycle.State != LifecycleReady || lifecycle.Stage != StagePreActivation {
		t.Fatalf("state = %q stage = %q, want READY/PRE_ACTIVATION", lifecycle.State, lifecycle.Stage)
	}
	if lifecycle.Prior == nil || lifecycle.Prior.State != LifecycleDeployed || lifecycle.Prior.Reason != "reverting the deployment for rework" {
		t.Fatalf("prior = %+v, want the deployed state and the reopen reason preserved", lifecycle.Prior)
	}
	last := lifecycle.History[len(lifecycle.History)-1]
	if last.Action != LifecycleActionReopen || last.From != LifecycleDeployed || last.To != LifecycleReady || last.Actor != "operator@example.com" {
		t.Fatalf("last transition = %+v, want an audited reopen", last)
	}
}

func TestLifecycleReopenRules(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	active := NewChangeLifecycle(now)
	if err := active.Reopen("operator", "not terminal", now); err == nil {
		t.Fatal("Reopen of an active change succeeded, want a rejection")
	}
	terminal := ChangeLifecycle{State: LifecycleDeployed, Stage: StageSuccessfulTerminal}
	if err := terminal.Reopen("", "no actor", now); err == nil {
		t.Fatal("Reopen without an actor succeeded, want a rejection")
	}
	if err := terminal.Reopen("operator", "", now); err == nil {
		t.Fatal("Reopen without a reason succeeded, want a rejection")
	}
	superseded := ChangeLifecycle{State: LifecycleSuperseded, Stage: StageRecoveryTerminal}
	if err := superseded.Reopen("operator", "reopen a replaced change", now); err == nil {
		t.Fatal("Reopen of a superseded change succeeded, want a rejection")
	}
}

func TestLifecycleSupersedeRecordsRevisionAndInvalidatesApprovals(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	approved := now.Add(-2 * time.Hour)
	lifecycle := ChangeLifecycle{
		Evidence:  &ChangeEvidence{BundleDigest: "prior"},
		Stage:     StageRecoveryTerminal,
		State:     LifecycleNeedsHuman,
		UpdatedAt: now.Add(-time.Hour),
		Approvals: []ChangeApproval{{
			Actor: "approver@example.com", Decision: "approved", ApprovedAt: &approved,
		}},
		History: []LifecycleTransition{{To: LifecycleNeedsHuman, Action: LifecycleActionAdvance, At: now.Add(-time.Hour)}},
	}
	if err := lifecycle.Supersede("change-2", "revision-9", "operator@example.com", "replaced by a newer change", now); err != nil {
		t.Fatalf("Supersede: %v", err)
	}
	if lifecycle.Evidence != nil || lifecycle.Prior.Evidence == nil || lifecycle.Prior.Evidence.BundleDigest != "prior" ||
		lifecycle.History[len(lifecycle.History)-1].PriorEvidence != lifecycle.Prior.Evidence {
		t.Fatal("the superseding state inherited evidence for the prior state")
	}
	if lifecycle.State != LifecycleSuperseded || lifecycle.Stage != StageRecoveryTerminal {
		t.Fatalf("state = %q stage = %q, want SUPERSEDED/RECOVERY_TERMINAL", lifecycle.State, lifecycle.Stage)
	}
	if lifecycle.SupersededBy != "change-2" || lifecycle.SupersededRevision != "revision-9" {
		t.Fatalf("superseded_by = %q/%q, want change-2/revision-9", lifecycle.SupersededBy, lifecycle.SupersededRevision)
	}
	if lifecycle.Prior == nil || lifecycle.Prior.State != LifecycleNeedsHuman || lifecycle.Prior.Reason != "replaced by a newer change" {
		t.Fatalf("prior = %+v, want the prior state and reason preserved", lifecycle.Prior)
	}
	if len(lifecycle.Approvals) != 1 {
		t.Fatalf("approvals = %+v, want the approval retained as history", lifecycle.Approvals)
	}
	approval := lifecycle.Approvals[0]
	if approval.InvalidatedAt == nil || !approval.InvalidatedAt.Equal(now) || !strings.Contains(approval.InvalidationReason, "superseded") {
		t.Fatalf("approval = %+v, want it invalidated by the supersession", approval)
	}
	if !strings.Contains(approval.InvalidationReason, "change-2") {
		t.Fatalf("invalidation reason = %q, want the superseding change named", approval.InvalidationReason)
	}
	last := lifecycle.History[len(lifecycle.History)-1]
	if last.Action != LifecycleActionSupersede || last.To != LifecycleSuperseded {
		t.Fatalf("last transition = %+v, want an audited supersede", last)
	}
}

func TestLifecycleSupersedeRules(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	active := NewChangeLifecycle(now)
	if err := active.Supersede("change-2", "rev", "operator", "not terminal", now); err == nil {
		t.Fatal("Supersede of an active change succeeded, want a rejection")
	}
	terminal := ChangeLifecycle{State: LifecycleDeployed, Stage: StageSuccessfulTerminal}
	if err := terminal.Supersede("", "", "operator", "no target", now); err == nil {
		t.Fatal("Supersede without a superseding identity succeeded, want a rejection")
	}
	if err := terminal.Supersede("change-2", "rev", "", "no actor", now); err == nil {
		t.Fatal("Supersede without an actor succeeded, want a rejection")
	}
	if err := terminal.Supersede("change-2", "rev", "operator", "", now); err == nil {
		t.Fatal("Supersede without a reason succeeded, want a rejection")
	}
	superseded := ChangeLifecycle{State: LifecycleSuperseded, Stage: StageRecoveryTerminal}
	if err := superseded.Supersede("change-3", "rev", "operator", "already replaced", now); err == nil {
		t.Fatal("Supersede of an already superseded change succeeded, want a rejection")
	}
}

func TestLifecycleValidateRejectsLegacyStatusAsLifecycleState(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	for _, state := range []ChangeState{LifecycleLegacyOpen, LifecycleLegacyInReview, LifecycleLegacyDone} {
		lifecycle := ChangeLifecycle{State: state, Stage: StageLegacy, UpdatedAt: now}
		if err := lifecycle.Validate(); err == nil {
			t.Fatalf("Validate accepted legacy status %q as a lifecycle state", state)
		}
	}
	lifecycle := ChangeLifecycle{State: LifecycleIntake, Stage: StagePreActivation, UpdatedAt: now}
	if err := lifecycle.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if err := (&ChangeLifecycle{}).Validate(); err == nil {
		t.Fatal("Validate accepted an empty lifecycle state")
	}
}

// assertLifecycleEqual compares the fields a transition must never mutate on a
// refused edge.
func assertLifecycleEqual(t *testing.T, got, want *ChangeLifecycle) {
	t.Helper()
	if got.State != want.State || got.Stage != want.Stage || !got.UpdatedAt.Equal(want.UpdatedAt) || len(got.History) != len(want.History) {
		t.Fatalf("lifecycle mutated on a refused transition: got %+v, want %+v", got, want)
	}
}
