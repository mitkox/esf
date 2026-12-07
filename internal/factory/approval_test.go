package factory

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	artifacts "github.com/mitkox/esf/internal/factoryartifacts"
	"github.com/mitkox/esf/internal/identity"
	"github.com/mitkox/esf/internal/tomlx"
)

// approvalFixture is one durable change waiting at REVIEW with a recorded,
// enforced human-approval tier and the real stores the decision activity uses.
type approvalFixture struct {
	root      string
	changes   *ChangeStore
	actions   *LifecycleActionStore
	approvals *ApprovalStore
	artifacts artifacts.Factory
	triage    *RiskTriageStore
	acts      *ChangeLifecycleActivities
	changeID  string
	record    RiskTriageRecord
}

func newApprovalFixture(t *testing.T) *approvalFixture {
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
	artifactFactory, err := artifacts.NewLocal(root)
	if err != nil {
		t.Fatalf("artifacts.NewLocal: %v", err)
	}
	triageStore, err := NewRiskTriageStore(root)
	if err != nil {
		t.Fatalf("NewRiskTriageStore: %v", err)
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
	for _, state := range []ChangeState{LifecycleTriaged, LifecycleReady, LifecycleImplementing, LifecycleVerifying, LifecycleReview} {
		if err := lifecycle.Advance(state, LifecycleSystemActor, "approval fixture", now); err != nil {
			t.Fatalf("fixture transition to %s: %v", state, err)
		}
	}
	lifecycle.WorkType = "maintenance"
	lifecycle.RiskTier = string(RiskTierHumanApproval)
	lifecycle.Source = &ChangeSource{Kind: "github", ID: "WI-1", Requester: "alice"}
	lifecycle.Sponsor = "owner@example.org"
	change := Change{
		ChangeID:          "chg-approval",
		Repository:        "local",
		RequestedRevision: testSHA,
		Status:            ChangeOpen,
		Lifecycle:         &lifecycle,
		Activations: []Activation{{
			RunID: "run-approval", Reason: ActivationInitial, CreatedAt: now,
		}},
	}
	if err := changes.Save(change); err != nil {
		t.Fatalf("save change: %v", err)
	}
	triage := RiskTriageRecord{
		ChangeID:     change.ChangeID,
		WorkType:     "maintenance",
		Scope:        DefaultScope,
		PolicyName:   "standard",
		PolicyDigest: "sha256:policy",
		Policy: RiskPolicy{
			RequiredPermission: PermissionWrite,
			ApprovalLifetime:   tomlx.FromStd(24 * time.Hour),
		},
		Provisional:    RiskDecision{Tier: RiskTierLow, RequiredApprovals: 0, AutoApprove: true},
		Enforced:       &RiskDecision{Tier: RiskTierHumanApproval, RequiredApprovals: 1, RequiresSpec: false},
		ArtifactDigest: "sha256:artifact",
		Head:           "head-a",
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := triageStore.Save(triage); err != nil {
		t.Fatalf("save triage: %v", err)
	}
	return &approvalFixture{
		root:      root,
		changes:   changes,
		actions:   actions,
		approvals: approvals,
		artifacts: artifactFactory,
		triage:    triageStore,
		acts:      acts,
		changeID:  change.ChangeID,
		record:    triage,
	}
}

func (f *approvalFixture) change(t *testing.T) Change {
	t.Helper()
	change, err := f.changes.Load(f.changeID)
	if err != nil {
		t.Fatalf("load change: %v", err)
	}
	return change
}

func (f *approvalFixture) saveTriage(t *testing.T, mutate func(*RiskTriageRecord)) {
	t.Helper()
	record, err := f.triage.Load(f.changeID)
	if err != nil {
		t.Fatalf("load triage: %v", err)
	}
	mutate(&record)
	record.UpdatedAt = time.Now().UTC()
	if err := f.triage.Save(record); err != nil {
		t.Fatalf("save triage: %v", err)
	}
}

func testApprovalRecord(changeID string) ApprovalRecord {
	now := time.Now().UTC()
	return ApprovalRecord{
		ApprovalID:         "approval-bob",
		ChangeID:           changeID,
		Decision:           ApprovalDecisionApprove,
		Actor:              identity.Actor{ID: "bob@example.org", Source: identity.SourceForge, Verified: true},
		AccountType:        ApprovalAccountUser,
		Permission:         PermissionWrite,
		PermissionVerified: true,
		Channel:            "forge",
		ArtifactDigest:     "sha256:artifact",
		ApprovedHead:       "head-a",
		PolicyDigest:       "sha256:policy",
		Tier:               RiskTierHumanApproval,
		Nonce:              "nonce-0123456789",
		CreatedAt:          now,
		ApprovedAt:         now,
		ExpiresAt:          now.Add(time.Hour),
	}
}

func applyApproval(t *testing.T, f *approvalFixture) LifecycleDecisionResult {
	t.Helper()
	result, err := f.acts.ApplyLifecycleDecision(context.Background(), LifecycleDecisionInput{
		ChangeID:      f.changeID,
		ActionID:      "approval-bob",
		ExpectedState: LifecycleReview,
	})
	if err != nil {
		t.Fatalf("ApplyLifecycleDecision: %v", err)
	}
	return result
}

func TestSubmitLifecycleApprovalRefusesActorsWhoCannotSatisfyAHumanTier(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		mutate func(*ApprovalRecord)
	}{
		{"cli actor", func(r *ApprovalRecord) {
			r.Actor = identity.Actor{ID: "local-user", Source: identity.SourceCLI, Verified: true}
		}},
		{"service actor", func(r *ApprovalRecord) {
			r.Actor = identity.ServiceActor(identity.RoleOperator)
		}},
		{"system actor", func(r *ApprovalRecord) {
			r.Actor = identity.Actor{ID: LifecyclePolicyActor, Source: identity.SourceSystem, Verified: true}
		}},
		{"unverified actor", func(r *ApprovalRecord) { r.Actor.Verified = false }},
		{"bot account", func(r *ApprovalRecord) { r.AccountType = ApprovalAccountBot }},
		{"permission not verified by the provider", func(r *ApprovalRecord) { r.PermissionVerified = false }},
		{"unknown permission", func(r *ApprovalRecord) { r.Permission = "owner" }},
		{"missing channel", func(r *ApprovalRecord) { r.Channel = "  " }},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fixture := newApprovalFixture(t)
			signaler := &recordingApprovalSignaler{t: t, approvals: fixture.approvals, changeID: fixture.changeID}
			record := testApprovalRecord(fixture.changeID)
			tc.mutate(&record)
			if _, err := SubmitLifecycleApproval(context.Background(), fixture.approvals, signaler, record); err == nil {
				t.Fatalf("%s was accepted as a human approval", tc.name)
			}
			if signaler.signals != 0 {
				t.Fatal("a refused approval signalled the workflow")
			}
			if _, err := fixture.approvals.Load(fixture.changeID, "approval-bob"); !errors.Is(err, ErrApprovalNotFound) {
				t.Fatalf("a refused approval was written durably: %v", err)
			}
		})
	}
}

type recordingApprovalSignaler struct {
	t         *testing.T
	approvals *ApprovalStore
	changeID  string
	signals   int
	actionID  string
}

func (s *recordingApprovalSignaler) SignalWorkflow(_ context.Context, workflowID, runID, signalName string, arg interface{}) error {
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
	if _, err := s.approvals.Load(s.changeID, payload.ActionID); err != nil {
		s.t.Fatalf("the approval signal was sent before the record was durable: %v", err)
	}
	s.signals++
	s.actionID = payload.ActionID
	return nil
}

func TestSubmitLifecycleApprovalWritesTheRecordBeforeSignaling(t *testing.T) {
	t.Parallel()

	fixture := newApprovalFixture(t)
	signaler := &recordingApprovalSignaler{t: t, approvals: fixture.approvals, changeID: fixture.changeID}
	record := testApprovalRecord(fixture.changeID)
	record.ApprovalID = ""
	record.Nonce = ""
	written, err := SubmitLifecycleApproval(context.Background(), fixture.approvals, signaler, record)
	if err != nil {
		t.Fatalf("SubmitLifecycleApproval: %v", err)
	}
	if written.ApprovalID == "" || written.Nonce == "" {
		t.Fatalf("approval core did not assign identity: %+v", written)
	}
	if signaler.signals != 1 || signaler.actionID != written.ApprovalID {
		t.Fatalf("signal = %d/%q", signaler.signals, signaler.actionID)
	}
	loaded, err := fixture.approvals.Load(fixture.changeID, written.ApprovalID)
	if err != nil {
		t.Fatalf("load recorded approval: %v", err)
	}
	if loaded.Actor.ID != "bob@example.org" || loaded.ArtifactDigest != "sha256:artifact" {
		t.Fatalf("recorded approval = %+v", loaded)
	}
}

func TestApplyLifecycleDecisionAcceptsACurrentVerifiedApproval(t *testing.T) {
	t.Parallel()

	fixture := newApprovalFixture(t)
	record := testApprovalRecord(fixture.changeID)
	if err := fixture.approvals.Append(record); err != nil {
		t.Fatalf("append approval: %v", err)
	}
	result := applyApproval(t, fixture)
	if !result.Applied || result.AlreadyApplied {
		t.Fatalf("result = %+v", result)
	}
	if result.State != LifecycleMergeReady {
		t.Fatalf("state = %q, want MERGE_READY", result.State)
	}
	change := fixture.change(t)
	if change.EffectiveState() != LifecycleMergeReady {
		t.Fatalf("change state = %q", change.EffectiveState())
	}
	if len(change.Lifecycle.Approvals) != 1 {
		t.Fatalf("recorded approvals = %d", len(change.Lifecycle.Approvals))
	}
	approval := change.Lifecycle.Approvals[0]
	if approval.ArtifactDigest != "sha256:artifact" || approval.PolicyDigest != "sha256:policy" {
		t.Fatalf("approval digests not recorded: %+v", approval)
	}
	if approval.ApprovedHead != "head-a" || approval.Actor != "bob@example.org" {
		t.Fatalf("approval binding not recorded: %+v", approval)
	}
	consumed, err := fixture.approvals.Consumed(fixture.changeID, record.ApprovalID)
	if err != nil {
		t.Fatalf("consumed check: %v", err)
	}
	if !consumed {
		t.Fatal("an applied approval was not marked single use")
	}
	entries, err := ReadChangeAudit(fixture.root, fixture.changeID)
	if err != nil {
		t.Fatalf("ReadChangeAudit: %v", err)
	}
	if len(entries) != 1 || entries[0].Action != AuditApprove || entries[0].ActorID != "bob@example.org" {
		t.Fatalf("audit entries = %+v", entries)
	}

	// A replay is idempotent, not a second authorization.
	replay := applyApproval(t, fixture)
	if !replay.AlreadyApplied {
		t.Fatalf("replay = %+v", replay)
	}
	if got := len(fixture.change(t).Lifecycle.Approvals); got != 1 {
		t.Fatalf("replay recorded %d approvals, want 1", got)
	}
}

func TestApplyLifecycleDecisionRefusesStaleOrUnusableApprovals(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		mutate      func(*approvalFixture, *ApprovalRecord)
		afterAppend func(*approvalFixture, *ApprovalRecord)
		want        string
		expired     bool
	}{
		{
			name:   "approval for commit A does not authorize commit B",
			mutate: func(_ *approvalFixture, r *ApprovalRecord) { r.ApprovedHead = "head-b" },
			want:   "different approved head",
		},
		{
			name:   "approval for one artifact does not authorize another",
			mutate: func(_ *approvalFixture, r *ApprovalRecord) { r.ArtifactDigest = "sha256:other" },
			want:   "different artifact digest",
		},
		{
			name:   "approval for one policy digest does not authorize a changed policy",
			mutate: func(_ *approvalFixture, r *ApprovalRecord) { r.PolicyDigest = "sha256:policy-old" },
			want:   "different policy digest",
		},
		{
			name:   "approval for a different tier is stale",
			mutate: func(_ *approvalFixture, r *ApprovalRecord) { r.Tier = RiskTierLow },
			want:   "bound to tier",
		},
		{
			name: "a changed spec hash invalidates the approval",
			mutate: func(f *approvalFixture, r *ApprovalRecord) {
				f.saveTriage(t, func(triage *RiskTriageRecord) {
					triage.Enforced.RequiresSpec = true
					triage.SpecDigest = "sha256:spec-new"
				})
				r.SpecHash = "sha256:spec-old"
			},
			want: "different spec hash",
		},
		{
			name: "a feature change without the required spec approval is refused",
			mutate: func(f *approvalFixture, r *ApprovalRecord) {
				f.saveTriage(t, func(triage *RiskTriageRecord) {
					triage.Enforced.RequiresSpec = true
					triage.SpecDigest = "sha256:spec"
				})
				r.SpecHash = ""
			},
			want: "bound to the spec hash",
		},
		{
			name: "expiry blocks the approval",
			mutate: func(_ *approvalFixture, r *ApprovalRecord) {
				r.ExpiresAt = time.Now().UTC().Add(-time.Minute)
			},
			want:    "expired",
			expired: true,
		},
		{
			name:   "withdrawal blocks the approval",
			mutate: func(*approvalFixture, *ApprovalRecord) {},
			afterAppend: func(f *approvalFixture, r *ApprovalRecord) {
				if err := f.approvals.Invalidate(f.changeID, r.ApprovalID, ApprovalStateWithdrawn, "source withdrawn", time.Now().UTC()); err != nil {
					t.Fatalf("invalidate: %v", err)
				}
			},
			want: "source withdrawn",
		},
		{
			name: "a read-only collaborator cannot satisfy the human tier",
			mutate: func(_ *approvalFixture, r *ApprovalRecord) {
				r.Permission = PermissionRead
			},
			want: "below the required",
		},
		{
			name:   "permission loss before merge blocks the approval",
			mutate: func(*approvalFixture, *ApprovalRecord) {},
			afterAppend: func(f *approvalFixture, r *ApprovalRecord) {
				if err := f.approvals.Invalidate(f.changeID, r.ApprovalID, ApprovalStatePermissionLost, "the approver lost write permission", time.Now().UTC()); err != nil {
					t.Fatalf("invalidate: %v", err)
				}
			},
			want: "lost write permission",
		},
		{
			name: "a superseded change blocks the approval",
			mutate: func(f *approvalFixture, _ *ApprovalRecord) {
				change, err := f.changes.Load(f.changeID)
				if err != nil {
					t.Fatalf("load change: %v", err)
				}
				change.Lifecycle.SupersededBy = "chg-replacement"
				if err := f.changes.Save(change); err != nil {
					t.Fatalf("save superseded change: %v", err)
				}
			},
			want: "superseded",
		},
		{
			name: "permission not verified by the provider blocks the approval",
			mutate: func(_ *approvalFixture, r *ApprovalRecord) {
				r.PermissionVerified = false
			},
			want: "did not verify",
		},
		{
			name: "bot account cannot satisfy a human tier",
			mutate: func(_ *approvalFixture, r *ApprovalRecord) {
				r.AccountType = ApprovalAccountBot
			},
			want: "bot account",
		},
		{
			name: "unverified actor fails closed",
			mutate: func(_ *approvalFixture, r *ApprovalRecord) {
				r.Actor.Verified = false
			},
			want: "provider-verified human",
		},
		{
			name: "the requester cannot approve their own change",
			mutate: func(_ *approvalFixture, r *ApprovalRecord) {
				r.Actor.ID = "Alice"
			},
			want: "requester",
		},
		{
			name: "the sponsor cannot approve their own change",
			mutate: func(_ *approvalFixture, r *ApprovalRecord) {
				r.Actor.ID = "owner@example.org"
			},
			want: "sponsor",
		},
		{
			name: "an approval for a different deployment target is stale",
			mutate: func(f *approvalFixture, r *ApprovalRecord) {
				f.saveTriage(t, func(triage *RiskTriageRecord) { triage.DeploymentTarget = "staging" })
				r.DeploymentTarget = "production"
			},
			want: "different deployment target",
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fixture := newApprovalFixture(t)
			record := testApprovalRecord(fixture.changeID)
			tc.mutate(fixture, &record)
			if err := fixture.approvals.Append(record); err != nil {
				t.Fatalf("append approval: %v", err)
			}
			if tc.afterAppend != nil {
				tc.afterAppend(fixture, &record)
			}
			result := applyApproval(t, fixture)
			if result.Applied {
				t.Fatalf("%s was applied: %+v", tc.name, result)
			}
			if !strings.Contains(strings.ToLower(result.Reason), strings.ToLower(tc.want)) {
				t.Fatalf("reason %q does not mention %q", result.Reason, tc.want)
			}
			if result.Expired != tc.expired {
				t.Fatalf("expired = %v, want %v (%+v)", result.Expired, tc.expired, result)
			}
			if state := fixture.change(t).EffectiveState(); state != LifecycleReview {
				t.Fatalf("change moved to %q on a refused approval", state)
			}
		})
	}
}

func TestApplyLifecycleDecisionHoldsEarlyApproval(t *testing.T) {
	t.Parallel()

	fixture := newApprovalFixture(t)
	now := time.Now().UTC()
	early := ApprovalRecord{
		ApprovalID:         "approval-early",
		ChangeID:           fixture.changeID,
		Decision:           ApprovalDecisionApprove,
		Actor:              identity.Actor{ID: "carol@example.org", Source: identity.SourceForge, Verified: true},
		AccountType:        ApprovalAccountUser,
		Permission:         PermissionWrite,
		PermissionVerified: true,
		Channel:            "forge",
		PolicyDigest:       "sha256:policy",
		Tier:               RiskTierHumanApproval,
		Nonce:              "nonce-early",
		Early:              true,
		CreatedAt:          now,
		ApprovedAt:         now,
		ExpiresAt:          now.Add(time.Hour),
	}
	if err := fixture.approvals.Append(early); err != nil {
		t.Fatalf("append early approval: %v", err)
	}
	state, detail, err := fixture.approvals.State(fixture.changeID, early.ApprovalID, now)
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	if state != ApprovalStateEarly {
		t.Fatalf("state = %q, detail %q", state, detail)
	}
	result, err := fixture.acts.ApplyLifecycleDecision(context.Background(), LifecycleDecisionInput{
		ChangeID:      fixture.changeID,
		ActionID:      early.ApprovalID,
		ExpectedState: LifecycleReview,
	})
	if err != nil {
		t.Fatalf("ApplyLifecycleDecision: %v", err)
	}
	if result.Applied {
		t.Fatalf("an early approval was applied: %+v", result)
	}
	if !strings.Contains(result.Reason, "early") {
		t.Fatalf("reason = %q", result.Reason)
	}
}

func TestApplyLifecycleDecisionRejectsAndCountsRequiredApprovals(t *testing.T) {
	t.Parallel()

	t.Run("rejection routes to REJECTED", func(t *testing.T) {
		t.Parallel()
		fixture := newApprovalFixture(t)
		record := testApprovalRecord(fixture.changeID)
		record.Decision = ApprovalDecisionReject
		if err := fixture.approvals.Append(record); err != nil {
			t.Fatal(err)
		}
		result := applyApproval(t, fixture)
		if !result.Applied || result.State != LifecycleRejected {
			t.Fatalf("result = %+v", result)
		}
		change := fixture.change(t)
		if change.Lifecycle.Approvals[0].Decision != "reject" {
			t.Fatalf("rejection not recorded: %+v", change.Lifecycle.Approvals)
		}
	})

	t.Run("two required approvals must come from two humans", func(t *testing.T) {
		t.Parallel()
		fixture := newApprovalFixture(t)
		fixture.saveTriage(t, func(triage *RiskTriageRecord) {
			triage.Enforced.RequiredApprovals = 2
		})
		first := testApprovalRecord(fixture.changeID)
		if err := fixture.approvals.Append(first); err != nil {
			t.Fatal(err)
		}
		result, err := fixture.acts.ApplyLifecycleDecision(context.Background(), LifecycleDecisionInput{
			ChangeID: fixture.changeID, ActionID: first.ApprovalID, ExpectedState: LifecycleReview,
		})
		if err != nil {
			t.Fatal(err)
		}
		if !result.Pending || result.Recorded != 1 || result.Required != 2 {
			t.Fatalf("first approval result = %+v", result)
		}
		if state := fixture.change(t).EffectiveState(); state != LifecycleReview {
			t.Fatalf("change moved to %q before all approvals", state)
		}

		// The same human cannot supply the second approval.
		duplicate := first
		duplicate.ApprovalID = "approval-bob-again"
		if err := fixture.approvals.Append(duplicate); err != nil {
			t.Fatal(err)
		}
		refused, err := fixture.acts.ApplyLifecycleDecision(context.Background(), LifecycleDecisionInput{
			ChangeID: fixture.changeID, ActionID: duplicate.ApprovalID, ExpectedState: LifecycleReview,
		})
		if err != nil {
			t.Fatal(err)
		}
		if refused.Applied || !strings.Contains(refused.Reason, "different") {
			t.Fatalf("duplicate approver result = %+v", refused)
		}

		second := testApprovalRecord(fixture.changeID)
		second.ApprovalID = "approval-dave"
		second.Actor = identity.Actor{ID: "dave@example.org", Source: identity.SourceForge, Verified: true}
		second.Nonce = "nonce-dave"
		if err := fixture.approvals.Append(second); err != nil {
			t.Fatal(err)
		}
		applied, err := fixture.acts.ApplyLifecycleDecision(context.Background(), LifecycleDecisionInput{
			ChangeID: fixture.changeID, ActionID: second.ApprovalID, ExpectedState: LifecycleReview,
		})
		if err != nil {
			t.Fatal(err)
		}
		if !applied.Applied || applied.State != LifecycleMergeReady {
			t.Fatalf("second approval result = %+v", applied)
		}
		if got := len(fixture.change(t).Lifecycle.Approvals); got != 2 {
			t.Fatalf("recorded approvals = %d, want 2", got)
		}
	})
}

func TestApplyLifecycleDecisionDoesNotLetAnActionRecordApprove(t *testing.T) {
	t.Parallel()

	fixture := newApprovalFixture(t)
	action := LifecycleActionRecord{
		ActionID:         "action-approve",
		ChangeID:         fixture.changeID,
		Action:           LifecycleActionApprove,
		Actor:            identity.Actor{ID: "bob@example.org", Source: identity.SourceForge, Verified: true},
		Role:             identity.RoleOperator,
		Channel:          "forge",
		ArtifactDigest:   "sha256:artifact",
		PolicyDigest:     "sha256:policy",
		ExpectedState:    LifecycleReview,
		ExpectedRevision: testSHA,
		CreatedAt:        time.Now().UTC(),
	}
	if err := fixture.actions.Append(action); err != nil {
		t.Fatalf("append action: %v", err)
	}
	result, err := fixture.acts.ApplyLifecycleDecision(context.Background(), LifecycleDecisionInput{
		ChangeID: fixture.changeID, ActionID: action.ActionID, ExpectedState: LifecycleReview,
	})
	if err != nil {
		t.Fatalf("ApplyLifecycleDecision: %v", err)
	}
	if result.Applied {
		t.Fatalf("a bare action record approved a human tier: %+v", result)
	}
	if !strings.Contains(result.Reason, "approval record") {
		t.Fatalf("reason = %q", result.Reason)
	}
	if state := fixture.change(t).EffectiveState(); state != LifecycleReview {
		t.Fatalf("state = %q", state)
	}

	// Cancellation is not a human-required decision, so the same transport can
	// still carry it.
	cancel := LifecycleActionRecord{
		ActionID:         "action-cancel",
		ChangeID:         fixture.changeID,
		Action:           LifecycleActionCancel,
		Actor:            identity.Actor{ID: "operator@example.org", Source: identity.SourceForge, Verified: true},
		Role:             identity.RoleOperator,
		Channel:          "forge",
		ExpectedState:    LifecycleReview,
		ExpectedRevision: testSHA,
		CreatedAt:        time.Now().UTC(),
	}
	if err := fixture.actions.Append(cancel); err != nil {
		t.Fatalf("append cancel: %v", err)
	}
	cancelled, err := fixture.acts.ApplyLifecycleDecision(context.Background(), LifecycleDecisionInput{
		ChangeID: fixture.changeID, ActionID: cancel.ActionID, ExpectedState: LifecycleReview,
	})
	if err != nil {
		t.Fatalf("ApplyLifecycleDecision cancel: %v", err)
	}
	if !cancelled.Applied || cancelled.State != LifecycleCancelled {
		t.Fatalf("cancel result = %+v", cancelled)
	}
}

func TestApprovalStoreIsSingleUseAndOwnerOnly(t *testing.T) {
	t.Parallel()

	fixture := newApprovalFixture(t)
	record := testApprovalRecord(fixture.changeID)
	if err := fixture.approvals.Append(record); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := fixture.approvals.Append(record); err == nil {
		t.Fatal("a duplicate approval id was accepted")
	}
	path := filepath.Join(fixture.approvals.root, fixture.changeID, record.ApprovalID+".json")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("approval record mode = %o, want 600", info.Mode().Perm())
	}
	if err := fixture.approvals.Consume(fixture.changeID, record.ApprovalID); err != nil {
		t.Fatalf("consume: %v", err)
	}
	if err := fixture.approvals.Consume(fixture.changeID, record.ApprovalID); !errors.Is(err, ErrApprovalConsumed) {
		t.Fatalf("second consume error = %v", err)
	}
	state, _, err := fixture.approvals.State(fixture.changeID, record.ApprovalID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if state != ApprovalStateConsumed {
		t.Fatalf("state = %q", state)
	}
	// The record itself survives consumption as evidence.
	if _, err := fixture.approvals.Load(fixture.changeID, record.ApprovalID); err != nil {
		t.Fatalf("consumed record was removed: %v", err)
	}
}

func TestReadApprovalViewsReportsDerivedState(t *testing.T) {
	t.Parallel()

	fixture := newApprovalFixture(t)
	record := testApprovalRecord(fixture.changeID)
	if err := fixture.approvals.Append(record); err != nil {
		t.Fatal(err)
	}
	stale := testApprovalRecord(fixture.changeID)
	stale.ApprovalID = "approval-stale"
	stale.ApprovedHead = "head-old"
	if err := fixture.approvals.Append(stale); err != nil {
		t.Fatal(err)
	}
	if err := fixture.approvals.Invalidate(fixture.changeID, stale.ApprovalID, ApprovalStateStale, "a later commit moved the head", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	views, err := ReadApprovalViews(fixture.root, fixture.changeID)
	if err != nil {
		t.Fatalf("ReadApprovalViews: %v", err)
	}
	if len(views) != 2 {
		t.Fatalf("views = %d", len(views))
	}
	states := map[string]string{}
	for _, view := range views {
		states[view.State] = view.Record.ApprovalID
	}
	if states[ApprovalStateCurrent] != record.ApprovalID || states[ApprovalStateStale] != stale.ApprovalID {
		t.Fatalf("states = %+v", states)
	}
}
