package factory

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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

// approvalTestPolicy is a minimal valid operator policy whose resolved digest
// binds the fixture's approval records to the policy in force.
func approvalTestPolicy() RiskPolicy {
	return RiskPolicy{
		Ceiling:            string(RiskTierLow),
		Approvals:          map[string]int{"low": 0, "human-approval": 1, "high": 2},
		AutoMerge:          []string{"low"},
		RequiredPermission: DefaultRiskPolicyPermission,
		ApprovalLifetime:   tomlx.FromStd(24 * time.Hour),
		WorkTypes:          map[string]WorkTypeRisk{"maintenance": {Tier: "low"}},
		Scopes:             map[string]ScopeRisk{DefaultScope: {Ceiling: "low"}},
	}
}

// approvalTestPolicyDigest resolves the fixture policy digest the same way the
// fixture does, so a hand-built approval record binds it.
func approvalTestPolicyDigest() string {
	cfg := Config{Policies: map[string]RiskPolicy{"standard": approvalTestPolicy()}}
	return cfg.RiskPolicySnapshot("standard").Digest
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

	// Register the operator policy in force for this artifact root, exactly as
	// Config.Validate does in a worker process. The decision activity
	// re-resolves it to detect a policy that changed after intake.
	cfg := Config{
		Storage:  StorageConfig{DataDir: root},
		Scopes:   map[string]ScopeConfig{DefaultScope: {}},
		Policies: map[string]RiskPolicy{"standard": approvalTestPolicy()},
	}
	snapshot := cfg.RiskPolicySnapshot("standard")
	if snapshot.FailClosedReason != "" {
		t.Fatalf("fixture policy is unusable: %s", snapshot.FailClosedReason)
	}
	registerOperatorRiskPolicies(cfg)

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
	lifecycle.Sponsor = "platform-owner"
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
		ChangeID:       change.ChangeID,
		WorkType:       "maintenance",
		Scope:          DefaultScope,
		PolicyName:     "standard",
		PolicyDigest:   snapshot.Digest,
		Policy:         snapshot.Policy,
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
		PolicyDigest:       approvalTestPolicyDigest(),
		Tier:               RiskTierHumanApproval,
		Nonce:              "nonce-0123456789",
		CreatedAt:          now,
		ApprovedAt:         now,
		ExpiresAt:          now.Add(time.Hour),
	}
}

func applyApproval(t *testing.T, f *approvalFixture) LifecycleDecisionResult {
	t.Helper()
	return applyDecision(t, f, "approval-bob")
}

// applyDecision applies one recorded approval id and fails on a workflow-level
// error.
func applyDecision(t *testing.T, f *approvalFixture, actionID string) LifecycleDecisionResult {
	t.Helper()
	result, err := f.acts.ApplyLifecycleDecision(context.Background(), LifecycleDecisionInput{
		ChangeID:      f.changeID,
		ActionID:      actionID,
		ExpectedState: LifecycleReview,
	})
	if err != nil {
		t.Fatalf("ApplyLifecycleDecision: %v", err)
	}
	return result
}

// hasChangeAuditOutcome reports whether the change audit trail has an entry for
// one action id with the given outcome.
func hasChangeAuditOutcome(t *testing.T, root, changeID, actionID, outcome string) bool {
	t.Helper()
	entries, err := ReadChangeAudit(root, changeID)
	if err != nil {
		t.Fatalf("ReadChangeAudit: %v", err)
	}
	for _, entry := range entries {
		if entry.ActionID == actionID && entry.Outcome == outcome {
			return true
		}
	}
	return false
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
	if approval.ArtifactDigest != "sha256:artifact" || approval.PolicyDigest != approvalTestPolicyDigest() {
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

func TestApplyLifecycleDecisionRecoversAConsumedApprovalWithoutAcceptance(t *testing.T) {
	t.Parallel()

	fixture := newApprovalFixture(t)
	record := testApprovalRecord(fixture.changeID)
	if err := fixture.approvals.Append(record); err != nil {
		t.Fatalf("append approval: %v", err)
	}
	// The consumed marker can land while the accepted-approval record did not.
	// A retry of the same bound decision must recover it rather than burn it.
	if err := fixture.approvals.Consume(fixture.changeID, record.ApprovalID); err != nil {
		t.Fatalf("consume approval: %v", err)
	}
	checkApprovalRetries(t, fixture, record, LifecycleMergeReady, 1)
}

func TestApplyLifecycleDecisionRecoversInterruptedReview(t *testing.T) {
	for _, tc := range []struct {
		name       string
		decision   ApprovalDecision
		target     ChangeState
		lostTriage bool
		lostChange bool
	}{
		{"attempted but not accepted", ApprovalDecisionApprove, LifecycleMergeReady, true, true},
		{"missing acceptance", ApprovalDecisionApprove, LifecycleMergeReady, true, false},
		{"missing transition", ApprovalDecisionApprove, LifecycleMergeReady, false, true},
		{"missing rejection transition", ApprovalDecisionReject, LifecycleRejected, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newApprovalFixture(t)
			before := f.change(t)
			record := testApprovalRecord(f.changeID)
			record.Decision = tc.decision
			if err := f.approvals.Append(record); err != nil {
				t.Fatal(err)
			}
			if result := applyApproval(t, f); !result.Applied {
				t.Fatalf("initial decision = %+v", result)
			}
			// Restore pre-decision files for each interrupted write order.
			if tc.lostTriage {
				if err := f.triage.Save(f.record); err != nil {
					t.Fatal(err)
				}
			}
			wantTransitions := 0
			if tc.lostChange {
				if err := f.changes.Save(before); err != nil {
					t.Fatal(err)
				}
				wantTransitions = 1
			}
			checkApprovalRetries(t, f, record, tc.target, wantTransitions)
		})
	}
}

func TestApplyLifecycleDecisionRecoversConcurrentHumanApprovals(t *testing.T) {
	f := newApprovalFixture(t)
	actors := []string{"bob", "dave", "erin", "fred", "greg", "henry", "ian", "jane"}
	f.saveTriage(t, func(triage *RiskTriageRecord) { triage.Enforced.RequiredApprovals = len(actors) })
	var ids []string
	for _, actor := range actors {
		record := testApprovalRecord(f.changeID)
		record.Actor.ID = actor
		record.ApprovalID = "approval-" + actor
		record.Nonce = "nonce-" + actor
		if err := f.approvals.Append(record); err != nil {
			t.Fatal(err)
		}
		if err := f.approvals.Consume(f.changeID, record.ApprovalID); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, record.ApprovalID)
	}
	retryApprovals(t, f, ids)
	lifecycle := f.change(t).Lifecycle
	triage, err := f.triage.Load(f.changeID)
	if err != nil || len(triage.AcceptedApprovals) != len(actors) ||
		lifecycle.State != LifecycleMergeReady || len(lifecycle.Approvals) != len(actors) {
		t.Fatalf("state = %s, approvals = %+v, accepted = %+v, error %v", lifecycle.State, lifecycle.Approvals, triage.AcceptedApprovals, err)
	}
	for _, id := range ids {
		if !containsAcceptedApproval(triage.AcceptedApprovals, id) {
			t.Errorf("lost %s", id)
		}
	}
}

func TestApplyLifecycleDecisionPreservesInterruptedRejection(t *testing.T) {
	f := newApprovalFixture(t)
	before := f.change(t)
	reject := testApprovalRecord(f.changeID)
	reject.Decision = ApprovalDecisionReject
	if err := f.approvals.Append(reject); err != nil {
		t.Fatal(err)
	}
	if result := applyApproval(t, f); !result.Applied {
		t.Fatalf("rejection = %+v", result)
	}
	if err := f.changes.Save(before); err != nil {
		t.Fatal(err)
	}
	// A different worker receives an approval before the first one retries
	// its interrupted transition. It must not overtake the accepted rejection.
	other := testApprovalRecord(f.changeID)
	other.Actor.ID, other.ApprovalID, other.Nonce = "dave", "approval-dave", "nonce-dave"
	if err := f.approvals.Append(other); err != nil {
		t.Fatal(err)
	}
	if result := applyDecision(t, f, other.ApprovalID); !result.Refused || result.Applied {
		t.Fatalf("competing approval = %+v", result)
	}
	if retry := applyApproval(t, f); !retry.Applied || retry.State != LifecycleRejected {
		t.Fatalf("rejection retry = %+v", retry)
	}
}

func TestApplyLifecycleDecisionRechecksBindingsBeforeFinishing(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*RiskTriageRecord)
	}{
		{"moved head", func(triage *RiskTriageRecord) { triage.Head = "head-b" }},
		{"added spec", func(triage *RiskTriageRecord) { triage.SpecDigest = "sha256:new-spec" }},
		{"removed deployment target", func(triage *RiskTriageRecord) { triage.DeploymentTarget = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newApprovalFixture(t)
			before := f.change(t)
			record := testApprovalRecord(f.changeID)
			record.DeploymentTarget = "staging"
			f.saveTriage(t, func(triage *RiskTriageRecord) { triage.DeploymentTarget = record.DeploymentTarget })
			if err := f.approvals.Append(record); err != nil {
				t.Fatal(err)
			}
			if result := applyApproval(t, f); !result.Applied {
				t.Fatalf("initial decision = %+v", result)
			}
			if err := f.changes.Save(before); err != nil {
				t.Fatal(err)
			}
			f.saveTriage(t, tc.change)
			if retry := applyApproval(t, f); !retry.Refused || retry.Applied || retry.Pending {
				t.Fatalf("retried stale decision = %+v", retry)
			}
			triage, err := f.triage.Load(f.changeID)
			if err != nil || len(triage.AcceptedApprovals) != 0 || f.change(t).EffectiveState() != LifecycleReview {
				t.Fatalf("accepted approvals = %+v, error %v", triage.AcceptedApprovals, err)
			}
		})
	}
}

func retryApprovals(t *testing.T, f *approvalFixture, ids []string) []LifecycleDecisionResult {
	t.Helper()
	var workers sync.WaitGroup
	start := make(chan struct{})
	results := make([]LifecycleDecisionResult, len(ids))
	for i, id := range ids {
		workers.Go(func() {
			<-start
			result, err := f.acts.ApplyLifecycleDecision(context.Background(), LifecycleDecisionInput{
				ChangeID: f.changeID, ActionID: id, ExpectedState: LifecycleReview,
			})
			if err != nil {
				t.Errorf("retry %s: %v", id, err)
			}
			results[i] = result
		})
	}
	close(start)
	workers.Wait()
	return results
}

func checkApprovalRetries(t *testing.T, f *approvalFixture, record ApprovalRecord, target ChangeState, wantTransitions int) {
	t.Helper()
	transitions := 0
	for _, got := range retryApprovals(t, f, slices.Repeat([]string{record.ApprovalID}, 8)) {
		if !got.Applied || got.State != target {
			t.Errorf("retry = %+v", got)
		}
		if got.Applied && !got.AlreadyApplied {
			transitions++
		}
	}
	lifecycle := f.change(t).Lifecycle
	if transitions != wantTransitions || lifecycle.State != target || len(lifecycle.Approvals) != 1 {
		t.Fatalf("new transitions = %d, want %d, state = %s, approvals = %+v", transitions, wantTransitions, lifecycle.State, lifecycle.Approvals)
	}
	triage, err := f.triage.Load(f.changeID)
	if err != nil || len(triage.AcceptedApprovals) != 1 || triage.AcceptedApprovals[0].ApprovalID != record.ApprovalID ||
		lifecycle.Approvals[0].ApprovedAt == nil || !triage.AcceptedApprovals[0].At.Equal(*lifecycle.Approvals[0].ApprovedAt) {
		t.Fatalf("accepted approvals = %+v, error %v", triage.AcceptedApprovals, err)
	}
	audit, err := ReadChangeAudit(f.root, f.changeID)
	if err != nil || len(audit) != 1 || audit[0].ActionID != record.ApprovalID || audit[0].Outcome != AuditOutcomeAttempted {
		t.Fatalf("decision audit = %+v, error %v", audit, err)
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
		outcome     string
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
			outcome: AuditOutcomeExpired,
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
				r.Actor.ID = "platform-owner"
			},
			want: "sponsor",
		},
		{
			name: "a free-form sponsor fails closed",
			mutate: func(f *approvalFixture, _ *ApprovalRecord) {
				change, err := f.changes.Load(f.changeID)
				if err != nil {
					t.Fatalf("load change: %v", err)
				}
				change.Lifecycle.Sponsor = "Platform Owner <owner@example.org>"
				if err := f.changes.Save(change); err != nil {
					t.Fatalf("save change: %v", err)
				}
			},
			want: "provider account identifier",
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
			wantOutcome := tc.outcome
			if wantOutcome == "" {
				wantOutcome = AuditOutcomeRefused
			}
			if !hasChangeAuditOutcome(t, fixture.root, fixture.changeID, record.ApprovalID, wantOutcome) {
				t.Fatalf("no %s audit entry for refused approval %q", wantOutcome, record.ApprovalID)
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
		PolicyDigest:       approvalTestPolicyDigest(),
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
		if !hasChangeAuditOutcome(t, fixture.root, fixture.changeID, first.ApprovalID, AuditOutcomePending) {
			t.Fatal("a pending approval was not recorded in the change audit trail")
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
	// The record is published atomically: no temporary file survives a
	// successful or refused write, so a reader cannot observe a partial record.
	entries, err := os.ReadDir(filepath.Join(fixture.approvals.root, fixture.changeID))
	if err != nil {
		t.Fatalf("read approval directory: %v", err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp") {
			t.Fatalf("temporary approval file survived: %s", entry.Name())
		}
	}
	loaded, err := fixture.approvals.Load(fixture.changeID, record.ApprovalID)
	if err != nil {
		t.Fatalf("loaded record is not authoritative: %v", err)
	}
	if loaded.Actor.ID != record.Actor.ID || loaded.Decision != record.Decision {
		t.Fatalf("loaded record = %+v", loaded)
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

// rewriteStoredExpiry moves a recorded approval's expiry into the past, which is
// what a timer does over time without rewriting the logical record.
func rewriteStoredExpiry(t *testing.T, f *approvalFixture, approvalID string, expiresAt time.Time) {
	t.Helper()
	path := filepath.Join(f.approvals.root, f.changeID, approvalID+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read stored approval: %v", err)
	}
	var stored ApprovalRecord
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatalf("decode stored approval: %v", err)
	}
	stored.ExpiresAt = expiresAt.UTC()
	data, err = json.MarshalIndent(stored, "", "  ")
	if err != nil {
		t.Fatalf("encode stored approval: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("rewrite stored approval: %v", err)
	}
}

func TestApplyLifecycleDecisionRefusesAfterAnOperatorPolicyChange(t *testing.T) {
	t.Parallel()

	fixture := newApprovalFixture(t)
	record := testApprovalRecord(fixture.changeID)
	if err := fixture.approvals.Append(record); err != nil {
		t.Fatalf("append approval: %v", err)
	}

	// The operator edits the named policy and the worker reloads it: the digest
	// no longer matches the snapshot recorded at intake.
	changed := approvalTestPolicy()
	changed.DocsAllowlist = []string{"docs/"}
	registerOperatorRiskPolicies(Config{
		Storage:  StorageConfig{DataDir: fixture.root},
		Scopes:   map[string]ScopeConfig{DefaultScope: {}},
		Policies: map[string]RiskPolicy{"standard": changed},
	})

	result := applyApproval(t, fixture)
	if result.Applied || !result.Refused {
		t.Fatalf("approval applied after the policy changed: %+v", result)
	}
	if !strings.Contains(result.Reason, "changed after intake") {
		t.Fatalf("reason %q does not name the policy change", result.Reason)
	}
	state, _, err := fixture.approvals.State(fixture.changeID, record.ApprovalID, time.Now().UTC())
	if err != nil {
		t.Fatalf("approval state: %v", err)
	}
	if state != ApprovalStateStale {
		t.Fatalf("approval state = %q, want %q", state, ApprovalStateStale)
	}
	if !hasChangeAuditOutcome(t, fixture.root, fixture.changeID, record.ApprovalID, AuditOutcomeRefused) {
		t.Fatal("the policy-change refusal was not recorded in the change audit trail")
	}
	if state := fixture.change(t).EffectiveState(); state != LifecycleReview {
		t.Fatalf("change moved to %q on a policy-change refusal", state)
	}
}

func TestRecordPolicyApprovalRefusesAfterAnOperatorPolicyChange(t *testing.T) {
	t.Parallel()

	fixture := newApprovalFixture(t)
	fixture.saveTriage(t, func(record *RiskTriageRecord) {
		record.Enforced.AutoApprove = true
	})
	changed := approvalTestPolicy()
	changed.Ceiling = string(RiskTierHumanApproval)
	changed.AutoMerge = nil
	registerOperatorRiskPolicies(Config{
		Storage:  StorageConfig{DataDir: fixture.root},
		Scopes:   map[string]ScopeConfig{DefaultScope: {}},
		Policies: map[string]RiskPolicy{"standard": changed},
	})

	result, err := fixture.acts.RecordPolicyApproval(context.Background(), LifecyclePolicyApprovalInput{
		ChangeID: fixture.changeID,
	})
	if err != nil {
		t.Fatalf("RecordPolicyApproval: %v", err)
	}
	if result.Applied || !result.Refused {
		t.Fatalf("auto-approval applied after the policy changed: %+v", result)
	}
	if !strings.Contains(result.Reason, "changed after intake") {
		t.Fatalf("reason %q does not name the policy change", result.Reason)
	}
	if !hasChangeAuditOutcome(t, fixture.root, fixture.changeID, "", AuditOutcomeRefused) {
		t.Fatal("the auto-approval refusal was not recorded in the change audit trail")
	}
	if state := fixture.change(t).EffectiveState(); state != LifecycleReview {
		t.Fatalf("change moved to %q on a policy-change refusal", state)
	}
}

func TestAcceptedApprovalsAreRevalidatedBeforeTheRequiredTotal(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		stale func(*testing.T, *approvalFixture, ApprovalRecord)
	}{
		{
			name: "withdrawn",
			stale: func(t *testing.T, f *approvalFixture, record ApprovalRecord) {
				t.Helper()
				if err := f.approvals.Invalidate(f.changeID, record.ApprovalID, ApprovalStateWithdrawn, "withdrawn at the source", time.Now().UTC()); err != nil {
					t.Fatalf("invalidate: %v", err)
				}
			},
		},
		{
			name: "expired",
			stale: func(t *testing.T, f *approvalFixture, record ApprovalRecord) {
				t.Helper()
				rewriteStoredExpiry(t, f, record.ApprovalID, time.Now().UTC().Add(-time.Minute))
			},
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fixture := newApprovalFixture(t)
			fixture.saveTriage(t, func(record *RiskTriageRecord) {
				record.Enforced.RequiredApprovals = 2
			})
			first := testApprovalRecord(fixture.changeID)
			first.ApprovalID = "approval-first"
			if err := fixture.approvals.Append(first); err != nil {
				t.Fatalf("append first approval: %v", err)
			}
			pending := applyDecision(t, fixture, first.ApprovalID)
			if !pending.Pending || pending.Recorded != 1 {
				t.Fatalf("first approval result = %+v", pending)
			}

			// The first approval stops being authoritative before the second is
			// counted toward the required total.
			tc.stale(t, fixture, first)
			if retry := applyDecision(t, fixture, first.ApprovalID); !retry.Refused || retry.Applied || retry.Pending {
				t.Fatalf("a retried stale approval counted again: %+v", retry)
			}

			second := testApprovalRecord(fixture.changeID)
			second.ApprovalID = "approval-second"
			second.Actor = identity.Actor{ID: "dave@example.org", Source: identity.SourceForge, Verified: true}
			second.Nonce = "nonce-dave"
			if err := fixture.approvals.Append(second); err != nil {
				t.Fatalf("append second approval: %v", err)
			}
			result := applyDecision(t, fixture, second.ApprovalID)
			if result.Applied {
				t.Fatalf("a stale accepted approval still counted: %+v", result)
			}
			if !result.Pending || result.Recorded != 1 || result.Required != 2 {
				t.Fatalf("result = %+v, want only the second approval counted", result)
			}
			if state := fixture.change(t).EffectiveState(); state != LifecycleReview {
				t.Fatalf("change moved to %q before the required approvals", state)
			}
			triage, err := fixture.triage.Load(fixture.changeID)
			if err != nil {
				t.Fatalf("load triage: %v", err)
			}
			if len(triage.AcceptedApprovals) != 1 || triage.AcceptedApprovals[0].ApprovalID != second.ApprovalID {
				t.Fatalf("accepted approvals = %+v, want only the second", triage.AcceptedApprovals)
			}
			if !hasChangeAuditOutcome(t, fixture.root, fixture.changeID, first.ApprovalID, AuditOutcomeRefused) {
				t.Fatal("the dropped accepted approval was not recorded in the change audit trail")
			}
		})
	}
}

func TestSubmitLifecycleApprovalEnforcesThePolicyLifetime(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		mutate  func(*ApprovalRecord)
		wantErr string
		check   func(*testing.T, ApprovalRecord)
	}{
		{
			name:   "expiry is derived from the policy lifetime",
			mutate: func(record *ApprovalRecord) { record.ExpiresAt = time.Time{} },
			check: func(t *testing.T, record ApprovalRecord) {
				t.Helper()
				if want := record.ApprovedAt.Add(24 * time.Hour); !record.ExpiresAt.Equal(want) {
					t.Fatalf("expires_at = %s, want %s (approved_at + policy lifetime)", record.ExpiresAt, want)
				}
			},
		},
		{
			name:   "a longer provider expiry is capped to the policy lifetime",
			mutate: func(record *ApprovalRecord) { record.ExpiresAt = record.ApprovedAt.Add(1000 * time.Hour) },
			check: func(t *testing.T, record ApprovalRecord) {
				t.Helper()
				if want := record.ApprovedAt.Add(24 * time.Hour); !record.ExpiresAt.Equal(want) {
					t.Fatalf("expires_at = %s, want the capped %s", record.ExpiresAt, want)
				}
			},
		},
		{
			name:   "a shorter provider expiry is retained",
			mutate: func(record *ApprovalRecord) { record.ExpiresAt = record.ApprovedAt.Add(time.Hour) },
			check: func(t *testing.T, record ApprovalRecord) {
				t.Helper()
				if want := record.ApprovedAt.Add(time.Hour); !record.ExpiresAt.Equal(want) {
					t.Fatalf("expires_at = %s, want the provider's %s", record.ExpiresAt, want)
				}
			},
		},
		{
			name:    "approved_at after created_at is refused",
			mutate:  func(record *ApprovalRecord) { record.ApprovedAt = record.CreatedAt.Add(time.Minute) },
			wantErr: "approved_at",
		},
		{
			name:    "an already expired expiry is refused",
			mutate:  func(record *ApprovalRecord) { record.ExpiresAt = record.CreatedAt.Add(-time.Hour) },
			wantErr: "expiry",
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fixture := newApprovalFixture(t)
			record := testApprovalRecord(fixture.changeID)
			tc.mutate(&record)
			signaler := &recordingApprovalSignaler{t: t, approvals: fixture.approvals, changeID: fixture.changeID}
			submitted, err := SubmitLifecycleApproval(context.Background(), fixture.approvals, signaler, record)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("%s was accepted: %+v", tc.name, submitted)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error %q does not mention %q", err, tc.wantErr)
				}
				if signaler.signals != 0 {
					t.Fatal("a refused approval signalled the workflow")
				}
				return
			}
			if err != nil {
				t.Fatalf("SubmitLifecycleApproval: %v", err)
			}
			tc.check(t, submitted)
		})
	}
}

func TestRecordPolicyApprovalIsIdempotentOnRetry(t *testing.T) {
	t.Parallel()

	fixture := newApprovalFixture(t)
	fixture.saveTriage(t, func(record *RiskTriageRecord) {
		record.Enforced.AutoApprove = true
	})
	first, err := fixture.acts.RecordPolicyApproval(context.Background(), LifecyclePolicyApprovalInput{
		ChangeID: fixture.changeID,
	})
	if err != nil {
		t.Fatalf("RecordPolicyApproval: %v", err)
	}
	if !first.Applied || first.State != LifecycleMergeReady {
		t.Fatalf("first auto-approval = %+v", first)
	}
	second, err := fixture.acts.RecordPolicyApproval(context.Background(), LifecyclePolicyApprovalInput{
		ChangeID: fixture.changeID,
	})
	if err != nil {
		t.Fatalf("RecordPolicyApproval retry: %v", err)
	}
	if !second.Applied || !second.AlreadyApplied {
		t.Fatalf("retry = %+v, want an idempotent replay", second)
	}
	change := fixture.change(t)
	if got := len(change.Lifecycle.Approvals); got != 1 {
		t.Fatalf("retry recorded %d approvals, want 1", got)
	}
	transitions := 0
	for _, transition := range change.Lifecycle.History {
		if transition.From == LifecycleReview && transition.To == LifecycleMergeReady {
			transitions++
		}
	}
	if transitions != 1 {
		t.Fatalf("REVIEW -> MERGE_READY transitions = %d, want 1", transitions)
	}

	// A crash between the transition and the triage write leaves AutoApproved
	// unset; the retry must close that gap instead of refusing the applied
	// approval and leaving the workflow waiting for a human.
	fixture.saveTriage(t, func(record *RiskTriageRecord) {
		record.AutoApproved = false
	})
	recovered, err := fixture.acts.RecordPolicyApproval(context.Background(), LifecyclePolicyApprovalInput{
		ChangeID: fixture.changeID,
	})
	if err != nil {
		t.Fatalf("RecordPolicyApproval crash recovery: %v", err)
	}
	if !recovered.Applied || !recovered.AlreadyApplied {
		t.Fatalf("crash recovery = %+v, want an idempotent replay", recovered)
	}
	triage, err := fixture.triage.Load(fixture.changeID)
	if err != nil {
		t.Fatalf("load triage: %v", err)
	}
	if !triage.AutoApproved {
		t.Fatal("the retry did not restore the auto-approved marker")
	}
}

func TestApplyLifecycleDecisionTreatsAnEmptyActionIDAsUnknown(t *testing.T) {
	t.Parallel()

	fixture := newApprovalFixture(t)
	result, err := fixture.acts.ApplyLifecycleDecision(context.Background(), LifecycleDecisionInput{
		ChangeID:      fixture.changeID,
		ActionID:      "   ",
		ExpectedState: LifecycleReview,
	})
	if err != nil {
		t.Fatalf("an empty action id failed the activity: %v", err)
	}
	if !result.Unknown || result.Applied || result.Refused {
		t.Fatalf("result = %+v, want Unknown", result)
	}
	if state := fixture.change(t).EffectiveState(); state != LifecycleReview {
		t.Fatalf("state = %q, want REVIEW", state)
	}
}

func TestAcceptedApprovalsBoundToAnOlderArtifactDoNotCount(t *testing.T) {
	t.Parallel()

	fixture := newApprovalFixture(t)
	fixture.saveTriage(t, func(record *RiskTriageRecord) {
		record.Enforced.RequiredApprovals = 2
	})
	first := testApprovalRecord(fixture.changeID)
	first.ApprovalID = "approval-old-artifact"
	if err := fixture.approvals.Append(first); err != nil {
		t.Fatalf("append first approval: %v", err)
	}
	if pending := applyDecision(t, fixture, first.ApprovalID); !pending.Pending || pending.Recorded != 1 {
		t.Fatalf("first approval result = %+v", pending)
	}

	// A rework produces a new captured artifact and head. The first approval
	// must no longer count toward the new target.
	fixture.saveTriage(t, func(record *RiskTriageRecord) {
		record.ArtifactDigest = "sha256:artifact-v2"
		record.Head = "head-b"
	})
	if retry := applyDecision(t, fixture, first.ApprovalID); !retry.Refused || retry.Applied || retry.Pending {
		t.Fatalf("a retried approval counted against a different artifact: %+v", retry)
	}
	second := testApprovalRecord(fixture.changeID)
	second.ApprovalID = "approval-new-artifact"
	second.Actor = identity.Actor{ID: "dave@example.org", Source: identity.SourceForge, Verified: true}
	second.Nonce = "nonce-new-artifact"
	second.ArtifactDigest = "sha256:artifact-v2"
	second.ApprovedHead = "head-b"
	if err := fixture.approvals.Append(second); err != nil {
		t.Fatalf("append second approval: %v", err)
	}
	result := applyDecision(t, fixture, second.ApprovalID)
	if result.Applied {
		t.Fatalf("an approval for the old artifact still counted: %+v", result)
	}
	if !result.Pending || result.Recorded != 1 || result.Required != 2 {
		t.Fatalf("result = %+v, want only the new-artifact approval counted", result)
	}
	triage, err := fixture.triage.Load(fixture.changeID)
	if err != nil {
		t.Fatalf("load triage: %v", err)
	}
	if len(triage.AcceptedApprovals) != 1 || triage.AcceptedApprovals[0].ApprovalID != second.ApprovalID {
		t.Fatalf("accepted approvals = %+v, want only the new-artifact approval", triage.AcceptedApprovals)
	}
	if !hasChangeAuditOutcome(t, fixture.root, fixture.changeID, first.ApprovalID, AuditOutcomeRefused) {
		t.Fatal("the dropped artifact-bound approval was not recorded in the change audit trail")
	}
}
