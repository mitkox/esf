package factory

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/tomlx"
)

// The merge-gate and merge-operation tests. They exercise the real durable
// stores and the real activity code against a fake at the provider boundary:
// what is under test is whether the lifecycle merges only under the full gate,
// records exactly one operation receipt per deterministic operation id, and
// never turns an ambiguous provider answer into a merge.

const (
	testMergeCommit = "cccccccccccccccccccccccccccccccccccccccc"
	testOtherHead   = "2222222222222222222222222222222222222222"
	testBaseSHA     = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// ── Provider-boundary fake ─────────────────────────────────────────────────

// fakeMergeForge is the lifecycle forge fake extended with the two merge
// operations U7 needs. It keeps the publication/read behavior of the U6c fake
// so a publication, promotion and review poll still work unchanged.
type fakeMergeForge struct {
	*fakeLifecycleForge

	mu            sync.Mutex
	candidate     forge.MergeCandidate
	candidateErr  error
	mergeFn       func(request forge.MergeRequest, fake *fakeMergeForge) (forge.MergeReceipt, error)
	mergeCalls    int
	mergeRequests []forge.MergeRequest
	// effects counts merges this fake actually performed. A reconciled retry
	// must not increase it.
	effects       int
	concurrent    int
	maxConcurrent int
	delay         time.Duration
}

func newFakeMergeForge(base *fakeLifecycleForge, repository, head string) *fakeMergeForge {
	return &fakeMergeForge{
		fakeLifecycleForge: base,
		candidate: forge.MergeCandidate{
			Provider:       forge.ProviderGitHub,
			Repository:     repository,
			Number:         base.prNumber,
			State:          "open",
			HeadSHA:        head,
			BaseBranch:     "main",
			BaseSHA:        testBaseSHA,
			Mergeable:      true,
			MergeableState: "clean",
			ObservedAt:     time.Now().UTC(),
			Verified:       true,
			Verification:   "provider-readback",
		},
	}
}

func (f *fakeMergeForge) ReadMergeCandidate(_ context.Context, query forge.MergeCandidateQuery) (forge.MergeCandidate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.candidateErr != nil {
		return forge.MergeCandidate{}, f.candidateErr
	}
	candidate := f.candidate
	if candidate.Number != query.PullRequestNumber || candidate.Repository != query.Repository {
		return forge.MergeCandidate{}, fmt.Errorf("fake: candidate read for %s#%d, want %s#%d",
			query.Repository, query.PullRequestNumber, candidate.Repository, candidate.Number)
	}
	return candidate, nil
}

func (f *fakeMergeForge) Merge(_ context.Context, request forge.MergeRequest) (forge.MergeReceipt, error) {
	f.mu.Lock()
	f.mergeCalls++
	f.mergeRequests = append(f.mergeRequests, request)
	f.concurrent++
	if f.concurrent > f.maxConcurrent {
		f.maxConcurrent = f.concurrent
	}
	delay, mergeFn, candidate := f.delay, f.mergeFn, f.candidate
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.concurrent--
		f.mu.Unlock()
	}()
	if delay > 0 {
		time.Sleep(delay)
	}
	if mergeFn != nil {
		return mergeFn(request, f)
	}
	return f.defaultMerge(request, candidate)
}

// defaultMerge models the provider: an already-merged pull request is reported
// as pre-existing and is never merged twice; otherwise the merge happens once
// and every later dispatch observes the same merge commit.
func (f *fakeMergeForge) defaultMerge(request forge.MergeRequest, candidate forge.MergeCandidate) (forge.MergeReceipt, error) {
	if candidate.Merged {
		return f.receipt(request, true), nil
	}
	f.mu.Lock()
	f.candidate.Merged = true
	f.candidate.State = "merged"
	f.candidate.Mergeable = false
	f.candidate.MergeCommit = testMergeCommit
	f.candidate.MergedBy = "factory"
	f.effects++
	f.mu.Unlock()
	return f.receipt(request, false), nil
}

func (f *fakeMergeForge) receipt(request forge.MergeRequest, preExisting bool) forge.MergeReceipt {
	return forge.MergeReceipt{
		Provider:       forge.ProviderGitHub,
		OperationID:    request.OperationID,
		ChangeID:       request.ChangeID,
		PullRequest:    request.PullRequest,
		MergeCommit:    testMergeCommit,
		ObservedHead:   request.ApprovedHead,
		MergedAt:       time.Now().UTC(),
		Verified:       true,
		Verification:   "provider-readback",
		PreExisting:    preExisting,
		ArtifactDigest: request.ArtifactDigest,
		PolicyDigest:   request.PolicyDigest,
	}
}

func (f *fakeMergeForge) setCandidate(mutate func(*forge.MergeCandidate)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	mutate(&f.candidate)
}

func (f *fakeMergeForge) setMergeFn(fn func(forge.MergeRequest, *fakeMergeForge) (forge.MergeReceipt, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mergeFn = fn
}

func (f *fakeMergeForge) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.mergeCalls
}

func (f *fakeMergeForge) requestedMerges() []forge.MergeRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]forge.MergeRequest(nil), f.mergeRequests...)
}

func (f *fakeMergeForge) mergeEffects() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.effects
}

func (f *fakeMergeForge) peakConcurrency() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.maxConcurrent
}

// newMergeForgeFixture builds the lifecycle fixture with the merge-capable fake
// wired as the configured forge adapter.
func newMergeForgeFixture(t *testing.T, changeID, runID string) (*lifecycleForgeFixture, *fakeMergeForge) {
	t.Helper()
	base := newLifecycleForgeFixture(t, changeID, runID)
	triage, err := base.triage.Load(changeID)
	if err != nil {
		t.Fatalf("load fixture triage: %v", err)
	}
	fake := newFakeMergeForge(base.forge, "acme/service", triage.Head)
	base.delivery.Forge = fake
	base.rebuildActs(t)
	return base, fake
}

// reachMergeReady records one current approval, moves the change to MERGE_READY
// and promotes the published pull request, exactly as the workflow does before
// it evaluates the merge gate.
func (f *lifecycleForgeFixture) reachMergeReady(t *testing.T) ApprovalRecord {
	t.Helper()
	f.advanceToReview(t)
	f.publish(t)
	record := f.approvalRecord(t)
	f.appendApproval(t, record)
	applied, err := f.acts.ApplyLifecycleDecision(context.Background(), LifecycleDecisionInput{
		ChangeID: f.changeID, ActionID: record.ApprovalID, ExpectedState: LifecycleReview,
	})
	if err != nil {
		t.Fatalf("apply fixture approval: %v", err)
	}
	if !applied.Applied {
		t.Fatalf("fixture approval did not apply: %+v", applied)
	}
	if _, err := f.acts.PromoteReviewPullRequest(context.Background(), LifecyclePromoteInput{ChangeID: f.changeID}); err != nil {
		t.Fatalf("promote fixture pull request: %v", err)
	}
	return record
}

// reachMerging evaluates the gate once and advances the change to MERGING, the
// state the workflow enters before it dispatches a merge.
func (f *lifecycleForgeFixture) reachMerging(t *testing.T) LifecycleMergeGateOutput {
	t.Helper()
	gate, err := f.acts.EvaluateMergeGate(context.Background(), LifecycleMergeGateInput{ChangeID: f.changeID})
	if err != nil {
		t.Fatalf("EvaluateMergeGate: %v", err)
	}
	if !gate.Satisfied {
		t.Fatalf("merge gate not satisfied: %+v", gate)
	}
	if _, err := f.acts.AdvanceLifecycle(context.Background(), LifecycleAdvanceInput{
		ChangeID: f.changeID,
		Path:     []ChangeState{LifecycleMergeReady, LifecycleMerging},
		Actor:    LifecycleSystemActor,
		Reason:   "test merge dispatch",
	}); err != nil {
		t.Fatalf("advance to merging: %v", err)
	}
	return gate
}

func (f *lifecycleForgeFixture) mergeGateRecord(t *testing.T) MergeGateRecord {
	t.Helper()
	record, err := ReadMergeGate(f.root, f.changeID)
	if err != nil {
		t.Fatalf("ReadMergeGate: %v", err)
	}
	return record
}

func (f *lifecycleForgeFixture) mergeOperations(t *testing.T) []MergeOperationRecord {
	t.Helper()
	records, err := ReadMergeOperations(f.root, f.changeID)
	if err != nil {
		t.Fatalf("ReadMergeOperations: %v", err)
	}
	return records
}

// ── Gate conditions ─────────────────────────────────────────────────────────

func TestMergeGateRequiresACurrentApproval(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-gate-approval", "run-gate-approval")
	fixture.advanceToReview(t)
	fixture.publish(t)
	// A merge-ready record with no accepted approval. The gate must refuse even
	// though the pull request is otherwise mergeable.
	if _, err := fixture.acts.PromoteReviewPullRequest(context.Background(), LifecyclePromoteInput{ChangeID: fixture.changeID}); err != nil {
		t.Fatalf("promote: %v", err)
	}
	if _, err := fixture.acts.AdvanceLifecycle(context.Background(), LifecycleAdvanceInput{
		ChangeID: fixture.changeID,
		Path:     []ChangeState{LifecycleReview, LifecycleMergeReady},
		Actor:    LifecycleSystemActor,
		Reason:   "test merge-ready without approval",
	}); err != nil {
		t.Fatalf("advance to merge-ready: %v", err)
	}

	gate, err := fixture.acts.EvaluateMergeGate(context.Background(), LifecycleMergeGateInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("EvaluateMergeGate: %v", err)
	}
	if gate.Satisfied {
		t.Fatal("the merge gate was satisfied without an approval")
	}
	if gate.Outcome != MergeGateNoApproval || gate.State != LifecycleMergeReady {
		t.Fatalf("gate = %+v, want no-approval at MERGE_READY", gate)
	}
	if fake.calls() != 0 {
		t.Fatalf("the gate dispatched %d merge(s)", fake.calls())
	}
	// The required status stays pending: only a verified merge clears it.
	for _, status := range fake.statusPublishes() {
		if status.State != forge.StatusPending {
			t.Fatalf("a merge-gate status was cleared before any merge: %+v", status)
		}
	}
	entries, err := fixture.outbox.Entries()
	if err != nil {
		t.Fatalf("outbox entries: %v", err)
	}
	for _, entry := range entries {
		if entry.Publication.State == forge.StatusSuccess {
			t.Fatalf("a success merge-gate status was enqueued without a merge: %+v", entry)
		}
	}
}

func TestMergeGateRejectsAStaleApproval(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-gate-stale", "run-gate-stale")
	approval := fixture.reachMergeReady(t)
	if err := fixture.approvals.Invalidate(fixture.changeID, approval.ApprovalID, ApprovalStateExpired, "the approval expired", time.Now().UTC()); err != nil {
		t.Fatalf("invalidate approval: %v", err)
	}

	gate, err := fixture.acts.EvaluateMergeGate(context.Background(), LifecycleMergeGateInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("EvaluateMergeGate: %v", err)
	}
	if gate.Satisfied {
		t.Fatal("the merge gate accepted a stale approval")
	}
	if gate.Outcome != MergeGateStaleApproval || gate.State != LifecycleNeedsHuman {
		t.Fatalf("gate = %+v, want stale-approval at NEEDS_HUMAN", gate)
	}
	if fake.calls() != 0 {
		t.Fatalf("the gate dispatched %d merge(s) with a stale approval", fake.calls())
	}
}

func TestMergeGateRejectsAVerifiedRevisionThatIsNotTheCandidateHead(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-gate-stale-head", "run-gate-stale-head")
	fixture.reachMergeReady(t)
	// The deterministic gates are green on the captured head, but the pull
	// request now points at another revision. A green result on that older
	// revision does not verify this candidate.
	fake.setCandidate(func(candidate *forge.MergeCandidate) { candidate.HeadSHA = testOtherHead })

	gate, err := fixture.acts.EvaluateMergeGate(context.Background(), LifecycleMergeGateInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("EvaluateMergeGate: %v", err)
	}
	if gate.Satisfied {
		t.Fatal("the merge gate accepted a candidate head that no captured run verified")
	}
	if gate.Outcome != MergeGateHeadMoved || gate.State != LifecycleMergeReady {
		t.Fatalf("gate = %+v, want head-moved at MERGE_READY", gate)
	}
	if fake.calls() != 0 {
		t.Fatal("a candidate on another revision was merged")
	}
}

func TestMergeGateRejectsAConflictAndAClosedPullRequest(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*forge.MergeCandidate)
		outcome string
		state   ChangeState
	}{
		{"merge conflict", func(candidate *forge.MergeCandidate) {
			candidate.Mergeable = false
			candidate.MergeableState = "dirty"
		}, MergeGateConflict, LifecycleReview},
		{"branch protection", func(candidate *forge.MergeCandidate) {
			candidate.Mergeable = false
			candidate.MergeableState = "blocked"
		}, MergeGateBranchProtection, LifecycleBlocked},
		{"closed", func(candidate *forge.MergeCandidate) {
			candidate.State = "closed"
			candidate.MergeableState = "dirty"
		}, MergeGateClosed, LifecycleReview},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			fixture, fake := newMergeForgeFixture(t, "change-gate-"+strings.ReplaceAll(testCase.name, " ", "-"), "run-gate")
			fixture.reachMergeReady(t)
			fake.setCandidate(testCase.mutate)
			gate, err := fixture.acts.EvaluateMergeGate(context.Background(), LifecycleMergeGateInput{ChangeID: fixture.changeID})
			if err != nil {
				t.Fatalf("EvaluateMergeGate: %v", err)
			}
			if gate.Satisfied || gate.Outcome != testCase.outcome || gate.State != testCase.state {
				t.Fatalf("gate = %+v, want %s at %s", gate, testCase.outcome, testCase.state)
			}
			if fake.calls() != 0 {
				t.Fatalf("%s dispatched %d merge(s)", testCase.name, fake.calls())
			}
			// The provider facts that produced the decision are recorded.
			record := fixture.mergeGateRecord(t)
			if record.Candidate == nil || record.Candidate.MergeableState == "" || record.Outcome != testCase.outcome {
				t.Fatalf("gate record lost the provider facts: %+v", record)
			}
		})
	}
}

// TestMergeGateSatisfiedBindsTheApprovedArtifact proves the gate records the
// exact revision, artifact and policy the merge will be dispatched for.
func TestMergeGateSatisfiedBindsTheApprovedArtifact(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-gate-ok", "run-gate-ok")
	fixture.reachMergeReady(t)
	gate, err := fixture.acts.EvaluateMergeGate(context.Background(), LifecycleMergeGateInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("EvaluateMergeGate: %v", err)
	}
	if !gate.Satisfied || gate.OperationID == "" {
		t.Fatalf("gate = %+v, want a satisfied gate with a deterministic operation id", gate)
	}
	triage, err := fixture.triage.Load(fixture.changeID)
	if err != nil {
		t.Fatalf("load triage: %v", err)
	}
	if gate.Revision != triage.Head || gate.ArtifactDigest != triage.ArtifactDigest || gate.PolicyDigest != triage.PolicyDigest {
		t.Fatalf("gate binding = %+v, want head %s artifact %s policy %s", gate, triage.Head, triage.ArtifactDigest, triage.PolicyDigest)
	}
	if gate.OperationID != MergeOperationID(fixture.changeID, triage.Head) {
		t.Fatalf("operation id = %q, want %q", gate.OperationID, MergeOperationID(fixture.changeID, triage.Head))
	}
	record := fixture.mergeGateRecord(t)
	if !record.Satisfied || record.OperationID != gate.OperationID || len(record.ApprovalIDs) != 1 {
		t.Fatalf("gate record = %+v", record)
	}
	if fake.calls() != 0 {
		t.Fatal("evaluating the gate dispatched a merge")
	}
}

// ── Dispatch ────────────────────────────────────────────────────────────────

func TestMergeApprovedChangeDispatchesOnceAndDuplicateSignalReturnsTheReceipt(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-dispatch", "run-dispatch")
	fixture.reachMergeReady(t)
	gate := fixture.reachMerging(t)

	dispatched, err := fixture.acts.MergeApprovedChange(context.Background(), LifecycleMergeDispatchInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil {
		t.Fatalf("MergeApprovedChange: %v", err)
	}
	if dispatched.Outcome != MergeOutcomeMerged || dispatched.MergeCommit != testMergeCommit {
		t.Fatalf("dispatch = %+v, want a merged outcome", dispatched)
	}
	if fake.calls() != 1 || fake.mergeEffects() != 1 {
		t.Fatalf("merge calls = %d effects = %d, want one each", fake.calls(), fake.mergeEffects())
	}
	request := fake.requestedMerges()[0]
	if request.OperationID != gate.OperationID || request.ApprovedHead != gate.Revision ||
		request.ArtifactDigest != gate.ArtifactDigest || request.PolicyDigest != gate.PolicyDigest {
		t.Fatalf("merge request = %+v, want the gate binding", request)
	}
	if request.PullRequest.HeadSHA != gate.Revision {
		t.Fatalf("dispatched pull-request head = %q, want the approved head %q", request.PullRequest.HeadSHA, gate.Revision)
	}

	records := fixture.mergeOperations(t)
	if len(records) != 1 {
		t.Fatalf("operation records = %d, want exactly one", len(records))
	}
	record := records[0]
	if record.State != MergeOperationMerged || record.MergeCommit != testMergeCommit ||
		record.OperationID != gate.OperationID || record.Receipt == nil || !record.Receipt.Verified {
		t.Fatalf("operation record = %+v", record)
	}

	// A duplicate merge signal for the same operation returns the recorded
	// receipt without a second dispatch.
	duplicate, err := fixture.acts.MergeApprovedChange(context.Background(), LifecycleMergeDispatchInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil {
		t.Fatalf("duplicate MergeApprovedChange: %v", err)
	}
	if duplicate.Outcome != MergeOutcomeMerged || duplicate.MergeCommit != testMergeCommit {
		t.Fatalf("duplicate dispatch = %+v", duplicate)
	}
	if fake.calls() != 1 || fake.mergeEffects() != 1 {
		t.Fatalf("duplicate signal dispatched again: calls = %d effects = %d", fake.calls(), fake.mergeEffects())
	}
}

func TestMergeApprovedChangeRefusesAMovedHeadBeforeDispatch(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-moved-head", "run-moved-head")
	fixture.reachMergeReady(t)
	gate := fixture.reachMerging(t)
	fake.setCandidate(func(candidate *forge.MergeCandidate) { candidate.HeadSHA = testOtherHead })

	dispatched, err := fixture.acts.MergeApprovedChange(context.Background(), LifecycleMergeDispatchInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil {
		t.Fatalf("MergeApprovedChange: %v", err)
	}
	if dispatched.Outcome == MergeOutcomeMerged {
		t.Fatal("a moved head was merged")
	}
	if dispatched.Outcome != MergeOutcomeHeadMoved || dispatched.State != LifecycleMergeReady {
		t.Fatalf("dispatch = %+v, want head-moved at MERGE_READY", dispatched)
	}
	if fake.calls() != 0 {
		t.Fatalf("a moved head was dispatched to the provider %d time(s)", fake.calls())
	}
	if len(fixture.mergeOperations(t)) != 0 {
		t.Fatal("a refused dispatch wrote an operation receipt")
	}
}

func TestMergeApprovedChangeDetectsADirectForgeMerge(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-direct-merge", "run-direct-merge")
	fixture.reachMergeReady(t)
	gate := fixture.reachMerging(t)
	// Somebody merged the pull request in the forge without the lifecycle's
	// operation. The provider reports the merge; the operation id was never
	// dispatched.
	fake.setCandidate(func(candidate *forge.MergeCandidate) {
		candidate.Merged = true
		candidate.State = "merged"
		candidate.MergeCommit = testMergeCommit
		candidate.MergedBy = "a-human"
	})

	dispatched, err := fixture.acts.MergeApprovedChange(context.Background(), LifecycleMergeDispatchInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil {
		t.Fatalf("MergeApprovedChange: %v", err)
	}
	if dispatched.Outcome != MergeOutcomeExternalMerge || dispatched.State != LifecycleBlocked {
		t.Fatalf("dispatch = %+v, want external-merge at BLOCKED", dispatched)
	}
	if dispatched.MergeCommit != testMergeCommit || !dispatched.RevertRequired {
		t.Fatalf("external merge was not recorded with a required revert: %+v", dispatched)
	}
	if !dispatched.DeployBlocked {
		t.Fatal("an external merge did not block deploy")
	}
	if fake.calls() != 0 {
		t.Fatalf("the lifecycle dispatched a merge it did not authorize: %d call(s)", fake.calls())
	}
	records := fixture.mergeOperations(t)
	if len(records) != 1 {
		t.Fatalf("operation records = %d, want one record of the observed external merge", len(records))
	}
	record := records[0]
	if record.State != MergeOperationExternal || !record.RevertRequired || !record.DeployBlocked ||
		record.MergedBy != "a-human" || record.MergeCommit != testMergeCommit {
		t.Fatalf("external merge record = %+v", record)
	}
	// The forge surface is alerted with a failing required status: the merge
	// gate was never cleared by a lifecycle operation.
	var alerted bool
	for _, status := range fake.statusPublishes() {
		if status.State == forge.StatusFailure && status.Context == "esf/change-lifecycle" {
			alerted = true
		}
	}
	if !alerted {
		t.Fatalf("external merge did not publish a failing required status: %+v", fake.statusPublishes())
	}
}

func TestMergeProviderErrorIsRecordedWithTheChangeStillMergeReady(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-provider-error", "run-provider-error")
	fixture.reachMergeReady(t)
	gate := fixture.reachMerging(t)
	fake.setMergeFn(func(forge.MergeRequest, *fakeMergeForge) (forge.MergeReceipt, error) {
		return forge.MergeReceipt{}, &forge.HTTPStatusError{
			Method: http.MethodPut, Path: "/merge", StatusCode: http.StatusForbidden,
			Body: "the token may not merge this pull request",
		}
	})

	dispatched, err := fixture.acts.MergeApprovedChange(context.Background(), LifecycleMergeDispatchInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil {
		t.Fatalf("MergeApprovedChange: %v", err)
	}
	if dispatched.Outcome != MergeOutcomeProviderError || dispatched.State != LifecycleMergeReady {
		t.Fatalf("dispatch = %+v, want provider-error at MERGE_READY", dispatched)
	}
	if fake.calls() != 1 {
		t.Fatalf("merge calls = %d, want one recorded attempt (no blind retry)", fake.calls())
	}
	records := fixture.mergeOperations(t)
	if len(records) != 1 || records[0].State != MergeOperationFailed ||
		records[0].FailureClass != MergeFailureProviderError || records[0].Attempts != 1 {
		t.Fatalf("operation records = %+v", records)
	}
	// The required status is still pending: no merge was verified.
	for _, status := range fake.statusPublishes() {
		if status.State != forge.StatusPending {
			t.Fatalf("the merge-gate status was cleared after a failed merge: %+v", status)
		}
	}
}

func TestMergeBranchProtectionRefusalIsRecordedAndNotBypassed(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-protection", "run-protection")
	fixture.reachMergeReady(t)
	gate := fixture.reachMerging(t)
	fake.setMergeFn(func(forge.MergeRequest, *fakeMergeForge) (forge.MergeReceipt, error) {
		return forge.MergeReceipt{}, &forge.HTTPStatusError{
			Method: http.MethodPut, Path: "/merge", StatusCode: http.StatusMethodNotAllowed,
			Body: "2 of 3 required status checks are expected.",
		}
	})

	dispatched, err := fixture.acts.MergeApprovedChange(context.Background(), LifecycleMergeDispatchInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil {
		t.Fatalf("MergeApprovedChange: %v", err)
	}
	if dispatched.Outcome != MergeOutcomeBranchProtection || dispatched.State != LifecycleBlocked {
		t.Fatalf("dispatch = %+v, want branch-protection at BLOCKED", dispatched)
	}
	records := fixture.mergeOperations(t)
	if len(records) != 1 || records[0].FailureClass != MergeFailureBranchProtection {
		t.Fatalf("operation records = %+v", records)
	}
	if fake.calls() != 1 {
		t.Fatalf("branch protection was retried %d time(s)", fake.calls())
	}
	// The request carries no bypass flag; the adapter contract has none.
	request := fake.requestedMerges()[0]
	if request.MergeMethod != "" {
		t.Fatalf("merge method = %q, want the provider default (no bypass path)", request.MergeMethod)
	}
}

func TestMergeConflictReturnsToRework(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-conflict", "run-conflict")
	fixture.reachMergeReady(t)
	gate := fixture.reachMerging(t)
	fake.setMergeFn(func(request forge.MergeRequest, fake *fakeMergeForge) (forge.MergeReceipt, error) {
		// The provider computed the merge against a moved base and found a
		// conflict after the gate check.
		fake.setCandidate(func(candidate *forge.MergeCandidate) {
			candidate.Mergeable = false
			candidate.MergeableState = "dirty"
		})
		return forge.MergeReceipt{}, fmt.Errorf("%w: the pull request has a merge conflict", forge.ErrMergeNotConfirmed)
	})

	dispatched, err := fixture.acts.MergeApprovedChange(context.Background(), LifecycleMergeDispatchInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil {
		t.Fatalf("MergeApprovedChange: %v", err)
	}
	if dispatched.Outcome != MergeOutcomeConflict || dispatched.State != LifecycleReview {
		t.Fatalf("dispatch = %+v, want conflict at REVIEW (rework)", dispatched)
	}
	records := fixture.mergeOperations(t)
	if len(records) != 1 || records[0].FailureClass != MergeFailureConflict {
		t.Fatalf("operation records = %+v", records)
	}
}

func TestMergeLostResponseReconcilesToExactlyOneMerge(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-lost", "run-lost")
	fixture.reachMergeReady(t)
	gate := fixture.reachMerging(t)

	var dispatchAttempts int32
	fake.setMergeFn(func(request forge.MergeRequest, fake *fakeMergeForge) (forge.MergeReceipt, error) {
		if atomic.AddInt32(&dispatchAttempts, 1) == 1 {
			// The provider merged, but the response was lost. This is the only
			// real effect.
			fake.mu.Lock()
			fake.candidate.Merged = true
			fake.candidate.State = "merged"
			fake.candidate.MergeCommit = testMergeCommit
			fake.effects++
			fake.mu.Unlock()
			return forge.MergeReceipt{}, errors.New("forge: PUT /pulls/41/merge: transport error: connection reset by peer")
		}
		return fake.receipt(request, true), nil
	})

	dispatched, err := fixture.acts.MergeApprovedChange(context.Background(), LifecycleMergeDispatchInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil {
		t.Fatalf("MergeApprovedChange: %v", err)
	}
	if dispatched.Outcome != MergeOutcomeAmbiguous || dispatched.State != LifecycleReconciling {
		t.Fatalf("dispatch = %+v, want ambiguous at RECONCILING", dispatched)
	}
	if len(fixture.mergeOperations(t)) != 1 {
		t.Fatal("the ambiguous dispatch did not leave exactly one operation record")
	}

	// The reconciling read must find the dispatched merge and must not retry it
	// into a second effect.
	reconciled, err := fixture.acts.ReconcileMergeOperation(context.Background(), LifecycleMergeReconcileInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil {
		t.Fatalf("ReconcileMergeOperation: %v", err)
	}
	if reconciled.Outcome != MergeOutcomeMerged || reconciled.MergeCommit != testMergeCommit {
		t.Fatalf("reconcile = %+v, want the one dispatched merge", reconciled)
	}
	if fake.mergeEffects() != 1 {
		t.Fatalf("merge effects = %d, want exactly one", fake.mergeEffects())
	}
	records := fixture.mergeOperations(t)
	if len(records) != 1 || records[0].State != MergeOperationMerged || records[0].Receipt == nil {
		t.Fatalf("operation records after reconcile = %+v", records)
	}
	if records[0].Receipt.MergeCommit != testMergeCommit || records[0].Receipt.OperationID != gate.OperationID {
		t.Fatalf("reconciled receipt = %+v", records[0].Receipt)
	}
}

func TestMergeReconcileRetriesOnlyAfterTheProviderReportsNoMerge(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-reconcile-retry", "run-reconcile-retry")
	fixture.reachMergeReady(t)
	gate := fixture.reachMerging(t)

	var attempts int32
	fake.setMergeFn(func(request forge.MergeRequest, fake *fakeMergeForge) (forge.MergeReceipt, error) {
		if atomic.AddInt32(&attempts, 1) == 1 {
			return forge.MergeReceipt{}, errors.New("forge: PUT /pulls/41/merge: transport error: timeout")
		}
		return fake.defaultMerge(request, fake.candidate)
	})
	dispatched, err := fixture.acts.MergeApprovedChange(context.Background(), LifecycleMergeDispatchInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil || dispatched.Outcome != MergeOutcomeAmbiguous {
		t.Fatalf("dispatch = %+v err = %v, want ambiguous", dispatched, err)
	}
	// The provider reports an open pull request: the operation can be safely
	// dispatched again under the same idempotency key.
	reconciled, err := fixture.acts.ReconcileMergeOperation(context.Background(), LifecycleMergeReconcileInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil {
		t.Fatalf("ReconcileMergeOperation: %v", err)
	}
	if reconciled.Outcome != MergeOutcomeMerged {
		t.Fatalf("reconcile = %+v, want merged after the reconcile read", reconciled)
	}
	if fake.mergeEffects() != 1 {
		t.Fatalf("merge effects = %d, want exactly one", fake.mergeEffects())
	}
	records := fixture.mergeOperations(t)
	if len(records) != 1 || records[0].Attempts != 2 {
		t.Fatalf("operation record attempts = %+v, want one record with two attempts", records)
	}
}

// TestMergeRepoLockSerializesOneRepository proves the durable per-repository
// merge lock serializes one repository while another repository proceeds: the
// lock is a file under the artifact root, not an in-memory mutex.
func TestMergeRepoLockSerializesOneRepository(t *testing.T) {
	root := t.TempDir()
	firstAcquired := make(chan struct{})
	releaseFirst := make(chan struct{})
	firstDone := make(chan error, 1)
	go func() {
		unlock, err := acquireMergeRepoLock(context.Background(), root, "acme/service")
		if err != nil {
			firstDone <- err
			return
		}
		close(firstAcquired)
		<-releaseFirst
		unlock()
		firstDone <- nil
	}()
	<-firstAcquired

	// A second change in the same repository must wait for the first.
	sameRepoAcquired := make(chan struct{})
	go func() {
		unlock, err := acquireMergeRepoLock(context.Background(), root, "acme/service")
		if err != nil {
			close(sameRepoAcquired)
			return
		}
		close(sameRepoAcquired)
		unlock()
	}()
	select {
	case <-sameRepoAcquired:
		t.Fatal("two merges in one repository held the lock at the same time")
	case <-time.After(50 * time.Millisecond):
	}

	// A different repository must not be blocked by the held lock.
	otherRepoAcquired := make(chan struct{})
	go func() {
		unlock, err := acquireMergeRepoLock(context.Background(), root, "acme/other")
		if err != nil {
			close(otherRepoAcquired)
			return
		}
		close(otherRepoAcquired)
		unlock()
	}()
	select {
	case <-otherRepoAcquired:
	case <-time.After(2 * time.Second):
		t.Fatal("a merge in another repository was blocked by the repository lock")
	}

	close(releaseFirst)
	if err := <-firstDone; err != nil {
		t.Fatalf("first merge lock: %v", err)
	}
	select {
	case <-sameRepoAcquired:
	case <-time.After(2 * time.Second):
		t.Fatal("the same-repository merge did not proceed after the lock was released")
	}
}

func TestMergeConcurrentDispatchesForOneOperationAreSerialized(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-concurrent", "run-concurrent")
	fixture.reachMergeReady(t)
	gate := fixture.reachMerging(t)
	fake.mu.Lock()
	fake.delay = 30 * time.Millisecond
	fake.mu.Unlock()

	var wait sync.WaitGroup
	results := make([]LifecycleMergeDispatchOutput, 2)
	errs := make([]error, 2)
	for index := 0; index < 2; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			results[index], errs[index] = fixture.acts.MergeApprovedChange(context.Background(), LifecycleMergeDispatchInput{
				ChangeID: fixture.changeID, OperationID: gate.OperationID,
			})
		}(index)
	}
	wait.Wait()
	for index := range results {
		if errs[index] != nil {
			t.Fatalf("concurrent dispatch %d: %v", index, errs[index])
		}
		if results[index].Outcome != MergeOutcomeMerged || results[index].MergeCommit != testMergeCommit {
			t.Fatalf("concurrent dispatch %d = %+v", index, results[index])
		}
	}
	if fake.peakConcurrency() != 1 {
		t.Fatalf("concurrent provider merges = %d, want 1 (serialized per repository)", fake.peakConcurrency())
	}
	if fake.mergeEffects() != 1 || fake.calls() != 1 {
		t.Fatalf("effects = %d calls = %d, want exactly one merge", fake.mergeEffects(), fake.calls())
	}
}

// TestMergeClearsTheRequiredStatusOnlyAfterAVerifiedMerge proves the required
// merge-gate status stays pending through the gate and the dispatch, and is
// cleared through the durable outbox only once the merge is verified.
func TestMergeClearsTheRequiredStatusOnlyAfterAVerifiedMerge(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-status-clear", "run-status-clear")
	fixture.reachMergeReady(t)
	gate := fixture.reachMerging(t)

	if _, err := fixture.acts.MergeApprovedChange(context.Background(), LifecycleMergeDispatchInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	}); err != nil {
		t.Fatalf("MergeApprovedChange: %v", err)
	}
	for _, status := range fake.statusPublishes() {
		if status.State == forge.StatusSuccess {
			t.Fatal("the merge-gate status was cleared before the merge was recorded on the change")
		}
	}

	recorded, err := fixture.acts.RecordVerifiedMerge(context.Background(), LifecycleMergeRecordInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil {
		t.Fatalf("RecordVerifiedMerge: %v", err)
	}
	if recorded.State != LifecycleMerged || recorded.MergeCommit != testMergeCommit {
		t.Fatalf("recorded merge = %+v", recorded)
	}
	change := fixture.loadChange(t)
	if change.Lifecycle.Merge == nil || change.Lifecycle.Merge.Commit != testMergeCommit ||
		change.Lifecycle.Merge.OperationID != gate.OperationID {
		t.Fatalf("change merge record = %+v", change.Lifecycle.Merge)
	}
	statuses := fake.statusPublishes()
	if len(statuses) == 0 || statuses[len(statuses)-1].State != forge.StatusSuccess {
		t.Fatalf("merge-gate statuses = %+v, want a cleared status after the verified merge", statuses)
	}
	// The clear is delivered through the durable outbox and binds to the
	// approved head and the lifecycle's status context.
	cleared := statuses[len(statuses)-1]
	if cleared.CommitSHA != gate.Revision || cleared.Context != "esf/change-lifecycle" {
		t.Fatalf("cleared status = %+v, want head %s and context esf/change-lifecycle", cleared, gate.Revision)
	}
}

// ── Workflow integration ────────────────────────────────────────────────────

// mergeWorkflow starts the lifecycle with a provider-verified approval and the
// merge-capable fake, so the workflow reaches the merge gate.
func (f *lifecycleForgeFixture) mergeWorkflow(t *testing.T) (LifecycleResult, error) {
	t.Helper()
	f.withoutCI(t)
	return f.runMergeWorkflow(t)
}

func (f *lifecycleForgeFixture) runMergeWorkflow(t *testing.T) (LifecycleResult, error) {
	t.Helper()
	f.forge.reviews = []forge.Review{f.reviewFor("bob", forge.ReviewApprove)}
	env := f.newWorkflowEnv()
	f.mockChildSucceeds(t, env)
	return f.run(env, f.input())
}

func TestLifecycleWorkflowReachesMergedWithOneReceipt(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-wf-merged", "run-wf-merged")
	result, err := fixture.mergeWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleMerged {
		t.Fatalf("result state = %q, want MERGED (detail: %s)", result.State, result.Detail)
	}
	change := fixture.loadChange(t)
	if change.Lifecycle.Merge == nil || change.Lifecycle.Merge.Commit != testMergeCommit {
		t.Fatalf("change merge record = %+v", change.Lifecycle.Merge)
	}
	records := fixture.mergeOperations(t)
	if len(records) != 1 || records[0].State != MergeOperationMerged || records[0].Receipt == nil {
		t.Fatalf("operation records = %+v, want exactly one merged receipt", records)
	}
	if fake.calls() != 1 || fake.mergeEffects() != 1 {
		t.Fatalf("merge calls = %d effects = %d, want one each", fake.calls(), fake.mergeEffects())
	}
	// Merge is not completion by itself, but MERGED is the correct active state
	// after a verified merge while deploy remains U8.
	if change.Lifecycle.State != LifecycleMerged {
		t.Fatalf("change state = %q, want MERGED", change.Lifecycle.State)
	}
}

func TestLifecycleWorkflowBlocksADirectForgeMerge(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-wf-direct", "run-wf-direct")
	fake.setCandidate(func(candidate *forge.MergeCandidate) {
		candidate.Merged = true
		candidate.State = "merged"
		candidate.MergeCommit = testMergeCommit
		candidate.MergedBy = "a-human"
	})
	result, err := fixture.mergeWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleBlocked {
		t.Fatalf("result state = %q, want BLOCKED (detail: %s)", result.State, result.Detail)
	}
	if !strings.Contains(strings.ToLower(result.Detail), "revert") {
		t.Fatalf("external merge was not reported as requiring a revert: %s", result.Detail)
	}
	if fake.calls() != 0 {
		t.Fatal("the lifecycle dispatched a merge for a pull request somebody else merged")
	}
}

func TestLifecycleWorkflowBranchProtectionBlocks(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-wf-protection", "run-wf-protection")
	fake.setMergeFn(func(forge.MergeRequest, *fakeMergeForge) (forge.MergeReceipt, error) {
		return forge.MergeReceipt{}, &forge.HTTPStatusError{
			Method: http.MethodPut, Path: "/merge", StatusCode: http.StatusMethodNotAllowed,
			Body: "required status check is expected.",
		}
	})
	result, err := fixture.mergeWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleBlocked {
		t.Fatalf("result state = %q, want BLOCKED (detail: %s)", result.State, result.Detail)
	}
	if !strings.Contains(strings.ToLower(result.Detail), "protection") {
		t.Fatalf("branch-protection refusal was not named: %s", result.Detail)
	}
	if fake.calls() != 1 || fake.mergeEffects() != 0 {
		t.Fatalf("merge calls = %d effects = %d, want one refused attempt", fake.calls(), fake.mergeEffects())
	}
}

func TestLifecycleWorkflowProviderErrorStaysMergeReady(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-wf-provider", "run-wf-provider")
	fake.setMergeFn(func(forge.MergeRequest, *fakeMergeForge) (forge.MergeReceipt, error) {
		return forge.MergeReceipt{}, &forge.HTTPStatusError{
			Method: http.MethodPut, Path: "/merge", StatusCode: http.StatusForbidden,
			Body: "the token may not merge this pull request",
		}
	})
	result, err := fixture.mergeWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleMergeReady {
		t.Fatalf("result state = %q, want MERGE_READY (detail: %s)", result.State, result.Detail)
	}
	if fake.calls() != 1 {
		t.Fatalf("merge calls = %d, want one recorded attempt", fake.calls())
	}
	if got := fixture.state(t); got != LifecycleMergeReady {
		t.Fatalf("durable state = %q, want MERGE_READY", got)
	}
	records := fixture.mergeOperations(t)
	if len(records) != 1 || records[0].FailureClass != MergeFailureProviderError {
		t.Fatalf("operation records = %+v", records)
	}
}

func TestLifecycleWorkflowLostResponseReconcilesToMerged(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-wf-lost", "run-wf-lost")
	var attempts int32
	fake.setMergeFn(func(request forge.MergeRequest, fake *fakeMergeForge) (forge.MergeReceipt, error) {
		if atomic.AddInt32(&attempts, 1) == 1 {
			fake.mu.Lock()
			fake.candidate.Merged = true
			fake.candidate.State = "merged"
			fake.candidate.MergeCommit = testMergeCommit
			fake.effects++
			fake.mu.Unlock()
			return forge.MergeReceipt{}, errors.New("forge: PUT /pulls/41/merge: transport error: timeout")
		}
		return fake.receipt(request, true), nil
	})
	result, err := fixture.mergeWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleMerged {
		t.Fatalf("result state = %q, want MERGED after reconciliation (detail: %s)", result.State, result.Detail)
	}
	if fake.mergeEffects() != 1 {
		t.Fatalf("merge effects = %d, want exactly one", fake.mergeEffects())
	}
	records := fixture.mergeOperations(t)
	if len(records) != 1 || records[0].State != MergeOperationMerged || records[0].Receipt == nil {
		t.Fatalf("operation records = %+v", records)
	}
	if got := fixture.state(t); got != LifecycleMerged {
		t.Fatalf("durable state = %q, want MERGED", got)
	}
}

func TestLifecycleWorkflowConflictReturnsToReview(t *testing.T) {
	fixture, _ := newMergeForgeFixture(t, "change-wf-conflict", "run-wf-conflict")
	fixture.delivery.Forge.(*fakeMergeForge).setMergeFn(func(forge.MergeRequest, *fakeMergeForge) (forge.MergeReceipt, error) {
		fixture.delivery.Forge.(*fakeMergeForge).setCandidate(func(candidate *forge.MergeCandidate) {
			candidate.Mergeable = false
			candidate.MergeableState = "dirty"
		})
		return forge.MergeReceipt{}, fmt.Errorf("%w: the pull request has a merge conflict", forge.ErrMergeNotConfirmed)
	})
	result, err := fixture.mergeWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleReview {
		t.Fatalf("result state = %q, want REVIEW for rework (detail: %s)", result.State, result.Detail)
	}
	if got := fixture.state(t); got != LifecycleReview {
		t.Fatalf("durable state = %q, want REVIEW", got)
	}
}

func TestLifecycleWorkflowClosedPullRequestReturnsToReview(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-wf-closed", "run-wf-closed")
	fake.setCandidate(func(candidate *forge.MergeCandidate) {
		candidate.State = "closed"
		candidate.Mergeable = false
		candidate.MergeableState = "dirty"
	})
	result, err := fixture.mergeWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleReview {
		t.Fatalf("result state = %q, want REVIEW for rework (detail: %s)", result.State, result.Detail)
	}
	if !strings.Contains(strings.ToLower(result.Detail), "closed") {
		t.Fatalf("closed pull request reason was not recorded: %s", result.Detail)
	}
	if got := fixture.state(t); got != LifecycleReview {
		t.Fatalf("durable state = %q, want REVIEW", got)
	}
}

// ── Signed external merge executor ──────────────────────────────────────────

// fakeSignedMergeExecutor is the external executor the factory signs for. It
// verifies the signature before performing one idempotent merge per operation
// id, exactly as the connector contract requires.
type fakeSignedMergeExecutor struct {
	mu       sync.Mutex
	key      []byte
	requests []forge.SignedMergeRequest
	receipts map[string]forge.MergeReceipt
	failErr  error
	// failAfterEffect models a provider that merged and then lost the
	// response: the receipt is stored and the effect counted before the error.
	failAfterEffect error
	effects         int
}

func newFakeSignedMergeExecutor(key []byte) *fakeSignedMergeExecutor {
	return &fakeSignedMergeExecutor{key: key, receipts: map[string]forge.MergeReceipt{}}
}

func (f *fakeSignedMergeExecutor) Name() string { return "external-merge-executor" }

func (f *fakeSignedMergeExecutor) Capabilities() forge.MergeExecutorCapabilities {
	return forge.MergeExecutorCapabilities{RequestMerge: true, ReadReceipt: true}
}

func (f *fakeSignedMergeExecutor) RequestMerge(_ context.Context, signed forge.SignedMergeRequest) (forge.MergeReceipt, error) {
	if err := forge.VerifySignedMergeRequest(f.key, signed); err != nil {
		return forge.MergeReceipt{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, signed)
	if f.failErr != nil {
		return forge.MergeReceipt{}, f.failErr
	}
	request := signed.Request
	receipt := forge.MergeReceipt{
		Provider:       request.PullRequest.Provider,
		OperationID:    request.OperationID,
		ChangeID:       request.ChangeID,
		PullRequest:    request.PullRequest,
		MergeCommit:    testMergeCommit,
		ObservedHead:   request.ApprovedHead,
		MergedAt:       time.Now().UTC(),
		Verified:       true,
		Verification:   "executor-readback",
		ArtifactDigest: request.ArtifactDigest,
		PolicyDigest:   request.PolicyDigest,
	}
	f.receipts[request.OperationID] = receipt
	f.effects++
	if f.failAfterEffect != nil {
		err := f.failAfterEffect
		f.failAfterEffect = nil
		return forge.MergeReceipt{}, err
	}
	return receipt, nil
}

func (f *fakeSignedMergeExecutor) ReadMergeReceipt(_ context.Context, query forge.MergeReceiptQuery) (forge.MergeReceipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	receipt, ok := f.receipts[query.OperationID]
	if !ok {
		return forge.MergeReceipt{}, fmt.Errorf("%w: no receipt for %s", forge.ErrMergeReceiptNotFound, query.OperationID)
	}
	return receipt, nil
}

func (f *fakeSignedMergeExecutor) mergeEffects() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.effects
}

func (f *fakeSignedMergeExecutor) signedRequests() []forge.SignedMergeRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]forge.SignedMergeRequest(nil), f.requests...)
}

// TestSignedMergeAdapterSignsAndValidatesTheReceipt proves the factory-side
// adapter signs one request and refuses a receipt that does not bind to it.
func TestSignedMergeAdapterSignsAndValidatesTheReceipt(t *testing.T) {
	key := []byte(strings.Repeat("k", 40))
	executor := newFakeSignedMergeExecutor(key)
	adapter := &SignedMergeAdapter{Executor: executor, SigningKey: key}
	request := mergeExecutorTestRequestForFactory("merge-op-signed", testSHA)

	receipt, err := adapter.Merge(context.Background(), request)
	if err != nil {
		t.Fatalf("signed adapter merge: %v", err)
	}
	if !receipt.Verified || receipt.OperationID != request.OperationID {
		t.Fatalf("signed receipt = %+v", receipt)
	}
	signed := executor.signedRequests()
	if len(signed) != 1 || signed[0].Request.OperationID != request.OperationID {
		t.Fatalf("signed requests = %+v", signed)
	}
	if strings.Contains(fmt.Sprintf("%+v", adapter), string(key)) {
		t.Fatal("the signed adapter value contains the signing key")
	}
}

// mergeExecutorTestRequestForFactory builds one merge request for the factory
// tests.
func mergeExecutorTestRequestForFactory(operationID, head string) forge.MergeRequest {
	return forge.MergeRequest{
		ChangeID:       "change-signed",
		ArtifactDigest: "sha256:" + strings.Repeat("a", 64),
		ApprovedHead:   head,
		PolicyDigest:   "sha256:" + strings.Repeat("b", 64),
		OperationID:    operationID,
		PullRequest: forge.PullRequestIdentity{
			Provider: forge.ProviderGitHub, Repository: "acme/service", Number: 41,
			Branch: "esf/change-signed", BaseBranch: "main", HeadSHA: head,
		},
		Nonce:    "nonce-signed",
		IssuedAt: time.Now().UTC(),
	}
}

// TestLifecycleWorkflowMergesThroughTheSignedExecutor proves the lifecycle can
// merge through the generic signed executor while the first-party adapter still
// supplies publication and the pre-merge candidate read.
func TestLifecycleWorkflowMergesThroughTheSignedExecutor(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-wf-signed", "run-wf-signed")
	// The candidate source stays the first-party fake; only the merge effect is
	// delegated to the signed executor.
	key := []byte(strings.Repeat("k", 40))
	executor := newFakeSignedMergeExecutor(key)
	signed := &SignedMergeAdapter{Executor: executor, Candidate: fake, SigningKey: key}
	fixture.delivery.Forge = WithMergeAdapter(fake, signed)
	fixture.rebuildActs(t)

	result, err := fixture.mergeWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleMerged {
		t.Fatalf("result state = %q, want MERGED (detail: %s)", result.State, result.Detail)
	}
	if fake.calls() != 0 {
		t.Fatalf("the first-party merge transport was used %d time(s) instead of the executor", fake.calls())
	}
	signedRequests := executor.signedRequests()
	if len(signedRequests) != 1 {
		t.Fatalf("signed executor requests = %d, want 1", len(signedRequests))
	}
	if signedRequests[0].Request.PullRequest.HeadSHA != testSHA || signedRequests[0].Request.ApprovedHead != testSHA {
		t.Fatalf("signed request = %+v, want the approved head", signedRequests[0].Request)
	}
	records := fixture.mergeOperations(t)
	if len(records) != 1 || records[0].State != MergeOperationMerged || records[0].Receipt == nil ||
		records[0].Receipt.Verification != "executor-readback" {
		t.Fatalf("operation records = %+v", records)
	}
}

// TestMergeProviderFailureLeaksNoCredential proves a provider failure that
// embeds credential material is redacted before it can reach workflow history or
// a durable merge record.
func TestMergeProviderFailureLeaksNoCredential(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-merge-secret", "run-merge-secret")
	const secret = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
	fake.setMergeFn(func(forge.MergeRequest, *fakeMergeForge) (forge.MergeReceipt, error) {
		return forge.MergeReceipt{}, &forge.HTTPStatusError{
			Method: http.MethodPut, Path: "/merge", StatusCode: http.StatusForbidden,
			Body: "rejected token " + secret,
		}
	})
	result, err := fixture.mergeWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleMergeReady {
		t.Fatalf("result state = %q, want MERGE_READY (detail: %s)", result.State, result.Detail)
	}
	if strings.Contains(result.Detail, secret) || strings.Contains(result.Detail, secret[4:20]) {
		t.Fatalf("workflow result leaked a credential: %s", result.Detail)
	}
	if err := filepath.WalkDir(fixture.root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() {
			return walkErr
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if strings.Contains(string(data), secret) || strings.Contains(string(data), secret[4:20]) {
			t.Fatalf("credential material was stored in %s", path)
		}
		return nil
	}); err != nil {
		t.Fatalf("walk durable lifecycle files: %v", err)
	}
}

// TestMergeGateAcceptsAPolicyAutoApproval proves a low-risk tier the operator
// policy permits to act unattended satisfies the gate without a human approval
// record, and merges once.
func TestMergeGateAcceptsAPolicyAutoApproval(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-auto-merge", "run-auto-merge")
	// Replace the captured source patch with a docs-only one and re-evaluate
	// the enforceable tier: the policy then permits the unattended path.
	fixture.writePatch(t, lifecycleDocsPatch)
	if _, err := fixture.acts.EvaluateChangeRisk(context.Background(), LifecycleRiskInput{
		ChangeID: fixture.changeID, RunID: fixture.runID,
	}); err != nil {
		t.Fatalf("re-evaluate risk: %v", err)
	}
	triage, err := fixture.triage.Load(fixture.changeID)
	if err != nil {
		t.Fatalf("load triage: %v", err)
	}
	if triage.Enforced == nil || !triage.Enforced.AutoApprove || triage.Enforced.RequiredApprovals != 0 {
		t.Fatalf("fixture policy did not permit the unattended path: %+v", triage.Enforced)
	}
	fixture.advanceToReview(t)
	fixture.publish(t)
	auto, err := fixture.acts.RecordPolicyApproval(context.Background(), LifecyclePolicyApprovalInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("RecordPolicyApproval: %v", err)
	}
	if !auto.Applied || auto.State != LifecycleMergeReady {
		t.Fatalf("policy auto-approval = %+v", auto)
	}
	if _, err := fixture.acts.PromoteReviewPullRequest(context.Background(), LifecyclePromoteInput{ChangeID: fixture.changeID}); err != nil {
		t.Fatalf("promote: %v", err)
	}
	gate, err := fixture.acts.EvaluateMergeGate(context.Background(), LifecycleMergeGateInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("EvaluateMergeGate: %v", err)
	}
	if !gate.Satisfied || gate.RequiredApprovals != 0 || len(gate.ApprovalIDs) != 0 {
		t.Fatalf("gate = %+v, want a satisfied unattended merge", gate)
	}
	if _, err := fixture.acts.AdvanceLifecycle(context.Background(), LifecycleAdvanceInput{
		ChangeID: fixture.changeID,
		Path:     []ChangeState{LifecycleMergeReady, LifecycleMerging},
		Actor:    LifecycleSystemActor,
		Reason:   "test unattended merge dispatch",
	}); err != nil {
		t.Fatalf("advance to merging: %v", err)
	}
	dispatched, err := fixture.acts.MergeApprovedChange(context.Background(), LifecycleMergeDispatchInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil {
		t.Fatalf("MergeApprovedChange: %v", err)
	}
	if dispatched.Outcome != MergeOutcomeMerged {
		t.Fatalf("dispatch = %+v, want merged", dispatched)
	}
	if fake.mergeEffects() != 1 {
		t.Fatalf("merge effects = %d, want one", fake.mergeEffects())
	}
}

// TestSignedExecutorLostResponseReconcilesByReceipt proves the reconciling read
// prefers the executor's receipt by operation id: a lost response does not cause
// a second merge request, and exactly one effect and one receipt result.
func TestSignedExecutorLostResponseReconcilesByReceipt(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-wf-signed-lost", "run-wf-signed-lost")
	key := []byte(strings.Repeat("k", 40))
	executor := newFakeSignedMergeExecutor(key)
	executor.failAfterEffect = errors.New("executor: response lost after the merge")
	signed := &SignedMergeAdapter{Executor: executor, Candidate: fake, SigningKey: key}
	fixture.delivery.Forge = WithMergeAdapter(fake, signed)
	fixture.rebuildActs(t)

	result, err := fixture.mergeWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleMerged {
		t.Fatalf("result state = %q, want MERGED after receipt reconciliation (detail: %s)", result.State, result.Detail)
	}
	if executor.mergeEffects() != 1 {
		t.Fatalf("executor effects = %d, want exactly one", executor.mergeEffects())
	}
	if len(executor.signedRequests()) != 1 {
		t.Fatalf("executor requests = %d, want one dispatch (the reconcile reads the receipt)", len(executor.signedRequests()))
	}
	records := fixture.mergeOperations(t)
	if len(records) != 1 || records[0].State != MergeOperationMerged || records[0].Receipt == nil {
		t.Fatalf("operation records = %+v", records)
	}
}

// TestMergeGateRejectsAChangedPolicy proves a policy edited after intake
// invalidates the approval the change was merging under: the gate refuses and
// never dispatches.
func TestMergeGateRejectsAChangedPolicy(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-gate-policy", "run-gate-policy")
	fixture.reachMergeReady(t)
	// Reload the operator policy with a different, still-valid definition.
	cfg := riskTestConfig()
	changed := riskTestPolicy()
	changed.ApprovalLifetime = tomlx.FromStd(48 * time.Hour)
	cfg.Policies["standard"] = changed
	cfg.Storage.DataDir = fixture.root
	registerOperatorRiskPolicies(cfg)

	gate, err := fixture.acts.EvaluateMergeGate(context.Background(), LifecycleMergeGateInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("EvaluateMergeGate: %v", err)
	}
	if gate.Satisfied {
		t.Fatal("the merge gate accepted a change whose risk policy changed after intake")
	}
	if gate.Outcome != MergeGateStaleApproval || gate.State != LifecycleNeedsHuman {
		t.Fatalf("gate = %+v, want stale-approval at NEEDS_HUMAN", gate)
	}
	if fake.calls() != 0 {
		t.Fatalf("a changed policy still dispatched %d merge(s)", fake.calls())
	}
}
