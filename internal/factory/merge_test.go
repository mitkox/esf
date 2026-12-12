package factory

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
	// requireGateStatusSuccess models a branch protection rule that requires
	// the lifecycle's merge-gate status context before the merge is allowed.
	requireGateStatusSuccess bool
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
	if f.requireGateStatusSuccess && !f.hasGateSuccess(request.PullRequest.HeadSHA) {
		// The provider refuses the merge under its branch protection rules.
		return forge.MergeReceipt{}, &forge.HTTPStatusError{
			Method: http.MethodPut, Path: "/merge", StatusCode: http.StatusMethodNotAllowed,
			Body: "2 of 3 required status checks are expected.",
		}
	}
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

// hasGateSuccess reports whether the required merge-gate status for the head is
// currently success. It reads the base fake's status list.
func (f *fakeMergeForge) hasGateSuccess(head string) bool {
	f.fakeLifecycleForge.mu.Lock()
	defer f.fakeLifecycleForge.mu.Unlock()
	for index := len(f.fakeLifecycleForge.statuses) - 1; index >= 0; index-- {
		status := f.fakeLifecycleForge.statuses[index]
		if status.Context != "esf/change-lifecycle" || status.CommitSHA != head {
			continue
		}
		return status.State == forge.StatusSuccess
	}
	return false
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
	if _, err := base.ci.Ingest(context.Background(), forge.CIExpectation{
		Repository: base.repository, Commit: triage.Head, CheckContext: base.delivery.CheckContext,
	}, base.signedCIResult(triage.Head, forge.CIConclusionSuccess)); err != nil {
		t.Fatal(err)
	}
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
	return f.approveAndPromote(t)
}

func (f *lifecycleForgeFixture) approveAndPromote(t *testing.T) ApprovalRecord {
	t.Helper()
	f.forge.reviews = []forge.Review{f.reviewFor("bob", forge.ReviewApprove)}
	poll, err := f.acts.PollReviewDecisions(context.Background(), LifecycleDecisionPollInput{ChangeID: f.changeID})
	if err != nil || len(poll.ApprovalIDs) != 1 {
		t.Fatalf("poll fixture review = %+v, error %v", poll, err)
	}
	record, err := f.approvals.Load(f.changeID, poll.ApprovalIDs[0])
	if err != nil {
		t.Fatal(err)
	}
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

func TestMergeGateRejectsACurrentChangesRequested(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-gate-reject", "run-gate-reject")
	fixture.reachMergeReady(t)
	// One human approved; a second current decision asks for changes. The
	// rejection must block the merge even though the approval requirement is
	// met, because a changes-requested review has not accepted the artifact.
	reject := fixture.approvalRecord(t)
	reject.ApprovalID = "approval-carol-reject"
	reject.Actor.ID = "carol@example.org"
	reject.Decision = ApprovalDecisionReject
	reject.Nonce = "nonce-carol"
	reject.Reason = "please rework the retry policy"
	fixture.appendApproval(t, reject)

	gate, err := fixture.acts.EvaluateMergeGate(context.Background(), LifecycleMergeGateInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("EvaluateMergeGate: %v", err)
	}
	if gate.Satisfied {
		t.Fatal("the merge gate accepted a change with a current changes-requested decision")
	}
	if gate.Outcome != MergeGatePolicyRefused || gate.State != LifecycleNeedsHuman {
		t.Fatalf("gate = %+v, want a rejected gate at NEEDS_HUMAN", gate)
	}
	if fake.calls() != 0 {
		t.Fatalf("the gate dispatched %d merge(s) despite a rejection", fake.calls())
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

func TestMergeRechecksEachHumanAtGateAndDispatch(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*lifecycleForgeFixture)
		want   string
	}{
		{"missing review", func(f *lifecycleForgeFixture) { f.forge.reviews = nil }, MergeGateStaleApproval},
		{"dismissed review", func(f *lifecycleForgeFixture) {
			f.forge.reviews[0].Decision = forge.ReviewDismissed
			f.forge.reviews[0].Verified = false
		}, MergeGateStaleApproval},
		{"replacement review by same actor", func(f *lifecycleForgeFixture) {
			f.forge.reviews[0].ReviewID = "another-review"
		}, MergeGateStaleApproval},
		{"superseded review", func(f *lifecycleForgeFixture) {
			f.forge.reviews[0].Superseded = true
			f.forge.reviews[0].Verified = false
		}, MergeGateStaleApproval},
		{"newer rejection", func(f *lifecycleForgeFixture) {
			f.forge.reviews[0].Superseded = true
			f.forge.reviews[0].Verified = false
			rejection := f.reviewFor("bob", forge.ReviewReject)
			rejection.ReviewID = "newer-rejection"
			f.forge.reviews = append(f.forge.reviews, rejection)
		}, MergeGatePolicyRefused},
		{"forge approver downgraded", func(f *lifecycleForgeFixture) {
			f.forge.permissions["bob"] = forge.PermissionFact{
				Provider: forge.ProviderGitHub, Repository: f.repository, Actor: "bob",
				AccountType: ApprovalAccountUser, Verified: true, Permission: forge.PermissionRead,
			}
		}, MergeGateStaleApproval},
		{"Teams approver removed", func(f *lifecycleForgeFixture) {
			f.forge.permissions["carol"] = forge.PermissionFact{
				Provider: forge.ProviderGitHub, Repository: f.repository, Actor: "carol",
				Verified: true, Permission: forge.PermissionNone,
			}
		}, MergeGateStaleApproval},
		{"permission unavailable", func(f *lifecycleForgeFixture) {
			f.forge.readPermissionErr = errors.New("provider unavailable")
		}, MergeGateCandidateUnavailable},
		{"reviews unavailable", func(f *lifecycleForgeFixture) {
			f.forge.readReviewsErr = errors.New("provider unavailable")
		}, MergeGateCandidateUnavailable},
		{"missing review capability", func(f *lifecycleForgeFixture) {
			f.forge.provider.ReadReviews = false
		}, MergeGateCandidateUnavailable},
		{"missing permission capability", func(f *lifecycleForgeFixture) {
			f.forge.provider.ReadPermission = false
		}, MergeGateCandidateUnavailable},
	} {
		for _, stage := range []string{"gate", "dispatch"} {
			t.Run(stage+"/"+tc.name, func(t *testing.T) {
				f, fake := newMergeForgeFixture(t, "change-current-human", "run-current-human")
				f.advanceToReview(t)
				f.publish(t)
				f.writeTriage(t, func(triage *RiskTriageRecord) { triage.Enforced.RequiredApprovals = 2 })
				chat, err := f.acts.RecordChatDecision(context.Background(), LifecycleChatDecisionInput{
					ChangeID: f.changeID, Decision: f.chatDecision(t, "carol"),
				})
				if err != nil || !chat.Recorded {
					t.Fatalf("record Teams approval = %+v, error %v", chat, err)
				}
				pending, err := f.acts.ApplyLifecycleDecision(context.Background(), LifecycleDecisionInput{
					ChangeID: f.changeID, ActionID: chat.ApprovalID, ExpectedState: LifecycleReview,
				})
				if err != nil || !pending.Pending {
					t.Fatalf("first approval = %+v, error %v", pending, err)
				}
				f.approveAndPromote(t)
				if stage == "gate" {
					tc.change(f)
					gate, err := f.acts.EvaluateMergeGate(context.Background(), LifecycleMergeGateInput{ChangeID: f.changeID})
					if err != nil || gate.Satisfied || gate.Outcome != tc.want || gate.Reason == "" {
						t.Fatalf("gate = %+v, error %v, want %s", gate, err, tc.want)
					}
				} else {
					gate := f.reachMerging(t)
					tc.change(f)
					dispatch, err := f.acts.MergeApprovedChange(context.Background(), LifecycleMergeDispatchInput{
						ChangeID: f.changeID, OperationID: gate.OperationID,
					})
					if err != nil || dispatch.Outcome != tc.want || dispatch.Reason == "" {
						t.Fatalf("dispatch = %+v, error %v, want %s", dispatch, err, tc.want)
					}
				}
				statuses := fake.statusPublishes()
				if fake.calls() != 0 || len(statuses) == 0 || statuses[len(statuses)-1].State == forge.StatusSuccess {
					t.Fatalf("merge calls = %d, statuses = %+v", fake.calls(), statuses)
				}
			})
		}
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
	if request.OperationID != gate.OperationID || request.ApprovedHead != gate.Revision || request.BaseSHA != gate.BaseSHA ||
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
	fixture.delivery.StatusContext = "different/after-restart"
	fixture.rebuildActs(t)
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
	// The gate turned the required status green before dispatch; a definitive
	// provider refusal turns it red with the recorded reason.
	statuses := fake.statusPublishes()
	if len(statuses) == 0 || statuses[len(statuses)-1].State != forge.StatusFailure || statuses[len(statuses)-1].Context != gate.StatusContext {
		t.Fatalf("the merge-gate status was not demoted after a refused merge: %+v", statuses)
	}
	if !strings.Contains(strings.ToLower(statuses[len(statuses)-1].Description), "provider") {
		t.Fatalf("the demoted status does not name the refusal: %+v", statuses[len(statuses)-1])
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

// TestMergeLostResponseReconcilesToOneEffectAndAnExternalMerge proves a lost
// dispatch answer is reconciled to exactly one external effect. The provider's
// later answer is a pre-existing receipt, which is not this lifecycle's merge:
// it is recorded as an external merge with a required revert (H4).
func TestMergeLostResponseReconcilesToOneEffectAndAnExternalMerge(t *testing.T) {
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
	if reconciled.Outcome != MergeOutcomeExternalMerge || reconciled.State != LifecycleBlocked {
		t.Fatalf("reconcile = %+v, want the pre-existing merge classified as external at BLOCKED", reconciled)
	}
	if !reconciled.RevertRequired || !reconciled.DeployBlocked || reconciled.MergeCommit != testMergeCommit {
		t.Fatalf("pre-existing merge evidence = %+v, want revert and deploy block", reconciled)
	}
	if fake.mergeEffects() != 1 {
		t.Fatalf("merge effects = %d, want exactly one", fake.mergeEffects())
	}
	records := fixture.mergeOperations(t)
	if len(records) != 1 || records[0].State != MergeOperationExternal || !records[0].RevertRequired || !records[0].DeployBlocked {
		t.Fatalf("operation records after reconcile = %+v", records)
	}
	if records[0].Receipt == nil || records[0].Receipt.MergeCommit != testMergeCommit || !records[0].Receipt.PreExisting {
		t.Fatalf("reconciled receipt = %+v", records[0].Receipt)
	}
}

func TestMergeReconcileRetriesOnlyAfterTheProviderReportsNoMerge(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-reconcile-retry", "run-reconcile-retry")
	fixture.reachMergeReady(t)
	gate := fixture.reachMerging(t)
	fake.requireGateStatusSuccess = true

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
	// A temporary permission outage withdraws the original success. The
	// next reconciliation must restore it before protected dispatch.
	fixture.forge.readPermissionErr = errors.New("permission service unavailable")
	refused, err := fixture.acts.ReconcileMergeOperation(t.Context(), LifecycleMergeReconcileInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil || refused.Outcome != MergeOutcomeRefused || fake.calls() != 1 || fake.hasGateSuccess(gate.Revision) {
		t.Fatalf("permission outage = %+v, %v, statuses=%+v", refused, err, fake.statusPublishes())
	}
	fixture.forge.readPermissionErr = nil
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
	if got := fake.requestedMerges()[1].BaseSHA; got != gate.BaseSHA {
		t.Fatalf("retry sent base %q, want %q", got, gate.BaseSHA)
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

// TestMergePublishesTheGateStatusBeforeDispatch proves the required merge-gate
// status is set to success through the durable outbox when every gate condition
// holds, before the merge is dispatched, so branch protection that requires the
// context can permit the verified merge (H2).
func TestMergePublishesTheGateStatusBeforeDispatch(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-status-clear", "run-status-clear")
	fixture.reachMergeReady(t)

	// evaluateOnly: the gate is satisfied, nothing is dispatched yet.
	gate, err := fixture.acts.EvaluateMergeGate(context.Background(), LifecycleMergeGateInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("EvaluateMergeGate: %v", err)
	}
	if !gate.Satisfied {
		t.Fatalf("merge gate not satisfied: %+v", gate)
	}
	if fake.calls() != 0 {
		t.Fatal("evaluating the gate dispatched a merge")
	}
	statuses := fake.statusPublishes()
	if len(statuses) == 0 || statuses[len(statuses)-1].State != forge.StatusSuccess {
		t.Fatalf("the gate did not publish the required success status before dispatch: %+v", statuses)
	}
	if statuses[len(statuses)-1].CommitSHA != gate.Revision || statuses[len(statuses)-1].Context != "esf/change-lifecycle" {
		t.Fatalf("gate success status = %+v, want head %s and context esf/change-lifecycle", statuses[len(statuses)-1], gate.Revision)
	}

	// Advance exactly as the workflow does and dispatch.
	if _, err := fixture.acts.AdvanceLifecycle(context.Background(), LifecycleAdvanceInput{
		ChangeID: fixture.changeID,
		Path:     []ChangeState{LifecycleMergeReady, LifecycleMerging},
		Actor:    LifecycleSystemActor,
		Reason:   "test merge dispatch",
	}); err != nil {
		t.Fatalf("advance to merging: %v", err)
	}
	if _, err := fixture.acts.MergeApprovedChange(context.Background(), LifecycleMergeDispatchInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	}); err != nil {
		t.Fatalf("MergeApprovedChange: %v", err)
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
	statuses = fake.statusPublishes()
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
	// The gate published success before dispatch; the definitive refusal turns
	// the required status red with the reason.
	statuses := fake.statusPublishes()
	if len(statuses) == 0 || statuses[len(statuses)-1].State != forge.StatusFailure {
		t.Fatalf("branch protection left the merge-gate status green: %+v", statuses)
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

// TestLifecycleWorkflowLostResponseBlocksForRevert proves the dispatch/
// reconcile race records what the provider can prove: a pre-existing merge is
// external, deploy is blocked and a revert is required. It is never reported as
// the lifecycle's own successful merge (H4).
func TestLifecycleWorkflowLostResponseBlocksForRevert(t *testing.T) {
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
	if result.State != LifecycleBlocked {
		t.Fatalf("result state = %q, want BLOCKED for the pre-existing merge (detail: %s)", result.State, result.Detail)
	}
	if !strings.Contains(strings.ToLower(result.Detail), "revert") {
		t.Fatalf("pre-existing merge was not reported as requiring a revert: %s", result.Detail)
	}
	if fake.mergeEffects() != 1 {
		t.Fatalf("merge effects = %d, want exactly one", fake.mergeEffects())
	}
	records := fixture.mergeOperations(t)
	if len(records) != 1 || records[0].State != MergeOperationExternal || !records[0].RevertRequired || !records[0].DeployBlocked {
		t.Fatalf("operation records = %+v", records)
	}
	if got := fixture.state(t); got != LifecycleBlocked {
		t.Fatalf("durable state = %q, want BLOCKED", got)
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
	// preExisting marks every receipt as a merge this operation did not
	// perform.
	preExisting bool
	// tamperReceipt mutates the stored receipt, so a reconciling read can be
	// tested against a receipt that does not bind to the operation.
	tamperReceipt func(*forge.MergeReceipt)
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
		PreExisting:    f.preExisting,
	}
	if f.tamperReceipt != nil {
		f.tamperReceipt(&receipt)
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
// adapter signs one request and refuses a receipt that does not bind to it. It
// also checks real credential containment: the signing key is absent from JSON
// encoding, formatted output and every error the adapter can return (L3).
func TestSignedMergeAdapterSignsAndValidatesTheReceipt(t *testing.T) {
	key := []byte(strings.Repeat("k", 40))
	executor := newFakeSignedMergeExecutor(key)
	adapter := NewSignedMergeAdapter(executor, nil, key)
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
	// Real retention/leakage: a JSON encoding of the adapter and every
	// formatted representation must not carry the key.
	encoded, err := json.Marshal(adapter)
	if err != nil {
		t.Fatalf("encode signed adapter: %v", err)
	}
	for _, rendered := range []string{
		string(encoded),
		fmt.Sprintf("%v", adapter),
		fmt.Sprintf("%+v", adapter),
		fmt.Sprintf("%#v", adapter),
	} {
		if strings.Contains(rendered, string(key)) ||
			strings.Contains(rendered, base64.StdEncoding.EncodeToString(key)) ||
			strings.Contains(rendered, hex.EncodeToString(key)) {
			t.Fatalf("the signed adapter rendered credential material: %s", rendered)
		}
	}
	// An adapter whose executor rejects the signature must not echo the key.
	wrongKeyExecutor := newFakeSignedMergeExecutor([]byte(strings.Repeat("w", 40)))
	badAdapter := NewSignedMergeAdapter(wrongKeyExecutor, nil, key)
	if _, err := badAdapter.Merge(context.Background(), request); err == nil {
		t.Fatal("a signature signed with the wrong key was accepted")
	} else if strings.Contains(err.Error(), string(key)) {
		t.Fatalf("the adapter error leaked the signing key: %v", err)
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
	signed := NewSignedMergeAdapter(executor, fake, key)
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
	signed := NewSignedMergeAdapter(executor, fake, key)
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

// ── U7 remediation: dry run, gate status, external merges, cancellation ──────

// runMergeWorkflowWith starts the lifecycle review flow with the merge-capable
// fake and one extra input mutation, so a test can select dry_run.
func (f *lifecycleForgeFixture) runMergeWorkflowWith(t *testing.T, mutate func(*LifecycleWorkflowInput)) (LifecycleResult, error) {
	t.Helper()
	f.withoutCI(t)
	f.forge.reviews = []forge.Review{f.reviewFor("bob", forge.ReviewApprove)}
	env := f.newWorkflowEnv()
	f.mockChildSucceeds(t, env)
	in := f.input()
	if mutate != nil {
		mutate(&in)
	}
	return f.run(env, in)
}

// TestMergeDryRunRecordsTheIntendedOperationAndDispatchesNothing proves
// dry_run wires through the merge path: the gate is evaluated and the intended
// operation and audit are recorded, no provider merge is dispatched, no success
// status is published, and the change stays MERGE_READY (H1).
func TestMergeDryRunRecordsTheIntendedOperationAndDispatchesNothing(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-wf-dry-run", "run-wf-dry-run")
	result, err := fixture.runMergeWorkflowWith(t, func(in *LifecycleWorkflowInput) { in.DryRun = true })
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleMergeReady {
		t.Fatalf("result state = %q, want MERGE_READY in dry_run (detail: %s)", result.State, result.Detail)
	}
	if !strings.Contains(strings.ToLower(result.Detail), "dry_run") {
		t.Fatalf("dry-run result does not name the mode: %s", result.Detail)
	}
	if fake.calls() != 0 || fake.mergeEffects() != 0 {
		t.Fatalf("dry_run dispatched a merge: calls = %d effects = %d", fake.calls(), fake.mergeEffects())
	}
	records := fixture.mergeOperations(t)
	if len(records) != 1 || records[0].State != MergeOperationDryRun || !records[0].DeployBlocked {
		t.Fatalf("dry-run operation records = %+v, want one deploy-blocked %q receipt", records, MergeOperationDryRun)
	}
	if records[0].Receipt != nil {
		t.Fatalf("dry-run receipt claims a provider receipt: %+v", records[0].Receipt)
	}
	// No status is cleared by a dry run: the required context stays as the
	// publication left it.
	for _, status := range fake.statusPublishes() {
		if status.State == forge.StatusSuccess {
			t.Fatalf("dry_run published a success status: %+v", status)
		}
	}
	// The dry-run intent is durable audit evidence.
	audit, err := ReadChangeAudit(fixture.root, fixture.changeID)
	if err != nil {
		t.Fatalf("read change audit: %v", err)
	}
	var audited bool
	for _, entry := range audit {
		if entry.Outcome == mergeAuditOutcomeDryRun && entry.ActionID == records[0].OperationID {
			audited = true
		}
	}
	if !audited {
		t.Fatalf("dry-run operation was not audited: %+v", audit)
	}

	// Defense in depth: a caller that reaches the dispatch activity in dry-run
	// mode is refused rather than merged.
	if _, err := fixture.acts.AdvanceLifecycle(context.Background(), LifecycleAdvanceInput{
		ChangeID: fixture.changeID,
		Path:     []ChangeState{LifecycleMergeReady, LifecycleMerging},
		Actor:    LifecycleSystemActor,
		Reason:   "test dry-run dispatch refusal",
	}); err != nil {
		t.Fatalf("advance to merging: %v", err)
	}
	refused, err := fixture.acts.MergeApprovedChange(context.Background(), LifecycleMergeDispatchInput{
		ChangeID: fixture.changeID, OperationID: records[0].OperationID, DryRun: true,
	})
	if err != nil {
		t.Fatalf("MergeApprovedChange: %v", err)
	}
	if refused.Outcome == MergeOutcomeMerged || fake.calls() != 0 {
		t.Fatalf("a dry-run dispatch reached the provider: %+v", refused)
	}
}

// TestMergeGateSuccessStatusSatisfiesBranchProtection proves the gate sets the
// required status to success before dispatch: a branch protection rule that
// requires the lifecycle context then permits the merge it was configured to
// require (H2).
func TestMergeGateSuccessStatusSatisfiesBranchProtection(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-wf-protection-required", "run-wf-protection-required")
	fake.mu.Lock()
	fake.requireGateStatusSuccess = true
	fake.mu.Unlock()

	result, err := fixture.mergeWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleMerged {
		t.Fatalf("result state = %q, want MERGED when the gate status satisfies branch protection (detail: %s) statuses: %+v", result.State, result.Detail, fake.statusPublishes())
	}
	if fake.calls() != 1 || fake.mergeEffects() != 1 {
		t.Fatalf("merge calls = %d effects = %d, want one each", fake.calls(), fake.mergeEffects())
	}
}

// TestMergeLostSuccessWriteIsRepairedAfterTheMerge proves a merge whose gate
// success status was lost is repaired by the verified merge path: the durable
// outbox re-publishes and delivers the success status (H2).
func TestMergeLostSuccessWriteIsRepairedAfterTheMerge(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-status-lost", "run-status-lost")
	fixture.reachMergeReady(t)

	// The provider rejects the status write the first time, so the gate's
	// success status stays pending in the durable outbox.
	fake.fakeLifecycleForge.mu.Lock()
	fake.fakeLifecycleForge.statusErr = errors.New("status provider is unavailable")
	fake.fakeLifecycleForge.mu.Unlock()
	gate, err := fixture.acts.EvaluateMergeGate(context.Background(), LifecycleMergeGateInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("EvaluateMergeGate: %v", err)
	}
	if !gate.Satisfied {
		t.Fatalf("merge gate not satisfied: %+v", gate)
	}
	// Model the success write being lost, not merely delayed: remove the
	// stored outbox entry before it can be retried.
	entries, err := fixture.outbox.Entries()
	if err != nil {
		t.Fatalf("outbox entries: %v", err)
	}
	lost := false
	for _, entry := range entries {
		if entry.Publication.State != forge.StatusSuccess {
			continue
		}
		path := filepath.Join(fixture.root, forge.ForgeDirName, "outbox", entry.ID+".json")
		if err := os.Remove(path); err != nil {
			t.Fatalf("remove lost success entry: %v", err)
		}
		lost = true
	}
	if !lost {
		t.Fatal("the gate enqueued no success status write")
	}
	fake.fakeLifecycleForge.mu.Lock()
	fake.fakeLifecycleForge.statusErr = nil
	fake.fakeLifecycleForge.mu.Unlock()

	if _, err := fixture.acts.AdvanceLifecycle(context.Background(), LifecycleAdvanceInput{
		ChangeID: fixture.changeID,
		Path:     []ChangeState{LifecycleMergeReady, LifecycleMerging},
		Actor:    LifecycleSystemActor,
		Reason:   "test merge dispatch",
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
	// The verified merge re-published the lost success status through the
	// durable outbox, so the required context is green again.
	var repaired bool
	for _, status := range fake.statusPublishes() {
		if status.State == forge.StatusSuccess && strings.Contains(status.Description, "merge verified") {
			repaired = true
		}
	}
	if !repaired {
		t.Fatalf("the lost gate success write was not repaired: %+v", fake.statusPublishes())
	}
}

// TestMergeGateRecordsAnExternalMergeWithRevertEvidence proves the gate path
// records the same durable external-merge evidence as the dispatch path: an
// operation receipt with revert/deploy-block, a failing provider status and an
// audit entry (H3).
func TestMergeGateRecordsAnExternalMergeWithRevertEvidence(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-gate-external", "run-gate-external")
	fixture.reachMergeReady(t)
	fake.setCandidate(func(candidate *forge.MergeCandidate) {
		candidate.Merged = true
		candidate.State = "merged"
		candidate.MergeCommit = testMergeCommit
		candidate.MergedBy = "a-human"
	})

	gate, err := fixture.acts.EvaluateMergeGate(context.Background(), LifecycleMergeGateInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("EvaluateMergeGate: %v", err)
	}
	if gate.Satisfied || gate.Outcome != MergeGateExternalMerge || gate.State != LifecycleBlocked {
		t.Fatalf("gate = %+v, want external-merge at BLOCKED", gate)
	}
	if fake.calls() != 0 {
		t.Fatalf("the gate dispatched a merge it did not authorize: %d call(s)", fake.calls())
	}
	records := fixture.mergeOperations(t)
	if len(records) != 1 || records[0].State != MergeOperationExternal ||
		!records[0].RevertRequired || !records[0].DeployBlocked || records[0].MergedBy != "a-human" {
		t.Fatalf("gate-path external merge record = %+v, want revert and deploy-block evidence", records)
	}
	var alerted bool
	for _, status := range fake.statusPublishes() {
		if status.State == forge.StatusFailure {
			alerted = true
		}
	}
	if !alerted {
		t.Fatalf("gate-path external merge published no failing status: %+v", fake.statusPublishes())
	}
	audit, err := ReadChangeAudit(fixture.root, fixture.changeID)
	if err != nil {
		t.Fatalf("read change audit: %v", err)
	}
	var audited bool
	for _, entry := range audit {
		if entry.Outcome == "FAILED" {
			if external, _ := entry.Detail["external_merge"].(bool); external {
				audited = true
			}
		}
	}
	if !audited {
		t.Fatalf("gate-path external merge was not audited: %+v", audit)
	}
}

// TestMergePreExistingReceiptIsAnExternalMerge proves a provider-verified
// PreExisting receipt is never recorded as the lifecycle's own merge: deploy is
// blocked, a revert is required, and no success status is published (H4).
func TestMergePreExistingReceiptIsAnExternalMerge(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-dispatch-preexisting", "run-dispatch-preexisting")
	fixture.reachMergeReady(t)
	gate := fixture.reachMerging(t)
	fake.setMergeFn(func(request forge.MergeRequest, fake *fakeMergeForge) (forge.MergeReceipt, error) {
		return fake.receipt(request, true), nil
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
	if !dispatched.RevertRequired || !dispatched.DeployBlocked {
		t.Fatalf("pre-existing receipt did not require a revert: %+v", dispatched)
	}
	if fake.mergeEffects() != 0 {
		t.Fatalf("the fake performed %d merge effect(s); the receipt was pre-existing", fake.mergeEffects())
	}
	records := fixture.mergeOperations(t)
	if len(records) != 1 || records[0].State != MergeOperationExternal || !records[0].RevertRequired || !records[0].PreExisting {
		t.Fatalf("operation record = %+v, want external with a required revert", records)
	}
	statuses := fake.statusPublishes()
	if len(statuses) == 0 || statuses[len(statuses)-1].State != forge.StatusFailure {
		t.Fatalf("pre-existing merge left the merge-gate status green: %+v", statuses)
	}
}

// TestSignedExecutorPreExistingReceiptIsAnExternalMerge proves the reconciling
// read also treats a PreExisting executor receipt as an external merge (H4).
func TestSignedExecutorPreExistingReceiptIsAnExternalMerge(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-reconcile-preexisting", "run-reconcile-preexisting")
	key := []byte(strings.Repeat("k", 40))
	executor := newFakeSignedMergeExecutor(key)
	executor.preExisting = true
	executor.failAfterEffect = errors.New("executor: response lost after the merge")
	fixture.delivery.Forge = WithMergeAdapter(fake, NewSignedMergeAdapter(executor, fake, key))
	fixture.rebuildActs(t)
	fixture.reachMergeReady(t)
	gate := fixture.reachMerging(t)

	dispatched, err := fixture.acts.MergeApprovedChange(context.Background(), LifecycleMergeDispatchInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil || dispatched.Outcome != MergeOutcomeAmbiguous {
		t.Fatalf("dispatch = %+v err = %v, want ambiguous", dispatched, err)
	}
	reconciled, err := fixture.acts.ReconcileMergeOperation(context.Background(), LifecycleMergeReconcileInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil {
		t.Fatalf("ReconcileMergeOperation: %v", err)
	}
	if reconciled.Outcome != MergeOutcomeExternalMerge || reconciled.State != LifecycleBlocked ||
		!reconciled.RevertRequired || !reconciled.DeployBlocked {
		t.Fatalf("reconcile = %+v, want external-merge at BLOCKED with a required revert", reconciled)
	}
	records := fixture.mergeOperations(t)
	if len(records) != 1 || records[0].State != MergeOperationExternal || !records[0].RevertRequired || !records[0].PreExisting {
		t.Fatalf("operation records = %+v, want external with a required revert", records)
	}
	if executor.mergeEffects() != 1 {
		t.Fatalf("executor effects = %d, want exactly one", executor.mergeEffects())
	}
}

// ── Cancellation during the merge phase (H5) ────────────────────────────────

// TestMergeCancellationBeforeDispatchRecordsCancelled proves a cancellation
// before any dispatch receipt exists records CANCELLED: no external effect can
// have happened.
func TestMergeCancellationBeforeDispatchRecordsCancelled(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-cancel-before", "run-cancel-before")
	fixture.reachMergeReady(t)
	gate, err := fixture.acts.EvaluateMergeGate(context.Background(), LifecycleMergeGateInput{ChangeID: fixture.changeID})
	if err != nil || !gate.Satisfied || gate.StatusState != string(forge.StatusSuccess) {
		t.Fatalf("gate = %+v, err = %v", gate, err)
	}
	fixture.delivery.StatusContext = "different/after-restart"
	fixture.rebuildActs(t)

	out, err := fixture.acts.ReconcileMergeCancellation(context.Background(), LifecycleMergeCancelInput{
		ChangeID: fixture.changeID,
	})
	if err != nil {
		t.Fatalf("ReconcileMergeCancellation: %v", err)
	}
	if out.Outcome != MergeOutcomeCancelled || out.State != LifecycleCancelled {
		t.Fatalf("cancellation reconcile = %+v, want cancelled at CANCELLED", out)
	}
	if fake.calls() != 0 {
		t.Fatalf("the cancellation reconciliation dispatched %d merge(s)", fake.calls())
	}
	statuses := fake.statusPublishes()
	last := statuses[len(statuses)-1]
	if last.Context != gate.StatusContext || last.CommitSHA != gate.Revision || last.State != forge.StatusFailure {
		t.Fatalf("cancelled gate left status %+v", last)
	}
}

func TestMergeCancellationRechecksConcurrentDispatch(t *testing.T) {
	f, fake := newMergeForgeFixture(t, "change-racing-dispatch", "run-racing-dispatch")
	f.reachMergeReady(t)
	gate := f.reachMerging(t)
	fake.candidateErr = errors.New("provider cannot confirm the in-flight merge")
	// Model the dispatch writer holding its change lock, just before it
	// commits the claim. Cancellation can read the old state but must wait
	// for this writer before it can persist a withdrawal.
	unlock, err := f.changes.lockChange(f.changeID)
	if err != nil {
		t.Fatal(err)
	}
	started, done := make(chan struct{}), make(chan struct{})
	var out LifecycleMergeCancelOutput
	var cancelErr error
	go func() {
		defer close(done)
		close(started)
		out, cancelErr = f.acts.ReconcileMergeCancellation(t.Context(), LifecycleMergeCancelInput{
			ChangeID: f.changeID, OperationID: gate.OperationID,
		})
	}()
	<-started
	time.Sleep(50 * time.Millisecond)
	err = writeMergeOperation(f.root, MergeOperationRecord{
		ChangeID: f.changeID, OperationID: gate.OperationID, Stage: MergeStage, State: MergeOperationDispatched,
		Repository: f.repository, Revision: gate.Revision, CreatedAt: time.Now().UTC(), Attempts: 1,
	})
	unlock()
	<-done
	if err != nil || cancelErr != nil || out.Outcome != MergeOutcomeAmbiguous || out.State != LifecycleReconciling ||
		fake.calls() != 0 || fake.hasGateSuccess(gate.Revision) {
		t.Fatalf("concurrent dispatch = %v, cancellation = %+v, %v, statuses=%+v", err, out, cancelErr, fake.statusPublishes())
	}
}

type mergeGateProbe struct {
	*fakeMergeForge
	onPermission func()
	onSuccess    func()
	onMerge      func(context.Context)
}

func (p *mergeGateProbe) ReadPermission(ctx context.Context, query forge.PermissionQuery) (forge.PermissionFact, error) {
	if p.onPermission != nil {
		p.onPermission()
	}
	return p.fakeMergeForge.ReadPermission(ctx, query)
}

func (p *mergeGateProbe) PublishStatus(ctx context.Context, publication forge.StatusPublication) (forge.StatusReceipt, error) {
	if publication.State == forge.StatusSuccess && p.onSuccess != nil {
		p.onSuccess()
	}
	return p.fakeMergeForge.PublishStatus(ctx, publication)
}

func (p *mergeGateProbe) Merge(ctx context.Context, request forge.MergeRequest) (forge.MergeReceipt, error) {
	if p.onMerge != nil {
		p.onMerge(ctx)
	}
	return p.fakeMergeForge.Merge(ctx, request)
}

func TestMergeCancellationWinsAgainstLateGate(t *testing.T) {
	for _, step := range []string{"permission read", "success delivery", "dispatch permission read"} {
		t.Run(step, func(t *testing.T) {
			f, fake := newMergeForgeFixture(t, "change-late-gate", "run-late-gate")
			f.reachMergeReady(t)
			var operation string
			if step == "dispatch permission read" {
				operation = f.reachMerging(t).OperationID
			}
			cancel := func() {
				out, err := f.acts.ReconcileMergeCancellation(t.Context(), LifecycleMergeCancelInput{ChangeID: f.changeID, OperationID: operation})
				if err != nil || out.Outcome != MergeOutcomeCancelled {
					t.Fatalf("cancel = %+v, %v", out, err)
				}
			}
			probe := &mergeGateProbe{fakeMergeForge: fake}
			if step != "success delivery" {
				probe.onPermission = cancel
			} else {
				probe.onSuccess = cancel
			}
			f.delivery.Forge = probe
			f.rebuildActs(t)
			input := LifecycleMergeGateInput{ChangeID: f.changeID}
			if operation != "" {
				out, err := f.acts.MergeApprovedChange(t.Context(), LifecycleMergeDispatchInput{ChangeID: f.changeID, OperationID: operation})
				if err != nil || out.Outcome == MergeOutcomeMerged || fake.calls() != 0 {
					t.Fatalf("dispatch after cancellation = %+v, %v, calls=%d", out, err, fake.calls())
				}
			} else if _, err := f.acts.EvaluateMergeGate(t.Context(), input); err != nil {
				t.Fatal(err)
			}
			f.delivery.Forge = fake
			f.rebuildActs(t)
			if _, err := f.outbox.DeliverDue(t.Context(), fake); err != nil {
				t.Fatal(err)
			}
			if gate := f.mergeGateRecord(t); gate.Satisfied || gate.Outcome != MergeOutcomeCancelled || fake.hasGateSuccess(gate.Revision) {
				t.Fatalf("late gate overwrote cancellation: %+v, statuses=%+v", gate, fake.statusPublishes())
			}
			if got, err := f.acts.EvaluateMergeGate(t.Context(), input); err != nil || got.Satisfied || fake.calls() != 0 {
				t.Fatalf("retry after cancellation = %+v, %v", got, err)
			}
		})
	}
}

func TestMergeApprovalLifetimeBoundsDispatch(t *testing.T) {
	for _, step := range []string{"gate", "dispatch", "retry", "dispatch deadline"} {
		t.Run(step, func(t *testing.T) {
			f, fake := newMergeForgeFixture(t, "change-approval-window", "run-approval-window")
			approval := f.reachMergeReady(t)
			input := LifecycleMergeDispatchInput{ChangeID: f.changeID}
			if step != "gate" {
				input.OperationID = f.reachMerging(t).OperationID
			}
			if step == "retry" {
				fake.setMergeFn(func(forge.MergeRequest, *fakeMergeForge) (forge.MergeReceipt, error) {
					return forge.MergeReceipt{}, errors.New("forge: PUT /pulls/41/merge: transport error: timeout")
				})
				if got, err := f.acts.MergeApprovedChange(t.Context(), input); err != nil || got.Outcome != MergeOutcomeAmbiguous {
					t.Fatalf("dispatch = %+v, %v", got, err)
				}
			}
			probe := &mergeGateProbe{fakeMergeForge: fake}
			f.delivery.Forge = probe
			f.rebuildActs(t)
			if step == "dispatch deadline" {
				probe.onMerge = func(ctx context.Context) {
					if deadline, ok := ctx.Deadline(); !ok || deadline.After(approval.ExpiresAt) {
						t.Errorf("merge deadline %s exceeds approval expiry %s", deadline, approval.ExpiresAt)
					}
				}
				if got, err := f.acts.MergeApprovedChange(t.Context(), input); err != nil || got.Outcome != MergeOutcomeMerged {
					t.Fatalf("dispatch = %+v, %v", got, err)
				}
				return
			}
			path, err := f.approvals.recordPath(f.changeID, approval.ApprovalID)
			if err != nil {
				t.Fatal(err)
			}
			approval.ExpiresAt = time.Now().UTC().Add(250 * time.Millisecond)
			raw, err := json.Marshal(approval)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			var read bool
			probe.onPermission = func() {
				read = true
				time.Sleep(time.Until(approval.ExpiresAt))
			}
			before := fake.calls()
			switch step {
			case "gate":
				_, err = f.acts.EvaluateMergeGate(t.Context(), LifecycleMergeGateInput{ChangeID: f.changeID})
			case "dispatch":
				_, err = f.acts.MergeApprovedChange(t.Context(), input)
			case "retry":
				_, err = f.acts.ReconcileMergeOperation(t.Context(), LifecycleMergeReconcileInput{ChangeID: f.changeID, OperationID: input.OperationID})
			}
			if err != nil || !read || fake.calls() != before || fake.hasGateSuccess(approval.ApprovedHead) {
				t.Fatalf("expired approval: permission read=%v, merges=%d, previous=%d, err=%v, statuses=%+v", read, fake.calls(), before, err, fake.statusPublishes())
			}
		})
	}
}

func TestMergeUnverifiedStoredReceiptCannotCompleteOrRecover(t *testing.T) {
	f, fake := newMergeForgeFixture(t, "change-unverified", "run-unverified")
	f.reachMergeReady(t)
	gate := f.reachMerging(t)
	dispatch := LifecycleMergeDispatchInput{ChangeID: f.changeID, OperationID: gate.OperationID}
	if got, err := f.acts.MergeApprovedChange(t.Context(), dispatch); err != nil || got.Outcome != MergeOutcomeMerged {
		t.Fatalf("dispatch = %+v, %v", got, err)
	}
	record := f.mergeOperations(t)[0]
	if !record.VerifiedMerge() {
		t.Fatal("fixture receipt was never verified")
	}
	record.Receipt.Verified = false
	if err := writeMergeOperation(f.root, record); err != nil {
		t.Fatal(err)
	}
	if got, err := f.acts.MergeApprovedChange(t.Context(), dispatch); err == nil && got.Outcome == MergeOutcomeMerged {
		t.Errorf("duplicate dispatch accepted unverified receipt: %+v", got)
	}
	if got, err := f.acts.ReconcileMergeOperation(t.Context(), LifecycleMergeReconcileInput{ChangeID: f.changeID, OperationID: gate.OperationID}); err == nil && got.Outcome == MergeOutcomeMerged {
		t.Errorf("recovery accepted unverified receipt: %+v", got)
	}
	if got, err := f.acts.ReconcileMergeCancellation(t.Context(), LifecycleMergeCancelInput{ChangeID: f.changeID, OperationID: gate.OperationID}); err == nil && got.Outcome == MergeOutcomeMerged {
		t.Errorf("cancellation accepted unverified receipt: %+v", got)
	}
	if _, err := f.acts.RecordVerifiedMerge(t.Context(), LifecycleMergeRecordInput{ChangeID: f.changeID, OperationID: gate.OperationID}); err == nil ||
		f.loadChange(t).Lifecycle.State != LifecycleMerging || fake.calls() != 1 {
		t.Fatalf("completion accepted unverified receipt or repeated dispatch: %v, calls=%d", err, fake.calls())
	}
}

func TestMergeGateStatusTransitionsSurviveRestart(t *testing.T) {
	for _, step := range []string{"withdrawn review", "failed dispatch"} {
		t.Run(step, func(t *testing.T) {
			f, fake := newMergeForgeFixture(t, "change-retry-status", "run-retry-status")
			f.reachMergeReady(t)
			input := LifecycleMergeGateInput{ChangeID: f.changeID}
			first, err := f.acts.EvaluateMergeGate(t.Context(), input)
			if err != nil || !first.Satisfied || !fake.hasGateSuccess(first.Revision) {
				t.Fatalf("first gate = %+v, %v", first, err)
			}
			before := len(fake.statusPublishes())
			if step == "withdrawn review" {
				f.forge.reviews = nil
			} else {
				f.reachMerging(t)
				f.forge.readPermissionErr = errors.New("unavailable")
				got, err := f.acts.MergeApprovedChange(t.Context(), LifecycleMergeDispatchInput{ChangeID: f.changeID, OperationID: first.OperationID})
				if err != nil || got.Outcome != MergeGateCandidateUnavailable || fake.hasGateSuccess(first.Revision) {
					t.Fatalf("dispatch = %+v, %v", got, err)
				}
				if _, err := f.acts.AdvanceLifecycle(t.Context(), LifecycleAdvanceInput{
					ChangeID: f.changeID, Path: []ChangeState{LifecycleMerging, LifecycleMergeReady},
					Actor: LifecycleSystemActor, Reason: "retry after permission service recovery",
				}); err != nil {
					t.Fatal(err)
				}
				f.forge.readPermissionErr = nil
				before++
			}
			f.delivery.Outbox, err = forge.NewOutbox(forge.OutboxConfig{
				Provider: forge.ProviderGitHub, ArtifactRoot: f.root, Policy: forge.DefaultRetryPolicy(),
			})
			if err != nil {
				t.Fatal(err)
			}
			f.rebuildActs(t)
			for i := 0; i < 2; i++ {
				gate, err := f.acts.EvaluateMergeGate(t.Context(), input)
				if err != nil || gate.Satisfied != (step == "failed dispatch") || fake.hasGateSuccess(first.Revision) != gate.Satisfied ||
					gate.StatusEntryID == first.StatusEntryID || len(fake.statusPublishes()) != before+1 {
					t.Fatalf("reevaluation %d = %+v, %v, statuses=%+v", i, gate, err, fake.statusPublishes())
				}
			}
		})
	}
}

// Earlier workers left the successful gate intact after a dispatch refusal
// and keyed the outbox only by state. A retry must not reuse that old success.
func TestMergeGateRestoresStatusFromLegacyRefusal(t *testing.T) {
	f, fake := newMergeForgeFixture(t, "change-legacy-refusal", "run-legacy-refusal")
	approval := f.reachMergeReady(t)
	pub := forge.StatusPublication{Repository: f.repository, CommitSHA: approval.ApprovedHead,
		Context: f.delivery.StatusContext, State: forge.StatusSuccess, Description: "gate satisfied"}
	old, _, err := f.outbox.Enqueue(pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.outbox.Deliver(t.Context(), fake, old.ID); err != nil {
		t.Fatal(err)
	}
	gate := MergeGateRecord{
		ChangeID: f.changeID, Stage: MergeStage, OperationID: MergeOperationID(f.changeID, pub.CommitSHA),
		Satisfied: true, Outcome: MergeGateSatisfied, Repository: f.repository, Revision: pub.CommitSHA,
		ArtifactDigest: approval.ArtifactDigest, PolicyDigest: approval.PolicyDigest, BaseSHA: testBaseSHA,
		StatusContext: pub.Context, StatusState: string(pub.State), StatusEntryID: old.ID, EvaluatedAt: time.Now().UTC(),
	}
	if err := writeMergeGate(f.root, gate); err != nil {
		t.Fatal(err)
	}
	pub.State, pub.Description = forge.StatusFailure, "dispatch refused"
	if _, _, err := f.outbox.Enqueue(pub); err != nil {
		t.Fatal(err)
	}
	if _, err := f.outbox.DeliverDue(t.Context(), fake); err != nil || fake.hasGateSuccess(gate.Revision) {
		t.Fatalf("legacy refusal = %v, %v", fake.statusPublishes(), err)
	}
	got, err := f.acts.EvaluateMergeGate(t.Context(), LifecycleMergeGateInput{ChangeID: f.changeID})
	if err != nil || !got.Satisfied || !fake.hasGateSuccess(gate.Revision) {
		t.Fatalf("reevaluation = %+v, %v, statuses=%v", got, err, fake.statusPublishes())
	}
}

func TestMergeRechecksAuthorityAfterGate(t *testing.T) {
	for _, step := range []string{"dispatch", "retry", "retry-base"} {
		t.Run(step, func(t *testing.T) {
			fixture, fake := newMergeForgeFixture(t, "change-ci-recheck", "run-ci-recheck")
			fixture.reachMergeReady(t)
			gate := fixture.reachMerging(t)
			input := LifecycleMergeDispatchInput{ChangeID: fixture.changeID, OperationID: gate.OperationID}
			if step != "dispatch" {
				fake.setMergeFn(func(forge.MergeRequest, *fakeMergeForge) (forge.MergeReceipt, error) {
					return forge.MergeReceipt{}, errors.New("forge: PUT /pulls/41/merge: transport error: timeout")
				})
				if got, err := fixture.acts.MergeApprovedChange(context.Background(), input); err != nil || got.Outcome != MergeOutcomeAmbiguous {
					t.Fatalf("dispatch = %+v, err = %v", got, err)
				}
			}
			if step == "retry-base" {
				fake.setCandidate(func(candidate *forge.MergeCandidate) { candidate.BaseSHA = testOtherHead })
			} else {
				result := fixture.signedCIResult(gate.Revision, forge.CIConclusionFailure).Result
				result.RunID = "rerun"
				signed, err := forge.SignCIResult(fixture.ciKey, result)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = fixture.ci.Ingest(context.Background(), forge.CIExpectation{
					Repository: fixture.repository, Commit: gate.Revision, CheckContext: fixture.delivery.CheckContext,
				}, signed); err != nil {
					t.Fatal(err)
				}
			}
			before := fake.calls()
			var err error
			if step == "dispatch" {
				_, err = fixture.acts.MergeApprovedChange(context.Background(), input)
			} else {
				_, err = fixture.acts.ReconcileMergeOperation(context.Background(), LifecycleMergeReconcileInput{
					ChangeID: fixture.changeID, OperationID: gate.OperationID,
				})
			}
			statuses := fake.statusPublishes()
			if err != nil || fake.calls() != before || statuses[len(statuses)-1].State == forge.StatusSuccess {
				t.Fatalf("attempts=%d, previous=%d, err=%v, statuses=%+v", fake.calls(), before, err, statuses)
			}
		})
	}
}

// TestMergeCancellationDuringLostDispatchStaysReconciling proves a lost
// dispatch is not guessed: the provider reports the approved head merged but no
// receipt binds the operation, so the change stays RECONCILING and no second
// merge is dispatched.
func TestMergeCancellationDuringLostDispatchStaysReconciling(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-cancel-lost", "run-cancel-lost")
	fixture.reachMergeReady(t)
	gate := fixture.reachMerging(t)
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
	dispatched, err := fixture.acts.MergeApprovedChange(context.Background(), LifecycleMergeDispatchInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil || dispatched.Outcome != MergeOutcomeAmbiguous {
		t.Fatalf("dispatch = %+v err = %v, want ambiguous", dispatched, err)
	}

	out, err := fixture.acts.ReconcileMergeCancellation(context.Background(), LifecycleMergeCancelInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil {
		t.Fatalf("ReconcileMergeCancellation: %v", err)
	}
	if out.Outcome != MergeOutcomeAmbiguous || out.State != LifecycleReconciling {
		t.Fatalf("cancellation reconcile = %+v, want ambiguous at RECONCILING", out)
	}
	if fake.calls() != 1 || fake.mergeEffects() != 1 {
		t.Fatalf("cancellation dispatched again: calls = %d effects = %d", fake.calls(), fake.mergeEffects())
	}
}

// TestMergeCancellationAfterTheMergeRecordsMerged proves a cancellation after
// the provider-verified merge was recorded converges on MERGED instead of
// discarding the external effect.
func TestMergeCancellationAfterTheMergeRecordsMerged(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-cancel-after", "run-cancel-after")
	fixture.reachMergeReady(t)
	gate := fixture.reachMerging(t)
	if _, err := fixture.acts.MergeApprovedChange(context.Background(), LifecycleMergeDispatchInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	}); err != nil {
		t.Fatalf("MergeApprovedChange: %v", err)
	}

	out, err := fixture.acts.ReconcileMergeCancellation(context.Background(), LifecycleMergeCancelInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil {
		t.Fatalf("ReconcileMergeCancellation: %v", err)
	}
	if out.Outcome != MergeOutcomeMerged || out.State != LifecycleMerged || out.MergeCommit != testMergeCommit {
		t.Fatalf("cancellation reconcile = %+v, want the verified merge at MERGED", out)
	}
	if fake.calls() != 1 || fake.mergeEffects() != 1 {
		t.Fatalf("cancellation dispatched again: calls = %d effects = %d", fake.calls(), fake.mergeEffects())
	}
}

// TestMergePhaseCancellationHasADurableEdge proves the failure table accepts
// MERGING -> CANCELLED, the transition the cancelled merge phase records.
func TestMergePhaseCancellationHasADurableEdge(t *testing.T) {
	if !ValidLifecycleTransition(LifecycleMerging, LifecycleCancelled) {
		t.Fatal("the failure table does not allow MERGING -> CANCELLED")
	}
	fixture, _ := newMergeForgeFixture(t, "change-cancel-edge", "run-cancel-edge")
	fixture.reachMergeReady(t)
	fixture.reachMerging(t)
	out, err := fixture.acts.FinishLifecycle(context.Background(), LifecycleFinishInput{
		ChangeID: fixture.changeID,
		Target:   LifecycleCancelled,
		From:     []ChangeState{LifecycleMerging},
		Actor:    LifecycleSystemActor,
		Reason:   "test merge-phase cancellation",
	})
	if err != nil {
		t.Fatalf("FinishLifecycle: %v", err)
	}
	if out.State != LifecycleCancelled {
		t.Fatalf("state = %q, want CANCELLED", out.State)
	}
}

// ── Base binding (M1), receipt binding (M3), not-mergeable (M4) ─────────────

// TestMergeGateBindsTheVerifiedBase proves the gate records the base revision it
// verified and the dispatch refuses a candidate whose base moved (M1).
func TestMergeGateBindsTheVerifiedBase(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-base-moved", "run-base-moved")
	fixture.reachMergeReady(t)
	gate, err := fixture.acts.EvaluateMergeGate(context.Background(), LifecycleMergeGateInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("EvaluateMergeGate: %v", err)
	}
	if !gate.Satisfied || gate.BaseSHA != testBaseSHA {
		t.Fatalf("gate = %+v, want the verified base %s", gate, testBaseSHA)
	}
	record := fixture.mergeGateRecord(t)
	if record.BaseSHA != testBaseSHA {
		t.Fatalf("gate record base = %q, want %q", record.BaseSHA, testBaseSHA)
	}
	if _, err := fixture.acts.AdvanceLifecycle(context.Background(), LifecycleAdvanceInput{
		ChangeID: fixture.changeID,
		Path:     []ChangeState{LifecycleMergeReady, LifecycleMerging},
		Actor:    LifecycleSystemActor,
		Reason:   "test moved base dispatch",
	}); err != nil {
		t.Fatalf("advance to merging: %v", err)
	}
	movedBase := strings.Repeat("9", 40)
	fake.setCandidate(func(candidate *forge.MergeCandidate) { candidate.BaseSHA = movedBase })

	dispatched, err := fixture.acts.MergeApprovedChange(context.Background(), LifecycleMergeDispatchInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil {
		t.Fatalf("MergeApprovedChange: %v", err)
	}
	if dispatched.Outcome != MergeOutcomeBaseMoved || dispatched.State != LifecycleMergeReady {
		t.Fatalf("dispatch = %+v, want base-moved at MERGE_READY", dispatched)
	}
	if fake.calls() != 0 {
		t.Fatalf("a moved base was merged %d time(s)", fake.calls())
	}
	statuses := fake.statusPublishes()
	if len(statuses) == 0 || statuses[len(statuses)-1].State != forge.StatusFailure {
		t.Fatalf("the merge-gate status was not demoted after the moved base: %+v", statuses)
	}
}

// TestMergeGateRejectsAnUnknownBase proves a candidate that reports no base
// revision cannot satisfy the gate (M1).
func TestMergeGateRejectsAnUnknownBase(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-base-unknown", "run-base-unknown")
	fixture.reachMergeReady(t)
	fake.setCandidate(func(candidate *forge.MergeCandidate) { candidate.BaseSHA = "" })
	gate, err := fixture.acts.EvaluateMergeGate(context.Background(), LifecycleMergeGateInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("EvaluateMergeGate: %v", err)
	}
	if gate.Satisfied || gate.Outcome != MergeGateCandidateUnavailable || gate.State != LifecycleMergeReady {
		t.Fatalf("gate = %+v, want candidate-unavailable at MERGE_READY", gate)
	}
	if fake.calls() != 0 {
		t.Fatal("a gate without a verified base dispatched a merge")
	}
}

// TestMergeReconcileRejectsAnUnboundExecutorReceipt proves the reconciling read
// validates the full receipt binding, not only the operation id (M3).
func TestMergeReconcileRejectsAnUnboundExecutorReceipt(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-reconcile-binding", "run-reconcile-binding")
	key := []byte(strings.Repeat("k", 40))
	executor := newFakeSignedMergeExecutor(key)
	executor.failAfterEffect = errors.New("executor: response lost after the merge")
	executor.tamperReceipt = func(receipt *forge.MergeReceipt) {
		receipt.ArtifactDigest = "sha256:" + strings.Repeat("f", 64)
	}
	fixture.delivery.Forge = WithMergeAdapter(fake, NewSignedMergeAdapter(executor, fake, key))
	fixture.rebuildActs(t)
	fixture.reachMergeReady(t)
	gate := fixture.reachMerging(t)

	dispatched, err := fixture.acts.MergeApprovedChange(context.Background(), LifecycleMergeDispatchInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil || dispatched.Outcome != MergeOutcomeAmbiguous {
		t.Fatalf("dispatch = %+v err = %v, want ambiguous", dispatched, err)
	}
	reconciled, err := fixture.acts.ReconcileMergeOperation(context.Background(), LifecycleMergeReconcileInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil {
		t.Fatalf("ReconcileMergeOperation: %v", err)
	}
	if reconciled.Outcome != MergeOutcomeAmbiguous || reconciled.State != LifecycleReconciling {
		t.Fatalf("reconcile = %+v, want ambiguous at RECONCILING for an unbound receipt", reconciled)
	}
	records := fixture.mergeOperations(t)
	if records[0].State == MergeOperationMerged {
		t.Fatalf("an unbound executor receipt was recorded as a verified merge: %+v", records[0])
	}
}

// TestMergeNotMergeableRefusalIsReconciled proves a 405/422 "not mergeable"
// answer is not a definitive provider error: the operation is reconciled
// instead of leaving a merged pull request at MERGE_READY (M4).
func TestMergeNotMergeableRefusalIsReconciled(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-not-mergeable", "run-not-mergeable")
	fixture.reachMergeReady(t)
	gate := fixture.reachMerging(t)
	var attempts int32
	fake.setMergeFn(func(request forge.MergeRequest, fake *fakeMergeForge) (forge.MergeReceipt, error) {
		if atomic.AddInt32(&attempts, 1) == 1 {
			// The provider performed the merge but answered with the "not
			// mergeable" refusal a later attempt produces.
			fake.mu.Lock()
			fake.candidate.Merged = true
			fake.candidate.State = "merged"
			fake.candidate.MergeCommit = testMergeCommit
			fake.effects++
			fake.mu.Unlock()
			return forge.MergeReceipt{}, &forge.HTTPStatusError{
				Method: http.MethodPut, Path: "/merge", StatusCode: http.StatusMethodNotAllowed,
				Body: `{"message":"Pull Request is not mergeable","documentation_url":"https://docs.example.org"}`,
			}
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
		t.Fatalf("dispatch = %+v, want ambiguous at RECONCILING (not a definitive provider error)", dispatched)
	}
	reconciled, err := fixture.acts.ReconcileMergeOperation(context.Background(), LifecycleMergeReconcileInput{
		ChangeID: fixture.changeID, OperationID: gate.OperationID,
	})
	if err != nil {
		t.Fatalf("ReconcileMergeOperation: %v", err)
	}
	if reconciled.Outcome != MergeOutcomeExternalMerge || reconciled.State != LifecycleBlocked {
		t.Fatalf("reconcile = %+v, want the pre-existing merge classified as external", reconciled)
	}
	if fake.mergeEffects() != 1 {
		t.Fatalf("merge effects = %d, want exactly one", fake.mergeEffects())
	}
}

// TestMergeGateAlreadyMergedRefusalNamesTheStoredOperation proves a duplicate
// workflow run that evaluates the gate after the merge converges on the stored
// operation receipt instead of passing an empty operation id (L1).
func TestMergeGateAlreadyMergedRefusalNamesTheStoredOperation(t *testing.T) {
	fixture, _ := newMergeForgeFixture(t, "change-duplicate-run", "run-duplicate-run")
	result, err := fixture.mergeWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleMerged {
		t.Fatalf("result state = %q, want MERGED (detail: %s)", result.State, result.Detail)
	}
	change := fixture.loadChange(t)
	if change.Lifecycle.Merge == nil {
		t.Fatal("the merged change records no merge operation")
	}
	gate, err := fixture.acts.EvaluateMergeGate(context.Background(), LifecycleMergeGateInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("EvaluateMergeGate: %v", err)
	}
	if gate.State != LifecycleMerged {
		t.Fatalf("gate state = %q, want MERGED for a duplicate run", gate.State)
	}
	if gate.OperationID != change.Lifecycle.Merge.OperationID {
		t.Fatalf("gate operation id = %q, want the stored %q", gate.OperationID, change.Lifecycle.Merge.OperationID)
	}
}

// TestLifecycleWorkflowPromotionFailureShortCircuitsTheMerge proves a promotion
// failure never reaches the merge path, records NEEDS_HUMAN and preserves the
// provider's real reason (L2).
func TestLifecycleWorkflowPromotionFailureShortCircuitsTheMerge(t *testing.T) {
	fixture, fake := newMergeForgeFixture(t, "change-wf-promotion", "run-wf-promotion")
	fake.fakeLifecycleForge.mu.Lock()
	fake.fakeLifecycleForge.readyForReviewErr = errors.New("forge: github: ready for review: provider says 403 not permitted")
	fake.fakeLifecycleForge.mu.Unlock()

	result, err := fixture.mergeWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleNeedsHuman {
		t.Fatalf("result state = %q, want NEEDS_HUMAN (detail: %s)", result.State, result.Detail)
	}
	if !strings.Contains(result.Detail, "403 not permitted") {
		t.Fatalf("the promotion failure reason was lost: %s", result.Detail)
	}
	if fake.calls() != 0 || len(fixture.mergeOperations(t)) != 0 {
		t.Fatalf("a promotion failure still entered the merge path: calls = %d", fake.calls())
	}
}
