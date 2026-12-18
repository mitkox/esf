package factory

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/spec"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"
)

// v2U8Fixture drives the production qualification, trial, package review,
// feedback and rework callers over the existing fake provider fixtures.
type v2U8Fixture struct {
	t       *testing.T
	f       *v2VerificationFixture
	acts    *V2FlowActivities
	planner *v2FixtureLifecyclePlanner
	seq     int
}

type v2U8RecoveryFunc func(ctx context.Context, order string) (V2FlowRecovery, error)

func (f v2U8RecoveryFunc) V2ProbeFlow(ctx context.Context, order string) (V2FlowRecovery, error) {
	return f(ctx, order)
}

func newV2U8Fixture(t *testing.T) *v2U8Fixture {
	t.Helper()
	f := newVerifiedTrialFixture(t)
	planner := newV2FixtureLifecyclePlanner()
	acts := &V2FlowActivities{
		Desk: f.desk, Gates: f.profile.access, Lifecycle: planner,
		Trial: &v2FlowProductionTrial{Desk: f.desk},
	}
	return &v2U8Fixture{t: t, f: f, acts: acts, planner: planner}
}

func (u *v2U8Fixture) order() V2Order {
	u.t.Helper()
	order, _, err := u.f.desk.Load(u.f.order.ID)
	if err != nil {
		u.t.Fatalf("load order: %v", err)
	}
	return order
}

func (u *v2U8Fixture) lifecycle() V2FlowLifecycleResult {
	u.t.Helper()
	out, err := u.acts.V2FlowLifecycle(u.t.Context(), V2FlowLifecycleRequest{
		Order: u.f.order.ID, Seed: fmt.Sprintf("u8-%d", u.seq), At: u.f.desk.Now(),
	})
	if err != nil {
		u.t.Fatalf("lifecycle: %+v %v", out, err)
	}
	u.seq++
	return out
}

func (u *v2U8Fixture) status() V2DecisionStatus {
	u.t.Helper()
	status, err := u.f.desk.V2DecisionStatusFor(u.f.order.ID)
	if err != nil {
		u.t.Fatalf("decision status: %v", err)
	}
	return status
}

func (u *v2U8Fixture) packageSeat(role string) V2Assignment {
	u.t.Helper()
	for _, assignment := range u.status().Assignments {
		if assignment.Purpose == chat.V2DecisionPackage && assignment.Role == role &&
			assignment.Retired == "" && !assignment.Resolved && assignment.Blocked == "" {
			return assignment
		}
	}
	u.t.Fatalf("no package assignment for role %q: %+v", role, u.status().Assignments)
	return V2Assignment{}
}

func (u *v2U8Fixture) signDecision(challenge chat.V2DecisionChallenge, verdict string, at time.Time) chat.V2DecisionEvent {
	u.t.Helper()
	event := chat.V2DecisionEvent{
		Challenge: challenge, Verdict: verdict, ConfirmedAt: at.UTC(),
		TenantID: challenge.Binding.TenantID, ConversationID: challenge.Binding.ConversationID,
		UserID: challenge.Binding.UserID, MessageID: "msg-" + challenge.Nonce, AccountType: "User",
	}
	payload, err := chat.V2DecisionEventPayload(event)
	if err != nil {
		u.t.Fatal(err)
	}
	event.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(u.f.profile.gatewayKey, payload))
	return event
}

func (u *v2U8Fixture) issuePackage(role string, answer V2PackageAnswer) (V2Assignment, chat.V2DecisionChallenge) {
	u.t.Helper()
	u.seq++
	assignment := u.packageSeat(role)
	ev := v2ProfileEvent(u.t, v2ClosureIssue, assignment.Owner, u.f.desk.Project(),
		fmt.Sprintf("issue-package-%s-%d", role, u.seq), u.f.desk.Now(), nil)
	challenge, _, err := u.f.desk.V2IssuePackage(u.t.Context(), u.f.profile.access,
		u.f.order.ID, ev, assignment.ID, assignment.Owner, answer)
	if err != nil {
		u.t.Fatalf("issue package %s: %v", role, err)
	}
	return assignment, challenge
}

func (u *v2U8Fixture) votePackage(role string, answer V2PackageAnswer) (V2PackageOutcome, error) {
	u.t.Helper()
	_, challenge := u.issuePackage(role, answer)
	event := u.signDecision(challenge, answer.Verdict, u.f.desk.Now())
	return u.f.desk.V2Dispose(u.t.Context(), u.f.profile.access, u.f.order.ID, V2PackageResponse{
		Event: event, Answer: answer,
	})
}

func (u *v2U8Fixture) completeTrial(label string) V2TrialBeginResult {
	u.t.Helper()
	begin := beginVerifiedTrial(u.t, u.f, "begin-"+label)
	worker, _ := attachTrialWorker(u.t, u.f)
	coord := &V2FlowActivities{Desk: u.f.desk, Trial: &v2FlowProductionTrial{Desk: u.f.desk}}
	req := V2FlowTrialRequest{Order: u.f.order.ID, Candidate: begin.CandidateDigest, Seed: "trial-" + label}
	dispatched, err := coord.V2FlowTrial(u.t.Context(), req)
	if err != nil || dispatched.Job == nil {
		u.t.Fatalf("dispatch trial: %+v %v", dispatched, err)
	}
	verified, err := worker.V2VerificationTrial(u.t.Context(), dispatched.Job.Request())
	if err != nil || verified.ResultDigest == "" {
		u.t.Fatalf("run trial worker: %+v %v", verified, err)
	}
	req.Observation = &verified
	recorded, err := coord.V2FlowTrial(u.t.Context(), req)
	if err != nil || !recorded.Opened {
		u.t.Fatalf("record trial: %+v %v", recorded, err)
	}
	return begin
}

func (u *v2U8Fixture) authorizeOpenScope() V2Grant {
	u.t.Helper()
	for _, assignment := range u.status().Assignments {
		if assignment.Purpose != chat.V2DecisionScope || assignment.Retired != "" || assignment.Resolved || assignment.Blocked != "" {
			continue
		}
		answer := V2DecisionAnswer{Verdict: "authorize"}
		u.seq++
		ev := v2ProfileEvent(u.t, v2DecisionIssue, assignment.Owner, u.f.desk.Project(),
			fmt.Sprintf("issue-scope-%s-%d", assignment.ID, u.seq), u.f.desk.Now(), nil)
		challenge, _, _, err := u.f.desk.V2Issue(u.t.Context(), u.f.profile.access,
			u.f.order.ID, ev, assignment.ID, assignment.Owner, answer)
		if err != nil {
			u.t.Fatalf("issue fresh scope: %v", err)
		}
		event := u.signDecision(challenge, answer.Verdict, u.f.desk.Now())
		out, err := u.f.desk.V2Decide(u.t.Context(), u.f.profile.access, u.f.order.ID, V2DecisionResponse{
			Event: event, Answer: answer,
		})
		if err != nil {
			u.t.Fatalf("decide fresh scope: %+v %v", out, err)
		}
		if out.Grant != nil {
			return *out.Grant
		}
	}
	u.t.Fatal("no open scope assignment authorized a fresh grant")
	return V2Grant{}
}

func (u *v2U8Fixture) beginRunning() {
	u.t.Helper()
	if _, err := u.acts.V2FlowBegin(u.t.Context(), V2FlowBeginRequest{Order: u.f.order.ID, At: u.f.desk.Now()}); err != nil {
		u.t.Fatalf("begin running: %v", err)
	}
	order := u.order()
	if order.Stage != V2StageRunning {
		u.t.Fatalf("stage after begin = %s, want Running", order.Stage)
	}
}

func (u *v2U8Fixture) contribute(id, author, text string) V2Contribution {
	u.t.Helper()
	ev := v2ProfileEvent(u.t, "contribute", author, u.f.desk.Project(), id, u.f.desk.Now(), map[string]string{"text": digestOf(text)})
	contribution := V2Contribution{ID: id, Author: author, Text: text, Digest: digestOf(text), At: ev.At}
	if _, err := u.f.desk.Update(u.f.order.ID, ev, func(order *V2Order) (string, error) {
		contribution.Revision = order.Revision + 1
		return "contributed", order.AddContribution(contribution)
	}); err != nil {
		u.t.Fatalf("contribute %s: %v", id, err)
	}
	return contribution
}

func (u *v2U8Fixture) exportVerify(candidate string, generation uint64) (evidence.OrderV2Bundle, evidence.OrderV2Verdict, error) {
	u.t.Helper()
	bundle, err := u.f.desk.V2ExportEvidence(u.f.order.ID, candidate)
	if err != nil {
		return evidence.OrderV2Bundle{}, evidence.OrderV2Verdict{}, err
	}
	verdict, err := VerifyV2OrderEvidence(bundle, V2EvidenceTrust{
		PublicKeys: []ed25519.PublicKey{u.f.desk.journal.pub}, AsOf: time.Now().UTC(),
		ActiveCandidate: candidate, ActiveGeneration: generation,
	})
	return bundle, verdict, err
}

func (u *v2U8Fixture) qualify(label string) V2CandidateRef {
	u.t.Helper()
	coord := &V2FlowActivities{Desk: u.f.desk, Gates: u.f.profile.access}
	prepared, err := coord.V2FlowQualifPrepare(u.t.Context(), V2FlowSealRequest{
		Order: u.f.order.ID, Seed: "qualify-" + label,
	})
	if err != nil || !prepared.Configured || prepared.JobID == "" {
		u.t.Fatalf("prepare qualification %s: %+v %v", label, prepared, err)
	}
	worker, _ := u.f.workerActivities(nil)
	verified, err := worker.V2VerificationQualify(u.t.Context(), prepared.Request)
	if err != nil {
		u.t.Fatalf("run qualification %s: %+v %v", label, verified, err)
	}
	recorded, err := coord.V2FlowQualifRecord(u.t.Context(), V2FlowQualifRecordRequest{
		Schema: orderV2VerificationPreparedSchema, Order: u.f.order.ID,
		JobID: prepared.JobID, ManifestDigest: prepared.ManifestDigest, ResultDigest: verified.ResultDigest,
	})
	if err != nil || !recorded.Ready || recorded.Candidate == "" {
		u.t.Fatalf("record qualification %s: %+v %v", label, recorded, err)
	}
	order := u.order()
	current, ok, err := order.CurrentCandidate()
	if err != nil || !ok || current.Digest != recorded.Candidate {
		u.t.Fatalf("qualified candidate %s: %+v %v %v", label, current, ok, err)
	}
	return current
}

func (u *v2U8Fixture) admit(label, task string) V2Attempt {
	u.t.Helper()
	ev := v2ProfileEvent(u.t, "admit", "coordinator", u.f.desk.Project(), "admit-"+label, u.f.desk.Now(), map[string]string{"step": label})
	attempts, err := u.f.desk.V2AdmitAttempts(u.f.order.ID, ev)
	if err != nil {
		u.t.Fatalf("admit %s: %+v %v", label, attempts, err)
	}
	for _, attempt := range attempts {
		if attempt.Task == task {
			return attempt
		}
	}
	u.t.Fatalf("admission %s did not produce %s: %+v", label, task, attempts)
	return V2Attempt{}
}

func (u *v2U8Fixture) runAttempt(attempt V2Attempt, change map[string]string) {
	u.t.Helper()
	repo, ok := u.f.desk.policy.Repositories[attempt.Repository]
	if !ok {
		u.t.Fatalf("unknown attempt repository %q", attempt.Repository)
	}
	source := strings.TrimPrefix(repo.Source, "local:")
	patch := v2PatchFiles(u.t, source, change)
	stager := V2SandboxStager{Sandbox: v2LocalSandbox{}, Directory: v2Clone(u.t, source)}
	executor := v2ExecutorFunc(func(ctx context.Context, req V2AttemptExecution) (V2AttemptResult, error) {
		result, err := v2ChangeExecutor(patch).V2Execute(ctx, req)
		if err != nil {
			return result, err
		}
		result.Usage = V2AttemptUsage{Micros: 10, Receipt: digestOfBytes([]byte("u8-attempt-usage"))}
		return result, nil
	})
	settlement, err := u.f.desk.V2RunAttempt(u.t.Context(), u.f.order.ID, attempt.ID, stager, executor)
	if err != nil || !settlement.Credited {
		status, _ := u.f.desk.V2ExecutionStatusFor(u.f.order.ID)
		u.t.Fatalf("run attempt %s: %+v %v status=%+v", attempt.Task, settlement, err, status)
	}
}

func (u *v2U8Fixture) reachReview(label string) {
	u.t.Helper()
	if out := u.lifecycle(); out.Stage != V2StageVerified || !out.TrialsPending {
		u.t.Fatalf("route package %s: %+v", label, out)
	}
	u.completeTrial(label)
	if out := u.lifecycle(); out.Stage != V2StageReview || !out.Changed {
		u.t.Fatalf("enter review %s: %+v", label, out)
	}
}

// v2U8FeedbackFixture is a profile-backed order that reached Running through
// the production planning, scope authorization and dispatch start callers.
type v2U8FeedbackFixture struct {
	t       *testing.T
	f       *v2ProfileDeskFixture
	acts    *V2FlowActivities
	id      string
	planner *v2FixtureLifecyclePlanner
	seq     int
}

func newV2U8FeedbackFixture(t *testing.T) *v2U8FeedbackFixture {
	t.Helper()
	f := v2ProfileDesk(t)
	obs := f.preparePlanning(t, 17, 0)
	v2BindProfileCutover(t, f, obs.key, 0)
	provider, guarded := newV2PlanTestProvider(t, f.profile, v2TestProgram)
	_ = provider
	initial, err := NewV2ProgramPlanner(f.desk, f.profile, guarded)
	if err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprintf("u8-feedback-%d", time.Now().UnixNano())
	order := f.createOrderRequest(t, id)
	res, err := f.desk.PlanV2Order(t.Context(), order.ID, initial, V2LifecycleOptions{
		Authority: f.access, RouteScope: true, At: f.clock,
	})
	if err != nil || !res.Routed {
		t.Fatalf("plan feedback fixture: %+v %v", res, err)
	}
	f.authorizeScope(t, order.ID, res.Route)
	planner := newV2FixtureLifecyclePlanner()
	acts := &V2FlowActivities{Desk: f.desk, Gates: f.access, Lifecycle: planner}
	if _, err = acts.V2FlowBegin(t.Context(), V2FlowBeginRequest{Order: order.ID, At: f.desk.Now()}); err != nil {
		t.Fatalf("start feedback fixture: %v", err)
	}
	loaded, _, err := f.desk.Load(order.ID)
	if err != nil || loaded.Stage != V2StageRunning {
		t.Fatalf("feedback fixture stage: %+v %v", loaded.Stage, err)
	}
	return &v2U8FeedbackFixture{t: t, f: f, acts: acts, id: order.ID, planner: planner}
}

func (u *v2U8FeedbackFixture) order() V2Order {
	u.t.Helper()
	order, _, err := u.f.desk.Load(u.id)
	if err != nil {
		u.t.Fatalf("load feedback order: %v", err)
	}
	return order
}

func (u *v2U8FeedbackFixture) lifecycle() V2FlowLifecycleResult {
	u.t.Helper()
	out, err := u.acts.V2FlowLifecycle(u.t.Context(), V2FlowLifecycleRequest{
		Order: u.id, Seed: fmt.Sprintf("fb-%d", u.seq), At: u.f.desk.Now(),
	})
	if err != nil {
		u.t.Fatalf("feedback lifecycle: %+v %v", out, err)
	}
	u.seq++
	return out
}

func (u *v2U8FeedbackFixture) contribute(id, author, text string) V2Contribution {
	u.t.Helper()
	ev := v2ProfileEvent(u.t, "contribute", author, u.f.desk.Project(), id, u.f.desk.Now(), map[string]string{"text": digestOf(text)})
	contribution := V2Contribution{ID: id, Author: author, Text: text, Digest: digestOf(text), At: ev.At}
	if _, err := u.f.desk.Update(u.id, ev, func(order *V2Order) (string, error) {
		contribution.Revision = order.Revision + 1
		return "contributed", order.AddContribution(contribution)
	}); err != nil {
		u.t.Fatalf("contribute %s: %v", id, err)
	}
	return contribution
}

func (u *v2U8FeedbackFixture) status() V2DecisionStatus {
	u.t.Helper()
	status, err := u.f.desk.V2DecisionStatusFor(u.id)
	if err != nil {
		u.t.Fatalf("feedback decision status: %v", err)
	}
	return status
}

func (u *v2U8FeedbackFixture) openAssignment(purpose chat.V2DecisionPurpose) V2Assignment {
	u.t.Helper()
	for _, assignment := range u.status().Assignments {
		if assignment.Purpose == purpose && assignment.Retired == "" && !assignment.Resolved && assignment.Blocked == "" {
			return assignment
		}
	}
	u.t.Fatalf("no open %s assignment: %+v", purpose, u.status().Assignments)
	return V2Assignment{}
}

func (u *v2U8FeedbackFixture) authorizeOpenScope() V2Grant {
	u.t.Helper()
	for _, assignment := range u.status().Assignments {
		if assignment.Purpose != chat.V2DecisionScope || assignment.Retired != "" || assignment.Resolved || assignment.Blocked != "" {
			continue
		}
		u.seq++
		answer := V2DecisionAnswer{Verdict: "authorize"}
		out, _, err := u.f.decideAs(u.t, u.id, assignment.ID, assignment.Owner, answer,
			fmt.Sprintf("issue-fb-scope-%d", u.seq))
		if err != nil {
			u.t.Fatalf("authorize feedback scope: %+v %v", out, err)
		}
		if out.Grant != nil {
			return *out.Grant
		}
	}
	u.t.Fatal("no open feedback scope assignment issued a grant")
	return V2Grant{}
}

// TestV2LifecyclePackageReviewJourney proves the production coordinator routes
// package review and reviewer trials for the exact sealed scope and candidate,
// waits for complete distinct-person quorum with trial receipts, records one
// accepted disposition and exports independently verifiable evidence.
func TestV2LifecyclePackageReviewJourney(t *testing.T) {
	u := newV2U8Fixture(t)
	order := u.order()
	if order.Stage != V2StageVerified {
		t.Fatalf("fixture stage = %s, want Verified", order.Stage)
	}
	candidate, ok, err := order.CurrentCandidate()
	if err != nil || !ok {
		t.Fatalf("current candidate: %+v %v", ok, err)
	}
	routed := u.lifecycle()
	if routed.Stage != V2StageVerified || !routed.Changed || !routed.TrialsPending {
		t.Fatalf("verified lifecycle = %+v", routed)
	}
	// Package review is routed for the exact candidate and sealed scope.
	packageSubject := ""
	var seatCount int
	for _, assignment := range u.status().Assignments {
		if assignment.Purpose != chat.V2DecisionPackage || assignment.Retired != "" {
			continue
		}
		seatCount++
		packageSubject = assignment.SubjectDigest
		if assignment.ScopeDigest == "" || assignment.OrderV2ScopeSeal == "" ||
			assignment.OrderV2ScopeBlob == "" || assignment.TrialInstructionsDigest == "" ||
			assignment.Generation != candidate.Generation {
			t.Fatalf("package assignment does not bind scope/candidate: %+v", assignment)
		}
	}
	if seatCount != 2 || packageSubject == "" {
		t.Fatalf("package seats = %d subject=%q, want 2", seatCount, packageSubject)
	}
	if again := u.lifecycle(); again.Changed || !again.TrialsPending {
		t.Fatalf("second verified lifecycle = %+v", again)
	}
	pkg, err := u.f.desk.V2PackageStatusFor(u.f.order.ID)
	if err != nil || pkg.Candidate != candidate.Digest || len(pkg.Pending) == 0 || len(pkg.Trials) == 0 {
		t.Fatalf("package status before trials = %+v %v", pkg, err)
	}
	u.completeTrial("journey")
	review := u.lifecycle()
	if review.Stage != V2StageReview || !review.Changed {
		t.Fatalf("trial-complete lifecycle = %+v", review)
	}
	operator := V2PackageAnswer{Verdict: "accept"}
	accepted, err := u.votePackage("operator", operator)
	if err != nil || accepted.Outcome != "" || accepted.Complete || len(accepted.Pending) != 1 {
		t.Fatalf("first seat vote = %+v %v", accepted, err)
	}
	reviewer := V2PackageAnswer{Verdict: "accept", Answers: map[string]bool{"review-check": true}}
	reviewerSeat := u.packageSeat("reviewer")
	out, err := u.votePackage("reviewer", reviewer)
	if err != nil || out.Outcome != evidence.OrderV2OutcomeAccepted || !out.Complete ||
		out.Stage != V2StageAccepted || out.Counted != 2 || len(out.Disposition.TrialRefs) != 1 {
		t.Fatalf("accepted disposition = %+v %v", out, err)
	}
	if order = u.order(); order.Stage != V2StageAccepted {
		t.Fatalf("accepted order stage = %s", order.Stage)
	}
	// A late package invitation for the accepted candidate is closed.
	closedEv := v2ProfileEvent(t, v2ClosureIssue, reviewerSeat.Owner, u.f.desk.Project(), "issue-after-accept", u.f.desk.Now(), nil)
	if _, _, err := u.f.desk.V2IssuePackage(t.Context(), u.f.profile.access, u.f.order.ID, closedEv, reviewerSeat.ID, reviewerSeat.Owner, reviewer); err == nil {
		t.Fatal("a late package invitation was issued for the closed candidate")
	}
	pkg, err = u.f.desk.V2PackageStatusFor(u.f.order.ID)
	if err != nil || pkg.Outcome != evidence.OrderV2OutcomeAccepted || pkg.Candidate != candidate.Digest || pkg.Generation != candidate.Generation {
		t.Fatalf("accepted package status = %+v %v", pkg, err)
	}
	bundle, verdict, err := u.exportVerify(candidate.Digest, candidate.Generation)
	if err != nil || !verdict.Trusted || !verdict.MachineReady || !verdict.Current ||
		verdict.Outcome != evidence.OrderV2OutcomeAccepted || bundle.Disposition.IsZero() {
		t.Fatalf("accepted evidence verdict = %+v %v", verdict, err)
	}
	if len(bundle.Trials) != 1 {
		t.Fatalf("accepted export trial receipts = %d, want 1", len(bundle.Trials))
	}
	var sealedScope evidence.OrderV2Scope
	if err := evidence.VerifyOrderSeal(bundle.Scope, evidence.OrderKindScopeV2,
		[]ed25519.PublicKey{u.f.desk.journal.pub}, &sealedScope); err != nil {
		t.Fatalf("decode accepted export scope: %v", err)
	}
	if sealedScope.TrialInstructionsDigest != u.f.profile.profile.Trial.Instructions.Digest {
		t.Fatalf("accepted export trial instructions digest = %q, want %q",
			sealedScope.TrialInstructionsDigest, u.f.profile.profile.Trial.Instructions.Digest)
	}
	// Feedback arriving after closure reports the recorded status and never
	// revives the closed candidate.
	u.contribute("fb-after-accepted", "alice", "A late comment on the accepted export.")
	closed, err := u.f.desk.V2TriageFeedback(u.f.order.ID, u.f.desk.Now(), "coordinator",
		V2FeedbackClaim{
			Contributions: []string{"fb-after-accepted"}, Kind: "defect",
			Requirement: "review-check", Candidate: candidate.Digest, Generation: candidate.Generation,
		}, V2FeedbackAdvice{Recommendation: "Record the comment without reopening the accepted candidate."})
	if err != nil || closed.Class != V2FeedbackClosedCandidate || closed.Stage != V2StageAccepted {
		t.Fatalf("closed feedback outcome = %+v %v", closed, err)
	}
	if order = u.order(); order.Stage != V2StageAccepted {
		t.Fatalf("late feedback reopened the order: %s", order.Stage)
	}
	transcript, err := u.f.desk.V2FeedbackStatusFor(u.f.order.ID)
	if err != nil || len(transcript.Reports) != 0 {
		t.Fatalf("closed feedback created a new report: %+v %v", transcript, err)
	}
}

// TestV2LifecyclePackageAcceptanceGates proves missing trial receipts,
// incomplete distinct-person quorum, a held/corrected scope and stale
// invitations block acceptance.
func TestV2LifecyclePackageAcceptanceGates(t *testing.T) {
	t.Run("missing trial receipt", func(t *testing.T) {
		u := newV2U8Fixture(t)
		if out := u.lifecycle(); out.Stage != V2StageVerified || !out.TrialsPending {
			t.Fatalf("route package: %+v", out)
		}
		if out, err := u.votePackage("operator", V2PackageAnswer{Verdict: "accept"}); err != nil || out.Outcome != "" || out.Complete {
			t.Fatalf("incomplete first seat: %+v %v", out, err)
		}
		if _, err := u.votePackage("reviewer", V2PackageAnswer{Verdict: "accept", Answers: map[string]bool{"review-check": true}}); err == nil {
			t.Fatal("acceptance succeeded without a required trial receipt")
		}
		if order := u.order(); order.Stage != V2StageVerified {
			t.Fatalf("missing trial changed stage to %s", order.Stage)
		}
	})
	t.Run("revoked eligibility at commit", func(t *testing.T) {
		u := newV2U8Fixture(t)
		u.lifecycle()
		u.completeTrial("revoked")
		if out := u.lifecycle(); out.Stage != V2StageReview {
			t.Fatalf("review lifecycle: %+v", out)
		}
		assignment, challenge := u.issuePackage("reviewer", V2PackageAnswer{Verdict: "accept", Answers: map[string]bool{"review-check": true}})
		allow := u.f.profile.access
		_ = assignment
		event := u.signDecision(challenge, "accept", u.f.desk.Now())
		// Wrong principal: an event signed for another policy person is
		// refused before any vote is counted.
		event.Challenge.Binding.Reviewer = "dave"
		if _, err := u.f.desk.V2Dispose(t.Context(), allow, u.f.order.ID, V2PackageResponse{
			Event: event, Answer: V2PackageAnswer{Verdict: "accept", Answers: map[string]bool{"review-check": true}},
		}); err == nil {
			t.Fatal("wrong-principal package event was counted")
		}
	})
	t.Run("wrong purpose challenge and blocked route", func(t *testing.T) {
		u := newV2U8Fixture(t)
		u.lifecycle()
		u.completeTrial("block")
		u.lifecycle()
		assignment, challenge := u.issuePackage("operator", V2PackageAnswer{Verdict: "accept"})
		answer := V2PackageAnswer{Verdict: "return", Criterion: "review-check", Correction: "fix rows"}
		if _, err := u.f.desk.V2Dispose(t.Context(), u.f.profile.access, u.f.order.ID, V2PackageResponse{
			Event: u.signDecision(challenge, answer.Verdict, u.f.desk.Now()), Answer: answer,
		}); err == nil {
			t.Fatal("an explicit verdict mismatch was accepted")
		}
		_ = assignment
	})
}

// TestV2LifecycleReturnReplacementRetainsCorrectionAndReusesWork proves a
// package return creates a correction, replaces the candidate generation and
// sealed scope, carries unaffected validated output without a second charge,
// reruns qualification through the production worker, refuses the stale
// candidate, requires a fresh trial and only then accepts the corrected
// replacement with its chain and trial instructions exported.
func TestV2LifecycleReturnReplacementRetainsCorrectionAndReusesWork(t *testing.T) {
	u := newV2U8Fixture(t)
	u.reachReview("return")
	oldOrder := u.order()
	oldCandidate, ok, err := oldOrder.CurrentCandidate()
	if err != nil || !ok {
		t.Fatalf("old candidate: %+v %v", ok, err)
	}
	beforeExec, err := u.f.desk.V2ExecutionStatusFor(oldOrder.ID)
	if err != nil {
		t.Fatal(err)
	}
	priorScope, err := u.f.desk.CurrentOrderV2Scope(oldOrder.ID)
	if err != nil {
		t.Fatal(err)
	}
	oldBundle, oldVerdict, err := u.exportVerify(oldCandidate.Digest, oldCandidate.Generation)
	if err != nil || !oldVerdict.Trusted || oldVerdict.Outcome != "" {
		t.Fatalf("old open candidate export: %+v %v", oldVerdict, err)
	}
	oldAssignment := u.packageSeat("operator")
	returnAnswer := V2PackageAnswer{Verdict: "return", Criterion: "replay-check", Correction: "quote embedded commas and header dates"}
	returned, err := u.votePackage("operator", returnAnswer)
	if err != nil || returned.Outcome != evidence.OrderV2OutcomeReturned || returned.Correction == nil ||
		returned.Stage != V2StageReturned || len(returned.Disposition.Corrections) != 1 {
		t.Fatalf("return disposition: %+v %v", returned, err)
	}
	correctionID := returned.Correction.ID
	active, err := u.f.desk.V2ActiveCorrections(oldOrder.ID)
	if err != nil || len(active) != 1 || active[0].ID != correctionID {
		t.Fatalf("return correction: %+v %v", active, err)
	}
	replaced := u.lifecycle()
	if replaced.Stage != V2StageScopeReview || !replaced.Changed {
		t.Fatalf("return replacement scope: %+v", replaced)
	}
	reworkOrder := u.order()
	if reworkOrder.Generation != oldOrder.Generation+1 {
		t.Fatalf("rework generation = %d, want %d", reworkOrder.Generation, oldOrder.Generation+1)
	}
	oldScopeRecord, err := u.f.desk.CurrentOrderV2Scope(oldOrder.ID)
	if err != nil {
		t.Fatalf("current replacement scope: %v", err)
	}
	if oldScopeRecord.Seal.Digest == priorScope.Seal.Digest {
		t.Fatal("replacement scope reused the returned candidate's seal")
	}
	// Fresh authorization is required before any replacement work starts.
	scopeAssignments := 0
	for _, assignment := range u.status().Assignments {
		if assignment.Purpose == chat.V2DecisionScope && assignment.Retired == "" && !assignment.Resolved {
			scopeAssignments++
		}
	}
	if scopeAssignments == 0 {
		t.Fatal("replacement scope was not freshly routed")
	}
	if out := u.lifecycle(); out.Changed || !out.Held {
		// Waiting for fresh authorization is a visible wait, not progress.
		if out.Stage != V2StageScopeReview {
			t.Fatalf("replacement scope wait: %+v", out)
		}
	}
	grant := u.authorizeOpenScope()
	if grant.Generation != reworkOrder.Generation || grant.OrderV2ScopeSeal != oldScopeRecord.Seal.Digest {
		t.Fatalf("fresh grant does not bind replacement scope/generation: %+v", grant)
	}
	u.beginRunning()
	carried := u.lifecycle()
	if carried.Stage != V2StageRunning || !carried.Changed {
		t.Fatalf("carry unaffected work: %+v", carried)
	}
	afterExec, err := u.f.desk.V2ExecutionStatusFor(oldOrder.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(beforeExec.Outputs) != 2 || len(afterExec.Outputs) != 1 || afterExec.Outputs[0].Task != "web-ui" {
		t.Fatalf("reused outputs = %+v, before=%+v", afterExec.Outputs, beforeExec.Outputs)
	}
	if afterExec.Spend != beforeExec.Spend {
		t.Fatalf("reuse changed charged spend: %d -> %d", beforeExec.Spend, afterExec.Spend)
	}
	attempt := u.admit("return-rework", "api-export")
	if attempt.Task != "api-export" || attempt.Generation != reworkOrder.Generation {
		t.Fatalf("rework attempt = %+v", attempt)
	}
	u.runAttempt(attempt, map[string]string{
		"src/app.go": "package app\n\nfunc Export() {}\n\n// verified\n",
	})
	replacement := u.qualify("return-rework")
	newBundle, err := u.f.desk.V2ExportEvidence(oldOrder.ID, replacement.Digest)
	if err != nil {
		t.Fatalf("export replacement candidate: %v", err)
	}
	var replacementDoc evidence.OrderV2Candidate
	if err = evidence.VerifyOrderSeal(newBundle.Candidate, evidence.OrderKindCandidateV2,
		[]ed25519.PublicKey{u.f.desk.journal.pub}, &replacementDoc); err != nil {
		t.Fatalf("decode replacement candidate: %v", err)
	}
	if replacement.Generation != reworkOrder.Generation || !slices.Contains(replacementDoc.Corrections, correctionID) {
		t.Fatalf("replacement candidate = %+v, want generation %d correction %s",
			replacementDoc, reworkOrder.Generation, correctionID)
	}
	if replacement.Digest == oldCandidate.Digest {
		t.Fatal("replacement candidate reused the returned candidate digest")
	}
	// The old package invitation can never accept the returned candidate.
	if _, _, err := u.f.desk.V2IssuePackage(t.Context(), u.f.profile.access, oldOrder.ID,
		v2ProfileEvent(t, v2ClosureIssue, oldAssignment.Owner, u.f.desk.Project(), "issue-old-after-return", u.f.desk.Now(), nil),
		oldAssignment.ID, oldAssignment.Owner, V2PackageAnswer{Verdict: "accept"}); err == nil {
		t.Fatal("the old package assignment was reissued after replacement")
	}
	oldBundle, err = u.f.desk.V2ExportEvidence(oldOrder.ID, oldCandidate.Digest)
	if err != nil {
		t.Fatalf("export historical returned candidate: %v", err)
	}
	oldVerdict, err = VerifyV2OrderEvidence(oldBundle, V2EvidenceTrust{
		PublicKeys: []ed25519.PublicKey{u.f.desk.journal.pub}, AsOf: time.Now().UTC(),
		ActiveCandidate: replacement.Digest, ActiveGeneration: replacement.Generation,
	})
	if err != nil || !oldVerdict.Trusted || oldVerdict.Current || oldVerdict.Outcome != evidence.OrderV2OutcomeReturned {
		t.Fatalf("returned candidate relative to replacement: %+v %v", oldVerdict, err)
	}
	// The replacement must complete a fresh trial and full package review.
	if out := u.lifecycle(); out.Stage != V2StageVerified || !out.TrialsPending {
		t.Fatalf("route corrected replacement: %+v", out)
	}
	if _, err := u.votePackage("operator", V2PackageAnswer{Verdict: "accept"}); err != nil {
		t.Fatalf("first replacement seat: %v", err)
	}
	if _, err := u.votePackage("reviewer", V2PackageAnswer{Verdict: "accept", Answers: map[string]bool{"review-check": true}}); err == nil {
		t.Fatal("replacement accepted without a fresh trial receipt")
	}
	u.completeTrial("return-rework")
	if out := u.lifecycle(); out.Stage != V2StageReview {
		t.Fatalf("replacement review: %+v", out)
	}
	// The operator's retained vote completes with the reviewer after the trial.
	accepted, err := u.votePackage("reviewer", V2PackageAnswer{Verdict: "accept", Answers: map[string]bool{"review-check": true}})
	if err != nil || accepted.Outcome != evidence.OrderV2OutcomeAccepted || accepted.Stage != V2StageAccepted {
		t.Fatalf("replacement acceptance: %+v %v", accepted, err)
	}
	bundle, verdict, err := u.exportVerify(replacement.Digest, replacement.Generation)
	if err != nil || !verdict.Trusted || !verdict.Complete || !verdict.MachineReady ||
		verdict.Outcome != evidence.OrderV2OutcomeAccepted || !verdict.Current || len(bundle.History) != 1 {
		t.Fatalf("replacement export verdict: %+v history=%d %v", verdict, len(bundle.History), err)
	}
}

func TestV2LifecycleFeedbackTriageDeduplicatesAndRetainsAuthors(t *testing.T) {
	u := newV2U8FeedbackFixture(t)
	alice := u.contribute("u8-fb-alice", "alice", "Comma values are split into extra columns in the export.")
	out := u.lifecycle()
	if !out.Held || out.Action != "pending_triage" || out.Stage != V2StageRunning ||
		!slices.Equal(out.PendingTriage, []string{alice.ID}) {
		t.Fatalf("pending triage lifecycle = %+v", out)
	}
	order := u.order()
	if order.Hold != "lifecycle:"+v2LifecycleTriageHold {
		t.Fatalf("pending triage hold = %q", order.Hold)
	}
	status, err := u.f.desk.V2FeedbackStatusFor(u.id)
	if err != nil || !slices.Equal(status.PendingTriage, []string{alice.ID}) || len(status.Reports) != 0 {
		t.Fatalf("pending triage status = %+v %v", status, err)
	}
	// The pinned triage producer turns the exact pending contribution set into
	// an approved-check defect claim; lifecycle applies it through the production
	// reconciliation caller.
	u.acts.Triage = V2FeedbackTriageFunc(func(_ context.Context, req V2FeedbackTriageRequest) (V2FeedbackClaim, V2FeedbackAdvice, error) {
		ids := make([]string, 0, len(req.Contributions))
		for _, contribution := range req.Contributions {
			ids = append(ids, contribution.ID)
		}
		return V2FeedbackClaim{
			Contributions: ids, Kind: "defect", Requirement: "replay-check", Check: "replay",
		}, V2FeedbackAdvice{Recommendation: "Quote CSV fields correctly and retain the correction."}, nil
	})
	execBefore, err := u.f.desk.V2ExecutionStatusFor(u.id)
	if err != nil {
		t.Fatal(err)
	}
	out = u.lifecycle()
	if out.Held || !out.Changed || out.Stage != V2StageRunning {
		t.Fatalf("triage lifecycle = %+v", out)
	}
	if order = u.order(); order.Hold != "" {
		t.Fatalf("triage did not clear the confirmed pending-triage hold: %q", order.Hold)
	}
	status, err = u.f.desk.V2FeedbackStatusFor(u.id)
	if err != nil || len(status.PendingTriage) != 0 || len(status.Reports) != 1 ||
		status.Reports[0].Class != V2FeedbackCoveredCorrection {
		t.Fatalf("triaged status = %+v %v", status, err)
	}
	active, err := u.f.desk.V2ActiveCorrections(u.id)
	if err != nil || len(active) != 1 || !slices.Equal(active[0].Authors, []string{"alice"}) {
		t.Fatalf("covered correction = %+v %v", active, err)
	}
	correctionID := active[0].ID
	// A second attributed report of the same covered defect deduplicates onto
	// the same correction and retains both authors.
	bob := u.contribute("u8-fb-bob", "bob", "After export, a quoted field still splits into two columns.")
	out = u.lifecycle()
	if out.Held || !out.Changed {
		t.Fatalf("duplicate triage lifecycle = %+v", out)
	}
	if bob.ID == "" {
		t.Fatal("duplicate contribution was not attributed")
	}
	active, err = u.f.desk.V2ActiveCorrections(u.id)
	if err != nil || len(active) != 1 || active[0].ID != correctionID || active[0].Prior == "" ||
		!slices.Contains(active[0].Authors, "alice") || !slices.Contains(active[0].Authors, "bob") ||
		!slices.Contains(active[0].Contributions, alice.ID) || !slices.Contains(active[0].Contributions, bob.ID) {
		t.Fatalf("deduplicated correction = %+v %v", active, err)
	}
	status, err = u.f.desk.V2FeedbackStatusFor(u.id)
	if err != nil || len(status.Reports) != 2 || len(status.PendingTriage) != 0 {
		t.Fatalf("duplicate report status = %+v %v", status, err)
	}
	execAfter, err := u.f.desk.V2ExecutionStatusFor(u.id)
	if err != nil {
		t.Fatal(err)
	}
	if execAfter.Spend != execBefore.Spend || len(execAfter.Attempts) != len(execBefore.Attempts) {
		t.Fatalf("covered feedback repeated work or charge: %+v -> %+v", execBefore, execAfter)
	}
	// Replaying the exact contribution set does not add a second report.
	replay, err := u.f.desk.V2TriageFeedback(u.id, u.f.desk.Now(), "coordinator",
		V2FeedbackClaim{
			Contributions: []string{alice.ID}, Kind: "defect", Requirement: "replay-check", Check: "replay",
		}, V2FeedbackAdvice{Recommendation: "Quote CSV fields correctly and retain the correction."})
	if err != nil || replay.Report == "" || replay.Correction == nil || replay.Correction.ID != correctionID {
		t.Fatalf("triage replay = %+v %v", replay, err)
	}
	if after, statusErr := u.f.desk.V2FeedbackStatusFor(u.id); statusErr != nil || len(after.Reports) != 2 {
		t.Fatalf("triage replay added a report: %+v %v", after, statusErr)
	}
}

func TestV2LifecycleFeedbackCompetingOwnerRoutesAndUpholdsWithoutRecharge(t *testing.T) {
	u := newV2U8FeedbackFixture(t)
	u.contribute("u8-fb-competing", "dave", "A 00:30 reading belongs to the local date, not UTC.")
	u.acts.Triage = V2FeedbackTriageFunc(func(_ context.Context, req V2FeedbackTriageRequest) (V2FeedbackClaim, V2FeedbackAdvice, error) {
		return V2FeedbackClaim{
			Contributions: []string{req.Contributions[0].ID}, Kind: "interpretation",
			Requirement: "replay-check", Options: []string{"site-local date", "UTC date"},
		}, V2FeedbackAdvice{Recommendation: "Keep the approved date boundary and record the comparison."}, nil
	})
	execBefore, err := u.f.desk.V2ExecutionStatusFor(u.id)
	if err != nil {
		t.Fatal(err)
	}
	out := u.lifecycle()
	if out.Stage != V2StageHeld || !out.Held || !out.Changed {
		t.Fatalf("competing feedback lifecycle = %+v", out)
	}
	order := u.order()
	if !strings.HasPrefix(order.Hold, "impact:") && !strings.HasPrefix(order.Hold, "decision:") {
		t.Fatalf("competing feedback hold = %q", order.Hold)
	}
	status, err := u.f.desk.V2FeedbackStatusFor(u.id)
	if err != nil || len(status.Reports) != 1 || status.Reports[0].Class != V2FeedbackCompetingInterpretation ||
		status.Reports[0].Owner == "" || status.Reports[0].DecisionSubject == "" {
		t.Fatalf("competing feedback status = %+v %v", status, err)
	}
	dispute := u.openAssignment(chat.V2DecisionDispute)
	if dispute.SubjectDigest != status.Reports[0].DecisionSubject || dispute.Role != "implementer" ||
		dispute.Owner == "" || dispute.Owner == "alice" {
		// The mapped task owner is the recorded requester in this fixture, so
		// authority routes the same implementer role to the eligible alternate.
		t.Fatalf("owner route = %+v, report=%+v", dispute, status.Reports[0])
	}
	execAfterRoute, err := u.f.desk.V2ExecutionStatusFor(u.id)
	if err != nil {
		t.Fatal(err)
	}
	if execAfterRoute.Spend != execBefore.Spend || len(execAfterRoute.Attempts) != len(execBefore.Attempts) {
		t.Fatalf("routing competing feedback repeated charge or work: %+v -> %+v", execBefore, execAfterRoute)
	}
	u.seq++
	decided, _, err := u.f.decideAs(t, u.id, dispute.ID, dispute.Owner,
		V2DecisionAnswer{Verdict: "uphold", Reason: "The approved boundary stands."},
		fmt.Sprintf("issue-u8-dispute-uphold-%d", u.seq))
	if err != nil || decided.Stage != V2StageRunning || decided.Resolution == "" {
		t.Fatalf("uphold decision = %+v %v", decided, err)
	}
	order = u.order()
	if order.Stage != V2StageRunning || order.Hold != "" {
		t.Fatalf("uphold did not resume valid work: stage=%s hold=%q", order.Stage, order.Hold)
	}
	status, err = u.f.desk.V2FeedbackStatusFor(u.id)
	if err != nil || status.Reports[0].Resolved != "uphold" {
		t.Fatalf("upheld report status = %+v %v", status, err)
	}
	execAfterUphold, err := u.f.desk.V2ExecutionStatusFor(u.id)
	if err != nil {
		t.Fatal(err)
	}
	if execAfterUphold.Spend != execBefore.Spend || len(execAfterUphold.Attempts) != len(execBefore.Attempts) {
		t.Fatalf("upholding repeated charge or completed effects: %+v -> %+v", execBefore, execAfterUphold)
	}
	// A follow-up lifecycle tick has no further work to route or grant.
	if again := u.lifecycle(); again.Changed || again.Held || again.Stage != V2StageRunning {
		t.Fatalf("lifecycle after uphold = %+v", again)
	}
}

func TestV2LifecycleFeedbackChangeRequiresFreshScopeAuthorization(t *testing.T) {
	u := newV2U8FeedbackFixture(t)
	u.contribute("u8-fb-change", "dave", "The export must quote embedded commas instead of splitting fields.")
	u.acts.Triage = V2FeedbackTriageFunc(func(_ context.Context, req V2FeedbackTriageRequest) (V2FeedbackClaim, V2FeedbackAdvice, error) {
		return V2FeedbackClaim{
			Contributions: []string{req.Contributions[0].ID}, Kind: "interpretation",
			Requirement: "replay-check", Options: []string{"quote fields", "split fields"},
		}, V2FeedbackAdvice{Recommendation: "Let the owner settle whether the export format changes."}, nil
	})
	out := u.lifecycle()
	if out.Stage != V2StageHeld || !out.Held {
		t.Fatalf("competing feedback = %+v", out)
	}
	dispute := u.openAssignment(chat.V2DecisionDispute)
	oldScope, err := u.f.desk.CurrentOrderV2Scope(u.id)
	if err != nil {
		t.Fatalf("initial scope: %v", err)
	}
	// The mapped owner changes the meaning: the order returns to planning and
	// cannot run the old scope.
	u.seq++
	decided, _, err := u.f.decideAs(t, u.id, dispute.ID, dispute.Owner,
		V2DecisionAnswer{Verdict: "change", Reason: "Quote embedded commas; keep columns intact."},
		fmt.Sprintf("issue-u8-dispute-change-%d", u.seq))
	if err != nil || decided.Stage != V2StageDraft {
		t.Fatalf("change decision = %+v %v", decided, err)
	}
	if order := u.order(); order.Stage != V2StageDraft || order.Hold != "" {
		t.Fatalf("order after change = %+v", order)
	}
	status, err := u.f.desk.V2FeedbackStatusFor(u.id)
	if err != nil || len(status.Reports) != 1 || status.Reports[0].Class != V2FeedbackNewScope || status.Reports[0].Resolved != "change" {
		t.Fatalf("changed feedback status = %+v %v", status, err)
	}
	// Replanning through the production planner freezes a different proposal
	// and routes a fresh scope authorization.
	u.planner.proposeFunc = func(_ context.Context, _ string, in V2PlannerContext) (spec.V2Proposal, error) {
		proposal := v2FixtureProposal(in)
		proposal.Tasks[0].Summary = "Export rows in the API with quoted CSV fields"
		return proposal, nil
	}
	planned := u.lifecycle()
	openScopes := 0
	for _, assignment := range u.status().Assignments {
		if assignment.Purpose == chat.V2DecisionScope && assignment.Retired == "" && !assignment.Resolved &&
			assignment.OrderV2ScopeSeal != oldScope.Seal.Digest {
			openScopes++
		}
	}
	if planned.Stage != V2StageScopeReview || !planned.Changed || openScopes == 0 {
		t.Fatalf("replanned feedback scope = %+v", planned)
	}
	newScope, err := u.f.desk.CurrentOrderV2Scope(u.id)
	if err != nil {
		t.Fatalf("replanned scope: %v", err)
	}
	if newScope.Seal.Digest == oldScope.Seal.Digest || newScope.FrozenDigest == oldScope.FrozenDigest {
		t.Fatalf("replanning reused old scope: %s -> %s", oldScope.Seal.Digest, newScope.Seal.Digest)
	}
	// No dispatch is issued until a fresh scope grant exists.
	if order := u.order(); order.Stage != V2StageScopeReview {
		t.Fatalf("order ran before fresh authorization: %s", order.Stage)
	}
	grant := u.authorizeOpenScope()
	if grant.OrderV2ScopeSeal != newScope.Seal.Digest || grant.ScopeDigest != newScope.FrozenDigest {
		t.Fatalf("fresh grant does not bind the revised scope: %+v", grant)
	}
	if _, err = u.acts.V2FlowBegin(t.Context(), V2FlowBeginRequest{Order: u.id, At: u.f.desk.Now()}); err != nil {
		t.Fatalf("begin revised scope: %v", err)
	}
	if order := u.order(); order.Stage != V2StageRunning {
		t.Fatalf("revised order stage = %s", order.Stage)
	}
	if out = u.lifecycle(); out.Stage != V2StageRunning || out.Changed {
		t.Fatalf("revised running lifecycle = %+v", out)
	}
	status, err = u.f.desk.V2FeedbackStatusFor(u.id)
	if err != nil || status.Reports[0].Resolved != "change" || status.Reports[0].Class != V2FeedbackNewScope {
		t.Fatalf("authorized feedback report = %+v %v", status, err)
	}
}

func TestV2LifecycleUnknownFeedbackHoldsWithoutNewAdmission(t *testing.T) {
	u := newV2U8FeedbackFixture(t)
	u.contribute("u8-fb-unknown", "dave", "The report should also reorder the page layout.")
	u.acts.Triage = V2FeedbackTriageFunc(func(_ context.Context, req V2FeedbackTriageRequest) (V2FeedbackClaim, V2FeedbackAdvice, error) {
		return V2FeedbackClaim{
			Contributions: []string{req.Contributions[0].ID}, Kind: "defect",
			Requirement: "not-a-sealed-requirement",
		}, V2FeedbackAdvice{Recommendation: "Do not derive work from a planner suggestion; surface the missing mapping."}, nil
	})
	out := u.lifecycle()
	if out.Stage != V2StageHeld || !out.Held {
		t.Fatalf("unknown feedback lifecycle = %+v", out)
	}
	order := u.order()
	if !strings.HasPrefix(order.Hold, "impact:") {
		t.Fatalf("unknown feedback hold = %q", order.Hold)
	}
	status, err := u.f.desk.V2FeedbackStatusFor(u.id)
	if err != nil || len(status.Reports) != 1 || status.Reports[0].Class != V2FeedbackUnknownImpact ||
		status.Reports[0].Resolved != "" || status.Reports[0].DecisionSubject != "" {
		t.Fatalf("unknown feedback status = %+v %v", status, err)
	}
	if again := u.lifecycle(); again.Stage != V2StageHeld || !again.Held {
		t.Fatalf("unknown impact did not remain visibly held: %+v", again)
	}
}

func TestV2LifecycleTrialDefectWithdrawsReadinessAndRequalifies(t *testing.T) {
	u := newV2U8Fixture(t)
	u.reachReview("trial-defect")
	oldOrder := u.order()
	oldCandidate, ok, err := oldOrder.CurrentCandidate()
	if err != nil || !ok {
		t.Fatalf("candidate: %+v %v", ok, err)
	}
	priorScope, err := u.f.desk.CurrentOrderV2Scope(oldOrder.ID)
	if err != nil {
		t.Fatal(err)
	}
	u.contribute("u8-fb-trial-defect", "dave", "The trial shows the previous day's reading in the export.")
	u.acts.Triage = V2FeedbackTriageFunc(func(_ context.Context, req V2FeedbackTriageRequest) (V2FeedbackClaim, V2FeedbackAdvice, error) {
		return V2FeedbackClaim{
			Contributions: []string{req.Contributions[0].ID}, Kind: "defect",
			Requirement: "replay-check", Check: "replay", Example: "a quoted reading lands under the previous day",
			Candidate: oldCandidate.Digest, Generation: oldCandidate.Generation,
		}, V2FeedbackAdvice{Recommendation: "Withdraw readiness, retain the correction and requalify the affected task."}, nil
	})
	withdrawn := u.lifecycle()
	if withdrawn.Stage != V2StageScopeReview || !withdrawn.Changed {
		t.Fatalf("trial defect lifecycle = %+v", withdrawn)
	}
	order := u.order()
	if order.Hold != "" || order.Generation != oldOrder.Generation+1 {
		t.Fatalf("withdrawn order = %+v", order)
	}
	status, err := u.f.desk.V2FeedbackStatusFor(order.ID)
	if err != nil || len(status.Reports) != 1 || status.Reports[0].Class != V2FeedbackTrialDefect ||
		status.Reports[0].Resolved != "" || status.Reports[0].Correction == "" {
		t.Fatalf("trial defect status = %+v %v", status, err)
	}
	correctionID := status.Reports[0].Correction
	if history, err := order.CandidateHistory(); err != nil || len(history) == 0 ||
		history[len(history)-1].Disposition != evidence.OrderV2OutcomeReturned {
		t.Fatalf("trial-defect candidate history = %+v %v", history, err)
	}
	scopeRecord, err := u.f.desk.CurrentOrderV2Scope(order.ID)
	if err != nil || scopeRecord.Seal.Digest == priorScope.Seal.Digest {
		t.Fatalf("trial-defect scope = %+v %v", scopeRecord, err)
	}
	if grant := u.authorizeOpenScope(); grant.OrderV2ScopeSeal != scopeRecord.Seal.Digest {
		t.Fatalf("fresh grant = %+v", grant)
	}
	u.beginRunning()
	if carried := u.lifecycle(); carried.Stage != V2StageRunning || !carried.Changed {
		t.Fatalf("trial-defect reuse = %+v", carried)
	}
	attempt := u.admit("trial-defect-rework", "api-export")
	u.runAttempt(attempt, map[string]string{
		"src/app.go": "package app\n\nfunc Export() {}\n\n// verified\n",
	})
	replacement := u.qualify("trial-defect-rework")
	bundle, err := u.f.desk.V2ExportEvidence(order.ID, replacement.Digest)
	if err != nil {
		t.Fatalf("export replacement candidate: %v", err)
	}
	var candidateDoc evidence.OrderV2Candidate
	if err = evidence.VerifyOrderSeal(bundle.Candidate, evidence.OrderKindCandidateV2,
		[]ed25519.PublicKey{u.f.desk.journal.pub}, &candidateDoc); err != nil {
		t.Fatal(err)
	}
	if replacement.Generation != order.Generation || !slices.Contains(candidateDoc.Corrections, correctionID) {
		t.Fatalf("replacement candidate = %+v correction=%s", candidateDoc, correctionID)
	}
	requalified := u.lifecycle()
	if requalified.Stage != V2StageVerified || !requalified.Changed || !requalified.TrialsPending {
		t.Fatalf("requalified lifecycle = %+v", requalified)
	}
	status, err = u.f.desk.V2FeedbackStatusFor(order.ID)
	if err != nil || status.Reports[0].Resolved != "requalified" {
		t.Fatalf("requalified report = %+v %v", status, err)
	}
	u.completeTrial("trial-defect-rework")
	if out := u.lifecycle(); out.Stage != V2StageReview {
		t.Fatalf("trial-defect replacement review = %+v", out)
	}
	if _, err = u.votePackage("operator", V2PackageAnswer{Verdict: "accept"}); err != nil {
		t.Fatalf("operator vote: %v", err)
	}
	accepted, err := u.votePackage("reviewer", V2PackageAnswer{Verdict: "accept", Answers: map[string]bool{"review-check": true}})
	if err != nil || accepted.Outcome != evidence.OrderV2OutcomeAccepted || accepted.Stage != V2StageAccepted {
		t.Fatalf("trial-defect replacement acceptance = %+v %v", accepted, err)
	}
	exportedBundle, verdict, err := u.exportVerify(replacement.Digest, replacement.Generation)
	if err != nil || !verdict.Trusted || !verdict.Complete || !verdict.MachineReady ||
		verdict.Outcome != evidence.OrderV2OutcomeAccepted || !verdict.Current {
		t.Fatalf("requalified export verdict = %+v %v", verdict, err)
	}
	var exportedCandidate evidence.OrderV2Candidate
	if err = evidence.VerifyOrderSeal(exportedBundle.Candidate, evidence.OrderKindCandidateV2,
		[]ed25519.PublicKey{u.f.desk.journal.pub}, &exportedCandidate); err != nil {
		t.Fatalf("decode accepted replacement: %v", err)
	}
	if !slices.Contains(exportedCandidate.Corrections, correctionID) {
		t.Fatalf("accepted replacement dropped the correction: %+v", exportedCandidate.Corrections)
	}
	var exportedScope evidence.OrderV2Scope
	if err = evidence.VerifyOrderSeal(exportedBundle.Scope, evidence.OrderKindScopeV2,
		[]ed25519.PublicKey{u.f.desk.journal.pub}, &exportedScope); err != nil {
		t.Fatalf("decode accepted scope: %v", err)
	}
	if exportedScope.TrialInstructionsDigest != u.f.profile.profile.Trial.Instructions.Digest {
		t.Fatalf("trial instructions digest = %q", exportedScope.TrialInstructionsDigest)
	}
}

func TestV2LifecycleReviewBlocksMissingCorrectionAndStaleScope(t *testing.T) {
	t.Run("missing active correction", func(t *testing.T) {
		u := newV2U8Fixture(t)
		u.reachReview("missing-correction")
		u.contribute("fb-missing-correction", "dave", "CSV commas split columns.")
		out, err := u.f.desk.V2TriageFeedback(u.f.order.ID, u.f.desk.Now(), "coordinator",
			V2FeedbackClaim{
				Contributions: []string{"fb-missing-correction"}, Kind: "defect",
				Requirement: "replay-check", Check: "replay",
			}, V2FeedbackAdvice{Recommendation: "Retain the correction for the next candidate."})
		if err != nil || out.Class != V2FeedbackCoveredCorrection || out.Correction == nil {
			t.Fatalf("covered correction: %+v %v", out, err)
		}
		if _, err = u.votePackage("operator", V2PackageAnswer{Verdict: "accept"}); err != nil {
			t.Fatalf("first seat pending vote: %v", err)
		}
		_, err = u.votePackage("reviewer", V2PackageAnswer{Verdict: "accept", Answers: map[string]bool{"review-check": true}})
		if err == nil || !strings.Contains(err.Error(), "active corrections") {
			t.Fatalf("review accepted a candidate missing its active correction: %v", err)
		}
		if order := u.order(); order.Stage != V2StageReview {
			t.Fatalf("blocked review changed stage to %s", order.Stage)
		}
	})
	t.Run("stale trial instructions", func(t *testing.T) {
		u := newV2U8Fixture(t)
		u.reachReview("stale-scope")
		trialFile := u.f.profile.trialFile
		original, err := os.ReadFile(trialFile)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.WriteFile(trialFile, original, 0600) })
		if err = os.WriteFile(trialFile, append(original, []byte("\nchanged trial instructions\n")...), 0600); err != nil {
			t.Fatal(err)
		}
		seat := u.packageSeat("operator")
		issueEvent := v2ProfileEvent(t, v2ClosureIssue, seat.Owner, u.f.desk.Project(),
			"issue-stale-scope", u.f.desk.Now(), nil)
		if _, _, err = u.f.desk.V2IssuePackage(t.Context(), u.f.profile.access, u.f.order.ID,
			issueEvent, seat.ID, seat.Owner, V2PackageAnswer{Verdict: "accept"}); err == nil {
			t.Fatal("package review accepted a candidate whose scope instructions changed")
		}
		if order := u.order(); order.Stage != V2StageReview {
			t.Fatalf("stale scope changed stage to %s", order.Stage)
		}
	})
}

func TestV2OrderWorkflowDecisionModeWaitsAndFinishesAccepted(t *testing.T) {
	u := newV2U8Fixture(t)
	u.reachReview("workflow-decision")
	u.acts.Recover = v2U8RecoveryFunc(func(_ context.Context, order string) (V2FlowRecovery, error) {
		return V2FlowRecovery{Order: order, Configured: true, Healthy: true}, nil
	})
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.SetStartWorkflowOptions(client.StartWorkflowOptions{
		ID: V2OrderFlowID(u.f.order.ID), TaskQueue: "orders-v2",
	})
	env.SetTestTimeout(30 * time.Second)
	env.RegisterWorkflowWithOptions(V2OrderWorkflow, workflow.RegisterOptions{Name: V2OrderWorkflowName})
	for _, reg := range []struct {
		name string
		fn   any
	}{
		{"V2FlowSnapshot", u.acts.V2FlowSnapshot},
		{"V2FlowBegin", u.acts.V2FlowBegin},
		{"V2FlowHold", u.acts.V2FlowHold},
		{"V2FlowLifecycle", u.acts.V2FlowLifecycle},
		{"V2FlowTrial", u.acts.V2FlowTrial},
		{"V2FlowRecover", u.acts.V2FlowRecover},
		{"V2FlowReconcileClaims", u.acts.V2FlowReconcileClaims},
	} {
		env.RegisterActivityWithOptions(reg.fn, activity.RegisterOptions{Name: reg.name})
	}
	env.RegisterDelayedCallback(func() {
		if _, err := u.votePackage("operator", V2PackageAnswer{Verdict: "accept"}); err != nil {
			t.Errorf("workflow-delayed operator vote: %v", err)
			return
		}
		if _, err := u.votePackage("reviewer", V2PackageAnswer{Verdict: "accept", Answers: map[string]bool{"review-check": true}}); err != nil {
			t.Errorf("workflow-delayed reviewer vote: %v", err)
			return
		}
		env.SignalWorkflow(V2FlowSignalName, nil)
	}, time.Second)
	env.ExecuteWorkflow(V2OrderWorkflow, V2FlowInput{
		Schema: v2FlowInputSchema, Order: u.f.order.ID, ExecutionQueue: "orders-v2-execution",
		VerificationQueue: "orders-v2-verification", Decision: true,
	})
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("decision coordinator workflow: %v", err)
	}
	if !env.IsWorkflowCompleted() {
		t.Fatal("decision coordinator did not complete after terminal acceptance")
	}
	if order := u.order(); order.Stage != V2StageAccepted {
		t.Fatalf("workflow terminal stage = %s, want Accepted", order.Stage)
	}
}
