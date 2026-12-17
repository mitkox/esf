package factory

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	commonpb "go.temporal.io/api/common/v1"
	enumspb "go.temporal.io/api/enums/v1"
	historypb "go.temporal.io/api/history/v1"
	"go.temporal.io/api/serviceerror"
	taskqueuepb "go.temporal.io/api/taskqueue/v1"
	workflowpb "go.temporal.io/api/workflow/v1"
	"go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/converter"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/worker"
	"go.temporal.io/sdk/workflow"

	"github.com/mitkox/esf/internal/agentharness"
	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/ordertest"
	"github.com/mitkox/esf/internal/repository"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/spec"
)

func TestOrderWorkflowWave(t *testing.T) {
	graph := []spec.Task{{ID: "base"}, {ID: "left", Item: spec.Item{Depends: []string{"base"}}}, {ID: "right", Item: spec.Item{Depends: []string{"base"}}}, {ID: "join", Item: spec.Item{Depends: []string{"left", "right"}}}}
	outputs := map[string]string{}
	for _, step := range []struct{ add, want string }{{"", "base"}, {"base", "left,right"}, {"right", "left"}, {"left", "join"}, {"join", ""}} {
		if step.add != "" {
			outputs[step.add] = "ok"
		}
		if got := readyTasks(graph, outputs, 2); strings.Join(got, ",") != step.want {
			t.Fatalf("after %v: got %v", step.add, got)
		}
	}
}
func TestOrderWorkflowLease(t *testing.T) {
	d, key, a := grantFixture(t)
	authorizeFixture(t, d, key, a)
	var s WorkOrder
	if _, err := d.journal.load("meter", &s); err != nil {
		t.Fatal(err)
	}
	ref := orderReference(s)
	first, err := d.reserve(ref)
	if err != nil || len(first) != 1 {
		t.Fatal(first, err)
	}
	again, err := d.reserve(ref)
	if err != nil || len(again) != 1 || first[0] != again[0] {
		t.Fatal(again, err)
	}
	var fresh WorkOrder
	seq, err := d.journal.load("meter", &fresh)
	if err != nil || fresh.Attempts != 1 || fresh.Spent != 50 {
		t.Fatal(fresh.Attempts, fresh.Spent, err)
	}
	if _, _, err = d.resolve(first[0]); err != nil {
		t.Fatal(err)
	}
	stale := first[0]
	stale.Token = digestOf("stale")
	if _, _, err = d.resolve(stale); err == nil {
		t.Fatal("altered lease")
	}
	if err = d.claim(first[0]); err != nil {
		t.Fatal(err)
	}
	if err = d.claim(first[0]); err == nil {
		t.Fatal("duplicate execution")
	}
	fresh.Expires = time.Now().Add(-time.Hour)
	if err = d.journal.append(fresh.ID, seq, "test:expiry", fresh); err != nil {
		t.Fatal(err)
	}
	if _, _, err = d.resolve(first[0]); err == nil {
		t.Fatal("expired grant")
	}
}

func TestOrderReconcileFencesDraft(t *testing.T) {
	d, _, _ := grantFixture(t)
	if err := d.Stop(t.Context(), "meter"); err != nil {
		t.Fatal(err)
	}
	p := sandbox.NewFake()
	sb, err := p.Create(t.Context(), sandbox.Spec{Metadata: map[string]string{"order_id": "meter"}})
	if err != nil {
		t.Fatal(err)
	}
	if err = d.Reconcile(t.Context(), p, "meter"); err == nil {
		t.Fatal("reconciled a live Cube")
	}
	if err = p.Destroy(t.Context(), sb.ID()); err != nil {
		t.Fatal(err)
	}
	if err = d.Reconcile(t.Context(), p, "meter"); err != nil {
		t.Fatal(err)
	}
	var s WorkOrder
	if _, err = d.journal.load("meter", &s); err != nil || s.Stage != "Draft" || s.Revision != 2 || !s.Scope.IsZero() || len(s.Grant) != 0 {
		t.Fatal("old authority survived", err, s.Stage, s.Revision)
	}
}

// ── V2 coordinator workflow (U10 / KTD7) ────────────────────────────────────

// v2FlowFixture wires the committed V2 units into a workflow test: an approved
// and running order, local staging for the attempt runner, and the decision
// authority. It uses the same desk APIs the production worker uses.
type v2FlowFixture struct {
	*v2AttemptFixture
	patches map[string][]byte
	// gateMu serializes every committed checkpoint-decision write this fixture
	// makes: the eager reviewer inside the sample attempt and the workflow's own
	// route activity. A real owner and the coordinator cannot both win a
	// conditional decision write, so the test serializes them instead of letting
	// the race detector decide which one gets the stale-revision error.
	gateMu sync.Mutex
	// eventMu guards the test-only event sequence shared by activity goroutines.
	eventMu sync.Mutex
	// routeErrs records route-activity failures for test diagnostics.
	routeErrs []string
}

func v2FlowFixtureFor(t *testing.T) *v2FlowFixture {
	t.Helper()
	base := v2AttemptFixtureFor(t)
	f := &v2FlowFixture{v2AttemptFixture: base, patches: map[string][]byte{}}
	client := v2FlowSource(t, base.desk, "client")
	service := v2FlowSource(t, base.desk, "service")
	f.patches["client-site"] = v2PatchFiles(t, client, map[string]string{"web/src/site-selector.jsx": v2ClientSiteTactic})
	f.patches["service-replay"] = v2PatchFiles(t, service, map[string]string{"internal/ingest/replay.go": v2ReplayTacticOne})
	f.patches["client-export"] = v2PatchFiles(t, client, map[string]string{"web/src/export.js": v2ExportTactic})
	return f
}

func v2FlowSource(t *testing.T, desk *V2Desk, repository string) string {
	t.Helper()
	repo, ok := desk.policy.Repositories[repository]
	if !ok {
		t.Fatalf("fixture repository %q is not enrolled", repository)
	}
	return strings.TrimPrefix(repo.Source, "local:")
}

// v2ExportTactic is the client-export task's authorized change.
const v2ExportTactic = `export function exportReadings(siteId) {
  return siteId + "-csv";
}
`

// v2FlowStager wraps the local staging clone. The clone is removed after the
// attempt settles, never by V2Cleanup: capture happens after cleanup reports.
type v2FlowStager struct{ inner V2SandboxStager }

func (s v2FlowStager) V2Stage(ctx context.Context, req V2StageRequest) (V2StageResult, error) {
	return s.inner.V2Stage(ctx, req)
}

func (s v2FlowStager) V2Apply(ctx context.Context, staged V2StageResult, patch []byte) (repository.OrderDelta, error) {
	return s.inner.V2Apply(ctx, staged, patch)
}

func (s v2FlowStager) V2Cleanup(ctx context.Context, staged V2StageResult) error {
	return s.inner.V2Cleanup(ctx, staged)
}

// v2FlowTestRunner executes one admitted attempt against local staging. It is
// the workflow test's stand-in for the installed harness; every journal write is
// the real V2 desk.
type v2FlowTestRunner struct {
	fixture *v2FlowFixture
	mu      sync.Mutex
	runs    map[string]int
	// waitFor makes a task wait for another task's credit before it runs, so the
	// loop sees completion in the reverse of admission order.
	waitFor map[string]string
	// failFirst fails the first execution of a task and succeeds afterwards.
	failFirst map[string]bool
	// sequence records the order attempts started executing.
	sequence []string
	// errs records runner errors for test diagnostics only.
	errs []string
	// onSample runs after a credited sample attempt. The eager-reviewer
	// simulation commits the checkpoint answer so the run can finish.
	onSample func(ctx context.Context) error
}

func newV2FlowTestRunner(f *v2FlowFixture) *v2FlowTestRunner {
	return &v2FlowTestRunner{fixture: f, runs: map[string]int{}, waitFor: map[string]string{}, failFirst: map[string]bool{}}
}

func (r *v2FlowTestRunner) V2RunFlowAttempt(ctx context.Context, req V2FlowOutcomeRequest) (V2FlowOutcome, error) {
	out := V2FlowOutcome{Schema: v2FlowOutcomeSchema, Order: req.Order, Attempt: req.Attempt}
	attempt, err := r.fixture.desk.v2FlowAttemptFor(req.Order, req.Attempt)
	if err != nil {
		return out, err
	}
	if wait, ok := r.waitFor[attempt.Task]; ok {
		if err = r.waitForOutput(ctx, req.Order, wait); err != nil {
			return out, err
		}
	}
	r.mu.Lock()
	r.runs[attempt.Task]++
	run := r.runs[attempt.Task]
	r.sequence = append(r.sequence, attempt.Task)
	r.mu.Unlock()
	source, ok := r.fixture.desk.policy.Repositories[attempt.Repository]
	if !ok {
		return out, errors.New("fixture repository is not enrolled")
	}
	var clones []string
	defer func() {
		for _, dir := range clones {
			_ = os.RemoveAll(dir)
		}
	}()
	runner := V2FlowRunner{
		Desk: r.fixture.desk,
		Stage: func(V2Attempt) (V2Stager, error) {
			dir, cloneErr := v2FlowClone(strings.TrimPrefix(source.Source, "local:"))
			if cloneErr != nil {
				return nil, cloneErr
			}
			r.mu.Lock()
			clones = append(clones, dir)
			r.mu.Unlock()
			return V2SandboxStager{Sandbox: v2LocalSandbox{}, Directory: dir}, nil
		},
		Execute: func(V2Attempt) (V2AttemptExecutor, error) {
			if attempt.Kind == "sample" {
				return r.fixture.sampleExecutor(), nil
			}
			patch := r.fixture.patches[attempt.Task]
			if patch == nil {
				return nil, errors.New("fixture has no patch for the task")
			}
			if r.failFirst[attempt.Task] && run == 1 {
				return v2ExecutorFunc(func(context.Context, V2AttemptExecution) (V2AttemptResult, error) {
					return V2AttemptResult{}, errors.New("worker start failed")
				}), nil
			}
			return v2ChangeExecutor(patch), nil
		},
	}
	outcome, err := runner.V2RunFlowAttempt(ctx, req)
	if err != nil {
		r.mu.Lock()
		r.errs = append(r.errs, attempt.Task+": "+err.Error())
		r.mu.Unlock()
		return out, err
	}
	if attempt.Kind == "sample" && outcome.Credited && !outcome.Recovered && r.onSample != nil {
		if err = r.onSample(ctx); err != nil {
			r.mu.Lock()
			r.errs = append(r.errs, "onSample: "+err.Error())
			r.mu.Unlock()
			return out, err
		}
	}
	return outcome, nil
}

// diagnostics returns a copy of the runner's recorded state so a test
// goroutine never reads a field an activity goroutine may still write.
func (r *v2FlowTestRunner) diagnostics() (runs map[string]int, sequence, errs []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	runs = make(map[string]int, len(r.runs))
	for task, count := range r.runs {
		runs[task] = count
	}
	return runs, slices.Clone(r.sequence), slices.Clone(r.errs)
}

func (f *v2FlowFixture) routeErrors() []string {
	f.eventMu.Lock()
	defer f.eventMu.Unlock()
	return slices.Clone(f.routeErrs)
}

func (r *v2FlowTestRunner) waitForOutput(ctx context.Context, order, task string) error {
	deadline := time.Now().Add(30 * time.Second)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		status, err := r.fixture.desk.V2ExecutionStatusFor(order)
		if err == nil {
			for _, output := range status.Outputs {
				if output.Task == task {
					return nil
				}
			}
		}
		if time.Now().After(deadline) {
			return errors.New("reverse-order wait timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// v2FlowClone clones a local fixture repository without using *testing.T, so it
// can run inside an activity.
func v2FlowClone(source string) (string, error) {
	dir, err := os.MkdirTemp("", "v2-flow-clone-")
	if err != nil {
		return "", err
	}
	cmd := exec.Command("git", "clone", "-q", source, ".")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		_ = os.RemoveAll(dir)
		return "", errors.New("clone " + source + ": " + string(out))
	}
	return dir, nil
}

// v2FlowSealFunc and v2FlowTrialFunc are the verification and trial seams for
// the workflow tests. They record the calls the loop makes.
type v2FlowSealFunc func(ctx context.Context, req V2FlowSealRequest) (V2FlowSealResult, error)

func (f v2FlowSealFunc) V2SealFlow(ctx context.Context, req V2FlowSealRequest) (V2FlowSealResult, error) {
	return f(ctx, req)
}

type v2FlowTrialFunc func(ctx context.Context, req V2FlowTrialRequest) (V2FlowTrialResult, error)

func (f v2FlowTrialFunc) V2OpenFlowTrial(ctx context.Context, req V2FlowTrialRequest) (V2FlowTrialResult, error) {
	return f(ctx, req)
}

// v2FlowActivitiesFor builds the coordinator activity set for a test.
func v2FlowActivitiesFor(f *v2FlowFixture, runner V2FlowAttemptRunner, seals *int, trials *int) *V2FlowActivities {
	return &V2FlowActivities{
		Desk:     f.desk,
		Attempts: runner,
		Gates:    f.access,
		// Workflow fixtures simulate an authenticated provider inventory that
		// reports no live guests. A missing inventory source is intentionally
		// recovery-blocking in production.
		Guests: func(context.Context) ([]sandbox.Info, error) { return nil, nil },
		Qualify: v2FlowSealFunc(func(_ context.Context, req V2FlowSealRequest) (V2FlowSealResult, error) {
			*seals++
			return V2FlowSealResult{Order: req.Order, Candidate: digestOf("candidate/" + req.Seed), Ready: true, Configured: true}, nil
		}),
		Trial: v2FlowTrialFunc(func(_ context.Context, req V2FlowTrialRequest) (V2FlowTrialResult, error) {
			*trials++
			return V2FlowTrialResult{Order: req.Order, Opened: true, Configured: true}, nil
		}),
	}
}

// TestV2FlowSealAndTrialNilSeamsReturnError makes an unwired verification or
// trial seam fail explicitly instead of returning Configured=false success and
// letting the coordinator fence every order at verification-unavailable.
func TestV2FlowSealAndTrialNilSeamsReturnError(t *testing.T) {
	acts := &V2FlowActivities{}
	sealed, err := acts.V2FlowSeal(context.Background(), V2FlowSealRequest{Order: "meter", Seed: "seed"})
	if !errors.Is(err, ErrV2LifecycleUnavailable) || sealed.Configured {
		t.Fatalf("nil qualification seam: %+v, %v", sealed, err)
	}
	if !strings.Contains(err.Error(), "qualification seam") {
		t.Fatalf("qualification seam error lost context: %v", err)
	}
	opened, err := acts.V2FlowTrial(context.Background(), V2FlowTrialRequest{Order: "meter", Candidate: "candidate", Seed: "seed"})
	if !errors.Is(err, ErrV2LifecycleUnavailable) || opened.Configured {
		t.Fatalf("nil trial seam: %+v, %v", opened, err)
	}
	if !strings.Contains(err.Error(), "trial seam") {
		t.Fatalf("trial seam error lost context: %v", err)
	}
}

// v2FlowTestEvent builds a unique test-only event for the U7 routing and
// issue path.
func v2FlowTestEvent(f *v2FlowFixture, action, id string) V2Event {
	return v2FlowTestEventBy(f, action, id, "tests")
}

func v2FlowTestEventBy(f *v2FlowFixture, action, id, principal string) V2Event {
	f.eventMu.Lock()
	f.steps++
	step := f.steps
	f.eventMu.Unlock()
	event, err := NewV2Event(action, principal, f.desk.Project(), f.now(), map[string]string{"id": id})
	if err != nil {
		panic(err)
	}
	if err = event.WithEventID(fmt.Sprintf("test-%s-%d", action, step)); err != nil {
		panic(err)
	}
	return event
}

// v2FlowAnswerCheckpoint routes and approves the current sample gate exactly as
// an eligible owner would. It returns false when no sample is current or the
// gate is already answered, so it is safe to call repeatedly.
func (f *v2FlowFixture) v2FlowAnswerCheckpoint() (bool, error) {
	// The answer is one serialized owner action: the workflow's route activity
	// may already be trying the same checkpoint, and the two conditional writes
	// cannot both commit.
	f.gateMu.Lock()
	defer f.gateMu.Unlock()
	// A concurrent attempt settlement can move the order revision between the
	// decision load and its conditional write. The gateway retries the original
	// signed request; this helper does the same.
	var lastErr error
	for range 12 {
		acted, err := f.v2FlowAnswerCheckpointOnce()
		if err == nil {
			return acted, nil
		}
		if !errors.Is(err, errV2DecisionStale) && !errors.Is(err, errV2Stale) && !strings.Contains(err.Error(), "stale") {
			return false, err
		}
		lastErr = err
		time.Sleep(2 * time.Millisecond)
	}
	return false, lastErr
}

func (f *v2FlowFixture) v2FlowAnswerCheckpointOnce() (bool, error) {
	subject, err := f.desk.V2SampleSubject(f.order.ID, "sample-gate")
	if err != nil {
		return false, nil
	}
	assignment, waiting, err := f.v2FlowCheckpointAssignment()
	if err != nil {
		return false, err
	}
	if !waiting {
		// Either the gate is already approved or it was never routed.
		order, _, loadErr := f.desk.Load(f.order.ID)
		if loadErr != nil {
			return false, loadErr
		}
		proposal, proposalErr := v2AttemptProposal(order)
		grant, grantErr := v2CurrentGrant(order, f.desk.Now())
		if proposalErr == nil && grantErr == nil {
			state, stateErr := v2ExecutionState(&order)
			var decisions V2DecisionState
			_ = order.Unit(v2DecisionUnit, &decisions)
			decisions.init()
			if stateErr == nil && v2CheckpointApproved(state, decisions, "sample-gate", proposal.Frozen.Digest, grant.ScopeRevision, order.Generation) {
				return false, nil
			}
		}
		route, routeErr := f.desk.V2Route(context.Background(), f.access, f.order.ID,
			v2FlowTestEvent(f, v2DecisionRoutes, "checkpoint"), V2DecisionTarget{Purpose: chat.V2DecisionCheckpoint, Checkpoint: subject})
		if routeErr != nil {
			return false, routeErr
		}
		for _, candidate := range route.Assignments {
			if candidate.Purpose == chat.V2DecisionCheckpoint {
				assignment = candidate
			}
		}
		if assignment.ID == "" {
			// A replayed route can return no new assignment; the durable
			// state still holds the waiting one.
			assignment, waiting, err = f.v2FlowCheckpointAssignment()
			if err != nil || !waiting {
				return false, errors.New("checkpoint route has no assignment")
			}
		}
	}
	answer := V2DecisionAnswer{Verdict: "approve", Answers: map[string]bool{"sample": true}}
	challenge, _, _, err := f.desk.V2Issue(context.Background(), f.access, f.order.ID,
		v2FlowTestEventBy(f, v2DecisionIssue, "checkpoint", assignment.Owner), assignment.ID, assignment.Owner, answer)
	if err != nil {
		return false, err
	}
	event := chat.V2DecisionEvent{
		Challenge: challenge, Verdict: "approve", ConfirmedAt: f.now().UTC(),
		TenantID: challenge.Binding.TenantID, ConversationID: challenge.Binding.ConversationID,
		UserID: challenge.Binding.UserID, MessageID: "msg-" + challenge.Nonce, AccountType: "User",
	}
	payload, err := chat.V2DecisionEventPayload(event)
	if err != nil {
		return false, err
	}
	event.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(f.gateway, payload))
	if _, err = f.desk.V2Decide(context.Background(), f.access, f.order.ID, V2DecisionResponse{Event: event, Answer: answer}); err != nil {
		return false, err
	}
	return true, nil
}

// v2FlowCheckpointApproved reports whether the current sample gate already has
// a current approval. The route activity uses it to treat a decision that
// committed while it was queued as success instead of fencing the order.
func (f *v2FlowFixture) v2FlowCheckpointApproved() (bool, error) {
	order, _, err := f.desk.Load(f.order.ID)
	if err != nil {
		return false, err
	}
	proposal, err := v2AttemptProposal(order)
	if err != nil {
		return false, err
	}
	grant, err := v2CurrentGrant(order, f.desk.Now())
	if err != nil {
		return false, err
	}
	state, err := v2ExecutionState(&order)
	if err != nil {
		return false, err
	}
	var decisions V2DecisionState
	_ = order.Unit(v2DecisionUnit, &decisions)
	decisions.init()
	return v2CheckpointApproved(state, decisions, "sample-gate", proposal.Frozen.Digest, grant.ScopeRevision, order.Generation), nil
}

// v2FlowGateRoute wraps the coordinator route activity for the workflow tests.
// It serializes with the eager reviewer and treats an already-approved gate as
// routed: the journal, not the activity, decides whether work may continue.
type v2FlowGateRoute struct {
	fixture *v2FlowFixture
	inner   func(context.Context, V2FlowGateRequest) (V2FlowGateResult, error)
}

func (r *v2FlowGateRoute) V2FlowRouteGate(ctx context.Context, req V2FlowGateRequest) (V2FlowGateResult, error) {
	r.fixture.gateMu.Lock()
	defer r.fixture.gateMu.Unlock()
	if approved, err := r.fixture.v2FlowCheckpointApproved(); err == nil && approved {
		return V2FlowGateResult{Order: req.Order, Checkpoint: req.Checkpoint, Routed: true}, nil
	}
	result, err := r.inner(ctx, req)
	if err != nil {
		r.fixture.eventMu.Lock()
		r.fixture.routeErrs = append(r.fixture.routeErrs, err.Error())
		r.fixture.eventMu.Unlock()
	}
	return result, err
}

// v2FlowCheckpointAssignment returns the waiting checkpoint assignment for the
// current sample, if any.
func (f *v2FlowFixture) v2FlowCheckpointAssignment() (V2Assignment, bool, error) {
	order, _, err := f.desk.Load(f.order.ID)
	if err != nil {
		return V2Assignment{}, false, err
	}
	proposal, err := v2AttemptProposal(order)
	if err != nil {
		return V2Assignment{}, false, err
	}
	grant, err := v2CurrentGrant(order, f.desk.Now())
	if err != nil {
		return V2Assignment{}, false, err
	}
	state, err := v2ExecutionState(&order)
	if err != nil {
		return V2Assignment{}, false, err
	}
	var decisions V2DecisionState
	_ = order.Unit(v2DecisionUnit, &decisions)
	decisions.init()
	if v2CheckpointApproved(state, decisions, "sample-gate", proposal.Frozen.Digest, grant.ScopeRevision, order.Generation) {
		return V2Assignment{}, false, nil
	}
	for _, assignment := range decisions.Assignments {
		if assignment.Purpose == chat.V2DecisionCheckpoint && !assignment.Resolved && assignment.Retired == "" {
			return assignment, true, nil
		}
	}
	return V2Assignment{}, false, nil
}

// v2FlowRun executes one coordinator run in the test environment.
func v2FlowRun(t *testing.T, f *v2FlowFixture, acts *V2FlowActivities, in V2FlowInput, configure ...func(*testsuite.TestWorkflowEnvironment)) (*testsuite.TestWorkflowEnvironment, error) {
	t.Helper()
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.SetStartWorkflowOptions(client.StartWorkflowOptions{ID: V2OrderFlowID(in.Order), TaskQueue: "orders-v2"})
	env.SetTestTimeout(90 * time.Second)
	env.RegisterWorkflowWithOptions(V2OrderWorkflow, workflow.RegisterOptions{Name: V2OrderWorkflowName})
	env.RegisterWorkflowWithOptions(V2AttemptWorkflow, workflow.RegisterOptions{Name: V2AttemptWorkflowName})
	// The route activity shares the fixture's decision lock with the eager
	// reviewer so the two cannot commit the same checkpoint decision at once.
	router := &v2FlowGateRoute{fixture: f, inner: acts.V2FlowRouteGate}
	for _, register := range []struct {
		name string
		fn   any
	}{
		{"V2FlowSnapshot", acts.V2FlowSnapshot}, {"V2FlowBegin", acts.V2FlowBegin},
		{"V2FlowAdmit", acts.V2FlowAdmit}, {"V2FlowRunAttempt", acts.V2FlowRunAttempt},
		{"V2FlowHold", acts.V2FlowHold}, {"V2FlowRouteGate", router.V2FlowRouteGate},
		{"V2FlowSeal", acts.V2FlowSeal}, {"V2FlowTrial", acts.V2FlowTrial},
		{"V2FlowRecover", acts.V2FlowRecover}, {"V2FlowReconcileClaims", acts.V2FlowReconcileClaims},
	} {
		env.RegisterActivityWithOptions(register.fn, activity.RegisterOptions{Name: register.name})
	}
	for _, fn := range configure {
		fn(env)
	}
	env.ExecuteWorkflow(V2OrderWorkflow, in)
	return env, env.GetWorkflowError()
}

// TestV2OrderWorkflowSettlesChildrenInAnyOrder covers KTD7's completion
// ordering: two children are admitted in stable order, they finish in the
// reverse order, the loop refills and settles each one, the sample checkpoint
// releases integration from the journal, and the run ends after the sealed
// candidate is requested for trial.
func TestV2OrderWorkflowSettlesChildrenInAnyOrder(t *testing.T) {
	f := v2FlowFixtureFor(t)
	runner := newV2FlowTestRunner(f)
	// client-site is admitted first but must not complete until service-replay
	// is credited, so completions arrive in the reverse order.
	runner.waitFor["client-site"] = "service-replay"
	runner.onSample = func(context.Context) error {
		answered, err := f.v2FlowAnswerCheckpoint()
		if err != nil {
			return err
		}
		if !answered {
			return errors.New("the sample gate was not answered")
		}
		return nil
	}
	seals, trials := 0, 0
	acts := v2FlowActivitiesFor(f, runner, &seals, &trials)
	env, err := v2FlowRun(t, f, acts, V2FlowInput{Schema: v2FlowInputSchema, Order: f.order.ID, ExecutionQueue: "orders-v2-execution"})
	if err != nil {
		runs, sequence, errs := runner.diagnostics()
		t.Fatalf("coordinator workflow: %v\nruns=%v sequence=%v runner errors=%v route errors=%v", err, runs, sequence, errs, f.routeErrors())
	}
	if !env.IsWorkflowCompleted() {
		t.Fatal("the coordinator did not complete")
	}
	if seals != 1 || trials != 1 {
		t.Fatalf("seal calls %d, trial calls %d: the loop must request each exactly once", seals, trials)
	}
	status := f.status(t)
	if len(status.Outputs) != len(f.frozen.Tasks) {
		t.Fatalf("credited %d of %d tasks: %+v", len(status.Outputs), len(f.frozen.Tasks), status.Outputs)
	}
	if len(status.Attempts) != len(f.frozen.Tasks) {
		t.Fatalf("expected one attempt per task, got %+v", status.Attempts)
	}
	seenID, seenCancel := map[string]bool{}, map[string]bool{}
	settled := map[string]V2Attempt{}
	for _, attempt := range status.Attempts {
		if seenID[attempt.ID] || attempt.ID == "" {
			t.Fatalf("duplicate or empty attempt id: %q", attempt.ID)
		}
		if seenCancel[attempt.Cancel] || attempt.Cancel == "" {
			t.Fatalf("attempt %q has no unique cancellation handle", attempt.ID)
		}
		seenID[attempt.ID], seenCancel[attempt.Cancel] = true, true
		settled[attempt.Task] = attempt
	}
	runs, sequence, _ := runner.diagnostics()
	if runs["client-site"] != 1 || runs["service-replay"] != 1 {
		t.Fatalf("a started attempt ran twice: %+v", runs)
	}
	if len(sequence) < 2 || sequence[0] != "service-replay" {
		t.Fatalf("completion did not arrive in the reverse order: %v", sequence)
	}
	// Each child reported through the journal, not through a worker claim.
	if attempt := settled["client-site"]; attempt.Status != V2AttemptSucceeded || attempt.Settled.IsZero() {
		t.Fatalf("client-site attempt was not settled: %+v", attempt)
	}
	// The V1 journal is untouched by the whole run.
	if _, statErr := os.Stat(filepath.Join(f.desk.cfg.Orders.Root, f.desk.Project(), "journal")); statErr == nil {
		t.Fatal("the V2 coordinator created V1 journal storage")
	}
}

// TestV2OrderWorkflowFailedStartKeepsConsumerWaiting covers AE3: one start
// fails, its consumer waits, independent work still runs and a repair attempt
// completes the task before anything is sealed.
func TestV2OrderWorkflowFailedStartKeepsConsumerWaiting(t *testing.T) {
	f := v2FlowFixtureFor(t)
	runner := newV2FlowTestRunner(f)
	runner.failFirst["client-site"] = true
	// The sample runs after the repaired task is credited, so the eager
	// reviewer's decision write cannot race the repair's settlement. The test's
	// subject stays the same: a failed start keeps its consumer waiting while
	// independent work (the sample, then the consumer) proceeds.
	runner.waitFor["sample-export"] = "client-site"
	runner.onSample = func(context.Context) error {
		answered, err := f.v2FlowAnswerCheckpoint()
		if err != nil {
			return err
		}
		if !answered {
			return errors.New("the sample gate was not answered")
		}
		return nil
	}
	seals, trials := 0, 0
	acts := v2FlowActivitiesFor(f, runner, &seals, &trials)
	env, err := v2FlowRun(t, f, acts, V2FlowInput{Schema: v2FlowInputSchema, Order: f.order.ID, ExecutionQueue: "orders-v2-execution"})
	if err != nil {
		status := f.status(t)
		runs, sequence, errs := runner.diagnostics()
		t.Fatalf("coordinator workflow: %v\nruns=%v sequence=%v runner errors=%v route errors=%v\nattempts=%+v\nfailures=%+v\nspend=%+v", err, runs, sequence, errs, f.routeErrors(), status.Attempts, status.Failures, status.Spend)
	}
	if !env.IsWorkflowCompleted() || seals != 1 {
		t.Fatalf("completed=%t seals=%d: a partial set must not qualify", env.IsWorkflowCompleted(), seals)
	}
	status := f.status(t)
	if len(status.Outputs) != len(f.frozen.Tasks) {
		t.Fatalf("the repair did not complete the affected task: %+v", status.Outputs)
	}
	byTask := map[string][]V2Attempt{}
	for _, attempt := range status.Attempts {
		byTask[attempt.Task] = append(byTask[attempt.Task], attempt)
	}
	if len(byTask["client-site"]) != 2 {
		t.Fatalf("a failed start was not retried once in a fresh attempt: %+v", byTask["client-site"])
	}
	if byTask["client-site"][0].Status != V2AttemptFailed || byTask["client-site"][1].Status != V2AttemptSucceeded {
		t.Fatalf("unexpected repair history: %+v", byTask["client-site"])
	}
	// The consumer was never admitted before its dependency was credited.
	for _, attempt := range byTask["client-export"] {
		if attempt.Sequence < byTask["client-site"][1].Sequence {
			t.Fatal("the consumer started before its failed dependency was repaired")
		}
	}
	if runs, _, _ := runner.diagnostics(); runs["client-site"] != 2 {
		t.Fatalf("the failed attempt did not run exactly twice: %+v", runs)
	}
	if len(status.Failures) == 0 {
		t.Fatal("the sanitized failure was not retained for the repair packet")
	}
}

// TestV2FlowRunnerRecoversRecordedSettlement covers AE5: the worker records the
// result and dies before the acknowledgement. The retry must recover the
// recorded settlement exactly once instead of running the effect again.
func TestV2FlowRunnerRecoversRecordedSettlement(t *testing.T) {
	f := v2FlowFixtureFor(t)
	attempts, err := f.admit(t, "admit-1")
	if err != nil || len(attempts) != 2 {
		t.Fatalf("admit: %+v %v", attempts, err)
	}
	byTask := map[string]V2Attempt{}
	for _, attempt := range attempts {
		byTask[attempt.Task] = attempt
	}
	target := byTask["service-replay"]
	source := v2FlowSource(t, f.desk, "service")
	dir, err := v2FlowClone(source)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	executions := 0
	runner := V2FlowRunner{
		Desk: f.desk,
		Stage: func(V2Attempt) (V2Stager, error) {
			return V2SandboxStager{Sandbox: v2LocalSandbox{}, Directory: dir}, nil
		},
		Execute: func(V2Attempt) (V2AttemptExecutor, error) {
			return v2ExecutorFunc(func(_ context.Context, req V2AttemptExecution) (V2AttemptResult, error) {
				executions++
				return V2AttemptResult{
					Outcome: V2OutcomeChange, Packet: req.Packet.Digest, Patch: f.patches["service-replay"],
					Observation: v2Observed("agent"), Usage: v2TestUsage(),
				}, nil
			}), nil
		},
	}
	first, err := runner.V2RunFlowAttempt(t.Context(), V2FlowOutcomeRequest{Order: f.order.ID, Attempt: target.ID})
	if err != nil || !first.Credited || first.Recovered {
		t.Fatalf("first run: %+v err=%v journal=%+v", first, err, f.attempt(t, "service-replay"))
	}
	if executions != 1 {
		t.Fatalf("effect ran %d times before the lost acknowledgement", executions)
	}
	// The worker "dies" after the journal settlement: the activity is retried
	// with the same identity.
	second, err := runner.V2RunFlowAttempt(t.Context(), V2FlowOutcomeRequest{Order: f.order.ID, Attempt: target.ID})
	if err != nil {
		t.Fatalf("recovery: %v", err)
	}
	if !second.Recovered || !second.Credited || second.Status != V2AttemptSucceeded {
		t.Fatalf("recovery did not return the recorded settlement: %+v", second)
	}
	if executions != 1 {
		t.Fatalf("recovery repeated the effect %d times", executions)
	}
	status := f.status(t)
	if len(status.Attempts) != 2 || len(status.Outputs) != 1 {
		t.Fatalf("recovery wrote a second attempt or lost the credit: %+v", status)
	}
}

// TestV2FlowRunnerFencesUnprovenClaim covers the other half of AE5: a claim
// without a terminal report cannot prove teardown, so an unstarted and a bound
// claim both stay uncertain until reconciliation.
func TestV2FlowRunnerFencesUnprovenClaim(t *testing.T) {
	t.Run("unstarted claim stays uncertain without cleanup confirmation", func(t *testing.T) {
		f := v2FlowFixtureFor(t)
		attempts, err := f.admit(t, "admit-1")
		if err != nil || len(attempts) != 2 {
			t.Fatalf("admit: %+v %v", attempts, err)
		}
		var target V2Attempt
		for _, attempt := range attempts {
			if attempt.Task == "client-site" {
				target = attempt
			}
		}
		// A worker claimed the attempt and disappeared before binding a packet.
		// The harness could not have run, but the claimant may have created a
		// guest before packet binding, so cleanup is not confirmed and the
		// failure stays uncertain until reconciliation proves the guest is gone.
		if _, err = f.desk.v2ClaimAttempt(f.order.ID, target.ID); err != nil {
			t.Fatalf("claim: %v", err)
		}
		runner := V2FlowRunner{
			Desk: f.desk,
			Stage: func(V2Attempt) (V2Stager, error) {
				return nil, errors.New("staging must not open for an unstarted claim")
			},
			Execute: func(V2Attempt) (V2AttemptExecutor, error) {
				return nil, errors.New("the harness must not start for an unstarted claim")
			},
		}
		outcome, err := runner.V2RunFlowAttempt(t.Context(), V2FlowOutcomeRequest{Order: f.order.ID, Attempt: target.ID})
		if err != nil {
			t.Fatalf("unstarted claim: %v", err)
		}
		if !outcome.Uncertain || outcome.Credited || outcome.Status != V2AttemptFailed {
			t.Fatalf("an unstarted claim was not settled as an uncertain failure: %+v", outcome)
		}
		settled := f.attempt(t, "client-site")
		if settled.Status != V2AttemptFailed || !settled.Uncertain || settled.Observation.Cleanup {
			t.Fatalf("the journal claim did not record unconfirmed cleanup: %+v", settled)
		}
		// Reconciliation is the only path that clears the hold and returns the
		// task to admission.
		if reconciled, reconcileErr := f.desk.V2ReconcileAttempt(f.order.ID, f.event(t, "reconcile", "reconcile-unstarted"), target.ID, true); reconcileErr != nil || reconciled.Uncertain || !reconciled.Observation.Cleanup {
			t.Fatalf("unstarted claim cleanup was not reconciled: %+v %v", reconciled, reconcileErr)
		}
	})

	t.Run("bound claim is uncertain", func(t *testing.T) {
		f := v2FlowFixtureFor(t)
		attempts, err := f.admit(t, "admit-1")
		if err != nil || len(attempts) != 2 {
			t.Fatalf("admit: %+v %v", attempts, err)
		}
		var target V2Attempt
		for _, attempt := range attempts {
			if attempt.Task == "client-site" {
				target = attempt
			}
		}
		if _, err = f.desk.v2ClaimAttempt(f.order.ID, target.ID); err != nil {
			t.Fatalf("claim: %v", err)
		}
		// A bound packet means the worker received work: the journal cannot
		// prove the effect did not start, so it becomes uncertain.
		if _, _, err = f.desk.v2BindPacket(f.order.ID, target.ID, digestOf("staged-tree")); err != nil {
			t.Fatalf("bind packet: %v", err)
		}
		runner := V2FlowRunner{
			Desk: f.desk,
			Stage: func(V2Attempt) (V2Stager, error) {
				return nil, errors.New("staging must not open for an unproven claim")
			},
			Execute: func(V2Attempt) (V2AttemptExecutor, error) {
				return nil, errors.New("the harness must not start for an unproven claim")
			},
		}
		outcome, err := runner.V2RunFlowAttempt(t.Context(), V2FlowOutcomeRequest{Order: f.order.ID, Attempt: target.ID})
		if err != nil {
			t.Fatalf("unproven claim: %v", err)
		}
		if !outcome.Uncertain || outcome.Credited {
			t.Fatalf("an unproven claim was not held uncertain: %+v", outcome)
		}
		settled := f.attempt(t, "client-site")
		if settled.Status != V2AttemptCancelled || !settled.Uncertain {
			t.Fatalf("the journal claim is not visibly uncertain: %+v", settled)
		}
		status := f.status(t)
		if len(status.Outputs) != 0 {
			t.Fatalf("an unproven claim credited work: %+v", status.Outputs)
		}
		// A later retry recovers the recorded uncertain state, never a retry.
		again, err := runner.V2RunFlowAttempt(t.Context(), V2FlowOutcomeRequest{Order: f.order.ID, Attempt: target.ID})
		if err != nil || !again.Recovered || !again.Uncertain {
			t.Fatalf("a second retry did not return the recorded state: %+v %v", again, err)
		}
	})
}

// v2FlowReleaseEnv isolates the runner's deferred teardown: staging fails, the
// stager cleanup is unconfirmed, and the separate release failure must reach
// the caller instead of being discarded.
type v2FlowReleaseEnv struct {
	V2SandboxStager
	stageCalls   int
	cleanupCalls int
	releaseCalls int
}

func (e *v2FlowReleaseEnv) V2Stage(context.Context, V2StageRequest) (V2StageResult, error) {
	e.stageCalls++
	return V2StageResult{}, errors.New("stage failed")
}

func (e *v2FlowReleaseEnv) V2Execute(context.Context, V2AttemptExecution) (V2AttemptResult, error) {
	return V2AttemptResult{}, errors.New("executor must not run after a failed stage")
}

func (e *v2FlowReleaseEnv) V2Cleanup(context.Context, V2StageResult) error {
	e.cleanupCalls++
	return errors.New("cleanup failed")
}

func (e *v2FlowReleaseEnv) V2Release(context.Context) error {
	e.releaseCalls++
	return errors.New("release failed")
}

func TestV2FlowRunnerPropagatesReleaseError(t *testing.T) {
	f := v2FlowFixtureFor(t)
	attempts, err := f.admit(t, "admit-1")
	if err != nil || len(attempts) != 2 {
		t.Fatalf("admit: %+v %v", attempts, err)
	}
	target := v2AttemptByTask(t, attempts, "service-replay")
	env := &v2FlowReleaseEnv{}
	runner := V2FlowRunner{
		Desk: f.desk,
		Environment: func(context.Context, V2Attempt) (V2AttemptEnvironment, error) {
			return env, nil
		},
	}
	_, err = runner.V2RunFlowAttempt(t.Context(), V2FlowOutcomeRequest{Order: f.order.ID, Attempt: target.ID})
	if err == nil || !errors.Is(err, errV2FlowUnavailable) || !strings.Contains(err.Error(), "release failed") {
		t.Fatalf("release error was not propagated: %v", err)
	}
	if env.stageCalls != 1 || env.cleanupCalls != 1 || env.releaseCalls != 1 {
		t.Fatalf("teardown calls: stage=%d cleanup=%d release=%d", env.stageCalls, env.cleanupCalls, env.releaseCalls)
	}
	settled := f.attempt(t, "service-replay")
	if settled.Status != V2AttemptFailed || settled.Observation.Cleanup || !settled.Uncertain {
		t.Fatalf("failed cleanup did not settle as uncertain: %+v", settled)
	}
}

// v2FlowScripted is a deterministic journal seam for loop-ordering tests. It
// returns the queued snapshots in order and records the bounded requests the
// loop sends.
type v2FlowScripted struct {
	mu        sync.Mutex
	snapshots []V2FlowSnapshot
	holds     []string
	seals     int
	trials    int
	admits    int
}

func (s *v2FlowScripted) pop() V2FlowSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.snapshots) == 0 {
		return V2FlowSnapshot{Schema: v2FlowSnapshotSchema}
	}
	snapshot := s.snapshots[0]
	if len(s.snapshots) > 1 {
		s.snapshots = s.snapshots[1:]
	}
	return snapshot
}

func (s *v2FlowScripted) V2FlowRecover(context.Context, V2FlowRef) (V2FlowRecovery, error) {
	return V2FlowRecovery{Configured: true, Healthy: true}, nil
}

func (s *v2FlowScripted) V2FlowSnapshot(_ context.Context, _ V2FlowRef) (V2FlowSnapshot, error) {
	return s.pop(), nil
}

func (s *v2FlowScripted) V2FlowBegin(_ context.Context, req V2FlowBeginRequest) (V2FlowSnapshot, error) {
	snapshot := s.pop()
	snapshot.Stage = V2StageRunning
	return snapshot, nil
}

func (s *v2FlowScripted) V2FlowAdmit(_ context.Context, _ V2FlowAdmitRequest) (V2FlowAdmission, error) {
	s.mu.Lock()
	s.admits++
	s.mu.Unlock()
	return V2FlowAdmission{Snapshot: s.pop(), Reason: "blocked"}, nil
}

func (s *v2FlowScripted) V2FlowRunAttempt(context.Context, V2FlowOutcomeRequest) (V2FlowOutcome, error) {
	return V2FlowOutcome{}, errV2FlowUnavailable
}

func (s *v2FlowScripted) V2FlowHold(_ context.Context, req V2FlowHoldRequest) error {
	s.mu.Lock()
	s.holds = append(s.holds, req.Fence)
	s.mu.Unlock()
	return nil
}

func (s *v2FlowScripted) V2FlowRouteGate(_ context.Context, req V2FlowGateRequest) (V2FlowGateResult, error) {
	return V2FlowGateResult{Order: req.Order, Checkpoint: req.Checkpoint, Routed: true}, nil
}

func (s *v2FlowScripted) V2FlowSeal(_ context.Context, req V2FlowSealRequest) (V2FlowSealResult, error) {
	s.mu.Lock()
	s.seals++
	s.mu.Unlock()
	return V2FlowSealResult{Order: req.Order, Candidate: digestOf("candidate/" + req.Seed), Ready: true, Configured: true}, nil
}

func (s *v2FlowScripted) V2FlowTrial(_ context.Context, req V2FlowTrialRequest) (V2FlowTrialResult, error) {
	s.mu.Lock()
	s.trials++
	s.mu.Unlock()
	return V2FlowTrialResult{Order: req.Order, Opened: true, Configured: true}, nil
}

// v2FlowScriptedRun executes one scripted coordinator run.
func v2FlowScriptedRun(t *testing.T, f *v2FlowFixture, script *v2FlowScripted) error {
	t.Helper()
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.SetStartWorkflowOptions(client.StartWorkflowOptions{ID: V2OrderFlowID(f.order.ID), TaskQueue: "orders-v2"})
	env.SetTestTimeout(60 * time.Second)
	env.RegisterWorkflowWithOptions(V2OrderWorkflow, workflow.RegisterOptions{Name: V2OrderWorkflowName})
	env.RegisterActivity(script)
	env.ExecuteWorkflow(V2OrderWorkflow, V2FlowInput{Schema: v2FlowInputSchema, Order: f.order.ID, ExecutionQueue: "orders-v2-execution"})
	return env.GetWorkflowError()
}

// TestV2OrderWorkflowTimerRechecksJournal covers AE10's gate-vs-timer race: the
// durable timer only causes another journal reread, so a committed answer wins
// and silence never advances the work.
func TestV2OrderWorkflowTimerRechecksJournal(t *testing.T) {
	f := v2FlowFixtureFor(t)
	gate := V2FlowGateRef{Checkpoint: "sample-gate", Subject: digestOf("subject"), Routed: true}
	open := V2FlowSnapshot{Schema: v2FlowSnapshotSchema, Order: f.order.ID, Stage: V2StageRunning, Held: true,
		Revision: 3, Generation: f.order.Generation, Grant: "g2-test", Tasks: 4, Credited: 3, Open: []V2FlowGateRef{gate}}
	approved := V2FlowSnapshot{Schema: v2FlowSnapshotSchema, Order: f.order.ID, Stage: V2StageRunning,
		Revision: 4, Generation: f.order.Generation, Grant: "g2-test", Tasks: 4, Credited: 4}

	t.Run("committed answer wins", func(t *testing.T) {
		script := &v2FlowScripted{snapshots: []V2FlowSnapshot{open, approved}}
		if err := v2FlowScriptedRun(t, f, script); err != nil {
			t.Fatalf("a current journal answer did not release the gate: %v", err)
		}
		if script.seals != 1 || script.trials != 1 {
			t.Fatalf("the answer did not reach verification: seals=%d trials=%d", script.seals, script.trials)
		}
		if len(script.holds) != 0 {
			t.Fatalf("the timer declared expiry before rechecking the journal: %v", script.holds)
		}
	})

	t.Run("silence declares expiry from the journal", func(t *testing.T) {
		expired := open
		expired.Open = []V2FlowGateRef{{Checkpoint: gate.Checkpoint, Subject: gate.Subject, Deadline: f.now().Add(-time.Minute), Expired: true}}
		script := &v2FlowScripted{snapshots: []V2FlowSnapshot{open, expired}}
		err := v2FlowScriptedRun(t, f, script)
		if err == nil || !strings.Contains(err.Error(), "requires reconciliation") {
			t.Fatalf("silence advanced the order: %v", err)
		}
		if script.seals != 0 || len(script.holds) != 1 || script.holds[0] != v2FenceCheckpointExpired {
			t.Fatalf("expiry was not recorded as a checkpoint hold: seals=%d holds=%v", script.seals, script.holds)
		}
	})
}

// TestV2OrderWorkflowContinuesAsNewWithWork covers the history bound: the first
// run stops dispatch, settles the in-flight children, drains hints and carries
// only the compact input; the second run reconciles from the journal and
// finishes.
func TestV2OrderWorkflowContinuesAsNewWithWork(t *testing.T) {
	f := v2FlowFixtureFor(t)
	runner := newV2FlowTestRunner(f)
	runner.onSample = func(context.Context) error {
		answered, err := f.v2FlowAnswerCheckpoint()
		if err != nil {
			return err
		}
		if !answered {
			return errors.New("the sample gate was not answered")
		}
		return nil
	}
	seals, trials := 0, 0
	acts := v2FlowActivitiesFor(f, runner, &seals, &trials)
	in := V2FlowInput{Schema: v2FlowInputSchema, Order: f.order.ID, ExecutionQueue: "orders-v2-execution", Commands: 9}
	env, err := v2FlowRun(t, f, acts, in)
	if err == nil {
		t.Fatal("the first run did not bound its history")
	}
	var continued *workflow.ContinueAsNewError
	if !errors.As(err, &continued) || continued.Input == nil {
		t.Fatalf("expected a continue-as-new request, got %v", err)
	}
	var next V2FlowInput
	if decodeErr := converter.GetDefaultDataConverter().FromPayloads(continued.Input, &next); decodeErr != nil {
		t.Fatalf("continued input is not the compact flow input: %v", decodeErr)
	}
	if next.Order != in.Order || next.ExecutionQueue != in.ExecutionQueue || next.Commands != 0 {
		t.Fatalf("continue-as-new carried more than compact references: %+v", next)
	}
	// Work was in flight when the first run stopped dispatching and was settled
	// before the continue-as-new command.
	first := f.status(t)
	if len(first.Attempts) == 0 || len(first.Outputs) == 0 {
		t.Fatalf("the first run did not settle the work it dispatched: %+v", first)
	}
	if !env.IsWorkflowCompleted() {
		t.Fatal("the first run did not end before continuing as new")
	}
	// The new run must reconcile from the journal on entry without a live child
	// future.
	if _, err = v2FlowRun(t, f, acts, next); err != nil {
		runs, sequence, errs := runner.diagnostics()
		t.Fatalf("continued run: %v\nruns=%v sequence=%v runner errors=%v route errors=%v", err, runs, sequence, errs, f.routeErrors())
	}
	status := f.status(t)
	if len(status.Outputs) != len(f.frozen.Tasks) {
		t.Fatalf("the continued run did not reconcile the journal: %d/%d outputs", len(status.Outputs), len(f.frozen.Tasks))
	}
	if seals != 1 || trials != 1 {
		t.Fatalf("the continued run did not seal once: seals=%d trials=%d", seals, trials)
	}
}

// v2FlowFakeRun is the minimal workflow run handle the fake client returns.
type v2FlowFakeRun struct{ id, run string }

func (r *v2FlowFakeRun) GetID() string                  { return r.id }
func (r *v2FlowFakeRun) GetRunID() string               { return r.run }
func (r *v2FlowFakeRun) GetFirstExecutionRunID() string { return r.run }
func (r *v2FlowFakeRun) Get(context.Context, any) error { return errors.New("not used") }
func (r *v2FlowFakeRun) GetWithOptions(context.Context, any, client.WorkflowRunGetOptions) error {
	return errors.New("not used")
}

// v2FlowFakeClient records starts and answers a duplicate start with the
// recorded execution, exactly like the stable workflow id reconciliation.
type v2FlowFakeClient struct {
	mu           sync.Mutex
	live         map[string]string
	starts       int
	loseReply    bool
	describeType string
	describeErr  error
	absent       bool
	failIDs      map[string]bool
	lastOptions  client.StartWorkflowOptions
	lastInput    V2FlowInput
}

func (c *v2FlowFakeClient) ExecuteWorkflow(ctx context.Context, options client.StartWorkflowOptions, wf any, args ...any) (client.WorkflowRun, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.live == nil {
		c.live = map[string]string{}
	}
	if c.failIDs[options.ID] {
		return nil, errors.New("V2 coordinator start failed")
	}
	if run, ok := c.live[options.ID]; ok {
		return nil, serviceerror.NewWorkflowExecutionAlreadyStarted("already started", run, "")
	}
	c.starts++
	c.live[options.ID] = fmt.Sprintf("run-%d", c.starts)
	c.lastOptions = options
	for _, arg := range args {
		if in, ok := arg.(V2FlowInput); ok {
			c.lastInput = in
		}
	}
	if c.loseReply {
		c.loseReply = false
		return nil, errors.New("lost start reply")
	}
	return &v2FlowFakeRun{id: options.ID, run: c.live[options.ID]}, nil
}

func (c *v2FlowFakeClient) DescribeWorkflowExecution(ctx context.Context, workflowID, runID string) (*workflowservice.DescribeWorkflowExecutionResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.describeErr != nil {
		return nil, c.describeErr
	}
	if c.absent {
		return nil, serviceerror.NewNotFound("gone")
	}
	run := c.live[workflowID]
	kind := c.describeType
	if kind == "" {
		kind = V2OrderWorkflowName
	}
	return &workflowservice.DescribeWorkflowExecutionResponse{WorkflowExecutionInfo: &workflowpb.WorkflowExecutionInfo{
		Execution: &commonpb.WorkflowExecution{WorkflowId: workflowID, RunId: run},
		Type:      &commonpb.WorkflowType{Name: kind},
	}}, nil
}

func (c *v2FlowFakeClient) CancelWorkflow(context.Context, string, string) error { return nil }

// TestV2FlowStartReconcilesDuplicate covers the durable start path: a pending
// dispatch is discovered from the journal, a lost start reply is retried, and
// the retry reconciles against the recorded execution instead of starting a
// second run.
func TestV2FlowStartReconcilesDuplicate(t *testing.T) {
	f := v2DecisionFixtureFor(t)
	if _, _, _, _ = f.authorizeScope(t, f.scopeRoute(t, "route-scope")); f.order.Stage != V2StageApproved {
		t.Fatalf("fixture did not leave a pending dispatch: %s", f.order.Stage)
	}
	starts, err := f.desk.FlowStarts()
	if err != nil || len(starts) != 1 || starts[0].Reason != "dispatch" || starts[0].Order != f.order.ID {
		t.Fatalf("pending start was not discovered: %+v %v", starts, err)
	}
	flow := &v2FlowFakeClient{}
	if results, scanErr := v2FlowScan(t.Context(), f.desk, flow, "orders-v2"); scanErr != nil || len(results) != 1 || !results[0].Started {
		t.Fatalf("first scan: %+v %v", results, scanErr)
	}
	if flow.starts != 1 {
		t.Fatalf("the scan started %d executions", flow.starts)
	}
	// A second scan finds the recorded execution and reconciles it.
	results, err := v2FlowScan(t.Context(), f.desk, flow, "orders-v2")
	if err != nil || len(results) != 1 || results[0].Started || !results[0].Reconciled || results[0].Run == "" {
		t.Fatalf("duplicate start did not reconcile: %+v %v", results, err)
	}
	if flow.starts != 1 {
		t.Fatalf("a duplicate start created a second execution: %d", flow.starts)
	}
	// The recorded execution must be the V2 coordinator, not another type.
	flow.describeType = OrderWorkflowName
	if _, err = v2FlowScan(t.Context(), f.desk, flow, "orders-v2"); err == nil {
		t.Fatal("a foreign workflow type was accepted as the recorded execution")
	}

	// A lost first start reply is retried without a second execution.
	flow = &v2FlowFakeClient{loseReply: true}
	if _, err = v2FlowScan(t.Context(), f.desk, flow, "orders-v2"); err == nil {
		t.Fatal("a lost start reply was reported as success")
	}
	if flow.starts != 1 {
		t.Fatalf("the lost reply started %d executions", flow.starts)
	}
	if results, err = v2FlowScan(t.Context(), f.desk, flow, "orders-v2"); err != nil || len(results) != 1 || !results[0].Reconciled {
		t.Fatalf("retry did not reconcile the lost start: %+v %v", results, err)
	}
}

// TestV2FlowStartUsesDerivedExecutionQueue covers the documented default that
// omits v2_execution_queue: the start must carry the derived queue instead of
// the empty raw config value that V2OrderWorkflow rejects as an invalid
// coordinator identity.
func TestV2FlowStartUsesDerivedExecutionQueue(t *testing.T) {
	f := v2DecisionFixtureFor(t)
	f.desk.cfg.Orders.V2ExecutionQueue = ""
	queues, queueErr := f.desk.cfg.V2Queues()
	if queueErr != nil || queues.Execution != "orders-v2-execution" {
		t.Fatalf("fixture did not derive the execution queue: %+v %v", queues, queueErr)
	}
	flow := &v2FlowFakeClient{}
	result, err := f.desk.v2FlowStartOrder(t.Context(), flow, queues.Coordinator, f.order.ID)
	if err != nil || !result.Started {
		t.Fatalf("start with omitted v2_execution_queue: %+v %v", result, err)
	}
	if flow.lastOptions.TaskQueue != "orders-v2" {
		t.Fatalf("start used the wrong coordinator queue: %q", flow.lastOptions.TaskQueue)
	}
	if flow.lastInput.Order != f.order.ID || flow.lastInput.ExecutionQueue != "orders-v2-execution" {
		t.Fatalf("start input did not carry the derived execution queue: %+v", flow.lastInput)
	}
}

// TestV2FlowStartSkipsFinishedOrders keeps the scan from restarting a terminal
// or verification-owned order.
func TestV2FlowStartSkipsFinishedOrders(t *testing.T) {
	f := v2DecisionFixtureFor(t)
	if _, _, _, _ = f.authorizeScope(t, f.scopeRoute(t, "route-scope")); true {
	}
	f.startRunning(t)
	starts, err := f.desk.FlowStarts()
	if err != nil || len(starts) != 1 || starts[0].Reason != "running" {
		t.Fatalf("a running order must be supervised: %+v %v", starts, err)
	}
	event := f.event(t, "accept", "finish-order")
	if _, err = f.desk.Update(f.order.ID, event, func(order *V2Order) (string, error) {
		return "accepted", order.Transition(V2StageAccepted, "test", event)
	}); err != nil {
		t.Fatal(err)
	}
	if starts, err = f.desk.FlowStarts(); err != nil || len(starts) != 0 {
		t.Fatalf("a terminal order was offered a run: %+v %v", starts, err)
	}
}

// TestV2FlowEntrypointsRejectDisabledConfiguration proves the production flow
// entrypoints validate activation before opening a desk or dialing Temporal.
func TestV2FlowEntrypointsRejectDisabledConfiguration(t *testing.T) {
	ctx := context.Background()
	cfg := Config{}
	if result, err := StartV2Flow(ctx, cfg, "meter"); err == nil || !strings.Contains(err.Error(), "V2 work orders disabled") || result != (V2FlowStartResult{}) {
		t.Fatalf("StartV2Flow = %+v, %v; want disabled V2 error", result, err)
	}
	if results, err := ScanV2FlowStarts(ctx, cfg); err == nil || !strings.Contains(err.Error(), "V2 work orders disabled") || len(results) != 0 {
		t.Fatalf("ScanV2FlowStarts = %+v, %v; want disabled V2 error", results, err)
	}
	if err := WakeV2Flow(ctx, cfg, "meter"); err == nil || !strings.Contains(err.Error(), "V2 work orders disabled") {
		t.Fatalf("WakeV2Flow = %v; want disabled V2 error", err)
	}
	if err := RunV2OrderWorker(ctx, cfg, V2RoleCoordinator); err == nil || !strings.Contains(err.Error(), "V2 work orders are disabled") {
		t.Fatalf("RunV2OrderWorker = %v; want disabled V2 error", err)
	}
}

// TestV2FlowStartsCoversPendingStages covers the durable scan coverage for
// planning, draft, scope review, package review, returned work and the async
// reviewer trial stage. Verified is a continuation stage and terminal stages
// stay skipped.
func TestV2FlowStartsCoversPendingStages(t *testing.T) {
	desk, _ := v2TestDesk(t)
	want := map[string]string{
		"req-intake":   "planning",
		"req-draft":    "planning",
		"req-scope":    "scope",
		"req-review":   "review",
		"req-returned": "returned",
		"req-trial":    "trial",
	}
	orderIDs := map[string]string{}
	for eventID, stage := range map[string]string{
		"req-intake":   V2StageIntake,
		"req-draft":    V2StageDraft,
		"req-scope":    V2StageScopeReview,
		"req-review":   V2StageReview,
		"req-returned": V2StageReturned,
	} {
		order, _, err := desk.Create(v2CreateEvent(t, "create", "alice", "proj", eventID))
		if err != nil {
			t.Fatal(err)
		}
		orderIDs[order.ID] = eventID
		if stage == V2StageIntake {
			continue
		}
		ev, err := NewV2Event("stage", "coordinator", "proj", desk.Now(), map[string]string{"to": stage})
		if err != nil {
			t.Fatal(err)
		}
		if err = ev.WithEventID("stage-" + eventID); err != nil {
			t.Fatal(err)
		}
		if _, err = desk.Update(order.ID, ev, func(o *V2Order) (string, error) {
			return "stage", o.Transition(stage, "test", ev)
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Verified is a workflow continuation stage; Accepted is terminal.
	for eventID, stage := range map[string]string{
		"req-verified": V2StageVerified,
		"req-trial":    V2StageTrial,
		"req-accepted": V2StageAccepted,
	} {
		order, _, err := desk.Create(v2CreateEvent(t, "create", "alice", "proj", eventID))
		if err != nil {
			t.Fatal(err)
		}
		if eventID == "req-trial" {
			orderIDs[order.ID] = eventID
		}
		ev, err := NewV2Event("stage", "coordinator", "proj", desk.Now(), map[string]string{"to": stage})
		if err != nil {
			t.Fatal(err)
		}
		if err = ev.WithEventID("stage-" + eventID); err != nil {
			t.Fatal(err)
		}
		if _, err = desk.Update(order.ID, ev, func(o *V2Order) (string, error) {
			return "stage", o.Transition(stage, "test", ev)
		}); err != nil {
			t.Fatal(err)
		}
	}
	starts, err := desk.FlowStarts()
	if err != nil {
		t.Fatal(err)
	}
	if len(starts) != len(want) {
		t.Fatalf("FlowStarts = %+v, want %d pending stages", starts, len(want))
	}
	for _, start := range starts {
		eventID := orderIDs[start.Order]
		if eventID == "" || want[eventID] != start.Reason {
			t.Fatalf("unexpected start %+v (event %s)", start, eventID)
		}
	}
}

// TestV2FlowScanReportsEveryPendingResultAndIndependentFailure proves a scan
// returns a result for every pending order, reports each start failure without
// hiding the successful starts, and keeps the error summary bounded.
func TestV2FlowScanReportsEveryPendingResultAndIndependentFailure(t *testing.T) {
	desk, _ := v2TestDesk(t)
	first, _, err := desk.Create(v2CreateEvent(t, "create", "alice", "proj", "req-scan-1"))
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := desk.Create(v2CreateEvent(t, "create", "alice", "proj", "req-scan-2"))
	if err != nil {
		t.Fatal(err)
	}
	flow := &v2FlowFakeClient{failIDs: map[string]bool{V2OrderFlowID(first.ID): true}}
	results, err := v2FlowScan(t.Context(), desk, flow, "orders-v2")
	if err == nil || !strings.Contains(err.Error(), "1 start(s) failed") {
		t.Fatalf("scan error = %v, want one independent failure", err)
	}
	if len(results) != 2 {
		t.Fatalf("scan results = %+v, want both pending orders", results)
	}
	started := 0
	for _, result := range results {
		if result.Order == first.ID {
			if result.Started || result.Reconciled {
				t.Fatalf("failed start reported success: %+v", result)
			}
			continue
		}
		if result.Order != second.ID || !result.Started {
			t.Fatalf("independent start was hidden: %+v", result)
		}
		started++
	}
	if started != 1 || flow.starts != 1 {
		t.Fatalf("scan started %d results, %d executions", started, flow.starts)
	}
}

// v2FlowFakeWaker records the wake signal sent to an existing workflow.
type v2FlowFakeWaker struct {
	mu       sync.Mutex
	calls    int
	id       string
	signal   string
	options  client.StartWorkflowOptions
	wf       any
	input    V2FlowInput
	failWith error
}

func (w *v2FlowFakeWaker) SignalWithStartWorkflow(_ context.Context, workflowID, signalName string, _ any, options client.StartWorkflowOptions, wf any, args ...any) (client.WorkflowRun, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.calls++
	w.id, w.signal, w.options, w.wf = workflowID, signalName, options, wf
	for _, arg := range args {
		if in, ok := arg.(V2FlowInput); ok {
			w.input = in
		}
	}
	if w.failWith != nil {
		return nil, w.failWith
	}
	return &v2FlowFakeRun{id: workflowID, run: "run-wake"}, nil
}

// TestV2WakeSignalsExistingWorkflow proves wake uses the stable coordinator
// workflow id and derived execution queue without granting authority.
func TestV2WakeSignalsExistingWorkflow(t *testing.T) {
	_, cfg := v2TestDesk(t)
	order := "meter"
	waker := &v2FlowFakeWaker{}
	if err := wakeV2FlowWith(t.Context(), cfg, order, waker); err != nil {
		t.Fatalf("wake: %v", err)
	}
	if waker.calls != 1 || waker.id != V2OrderFlowID(order) || waker.signal != V2FlowSignalName ||
		waker.options.TaskQueue != "orders-v2" || waker.wf != V2OrderWorkflowName ||
		waker.input.Order != order || waker.input.ExecutionQueue != "orders-v2-execution" {
		t.Fatalf("wake signal = %+v", waker)
	}
	if waker.input.Schema != v2FlowInputSchema {
		t.Fatalf("wake input schema = %q", waker.input.Schema)
	}
	waker.failWith = errors.New("temporal refused")
	if err := wakeV2FlowWith(t.Context(), cfg, order, waker); err == nil || !strings.Contains(err.Error(), "V2 wake-up is unavailable") {
		t.Fatalf("failed wake = %v", err)
	}
}

// TestV2StopFencesBeforeCancellationAndIsIdempotent proves stop writes the
// operator-stop hold before Temporal cancellation, tolerates a recorded order,
// and a repeated stop does not fail or duplicate state.
func TestV2StopFencesBeforeCancellationAndIsIdempotent(t *testing.T) {
	desk, cfg := v2TestDesk(t)
	order, _, err := desk.Create(v2CreateEvent(t, "create", "alice", "proj", "req-stop"))
	if err != nil {
		t.Fatal(err)
	}
	cancellerCheck := &stopHoldCheck{t: t, cfg: cfg, order: order.ID}
	if err := stopV2FlowWith(t.Context(), cfg, order.ID, cancellerCheck); err != nil {
		t.Fatalf("first stop: %v", err)
	}
	if !cancellerCheck.holdSeen || cancellerCheck.calls != 1 {
		t.Fatalf("stop did not fence before cancellation: %+v", cancellerCheck)
	}
	if err := stopV2FlowWith(t.Context(), cfg, order.ID, cancellerCheck); err != nil {
		t.Fatalf("second stop: %v", err)
	}
	if cancellerCheck.calls != 2 || !cancellerCheck.holdSeen {
		t.Fatalf("stop was not idempotent: %+v", cancellerCheck)
	}
	held, _, err := desk.Load(order.ID)
	if err != nil || held.Hold != v2FlowHoldPrefix+v2FenceOperatorStop || held.Stage != V2StageHeld {
		t.Fatalf("order was not held: %+v %v", held, err)
	}
	// A cancellation failure after the durable hold reports the cancellation
	// failure without losing the hold.
	failed := &stopHoldCheck{t: t, cfg: cfg, order: order.ID, fail: errors.New("temporal refused")}
	if err := stopV2FlowWith(t.Context(), cfg, order.ID, failed); err == nil || !strings.Contains(err.Error(), "could not request cancellation") {
		t.Fatalf("failed cancellation = %v", err)
	}
}

// stopHoldCheck implements V2FlowCanceller and verifies the hold is already
// durable when cancellation is requested for one known order.
type stopHoldCheck struct {
	t        *testing.T
	cfg      Config
	order    string
	holdSeen bool
	calls    int
	fail     error
}

func (c *stopHoldCheck) CancelWorkflow(_ context.Context, workflowID, _ string) error {
	c.calls++
	if workflowID != V2OrderFlowID(c.order) {
		c.t.Fatalf("cancel workflow id = %q, want %q", workflowID, V2OrderFlowID(c.order))
	}
	desk, err := OpenV2OrderDesk(c.cfg, false)
	if err != nil {
		c.t.Fatalf("open desk in canceller: %v", err)
	}
	order, _, err := desk.Load(c.order)
	if err != nil || order.Hold != v2FlowHoldPrefix+v2FenceOperatorStop || order.Stage != V2StageHeld {
		c.t.Fatalf("cancellation requested before durable hold: order=%+v err=%v", order, err)
	}
	c.holdSeen = true
	return c.fail
}

// TestV2FlowStopToleratesMissingWorkflow treats a NotFound cancellation as
// success after the durable hold is recorded.
func TestV2FlowStopToleratesMissingWorkflow(t *testing.T) {
	desk, cfg := v2TestDesk(t)
	order, _, err := desk.Create(v2CreateEvent(t, "create", "alice", "proj", "req-stop-missing"))
	if err != nil {
		t.Fatal(err)
	}
	canceller := &stopHoldCheck{t: t, cfg: cfg, order: order.ID, fail: serviceerror.NewNotFound("gone")}
	if err := stopV2FlowWith(t.Context(), cfg, order.ID, canceller); err != nil {
		t.Fatalf("missing workflow stop: %v", err)
	}
}

// TestV1OrderWorkflowNamesPinned keeps the V1 history contract: an in-flight V1
// execution replays only while the registered workflow and activity names stay
// identical. The V2 coordinator adds its own names and never reuses these.
func TestV1OrderWorkflowNamesPinned(t *testing.T) {
	for name, want := range map[string]string{
		OrderWorkflowName:     "OrderWorkflow",
		OrderItemWorkflowName: "OrderItemWorkflow",
		OrderReserveActivity:  "ReserveOrder",
		OrderHoldActivity:     "HoldOrder",
		OrderJoinActivity:     "JoinOrder",
		OrderExecuteActivity:  "ExecuteOrder",
	} {
		if name != want {
			t.Fatalf("V1 temporal name changed from %q to %q", want, name)
		}
	}
	// Two independent executions of the same V1 history shape produce the same
	// command sequence. A changed command order would fail replay of a recorded
	// V1 history.
	var sequences [][]string
	for range 2 {
		ref := OrderRef{digestOf("PRIVATE-PROJECT"), digestOf("PRIVATE-ANSWER")}
		jobs := []OrderJob{{ref, digestOf("PRIVATE-LEFT")}, {ref, digestOf("PRIVATE-RIGHT")}}
		var suite testsuite.WorkflowTestSuite
		env := suite.NewTestWorkflowEnvironment()
		env.SetStartWorkflowOptions(client.StartWorkflowOptions{ID: orderFlowID(ref), TaskQueue: "industrial"})
		var mu sync.Mutex
		var seen []string
		env.SetOnActivityStartedListener(func(info *activity.Info, _ context.Context, _ converter.EncodedValues) {
			mu.Lock()
			seen = append(seen, info.ActivityType.Name)
			mu.Unlock()
		})
		env.RegisterWorkflowWithOptions(OrderWorkflow, workflow.RegisterOptions{Name: OrderWorkflowName})
		env.RegisterWorkflowWithOptions(OrderItemWorkflow, workflow.RegisterOptions{Name: OrderItemWorkflowName})
		env.RegisterActivityWithOptions(func(context.Context, OrderRef) ([]OrderJob, error) { return jobs, nil }, activity.RegisterOptions{Name: OrderReserveActivity})
		env.RegisterActivityWithOptions(func(context.Context, OrderJob) (string, error) { return digestOf("ok"), nil }, activity.RegisterOptions{Name: OrderExecuteActivity})
		env.RegisterActivityWithOptions(func(context.Context, OrderRef, []string) (bool, error) { return true, nil }, activity.RegisterOptions{Name: OrderJoinActivity})
		env.RegisterActivityWithOptions(func(context.Context, OrderRef) error { return nil }, activity.RegisterOptions{Name: OrderHoldActivity})
		env.ExecuteWorkflow(OrderWorkflow, ref)
		if err := env.GetWorkflowError(); err != nil {
			t.Fatalf("V1 workflow: %v", err)
		}
		slices.Sort(seen)
		sequences = append(sequences, seen)
	}
	if len(sequences[0]) == 0 || !slices.Equal(sequences[0], sequences[1]) {
		t.Fatalf("V1 command shape is not replay-stable: %v %v", sequences[0], sequences[1])
	}
}

// TestV2OrderWorkflowHistoryReplay replays a representative V2 history offline
// with the workflow registered directly in the replayer. It proves the
// coordinator's first commands (the reconciliation reread and the journal
// snapshot) are replay-stable and that no live activity is needed to
// reconstruct that state.
func TestV2OrderWorkflowHistoryReplay(t *testing.T) {
	order := "v2-" + strings.Repeat("a", 24)
	in := V2FlowInput{Schema: v2FlowInputSchema, Order: order, ExecutionQueue: "orders-v2-execution"}
	encode := func(value any) *commonpb.Payloads {
		payloads, err := converter.GetDefaultDataConverter().ToPayloads(value)
		if err != nil {
			t.Fatal(err)
		}
		return payloads
	}
	queue := &taskqueuepb.TaskQueue{Name: "orders-v2"}
	history := &historypb.History{}
	add := func(kind enumspb.EventType) *historypb.HistoryEvent {
		event := &historypb.HistoryEvent{EventId: int64(len(history.Events) + 1), EventType: kind}
		history.Events = append(history.Events, event)
		return event
	}
	workflowTask := func() int64 {
		scheduled := add(enumspb.EVENT_TYPE_WORKFLOW_TASK_SCHEDULED)
		scheduled.Attributes = &historypb.HistoryEvent_WorkflowTaskScheduledEventAttributes{
			WorkflowTaskScheduledEventAttributes: &historypb.WorkflowTaskScheduledEventAttributes{}}
		started := add(enumspb.EVENT_TYPE_WORKFLOW_TASK_STARTED)
		finished := add(enumspb.EVENT_TYPE_WORKFLOW_TASK_COMPLETED)
		finished.Attributes = &historypb.HistoryEvent_WorkflowTaskCompletedEventAttributes{
			WorkflowTaskCompletedEventAttributes: &historypb.WorkflowTaskCompletedEventAttributes{
				ScheduledEventId: scheduled.EventId, StartedEventId: started.EventId}}
		return finished.EventId
	}
	add(enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_STARTED).Attributes = &historypb.HistoryEvent_WorkflowExecutionStartedEventAttributes{
		WorkflowExecutionStartedEventAttributes: &historypb.WorkflowExecutionStartedEventAttributes{
			WorkflowType: &commonpb.WorkflowType{Name: V2OrderWorkflowName}, TaskQueue: queue, Input: encode(in)}}
	workflowTask()
	// The first command is the bounded restart reconciliation.
	scheduled := add(enumspb.EVENT_TYPE_ACTIVITY_TASK_SCHEDULED)
	scheduled.Attributes = &historypb.HistoryEvent_ActivityTaskScheduledEventAttributes{
		ActivityTaskScheduledEventAttributes: &historypb.ActivityTaskScheduledEventAttributes{
			ActivityId:   strconv.FormatInt(scheduled.EventId, 10),
			ActivityType: &commonpb.ActivityType{Name: "V2FlowRecover"}, TaskQueue: queue}}
	started := add(enumspb.EVENT_TYPE_ACTIVITY_TASK_STARTED)
	started.Attributes = &historypb.HistoryEvent_ActivityTaskStartedEventAttributes{
		ActivityTaskStartedEventAttributes: &historypb.ActivityTaskStartedEventAttributes{ScheduledEventId: scheduled.EventId}}
	add(enumspb.EVENT_TYPE_ACTIVITY_TASK_COMPLETED).Attributes = &historypb.HistoryEvent_ActivityTaskCompletedEventAttributes{
		ActivityTaskCompletedEventAttributes: &historypb.ActivityTaskCompletedEventAttributes{
			ScheduledEventId: scheduled.EventId, StartedEventId: started.EventId,
			Result: encode(V2FlowRecovery{Configured: true, Healthy: true})}}
	workflowTask()
	// The next recorded command is the journal snapshot.
	snapshot := add(enumspb.EVENT_TYPE_ACTIVITY_TASK_SCHEDULED)
	snapshot.Attributes = &historypb.HistoryEvent_ActivityTaskScheduledEventAttributes{
		ActivityTaskScheduledEventAttributes: &historypb.ActivityTaskScheduledEventAttributes{
			ActivityId:   strconv.FormatInt(snapshot.EventId, 10),
			ActivityType: &commonpb.ActivityType{Name: "V2FlowSnapshot"}, TaskQueue: queue}}
	// A partial history ends once every recorded command is replayed; the
	// uncompleted activity is not required.
	add(enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_TERMINATED).Attributes = &historypb.HistoryEvent_WorkflowExecutionTerminatedEventAttributes{
		WorkflowExecutionTerminatedEventAttributes: &historypb.WorkflowExecutionTerminatedEventAttributes{}}
	replayer := worker.NewWorkflowReplayer()
	replayer.RegisterWorkflowWithOptions(V2OrderWorkflow, workflow.RegisterOptions{Name: V2OrderWorkflowName})
	options := worker.ReplayWorkflowHistoryOptions{OriginalExecution: workflow.Execution{ID: V2OrderFlowID(order), RunID: "replay-run"}}
	if err := replayer.ReplayWorkflowHistoryWithOptions(nil, history, options); err != nil {
		t.Fatalf("V2 history replay: %v", err)
	}
}

// TestV2FlowStagingAppliesAuthorizedPatch isolates the trusted-staging step the
// attempt runner depends on, so a capture failure is reported with its own
// reason instead of a generic execution failure.
func TestV2FlowStagingAppliesAuthorizedPatch(t *testing.T) {
	f := v2FlowFixtureFor(t)
	attempts, err := f.admit(t, "admit-1")
	if err != nil || len(attempts) != 2 {
		t.Fatalf("admit: %+v %v", attempts, err)
	}
	var target V2Attempt
	for _, attempt := range attempts {
		if attempt.Task == "service-replay" {
			target = attempt
		}
	}
	dir, err := v2FlowClone(v2FlowSource(t, f.desk, target.Repository))
	if err != nil {
		t.Fatal(err)
	}
	stager := v2FlowStager{inner: V2SandboxStager{Sandbox: v2LocalSandbox{}, Directory: dir}}
	staged, err := stager.V2Stage(t.Context(), V2StageRequest{
		Order: f.order.ID, Attempt: target.ID, Task: target.Task, Repository: target.Repository,
		Base: target.Base, Reads: target.Reads, Writes: target.Writes,
	})
	if err != nil {
		t.Fatalf("stage: %v", err)
	}
	defer os.RemoveAll(staged.Directory)
	delta, err := stager.V2Apply(t.Context(), staged, f.patches["service-replay"])
	if err != nil {
		t.Fatalf("apply authorized patch: %v", err)
	}
	if len(delta.Paths) == 0 || delta.OutputTree == staged.InputTree {
		t.Fatalf("capture did not change the tree: %+v", delta)
	}
}

// ── library preview worker wiring (H1) ──────────────────────────────────────

const (
	v2WorkerHarnessName = "order-agent"
	v2WorkerModel       = "v2-worker-model"
	v2WorkerTemplate    = "v2-worker-template"
	v2WorkerAgentPath   = "/opt/esf/agents/order-agent"
	v2WorkerAgentBody   = "#!/bin/sh\necho v2-agent\n"
)

// v2WorkerFixtureFor builds the same protected order fixture as the workflow
// tests, but pins the execution settings before the scope is authorized so the
// production environment admits the same grant the worker sees.
func v2WorkerFixtureFor(t *testing.T) (*v2FlowFixture, Config, *v2WorkerTestHarness) {
	t.Helper()
	base := v2DecisionFixtureFor(t)
	observerPub, observerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	harnessConfig := HarnessConfig{
		Type: "generic", Executable: v2WorkerAgentPath,
		Args: []string{"run", "{{model}}"}, Model: v2WorkerModel,
		PromptMode: string(agentharness.PromptStdinFile),
	}
	rt := &base.desk.policy.Runtime
	rt.Template, rt.TimeoutSeconds, rt.AllowOut = v2WorkerTemplate, 60, []string{"proxy.test:443"}
	rt.Model, rt.Harness, rt.HarnessDigest = v2WorkerModel, v2WorkerHarnessName, digestOf(harnessConfig)
	rt.AgentDigest = digestOfBytes([]byte(v2WorkerAgentBody))
	rt.SampleProbe = OrderProgram{Path: "/opt/esf/sample-probe", Digest: digestOfBytes([]byte("v2-worker-sample"))}
	rt.ObserverKey = observerPub
	rt.PolicyDigest = digestOfBytes([]byte("v2-worker-meter-policy"))
	rt.SocketPath = filepath.Join(v2ShortSocketDir(t), "observer.sock")
	fixture := &v2AttemptFixture{v2DecisionFixture: base, probeDigest: rt.SampleProbe.Digest}
	fixture.bindSampleFixture(t)
	base.authorizeScope(t, base.scopeRoute(t, "route-scope"))
	base.startRunning(t)
	flow := &v2FlowFixture{v2AttemptFixture: fixture, patches: map[string][]byte{}}
	client := v2FlowSource(t, base.desk, "client")
	service := v2FlowSource(t, base.desk, "service")
	flow.patches["client-site"] = v2PatchFiles(t, client, map[string]string{"web/src/site-selector.jsx": v2ClientSiteTactic})
	flow.patches["service-replay"] = v2PatchFiles(t, service, map[string]string{"internal/ingest/replay.go": v2ReplayTacticOne})
	flow.patches["client-export"] = v2PatchFiles(t, client, map[string]string{"web/src/export.js": v2ExportTactic})
	cfg := base.desk.cfg
	cfg.Harnesses = map[string]HarnessConfig{v2WorkerHarnessName: harnessConfig}
	harness := &v2WorkerTestHarness{
		model: v2WorkerModel, patch: func(task string) []byte { return flow.patches[task] },
		observer: observerKey, socket: rt.SocketPath,
	}
	return flow, cfg, harness
}

// v2ShortSocketDir keeps Unix socket paths under the platform limit (104
// bytes on macOS), where t.TempDir() is too long for bind(2).
func v2ShortSocketDir(t *testing.T) string {
	t.Helper()
	base, err := filepath.EvalSymlinks("/tmp")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, "esf-obs-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// v2WorkerTestHarness is the installed harness peer. It receives only a Task
// and the guest handle; it writes the packet to the stdin file and returns the
// strict JSON report on stdout, exactly as the shipped generic adapter does.
type v2WorkerTestHarness struct {
	model       string
	patch       func(task string) []byte
	lastPrompt  string
	lastPath    string
	lastPacket  string
	failRun     bool
	failStartup error
	// Signed observer peer used by the production-meter settlement test.
	observer ed25519.PrivateKey
	socket   string
}

func (h *v2WorkerTestHarness) Name() string  { return v2WorkerHarnessName }
func (h *v2WorkerTestHarness) Model() string { return h.model }

func (h *v2WorkerTestHarness) Provision(context.Context, sandbox.Sandbox) error {
	return h.failStartup
}

func (h *v2WorkerTestHarness) Run(ctx context.Context, sb sandbox.Sandbox, task agentharness.Task) (agentharness.Result, error) {
	if h.failRun {
		return agentharness.Result{}, errors.New("worker start failed")
	}
	if err := sb.WriteFile(ctx, task.PromptPath, []byte(task.Prompt)); err != nil {
		return agentharness.Result{}, err
	}
	h.lastPrompt, h.lastPath = task.Prompt, task.PromptPath
	var packet V2WorkerPacket
	if err := json.Unmarshal([]byte(task.Prompt), &packet); err != nil {
		return agentharness.Result{}, err
	}
	h.lastPacket = packet.Digest
	patch := h.patch(packet.Task)
	report := V2WorkerReport{
		Schema: v2WorkerReportSchema, Attempt: packet.Attempt, Packet: packet.Digest,
		Lease: packet.Lease, Outcome: V2OutcomeChange, Patch: patch,
	}
	raw, err := json.Marshal(report)
	if err != nil {
		return agentharness.Result{}, err
	}
	return agentharness.Result{
		Harness: h.Name(), Executable: v2WorkerAgentPath, Model: task.Model,
		StartedAt: time.Now().UTC(), CompletedAt: time.Now().UTC(), Stdout: string(raw),
	}, nil
}

// v2WorkerTestProvider is a local Cube peer: commands execute on the host
// inside a per-guest root, and /workspace and /opt paths are translated so the
// production staging commands need no test-only branch.
type v2WorkerTestProvider struct {
	mu          sync.Mutex
	root        string
	live        map[string]*v2WorkerTestSandbox
	created     int
	failCreate  error
	failDestroy error
	failList    error
}

func newV2WorkerTestProvider(t *testing.T) *v2WorkerTestProvider {
	t.Helper()
	return &v2WorkerTestProvider{root: t.TempDir(), live: map[string]*v2WorkerTestSandbox{}}
}

func (p *v2WorkerTestProvider) Name() string                       { return "test-cubes" }
func (p *v2WorkerTestProvider) Capabilities() sandbox.Capabilities { return sandbox.Capabilities{} }
func (p *v2WorkerTestProvider) Ping(context.Context) error         { return nil }

func (p *v2WorkerTestProvider) Create(_ context.Context, spec sandbox.Spec) (sandbox.Sandbox, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failCreate != nil {
		return nil, p.failCreate
	}
	p.created++
	id := fmt.Sprintf("cube-%d", p.created)
	sb := &v2WorkerTestSandbox{provider: p, id: id, template: spec.Template, root: filepath.Join(p.root, id)}
	if err := os.MkdirAll(filepath.Join(sb.root, "workspace"), 0700); err != nil {
		return nil, err
	}
	agent := filepath.Join(sb.root, "opt", "esf", "agents", "order-agent")
	if err := os.MkdirAll(filepath.Dir(agent), 0700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(agent, []byte(v2WorkerAgentBody), 0600); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(sb.root, "opt", "esf"), 0700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(sb.root, "opt", "esf", "sample-probe"), []byte("sample\n"), 0600); err != nil {
		return nil, err
	}
	p.live[id] = sb
	return sb, nil
}

func (p *v2WorkerTestProvider) Reattach(_ context.Context, id string) (sandbox.Sandbox, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if sb, ok := p.live[id]; ok {
		return sb, nil
	}
	return nil, errors.New("unknown sandbox")
}

func (p *v2WorkerTestProvider) Destroy(_ context.Context, id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failDestroy != nil {
		return p.failDestroy
	}
	delete(p.live, id)
	return nil
}

func (p *v2WorkerTestProvider) List(context.Context) ([]sandbox.Info, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failList != nil {
		return nil, p.failList
	}
	info := make([]sandbox.Info, 0, len(p.live))
	for id := range p.live {
		info = append(info, sandbox.Info{ID: id})
	}
	return info, nil
}

func (p *v2WorkerTestProvider) liveCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.live)
}

func (p *v2WorkerTestProvider) createdCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.created
}

type v2WorkerTestSandbox struct {
	provider *v2WorkerTestProvider
	id       string
	template string
	root     string
}

func (s *v2WorkerTestSandbox) ID() string       { return s.id }
func (s *v2WorkerTestSandbox) Template() string { return s.template }

func (s *v2WorkerTestSandbox) translate(name string) string {
	if name == "/workspace" {
		return filepath.Join(s.root, "workspace")
	}
	if strings.HasPrefix(name, "/workspace/") {
		return filepath.Join(s.root, "workspace", filepath.FromSlash(strings.TrimPrefix(name, "/workspace/")))
	}
	if strings.HasPrefix(name, "/opt/") {
		return filepath.Join(s.root, filepath.FromSlash(strings.TrimPrefix(name, "/")))
	}
	return name
}

func (s *v2WorkerTestSandbox) Execute(ctx context.Context, cmd sandbox.Command) (sandbox.Execution, error) {
	local := cmd
	if local.Dir != "" {
		local.Dir = s.translate(local.Dir)
	}
	local.Argv = slices.Clone(cmd.Argv)
	for i := range local.Argv {
		arg := local.Argv[i]
		if eq := strings.Index(arg, "="); eq > 0 && strings.HasPrefix(arg[eq+1:], "/workspace/") {
			arg = arg[:eq+1] + s.translate(arg[eq+1:])
		} else {
			arg = s.translate(arg)
		}
		local.Argv[i] = arg
	}
	run := ordertest.LocalCommand(ctx, local.Argv)
	run.Dir = local.Dir
	var stdout, stderr bytes.Buffer
	run.Stdout, run.Stderr = &stdout, &stderr
	err := run.Run()
	if _, ok := err.(*exec.ExitError); ok {
		err = nil
	}
	exit := -1
	if run.ProcessState != nil {
		exit = run.ProcessState.ExitCode()
	}
	out := strings.ReplaceAll(stdout.String(), s.root, "")
	errs := strings.ReplaceAll(stderr.String(), s.root, "")
	return sandbox.Execution{Stdout: out, Stderr: errs, ExitCode: exit}, err
}

func (s *v2WorkerTestSandbox) WriteFile(_ context.Context, name string, data []byte) error {
	full := s.translate(name)
	if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
		return err
	}
	return os.WriteFile(full, data, 0600)
}

func (s *v2WorkerTestSandbox) ReadFile(_ context.Context, name string) ([]byte, error) {
	return os.ReadFile(s.translate(name))
}

func (s *v2WorkerTestSandbox) Destroy(ctx context.Context) error {
	return s.provider.Destroy(ctx, s.id)
}

// v2WorkerMeter is a fake observer window: it runs the workload and returns a
// synthetic journal usage. Funding settlement is not required for this peer.
func v2WorkerMeter(micros int64) V2AttemptMeter {
	return func(ctx context.Context, _ sandbox.Sandbox, _ string, _ int64, run func(context.Context) error) (V2AttemptUsage, *OrderUsage, error) {
		err := run(ctx)
		return V2AttemptUsage{Micros: micros, Receipt: digestOfBytes([]byte("v2-worker-usage"))}, nil, err
	}
}

// v2WorkerActivities drives the library wiring helper with an injected fake
// provider and harness; this is the activity set v2FlowWorkerWiring exposes to
// the preview for a protected coordinator.
func v2WorkerActivities(t *testing.T, cfg Config, flow *v2FlowFixture, provider sandbox.Provider, harness agentharness.Harness, meter V2AttemptMeter) *V2FlowActivities {
	t.Helper()
	deps := v2WorkerHostDeps(cfg, flow, provider, harness)
	deps.Meter = meter
	return v2WorkerActivitiesWith(t, cfg, flow, deps)
}

// v2WorkerHostDeps mirrors the host dependency surface the library preview
// wiring accepts; tests inject the provider, projection source and harness
// registry.
func v2WorkerHostDeps(cfg Config, flow *v2FlowFixture, provider sandbox.Provider, harness agentharness.Harness) V2AttemptHostDeps {
	registry := agentharness.NewRegistry()
	if err := registry.Register(harness); err != nil {
		panic(err)
	}
	repos := repository.New(cfg.Repositories.Allowed, repository.WithLocalPaths(cfg.Repositories.LocalPaths))
	return V2AttemptHostDeps{
		Desk: flow.desk, Config: cfg, Provider: provider, Repos: repos,
		Harnesses: registry, Guard: NewV2CreateGuard(),
	}
}

func v2WorkerActivitiesWith(t *testing.T, cfg Config, flow *v2FlowFixture, deps V2AttemptHostDeps) *V2FlowActivities {
	t.Helper()
	acts, err := v2FlowWorkerWiring(cfg, flow.desk, deps)
	if err != nil {
		t.Fatalf("worker wiring: %v", err)
	}
	return acts
}

func TestV2WorkerActivityRunsInstalledAttempt(t *testing.T) {
	flow, cfg, harness := v2WorkerFixtureFor(t)
	provider := newV2WorkerTestProvider(t)
	acts := v2WorkerActivities(t, cfg, flow, provider, harness, v2WorkerMeter(100_000))
	admission, err := acts.V2FlowAdmit(t.Context(), V2FlowAdmitRequest{Order: flow.order.ID, Seed: "worker-admit-1", At: flow.now()})
	if err != nil || admission.Reason != "" || len(admission.Attempts) != 2 {
		t.Fatalf("admission: %+v %v", admission, err)
	}
	var target V2FlowAttemptRef
	for _, ref := range admission.Attempts {
		if ref.Task == "service-replay" {
			target = ref
		}
	}
	if target.ID == "" {
		t.Fatal("admission did not start the service task")
	}
	outcome, err := acts.V2FlowRunAttempt(t.Context(), V2FlowOutcomeRequest{Order: flow.order.ID, Attempt: target.ID})
	if err != nil || outcome.Status != V2AttemptSucceeded || !outcome.Credited {
		status := flow.status(t)
		t.Fatalf("attempt activity: %+v %v failures=%+v attempts=%+v", outcome, err, status.Failures, status.Attempts)
	}
	status := flow.status(t)
	if len(status.Outputs) != 1 || status.Outputs[0].Task != "service-replay" || outcome.UsageMicros != 100_000 {
		t.Fatalf("journal did not credit the measured attempt: %+v", status)
	}
	// The packet was delivered as the installed harness's stdin file, not argv.
	attempt := flow.attempt(t, "service-replay")
	if harness.lastPrompt == "" || harness.lastPath != "/workspace/.esf-task.json" || harness.lastPacket != attempt.Packet {
		t.Fatalf("packet delivery: path=%q matched=%v", harness.lastPath, harness.lastPacket == attempt.Packet)
	}
	if provider.liveCount() != 0 {
		t.Fatal("attempt guest survived settlement")
	}
}

func TestV2WorkerActivityFailsClosedOnRefusedStart(t *testing.T) {
	flow, cfg, harness := v2WorkerFixtureFor(t)
	provider := newV2WorkerTestProvider(t)
	provider.failCreate = errors.New("provider refused the guest")
	acts := v2WorkerActivities(t, cfg, flow, provider, harness, v2WorkerMeter(1_000))
	admission, err := acts.V2FlowAdmit(t.Context(), V2FlowAdmitRequest{Order: flow.order.ID, Seed: "worker-admit-fail", At: flow.now()})
	if err != nil || len(admission.Attempts) != 2 {
		t.Fatalf("admission: %+v %v", admission, err)
	}
	var target V2FlowAttemptRef
	for _, ref := range admission.Attempts {
		if ref.Task == "service-replay" {
			target = ref
		}
	}
	if _, err = acts.V2FlowRunAttempt(t.Context(), V2FlowOutcomeRequest{Order: flow.order.ID, Attempt: target.ID}); err == nil {
		t.Fatal("a refused guest start was reported as success")
	}
	status := flow.status(t)
	if len(status.Outputs) != 0 || provider.liveCount() != 0 {
		t.Fatalf("refused start left work or a guest: %+v", status)
	}
}

func TestV2WorkerActivityFailsClosedOnLostClaim(t *testing.T) {
	flow, cfg, harness := v2WorkerFixtureFor(t)
	provider := newV2WorkerTestProvider(t)
	acts := v2WorkerActivities(t, cfg, flow, provider, harness, v2WorkerMeter(1_000))
	admission, err := acts.V2FlowAdmit(t.Context(), V2FlowAdmitRequest{Order: flow.order.ID, Seed: "worker-admit-lost", At: flow.now()})
	if err != nil || len(admission.Attempts) != 2 {
		t.Fatalf("admission: %+v %v", admission, err)
	}
	var target V2FlowAttemptRef
	for _, ref := range admission.Attempts {
		if ref.Task == "service-replay" {
			target = ref
		}
	}
	// A previous invocation held the claim and recorded no packet.
	if _, err = flow.desk.v2ClaimAttempt(flow.order.ID, target.ID); err != nil {
		t.Fatalf("claim: %v", err)
	}
	outcome, err := acts.V2FlowRunAttempt(t.Context(), V2FlowOutcomeRequest{Order: flow.order.ID, Attempt: target.ID})
	if err != nil || outcome.Status != V2AttemptFailed || outcome.Credited {
		t.Fatalf("lost claim: %+v %v", outcome, err)
	}
	if provider.createdCount() != 0 || provider.liveCount() != 0 {
		t.Fatalf("a lost claim started a guest: created=%d live=%d", provider.createdCount(), provider.liveCount())
	}
	if len(flow.status(t).Outputs) != 0 {
		t.Fatal("a lost claim earned credit")
	}
}

// TestV2WorkerCleanupFailureLeavesAttemptUncertain injects a provider Destroy or
// List failure into the production environment. The failed attempt must record
// Observation.Cleanup=false and Uncertain=true, and the release error must be
// propagated instead of discarded.
func TestV2WorkerCleanupFailureLeavesAttemptUncertain(t *testing.T) {
	for _, tc := range []struct {
		name   string
		inject func(*v2WorkerTestProvider)
	}{
		{name: "destroy failure", inject: func(p *v2WorkerTestProvider) { p.failDestroy = errors.New("destroy refused") }},
		{name: "list failure", inject: func(p *v2WorkerTestProvider) { p.failList = errors.New("list refused") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flow, cfg, harness := v2WorkerFixtureFor(t)
			provider := newV2WorkerTestProvider(t)
			harness.failRun = true
			acts := v2WorkerActivities(t, cfg, flow, provider, harness, v2WorkerMeter(1_000))
			admission, err := acts.V2FlowAdmit(t.Context(), V2FlowAdmitRequest{Order: flow.order.ID, Seed: "worker-cleanup", At: flow.now()})
			if err != nil || admission.Reason != "" || len(admission.Attempts) != 2 {
				t.Fatalf("admission: %+v %v", admission, err)
			}
			var target V2FlowAttemptRef
			for _, ref := range admission.Attempts {
				if ref.Task == "service-replay" {
					target = ref
				}
			}
			if target.ID == "" {
				t.Fatal("admission did not start the service task")
			}
			tc.inject(provider)
			runner, ok := acts.Attempts.(V2FlowRunner)
			if !ok || runner.Environment == nil {
				t.Fatal("worker did not build the production environment seam")
			}
			_, err = runner.V2RunFlowAttempt(t.Context(), V2FlowOutcomeRequest{Order: flow.order.ID, Attempt: target.ID})
			if err == nil || !errors.Is(err, errV2FlowUnavailable) || !strings.Contains(err.Error(), "teardown is unconfirmed") {
				t.Fatalf("unconfirmed teardown was not propagated: %v", err)
			}
			settled := flow.attempt(t, "service-replay")
			if settled.Status != V2AttemptFailed || settled.Observation.Cleanup || !settled.Uncertain {
				t.Fatalf("failed cleanup settled without uncertainty: %+v", settled)
			}
		})
	}
}

// TestV2WorkerProductionStageMaterializesProjection isolates the projection
// step the worker-level success test depends on, so a staging refusal reports
// its own reason instead of a generic stage-failed settlement.
func TestV2WorkerProductionStageMaterializesProjection(t *testing.T) {
	flow, cfg, harness := v2WorkerFixtureFor(t)
	provider := newV2WorkerTestProvider(t)
	acts := v2WorkerActivities(t, cfg, flow, provider, harness, v2WorkerMeter(1_000))
	admission, err := acts.V2FlowAdmit(t.Context(), V2FlowAdmitRequest{Order: flow.order.ID, Seed: "worker-stage", At: flow.now()})
	if err != nil || len(admission.Attempts) != 2 {
		t.Fatalf("admission: %+v %v", admission, err)
	}
	var target V2FlowAttemptRef
	for _, ref := range admission.Attempts {
		if ref.Task == "service-replay" {
			target = ref
		}
	}
	attempt, err := flow.desk.v2FlowAttemptFor(flow.order.ID, target.ID)
	if err != nil {
		t.Fatal(err)
	}
	runner, ok := acts.Attempts.(V2FlowRunner)
	if !ok || runner.Environment == nil {
		t.Fatal("worker did not build the production environment seam")
	}
	environment, err := runner.Environment(t.Context(), attempt)
	if err != nil {
		t.Fatalf("open environment: %v", err)
	}
	defer func() { _ = environment.V2Release(t.Context()) }()
	staged, err := environment.V2Stage(t.Context(), V2StageRequest{
		Order: flow.order.ID, Attempt: attempt.ID, Task: attempt.Task, Repository: attempt.Repository,
		Base: attempt.Base, Reads: attempt.Reads, Writes: attempt.Writes,
	})
	if err != nil {
		t.Fatalf("stage: %v", err)
	}
	if staged.InputTree == "" || staged.Base != attempt.Base || staged.Projection == "" {
		t.Fatalf("stage did not bind the approved base: %+v", staged)
	}
	if provider.liveCount() != 1 {
		t.Fatalf("staging left the guest lifecycle inconsistent: %d", provider.liveCount())
	}
	packet := V2WorkerPacket{
		Schema: v2PacketSchema, Order: flow.order.ID, Attempt: attempt.ID, Task: attempt.Task, Kind: attempt.Kind,
		Repository: attempt.Repository, Base: attempt.Base, Lease: attempt.Lease, OutputSchema: v2WorkerReportSchema,
	}
	packet.seal()
	result, err := environment.V2Execute(t.Context(), V2AttemptExecution{Attempt: attempt, Packet: packet, Directory: staged.Directory})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if result.Outcome != V2OutcomeChange || len(result.Patch) == 0 {
		t.Fatalf("execute returned no change: %+v", result)
	}
	delta, err := environment.V2Apply(t.Context(), staged, result.Patch)
	if err != nil || delta.OutputTree == staged.InputTree {
		t.Fatalf("apply: %+v %v", delta, err)
	}
}

// v2WorkerObserver is a fake observer peer on a real Unix socket. It signs the
// reservation and completion reports with the policy's observer key, so the
// test exercises the production meter and settlement path rather than a stub.
type v2WorkerObserver struct {
	t        *testing.T
	key      ed25519.PrivateKey
	reserved int64
	spent    int64
	listener net.Listener
}

func startV2WorkerObserver(t *testing.T, path string, key ed25519.PrivateKey, reserved, spent int64) *v2WorkerObserver {
	t.Helper()
	_ = os.Remove(path)
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("observer listen: %v", err)
	}
	observer := &v2WorkerObserver{t: t, key: key, reserved: reserved, spent: spent, listener: listener}
	t.Cleanup(func() {
		_ = listener.Close()
		_ = os.Remove(path)
	})
	go observer.serve()
	return observer
}

func (o *v2WorkerObserver) serve() {
	for {
		conn, err := o.listener.Accept()
		if err != nil {
			return
		}
		o.handle(conn)
	}
}

func (o *v2WorkerObserver) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReader(conn)
	line, err := reader.ReadBytes('\n')
	if err != nil {
		return
	}
	var first meterRequest
	if err := json.Unmarshal(line, &first); err != nil {
		o.t.Errorf("observer decode reservation request: %v", err)
		return
	}
	if err := writeV2WorkerMeterProof(conn, o.key, meterReport{
		Request: first, At: time.Now().UTC(), ReservedMicros: o.reserved,
		Cost: "reserved", Integrity: "armed", Behavior: "armed",
	}); err != nil {
		o.t.Errorf("observer write reservation: %v", err)
		return
	}
	line, err = reader.ReadBytes('\n')
	if err != nil {
		return
	}
	var second meterRequest
	if err := json.Unmarshal(line, &second); err != nil {
		o.t.Errorf("observer decode completion request: %v", err)
		return
	}
	if err := writeV2WorkerMeterProof(conn, o.key, meterReport{
		Request: second, At: time.Now().UTC(), ReservedMicros: o.reserved, SpentMicros: o.spent,
		Cost: "reconciled", Integrity: "pass", Behavior: "pass",
	}); err != nil {
		o.t.Errorf("observer write completion: %v", err)
	}
}

func writeV2WorkerMeterProof(conn net.Conn, key ed25519.PrivateKey, report meterReport) error {
	raw, err := json.Marshal(report)
	if err != nil {
		return err
	}
	proof, err := json.Marshal(meterProof{Report: report, Signature: ed25519.Sign(key, raw)})
	if err != nil {
		return err
	}
	_, err = conn.Write(append(proof, '\n'))
	return err
}

// TestV2WorkerSettlementClosesReservationAndClaims drives the production host,
// meter and funding settlement through the real worker activity. The fake
// observer issues a signed final measurement; the reservation must close and no
// first-use claim may remain open (which would raise orphan_lease forever).
func TestV2WorkerSettlementClosesReservationAndClaims(t *testing.T) {
	flow, cfg, harness := v2WorkerFixtureFor(t)
	if harness.socket == "" {
		t.Fatal("worker fixture did not pin an observer socket")
	}
	startV2WorkerObserver(t, harness.socket, harness.observer, 1_000_000, 250_000)
	provider := newV2WorkerTestProvider(t)
	deps := v2WorkerHostDeps(cfg, flow, provider, harness)
	deps.RequireFundingSettlement = true
	deps.SettleFunds = v2FlowFundSettlement(flow.desk)
	acts := v2WorkerActivitiesWith(t, cfg, flow, deps)
	admission, err := acts.V2FlowAdmit(t.Context(), V2FlowAdmitRequest{Order: flow.order.ID, Seed: "worker-settle", At: flow.now()})
	if err != nil || admission.Reason != "" || len(admission.Attempts) != 2 {
		t.Fatalf("admission: %+v %v", admission, err)
	}
	var target V2FlowAttemptRef
	for _, ref := range admission.Attempts {
		if ref.Task == "service-replay" {
			target = ref
		}
	}
	outcome, err := acts.V2FlowRunAttempt(t.Context(), V2FlowOutcomeRequest{Order: flow.order.ID, Attempt: target.ID})
	if err != nil || outcome.Status != V2AttemptSucceeded || !outcome.Credited {
		t.Fatalf("metered attempt: %+v %v", outcome, err)
	}
	if outcome.UsageMicros != 250_000 {
		t.Fatalf("journal usage did not carry the signed measurement: %+v", outcome)
	}
	reservation, err := flow.desk.Reservation(flow.order.ID, target.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reservation.Status != V2ReservationSettled || reservation.SettledMicros != 250_000 {
		t.Fatalf("project reservation did not settle: %+v", reservation)
	}
	order, _, err := flow.desk.Load(flow.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	budget, err := v2OrderBudget(&order)
	if err != nil {
		t.Fatal(err)
	}
	claims := 0
	for _, claim := range budget.Claims {
		if claim.EffectID != target.ID {
			continue
		}
		claims++
		if claim.Status != V2FirstUseClosed || claim.ClosedAt.IsZero() {
			t.Fatalf("first-use claim stayed open: %+v", claim)
		}
	}
	if claims == 0 {
		t.Fatal("production path recorded no first-use claim")
	}
	health, err := flow.desk.HealthV2(flow.order.ID, V2HealthQuery{StaleAfter: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(health.Alerts, V2AlertOrphanLease) {
		t.Fatalf("settled attempt raised orphan_lease: %+v", health)
	}
	if provider.liveCount() != 0 {
		t.Fatal("settled attempt left a guest")
	}
}

// TestV2FinalSettlementClosesClaimedFirstUse covers the same closure rule when a
// final measurement settles an effect whose creation right was claimed but the
// guest was never recorded (a crash between claim and record).
func TestV2FinalSettlementClosesClaimedFirstUse(t *testing.T) {
	desk, fixture := v2BudgetDesk(t, v2Policy(nil))
	order := v2ApprovedOrder(t, desk, "settle-claimed")
	admission, err := desk.Reserve(V2ReserveRequest{
		Order: order.ID, EffectID: "effect-claimed-settle", Phase: V2PhaseAttempt,
		Lease: "lease-claimed-settle", CubeID: "cube-claimed-settle",
		Principal: "coordinator", Micros: 40, At: v2TestClock,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, request := range []V2FirstUseRequest{
		{EffectID: "effect-claimed-settle", Kind: V2ClaimCreation, Phase: V2PhaseAttempt, Lease: "lease-claimed-settle", At: v2TestClock},
		{EffectID: "effect-claimed-settle", Kind: V2ClaimMetering, Phase: V2PhaseAttempt, Lease: "lease-claimed-settle", CubeID: "cube-claimed-settle", At: v2TestClock},
	} {
		if _, err := desk.ClaimFirstUse(order.ID, request); err != nil {
			t.Fatalf("claim %s: %v", request.Kind, err)
		}
	}
	if _, err := desk.Settle(V2Settlement{
		Order: order.ID, EffectID: "effect-claimed-settle", Final: true,
		Evidence: v2FinalEvidence(t, fixture, order.ID, admission.Reservation, 25),
	}); err != nil {
		t.Fatalf("final settlement: %v", err)
	}
	for _, kind := range []string{V2ClaimCreation, V2ClaimMetering} {
		claim, err := desk.FirstUseStatus(order.ID, kind, "effect-claimed-settle")
		if err != nil || claim.Status != V2FirstUseClosed || claim.ClosedAt.IsZero() {
			t.Fatalf("%s claim stayed open: %v %+v", kind, err, claim)
		}
	}
	health, err := desk.HealthV2(order.ID, V2HealthQuery{StaleAfter: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(health.Alerts, V2AlertOrphanLease) || health.OpenClaims != 0 {
		t.Fatalf("final settlement left an orphan claim: %+v", health)
	}
}

func TestV2FlowReconcileClaimsBindsOwnedCreationGuest(t *testing.T) {
	desk, _ := v2BudgetDesk(t, v2Policy(nil))
	reserveCreation := func(orderID, effect string) {
		t.Helper()
		if _, err := desk.Reserve(V2ReserveRequest{
			Order: orderID, EffectID: effect, Phase: V2PhaseAttempt, Lease: "lease-" + effect,
			Principal: "coordinator", Micros: 40, At: v2TestClock,
		}); err != nil {
			t.Fatal(err)
		}
	}
	order := v2ApprovedOrder(t, desk, "reconcile-claim")
	reserveCreation(order.ID, "effect-reconcile")
	request := v2CreationRequest("effect-reconcile")
	if _, err := desk.ClaimFirstUse(order.ID, request); err != nil {
		t.Fatal(err)
	}
	if _, err := desk.BeginFirstUse(order.ID, request); err != nil {
		t.Fatal(err)
	}
	guests := func(context.Context) ([]sandbox.Info, error) {
		return []sandbox.Info{v2InventoryGuest("cube-owned", order.ID, "effect-reconcile", "attempt")}, nil
	}
	acts := &V2FlowActivities{Desk: desk, Guests: guests}
	result, err := acts.V2FlowReconcileClaims(t.Context(), V2FlowReconcileRequest{Order: order.ID})
	if err != nil || result.Reconciled != 1 {
		t.Fatalf("reconcile claims = %v %+v", err, result)
	}
	reservation, err := desk.Reservation(order.ID, "effect-reconcile")
	if err != nil || reservation.CubeID != "cube-owned" {
		t.Fatalf("reconciled claim did not bind its guest: %v %+v", err, reservation)
	}
	claim, err := desk.FirstUseStatus(order.ID, V2ClaimCreation, "effect-reconcile")
	if err != nil || claim.Status != V2FirstUseStarted || claim.GuestID != "cube-owned" {
		t.Fatalf("reconciled claim = %v %+v", err, claim)
	}

	// Ambiguous or unavailable inventory keeps the in-flight claim held.
	ambiguousOrder := v2ApprovedOrder(t, desk, "reconcile-ambiguous")
	reserveCreation(ambiguousOrder.ID, "effect-ambiguous")
	ambiguousRequest := v2CreationRequest("effect-ambiguous")
	if _, err = desk.ClaimFirstUse(ambiguousOrder.ID, ambiguousRequest); err != nil {
		t.Fatal(err)
	}
	if _, err = desk.BeginFirstUse(ambiguousOrder.ID, ambiguousRequest); err != nil {
		t.Fatal(err)
	}
	ambiguousActs := &V2FlowActivities{Desk: desk, Guests: func(context.Context) ([]sandbox.Info, error) {
		return []sandbox.Info{
			v2InventoryGuest("cube-a", ambiguousOrder.ID, "effect-ambiguous", "attempt"),
			v2InventoryGuest("cube-b", ambiguousOrder.ID, "effect-ambiguous", "attempt"),
		}, nil
	}}
	result, err = ambiguousActs.V2FlowReconcileClaims(t.Context(), V2FlowReconcileRequest{Order: ambiguousOrder.ID})
	if err != nil || result.Reconciled != 0 {
		t.Fatalf("ambiguous reconcile = %v %+v", err, result)
	}
	if claim, err = desk.FirstUseStatus(ambiguousOrder.ID, V2ClaimCreation, "effect-ambiguous"); err != nil || claim.Status != V2FirstUseInFlight {
		t.Fatalf("ambiguous inventory changed the claim: %v %+v", err, claim)
	}
	failingActs := &V2FlowActivities{Desk: desk, Guests: func(context.Context) ([]sandbox.Info, error) {
		return nil, errors.New("inventory unavailable")
	}}
	before, err := desk.Reservation(ambiguousOrder.ID, "effect-ambiguous")
	if err != nil {
		t.Fatal(err)
	}
	if result, err = failingActs.V2FlowReconcileClaims(t.Context(), V2FlowReconcileRequest{Order: ambiguousOrder.ID}); err != nil || result.Reconciled != 0 {
		t.Fatalf("unavailable inventory reconcile = %v %+v", err, result)
	}
	after, err := desk.Reservation(ambiguousOrder.ID, "effect-ambiguous")
	if err != nil || after.CubeID != before.CubeID || after.Status != V2ReservationOpen {
		t.Fatalf("unavailable inventory changed the reservation: %v %+v", err, after)
	}
}

func TestV2WorkerRecoveryUsesProviderInventory(t *testing.T) {
	flow, cfg, harness := v2WorkerFixtureFor(t)
	provider := newV2WorkerTestProvider(t)
	acts := v2WorkerActivities(t, cfg, flow, provider, harness, v2WorkerMeter(1_000))
	if acts.Guests == nil {
		t.Fatal("worker wiring did not install the provider inventory source")
	}
	recovery, err := acts.V2FlowRecover(t.Context(), V2FlowRef{Order: flow.order.ID})
	if err != nil || !recovery.Configured {
		t.Fatalf("worker recovery probe = %v %+v", err, recovery)
	}
	provider.failList = errors.New("inventory refused")
	recovery, err = acts.V2FlowRecover(t.Context(), V2FlowRef{Order: flow.order.ID})
	if err != nil || recovery.Healthy || !slices.Contains(recovery.Alerts, V2AlertGuestUnknown) {
		t.Fatalf("unavailable provider inventory did not fence recovery: %v %+v", err, recovery)
	}
}
