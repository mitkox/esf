package factory

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"
)

func TestOrderWorkflowPrivateChildren(t *testing.T) {
	for _, fail := range []bool{false, true} {
		var suite testsuite.WorkflowTestSuite
		env := suite.NewTestWorkflowEnvironment()
		ref := OrderRef{digestOf("PRIVATE-PROJECT"), digestOf("PRIVATE-ANSWER")}
		jobs := []OrderJob{{ref, digestOf("PRIVATE-LEFT")}, {ref, digestOf("PRIVATE-RIGHT")}}
		if strings.Contains(string(orderJSON(jobs)), "PRIVATE-") {
			t.Fatal("payload exposed")
		}
		env.SetStartWorkflowOptions(client.StartWorkflowOptions{ID: orderFlowID(ref), TaskQueue: "industrial"})
		env.RegisterWorkflow(OrderItemWorkflow)
		var held, joined atomic.Bool
		env.RegisterActivityWithOptions(func(context.Context, OrderRef) ([]OrderJob, error) { return jobs, nil }, activity.RegisterOptions{Name: "ReserveOrder"})
		env.RegisterActivityWithOptions(func(ctx context.Context, j OrderJob) (string, error) {
			if activity.GetInfo(ctx).TaskQueue != "industrial-execution" {
				return "", errors.New("worker not isolated")
			}
			if j == jobs[0] {
				time.Sleep(10 * time.Millisecond)
			}
			if fail && j == jobs[1] {
				return "", errors.New("worker unavailable")
			}
			return digestOf(j), nil
		}, activity.RegisterOptions{Name: "ExecuteOrder"})
		env.RegisterActivityWithOptions(func(_ context.Context, r OrderRef, out []string) (bool, error) {
			if r != ref || !slices.Equal(out, []string{digestOf(jobs[0]), digestOf(jobs[1])}) {
				return false, errors.New("partial or reordered completion")
			}
			joined.Store(true)
			return true, nil
		}, activity.RegisterOptions{Name: "JoinOrder"})
		env.RegisterActivityWithOptions(func(context.Context, OrderRef) error { held.Store(true); return nil }, activity.RegisterOptions{Name: "HoldOrder"})
		env.ExecuteWorkflow(OrderWorkflow, ref)
		err := env.GetWorkflowError()
		if (err != nil) != fail || held.Load() != fail || joined.Load() == fail {
			t.Fatalf("failure=%t held=%t joined=%t err=%v", fail, held.Load(), joined.Load(), err)
		}
	}
}
func TestOrderWorkflowSanitizesErrors(t *testing.T) {
	d, key, a := grantFixture(t)
	authorizeFixture(t, d, key, a)
	var s WorkOrder
	if _, err := d.journal.load("meter", &s); err != nil {
		t.Fatal(err)
	}
	ref := orderReference(s)
	acts := orderActivities{desk: d}
	jobs, err := acts.ReserveOrder(t.Context(), ref)
	if err != nil {
		t.Fatal(err)
	}
	raw := string(orderJSON(jobs))
	for _, value := range []string{"meter", "product", "storage", "one reading", "acme/api", s.Scope.Digest} {
		if strings.Contains(raw, value) {
			t.Fatalf("private content in job %s", value)
		}
	}
	if _, err = acts.JoinOrder(t.Context(), ref, []string{"PRIVATE-CONTENT"}); err == nil || err.Error() != "completion not verified" {
		t.Fatalf("unsafe or unexpected error: %v", err)
	}
	if err = acts.HoldOrder(t.Context(), ref); err != nil {
		t.Fatal(err)
	}
	if _, _, err = d.resolve(jobs[0]); err == nil {
		t.Fatal("late execution after hold")
	}
}

// ── V2 coordinator privacy (KTD7) ───────────────────────────────────────────

// v2FlowRecorder delegates every coordinator activity while recording the exact
// argument bytes the workflow sent. It makes the private-data scan cover what
// actually crosses Temporal, not only the type definitions.
type v2FlowRecorder struct {
	mu    sync.Mutex
	inner *V2FlowActivities
	seen  []string
}

func (r *v2FlowRecorder) record(values ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, value := range values {
		r.seen = append(r.seen, string(orderJSON(value)))
	}
}

func (r *v2FlowRecorder) V2FlowSnapshot(ctx context.Context, req V2FlowRef) (V2FlowSnapshot, error) {
	r.record(req)
	return r.inner.V2FlowSnapshot(ctx, req)
}

func (r *v2FlowRecorder) V2FlowBegin(ctx context.Context, req V2FlowBeginRequest) (V2FlowSnapshot, error) {
	r.record(req)
	return r.inner.V2FlowBegin(ctx, req)
}

func (r *v2FlowRecorder) V2FlowAdmit(ctx context.Context, req V2FlowAdmitRequest) (V2FlowAdmission, error) {
	r.record(req)
	return r.inner.V2FlowAdmit(ctx, req)
}

func (r *v2FlowRecorder) V2FlowRunAttempt(ctx context.Context, req V2FlowOutcomeRequest) (V2FlowOutcome, error) {
	r.record(req)
	out, err := r.inner.V2FlowRunAttempt(ctx, req)
	r.record(out)
	return out, err
}

func (r *v2FlowRecorder) V2FlowHold(ctx context.Context, req V2FlowHoldRequest) error {
	r.record(req)
	return r.inner.V2FlowHold(ctx, req)
}

func (r *v2FlowRecorder) V2FlowRouteGate(ctx context.Context, req V2FlowGateRequest) (V2FlowGateResult, error) {
	r.record(req)
	return r.inner.V2FlowRouteGate(ctx, req)
}

func (r *v2FlowRecorder) V2FlowSeal(ctx context.Context, req V2FlowSealRequest) (V2FlowSealResult, error) {
	r.record(req)
	return r.inner.V2FlowSeal(ctx, req)
}

func (r *v2FlowRecorder) V2FlowTrial(ctx context.Context, req V2FlowTrialRequest) (V2FlowTrialResult, error) {
	r.record(req)
	return r.inner.V2FlowTrial(ctx, req)
}

func (r *v2FlowRecorder) V2FlowRecover(ctx context.Context, req V2FlowRef) (V2FlowRecovery, error) {
	r.record(req)
	return r.inner.V2FlowRecover(ctx, req)
}

func (r *v2FlowRecorder) V2FlowReconcileClaims(ctx context.Context, req V2FlowReconcileRequest) (V2FlowReconcileResult, error) {
	r.record(req)
	return r.inner.V2FlowReconcileClaims(ctx, req)
}

// TestV2FlowCarriesNoPrivateData runs the real coordinator and scans every
// activity argument. Prompts, patches, expected results, fixture digests and
// trial inputs must never cross Temporal.
func TestV2FlowCarriesNoPrivateData(t *testing.T) {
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
	recorder := &v2FlowRecorder{inner: v2FlowActivitiesFor(f, runner, &seals, &trials)}
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.SetStartWorkflowOptions(client.StartWorkflowOptions{ID: V2OrderFlowID(f.order.ID), TaskQueue: "orders-v2"})
	env.SetTestTimeout(90 * time.Second)
	env.RegisterWorkflowWithOptions(V2OrderWorkflow, workflow.RegisterOptions{Name: V2OrderWorkflowName})
	env.RegisterWorkflowWithOptions(V2AttemptWorkflow, workflow.RegisterOptions{Name: V2AttemptWorkflowName})
	router := &v2FlowGateRoute{fixture: f, inner: recorder.V2FlowRouteGate}
	for _, register := range []struct {
		name string
		fn   any
	}{
		{"V2FlowSnapshot", recorder.V2FlowSnapshot}, {"V2FlowBegin", recorder.V2FlowBegin},
		{"V2FlowAdmit", recorder.V2FlowAdmit}, {"V2FlowRunAttempt", recorder.V2FlowRunAttempt},
		{"V2FlowHold", recorder.V2FlowHold}, {"V2FlowRouteGate", router.V2FlowRouteGate},
		{"V2FlowSeal", recorder.V2FlowSeal}, {"V2FlowTrial", recorder.V2FlowTrial},
		{"V2FlowRecover", recorder.V2FlowRecover}, {"V2FlowReconcileClaims", recorder.V2FlowReconcileClaims},
	} {
		env.RegisterActivityWithOptions(register.fn, activity.RegisterOptions{Name: register.name})
	}
	env.ExecuteWorkflow(V2OrderWorkflow, V2FlowInput{Schema: v2FlowInputSchema, Order: f.order.ID, ExecutionQueue: "orders-v2-execution"})
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("coordinator workflow: %v", err)
	}
	if len(recorder.seen) < 6 {
		t.Fatalf("the run recorded only %d activity arguments", len(recorder.seen))
	}
	private := []string{
		discoveryRequestText,
		"Include the device identity in the export.",
		"private-expectation-2f9c",
		"Retain each reading once when a backlog is replayed",
		"Thread the selected site from the client selector",
		discoveryDigest("sample-fixture"),
	}
	for _, raw := range recorder.seen {
		for _, secret := range private {
			if strings.Contains(raw, secret) {
				t.Fatalf("private content crossed Temporal: %q", secret)
			}
		}
	}
	// The compact input and the child job are closed structs with references
	// only; assert their encoded shape directly as well.
	attempts, err := f.desk.V2ExecutionStatusFor(f.order.ID)
	if err != nil || len(attempts.Attempts) == 0 {
		t.Fatalf("execution status: %v %+v", err, attempts)
	}
	job := V2FlowAttemptJob{Order: f.order.ID, Attempt: attempts.Attempts[0].ID, Cancel: attempts.Attempts[0].Cancel, ControlQueue: "orders-v2"}
	for _, value := range []any{V2FlowInput{Schema: v2FlowInputSchema, Order: f.order.ID, ExecutionQueue: "orders-v2-execution"}, job} {
		raw := string(orderJSON(value))
		for _, secret := range private {
			if strings.Contains(raw, secret) {
				t.Fatalf("private content in a Temporal payload: %q", secret)
			}
		}
	}
	// A sanitized outcome never carries worker text.
	outcome := v2FlowRecordedOutcome(V2Attempt{ID: attempts.Attempts[0].ID, Task: attempts.Attempts[0].Task, Status: V2AttemptFailed, Failure: "execution-failed"}, false)
	if raw := string(orderJSON(outcome)); strings.Contains(raw, "execution-failed") {
		t.Fatalf("a sanitized class was replaced with worker text: %s", raw)
	}
}
