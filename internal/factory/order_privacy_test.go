package factory

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/testsuite"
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
