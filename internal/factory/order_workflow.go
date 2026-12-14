package factory

import (
	"context"
	"errors"
	"os"
	"strings"
	"time"

	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/worker"
	"go.temporal.io/sdk/workflow"
)

// V1 workflow and activity names are pinned. An in-flight V1 history replays
// only when the registered names and command shape stay identical, so the V2
// coordinator adds its own names and never reuses these.
const (
	OrderWorkflowName     = "OrderWorkflow"
	OrderItemWorkflowName = "OrderItemWorkflow"

	OrderReserveActivity = "ReserveOrder"
	OrderHoldActivity    = "HoldOrder"
	OrderJoinActivity    = "JoinOrder"
	OrderExecuteActivity = "ExecuteOrder"
)

func orderFlowID(ref OrderRef) string { return "order-" + strings.TrimPrefix(digestOf(ref), "sha256:") }
func (d *OrderDesk) Dispatch(ctx context.Context, id string) error {
	var s WorkOrder
	if _, err := d.journal.load(id, &s); err != nil {
		return err
	}
	if s.ID != id || s.Stage != "Running" || len(s.Grant) == 0 || d.active(s) != nil {
		return errors.New("no current authorization to dispatch")
	}
	c, err := NewTemporalClient(d.cfg, nil)
	if err != nil {
		return err
	}
	defer c.Close()
	ref := orderReference(s)
	_, err = c.ExecuteWorkflow(ctx, client.StartWorkflowOptions{ID: orderFlowID(ref), TaskQueue: d.cfg.Orders.Queue, WorkflowIDReusePolicy: enumspb.WORKFLOW_ID_REUSE_POLICY_REJECT_DUPLICATE}, OrderWorkflow, ref)
	return err
}
func orderActivityContext(ctx workflow.Context, timeout time.Duration) workflow.Context {
	return workflow.WithActivityOptions(ctx, workflow.ActivityOptions{ScheduleToCloseTimeout: timeout, WaitForCancellation: true, RetryPolicy: &temporal.RetryPolicy{MaximumAttempts: 1}})
}

// This workflow is deliberately separate from SoftwareChangeWorkflow. The
// legacy payload and failure types can contain prompts and patches.
func OrderWorkflow(ctx workflow.Context, ref OrderRef) (failure error) {
	info := workflow.GetInfo(ctx)
	if info.WorkflowExecution.ID != orderFlowID(ref) {
		return errors.New("invalid coordinator identity")
	}
	ctx = orderActivityContext(ctx, 3*time.Minute)
	defer func() {
		if failure != nil {
			cleanup, cancel := workflow.NewDisconnectedContext(ctx)
			defer cancel()
			if err := workflow.ExecuteActivity(cleanup, "HoldOrder", ref).Get(cleanup, nil); err != nil {
				failure = errors.New("order requires reconciliation")
			}
		}
	}()
	for {
		var jobs []OrderJob
		if err := workflow.ExecuteActivity(ctx, "ReserveOrder", ref).Get(ctx, &jobs); err != nil || len(jobs) == 0 {
			return errors.New("order not admitted")
		}
		children := make([]workflow.ChildWorkflowFuture, 0, len(jobs))
		for _, job := range jobs {
			opts := workflow.ChildWorkflowOptions{WorkflowID: "item-" + strings.TrimPrefix(job.Token, "sha256:"), TaskQueue: info.TaskQueueName + "-execution", WaitForCancellation: true, WorkflowExecutionTimeout: 7 * time.Hour}
			children = append(children, workflow.ExecuteChildWorkflow(workflow.WithChildOptions(ctx, opts), OrderItemWorkflow, job))
		}
		outputs := make([]string, len(jobs))
		for i, future := range children {
			if err := future.Get(ctx, &outputs[i]); err != nil {
				failure = errors.New("order worker failed")
			}
		}
		if failure != nil {
			return failure
		}
		var done bool
		if err := workflow.ExecuteActivity(ctx, "JoinOrder", ref, outputs).Get(ctx, &done); err != nil {
			return errors.New("order results rejected")
		}
		if done {
			return nil
		}
	}
}
func OrderItemWorkflow(ctx workflow.Context, job OrderJob) (string, error) {
	info := workflow.GetInfo(ctx)
	if info.ParentWorkflowExecution == nil || info.ParentWorkflowExecution.ID != orderFlowID(job.Ref) || info.WorkflowExecution.ID != "item-"+strings.TrimPrefix(job.Token, "sha256:") {
		return "", errors.New("missing parent grant")
	}
	ctx = workflow.WithActivityOptions(ctx, workflow.ActivityOptions{ScheduleToCloseTimeout: 390 * time.Minute, HeartbeatTimeout: time.Minute, WaitForCancellation: true, RetryPolicy: &temporal.RetryPolicy{MaximumAttempts: 1}})
	var hash string
	if err := workflow.ExecuteActivity(ctx, "ExecuteOrder", job).Get(ctx, &hash); err != nil {
		return "", errors.New("execution failed")
	}
	return hash, nil
}

type orderActivities struct {
	desk    *OrderDesk
	runtime *Runtime
}

func (a *orderActivities) ReserveOrder(ctx context.Context, ref OrderRef) ([]OrderJob, error) {
	jobs, err := a.desk.reserve(ref)
	if err != nil {
		return nil, errors.New("authorization, reservation or storage unavailable")
	}
	return jobs, nil
}
func (a *orderActivities) HoldOrder(ctx context.Context, ref OrderRef) error {
	if err := a.desk.hold(ref, "Execution interrupted. Reconcile attempts, spend and Cube inventory before renewed authorization."); err != nil {
		return errors.New("hold not recorded")
	}
	return nil
}
func (a *orderActivities) JoinOrder(ctx context.Context, ref OrderRef, outputs []string) (bool, error) {
	done, err := a.desk.join(ref, outputs)
	if err != nil {
		return false, errors.New("completion not verified")
	}
	return done, nil
}
func (a *orderActivities) ExecuteOrder(ctx context.Context, job OrderJob) (string, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				activity.RecordHeartbeat(ctx)
			}
		}
	}()
	hash, err := a.desk.execute(ctx, a.runtime, job)
	if err != nil {
		return "", errors.New("protected attempt unavailable")
	}
	return hash, nil
}

func RunOrderWorker(ctx context.Context, cfg Config, role string) error {
	writer := role == "coordinator"
	if cfg.Orders.Mode != "protected" || (!writer && role != "execution") || cfg.Lifecycle.Enabled || cfg.ForgeConnector.Enabled || cfg.ForgeConnector.GitHub.Enabled || cfg.Evidence.Enabled {
		return errors.New("need a protected, dedicated order worker without delivery capabilities")
	}
	if !writer && (cfg.Orders.KeyFile != "" || cfg.Orders.PermissionTokenFile != "") {
		return errors.New("execution must not have signing or permission credentials")
	}
	desk, err := OpenOrderDesk(cfg, writer)
	if err != nil {
		return err
	}
	if q := os.Getenv("ESF_EXPECT_ORDER_QUEUE"); q != "" && q != cfg.Orders.Queue {
		return errors.New("unexpected order queue")
	}
	if p := os.Getenv("ESF_EXPECT_ORDER_PROJECT"); p != "" && p != desk.policy.Project {
		return errors.New("unexpected order project")
	}
	c, err := NewTemporalClient(cfg, nil)
	if err != nil {
		return err
	}
	defer c.Close()
	a := &orderActivities{desk: desk}
	q := cfg.Orders.Queue
	if !writer {
		q += "-execution"
		if _, err = desk.policy.Runtime.agentProgram(cfg); err != nil {
			return err
		}
		a.runtime, err = NewRuntime(ctx, RuntimeOptions{Config: cfg})
		if err != nil {
			return err
		}
		defer a.runtime.Close(context.WithoutCancel(ctx))
	}
	w := worker.New(c, q, worker.Options{WorkerStopTimeout: 2 * time.Minute})
	a.register(w, writer)
	if err = w.Start(); err != nil {
		return err
	}
	defer w.Stop()
	<-ctx.Done()
	return nil
}

func (a *orderActivities) register(w worker.Worker, writer bool) {
	if writer {
		w.RegisterWorkflowWithOptions(OrderWorkflow, workflow.RegisterOptions{Name: OrderWorkflowName})
		w.RegisterActivityWithOptions(a.ReserveOrder, activity.RegisterOptions{Name: OrderReserveActivity})
		w.RegisterActivityWithOptions(a.JoinOrder, activity.RegisterOptions{Name: OrderJoinActivity})
		w.RegisterActivityWithOptions(a.HoldOrder, activity.RegisterOptions{Name: OrderHoldActivity})
	} else {
		w.RegisterWorkflowWithOptions(OrderItemWorkflow, workflow.RegisterOptions{Name: OrderItemWorkflowName})
		w.RegisterActivityWithOptions(a.ExecuteOrder, activity.RegisterOptions{Name: OrderExecuteActivity})
	}
}

// RunOrderWorkerGroup serves one protected worker role and, when V2 is active,
// the matching V2 role in the same process. The two paths keep separate
// workflow types, activity names and queues; a V2 deployment never feeds an
// active order to a V1 worker.
func RunOrderWorkerGroup(ctx context.Context, cfg Config, role string) error {
	if role == V2RoleVerification {
		// The independent verifier role has no V1 counterpart. It runs only on
		// its V2 verification queue and must never start a V1 order worker.
		if cfg.Orders.V2Mode == "" || cfg.Orders.V2Mode == V2Disabled {
			return errors.New("V2 verification worker requires an enabled V2 activation")
		}
		return RunV2OrderWorker(ctx, cfg, role)
	}
	if cfg.Orders.V2Mode == "" || cfg.Orders.V2Mode == V2Disabled {
		return RunOrderWorker(ctx, cfg, role)
	}
	// Fail a misconfigured V2 role before the V1 worker starts.
	if err := cfg.ValidateV2Worker(role); err != nil {
		return err
	}
	if cfg.Orders.Mode == "" || cfg.Orders.Mode == "disabled" {
		// A V2-only installation has no V1 worker to start. The V2 role still
		// enforces its own queue, credential and project checks.
		return RunV2OrderWorker(ctx, cfg, role)
	}
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, 2)
	go func() { errs <- RunOrderWorker(child, cfg, role) }()
	go func() { errs <- RunV2OrderWorker(child, cfg, role) }()
	select {
	case err := <-errs:
		cancel()
		return err
	case <-ctx.Done():
		return nil
	}
}
