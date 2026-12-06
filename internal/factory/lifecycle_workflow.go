package factory

import (
	"fmt"
	"strings"
	"time"

	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"
)

// The change lifecycle is a top-level workflow above the existing verified run.
// It owns the change's durable state, invokes SoftwareChangeWorkflow as a child
// on the factory queue, and applies review outcomes only from durable action
// records. Workflow code performs no I/O: every store read and write is an
// activity, so replay reconstructs the same decisions.

const (
	// LifecycleWorkflowName is the registered lifecycle workflow type.
	LifecycleWorkflowName = "ChangeLifecycleWorkflow"
	// LifecycleTaskQueue is the default queue for the lifecycle worker. It must
	// stay disjoint from the factory queue.
	LifecycleTaskQueue = "factory-lifecycle"
	// LifecycleWorkflowIDPrefix namespaces lifecycle workflows. It is distinct
	// from WorkflowIDPrefix so the CLI and cancel paths cannot misparse one as
	// the other.
	LifecycleWorkflowIDPrefix = "factory-change-"
	// LifecycleSignalName is the transport signal for a durable action id.
	LifecycleSignalName = "lifecycle-action"
	// LifecycleSystemActor attributes transitions the lifecycle workflow makes
	// without a human decision.
	LifecycleSystemActor = "system:lifecycle"

	// lifecycleActivityStartToClose bounds one lifecycle activity. Store work
	// is local and small; a longer bound would hide a stuck disk.
	lifecycleActivityStartToClose = 30 * time.Second
)

// LifecycleWorkflowIDForChange derives the lifecycle workflow id for a change.
//
// It is deterministic so the CLI can locate a change's workflow without a
// separate registry, and so the same change cannot start two lifecycle
// workflows under the duplicate-reject policy.
func LifecycleWorkflowIDForChange(changeID string) string {
	return LifecycleWorkflowIDPrefix + changeID
}

// ChangeIDFromLifecycleWorkflowID reverses LifecycleWorkflowIDForChange. A run
// workflow id never decodes as a change id, because the prefixes are disjoint.
func ChangeIDFromLifecycleWorkflowID(workflowID string) (string, bool) {
	if !strings.HasPrefix(workflowID, LifecycleWorkflowIDPrefix) {
		return "", false
	}
	return strings.TrimPrefix(workflowID, LifecycleWorkflowIDPrefix), true
}

// lifecycleWorkflowRegistrationOptions returns the registration options for the
// lifecycle workflow.
func lifecycleWorkflowRegistrationOptions() workflow.RegisterOptions {
	return workflow.RegisterOptions{Name: LifecycleWorkflowName}
}

// LifecycleWorkflowInput starts one change through the lifecycle.
//
// Request carries the implementation activation's operator-approved inputs.
// ChangeID, RunID, the factory queue and the child timeouts are carried
// separately because workflow code cannot read process configuration: the
// request is the whole replayable input.
type LifecycleWorkflowInput struct {
	ChangeID string `json:"change_id"`
	RunID    string `json:"run_id"`
	// Request is the implementation request. The lifecycle overrides its
	// ChangeID, RunID, Review and timeout fields before using it.
	Request RunRequest `json:"request"`
	// FactoryTaskQueue is the queue the child implementation run executes on.
	FactoryTaskQueue string `json:"factory_task_queue"`
	// AgentTimeout, VerificationTimeout and TotalTimeout bound the child run.
	AgentTimeout        time.Duration `json:"agent_timeout,omitempty"`
	VerificationTimeout time.Duration `json:"verification_timeout,omitempty"`
	TotalTimeout        time.Duration `json:"total_timeout,omitempty"`
	// ApprovalTimeout bounds the wait for a verified review action. Expiry is
	// recorded as NEEDS_HUMAN, never as approval.
	ApprovalTimeout time.Duration `json:"approval_timeout"`
}

// LifecycleActionSignal is the transport payload for a durable action. It
// carries no decision, actor or role: only the record id whose authority the
// workflow resolves through the action activity.
type LifecycleActionSignal struct {
	ActionID string `json:"action_id"`
}

// LifecycleResult is the workflow's final observation.
//
// State is the change's durable lifecycle state after the workflow returned.
// NEEDS_HUMAN, VERIFICATION_FAILED and CANCELLED are expected outcomes, not
// workflow errors: the durable change record is the authoritative report.
type LifecycleResult struct {
	ChangeID string      `json:"change_id"`
	RunID    string      `json:"run_id"`
	State    ChangeState `json:"state"`
	ActionID string      `json:"action_id,omitempty"`
	Detail   string      `json:"detail,omitempty"`
}

// childRequest returns the implementation request for the child run.
func (in LifecycleWorkflowInput) childRequest() RunRequest {
	req := in.Request
	req.ChangeID = in.ChangeID
	req.RunID = in.RunID
	if in.AgentTimeout > 0 {
		req.AgentTimeout = in.AgentTimeout
	}
	if in.VerificationTimeout > 0 {
		req.VerificationTimeout = in.VerificationTimeout
	}
	if in.TotalTimeout > 0 {
		req.TotalTimeout = in.TotalTimeout
	}
	// The lifecycle owns acceptance: its provider-verified approval is the only
	// gate. A factory-wide review gate must not pause the child as well.
	review := false
	req.Review = &review
	return req
}

// lifecycleChildWorkflowOptions pins the child run's identity and queue.
func lifecycleChildWorkflowOptions(in LifecycleWorkflowInput) workflow.ChildWorkflowOptions {
	return workflow.ChildWorkflowOptions{
		WorkflowID:            WorkflowIDForRun(in.RunID),
		TaskQueue:             in.FactoryTaskQueue,
		WaitForCancellation:   true,
		WorkflowIDReusePolicy: enumspb.WORKFLOW_ID_REUSE_POLICY_REJECT_DUPLICATE,
	}
}

// ChangeLifecycleWorkflow drives one change from READY to a recorded outcome.
//
// Current scope: the child implementation run, the verified review gate, and a
// stop at MERGE_READY on approval. Merge, deploy and rollback are later
// activations and are never claimed here: an approved change stops at
// MERGE_READY, which is exactly what the durable record says.
func ChangeLifecycleWorkflow(ctx workflow.Context, in LifecycleWorkflowInput) (LifecycleResult, error) {
	result := LifecycleResult{ChangeID: in.ChangeID, RunID: in.RunID}
	if err := validateLifecycleWorkflowInput(in); err != nil {
		return result, err
	}
	// A zero-valued receiver identifies activity methods. It is never invoked
	// from workflow code; only its method names are used for dispatch.
	acts := &ChangeLifecycleActivities{}

	// 1. Start at READY: record the activation, then enter IMPLEMENTING.
	var started LifecycleStateOutput
	if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.StartImplementation, LifecycleStartInput{
		ChangeID: in.ChangeID,
		RunID:    in.RunID,
		Task:     in.Request.Task,
		Scope:    in.Request.Scope,
		Reason:   "start implementation run " + in.RunID,
	}).Get(ctx, &started); err != nil {
		if lifecycleCancelled(ctx) {
			return finishLifecycleCancelled(ctx, acts, in, result, "cancelled before the implementation run started")
		}
		return result, fmt.Errorf("start lifecycle implementation: %w", err)
	}

	// 2. Run the existing verified run as a child on the factory queue. The
	// child keeps its own cleanup path and timeouts; the lifecycle adds the
	// change-scoped state around it. The child wait is bounded by the child's
	// own agent, verification and total timeouts (carried in the input); a
	// parent-side execution timeout would bypass the child's cleanup path.
	childCtx := workflow.WithChildOptions(ctx, lifecycleChildWorkflowOptions(in))
	child := workflow.ExecuteChildWorkflow(childCtx, SoftwareChangeWorkflow, in.childRequest())
	var manifest RunManifest
	childErr := child.Get(ctx, &manifest)
	if lifecycleCancelled(ctx) || temporal.IsCanceledError(childErr) {
		return finishLifecycleCancelled(ctx, acts, in, result,
			"cancelled while implementation run "+in.RunID+" was in flight")
	}
	if childErr != nil {
		return recordLifecycleChildFailure(ctx, acts, in, result, childErr)
	}
	if manifest.FactoryResult != StateSucceeded {
		// Defensive: a child that returns without an error must have succeeded.
		// An inconsistent result is not silently read as success.
		return recordLifecycleTerminal(ctx, acts, in, result, LifecycleNeedsHuman,
			fmt.Sprintf("implementation run %s completed as %s; operator review is required", in.RunID, manifest.FactoryResult))
	}

	// 3. The gates passed in the child. The lifecycle record moves through
	// VERIFYING to REVIEW; only the review gate can move it further.
	var reviewed LifecycleStateOutput
	if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.AdvanceLifecycle, LifecycleAdvanceInput{
		ChangeID: in.ChangeID,
		Path:     []ChangeState{LifecycleImplementing, LifecycleVerifying, LifecycleReview},
		Actor:    LifecycleSystemActor,
		Reason:   "implementation run " + in.RunID + " passed deterministic gates",
	}).Get(ctx, &reviewed); err != nil {
		if lifecycleCancelled(ctx) {
			return finishLifecycleCancelled(ctx, acts, in, result, "cancelled before the review gate opened")
		}
		return result, fmt.Errorf("advance lifecycle to review: %w", err)
	}

	// 4. Wait for one verified action or the approval timer.
	return awaitLifecycleAction(ctx, acts, in, result)
}

// awaitLifecycleAction waits at REVIEW for a durable approval, rejection or
// cancellation action. Every wait has a timer: expiry records NEEDS_HUMAN.
func awaitLifecycleAction(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult) (LifecycleResult, error) {
	signal := workflow.GetSignalChannel(ctx, LifecycleSignalName)
	timer := workflow.NewTimer(ctx, in.ApprovalTimeout)
	for {
		var payload LifecycleActionSignal
		received := false
		timedOut := false
		workflow.NewSelector(ctx).
			AddReceive(signal, func(ch workflow.ReceiveChannel, _ bool) {
				ch.Receive(ctx, &payload)
				received = true
			}).
			AddFuture(timer, func(workflow.Future) {
				timedOut = true
			}).
			Select(ctx)

		if lifecycleCancelled(ctx) {
			return finishLifecycleCancelled(ctx, acts, in, result, "cancelled while waiting for review")
		}
		if received {
			var applied LifecycleActionResult
			if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.ApplyAction, LifecycleActionInput{
				ChangeID:      in.ChangeID,
				ActionID:      payload.ActionID,
				ExpectedState: LifecycleReview,
			}).Get(ctx, &applied); err != nil {
				if lifecycleCancelled(ctx) {
					return finishLifecycleCancelled(ctx, acts, in, result, "cancelled while applying a review action")
				}
				return result, fmt.Errorf("apply lifecycle action %q: %w", payload.ActionID, err)
			}
			switch {
			case applied.Applied:
				result.State = applied.State
				result.ActionID = payload.ActionID
				result.Detail = applied.Reason
				return result, nil
			case applied.Unknown:
				workflow.GetLogger(ctx).Warn("lifecycle signal without a durable action record ignored",
					"action_id", payload.ActionID)
			case applied.Consumed:
				workflow.GetLogger(ctx).Warn("lifecycle action already consumed",
					"action_id", payload.ActionID)
			default:
				workflow.GetLogger(ctx).Warn("lifecycle action refused",
					"action_id", payload.ActionID, "reason", applied.Reason)
			}
			continue
		}
		if timedOut {
			return recordLifecycleTerminal(ctx, acts, in, result, LifecycleNeedsHuman,
				fmt.Sprintf("approval timeout after %s: no verified lifecycle action was received", in.ApprovalTimeout))
		}
	}
}

// recordLifecycleChildFailure classifies a failed child run from its durable
// record and records the lifecycle outcome.
func recordLifecycleChildFailure(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult, childErr error) (LifecycleResult, error) {
	workflow.GetLogger(ctx).Warn("implementation run failed", "run_id", in.RunID, "error", childErr)
	var inspected LifecycleRunInspectOutput
	if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.InspectRun, LifecycleRunInspectInput{
		RunID: in.RunID,
	}).Get(ctx, &inspected); err != nil {
		if lifecycleCancelled(ctx) {
			return finishLifecycleCancelled(ctx, acts, in, result, "cancelled while reconciling a failed implementation run")
		}
		return result, fmt.Errorf("inspect implementation run %s: %w", in.RunID, err)
	}
	state, detail := classifyLifecycleRunFailure(inspected)
	return recordLifecycleTerminal(ctx, acts, in, result, state, detail)
}

// classifyLifecycleRunFailure maps the child's durable outcome onto the failure
// table. A missing or inconsistent record fails closed to a human.
func classifyLifecycleRunFailure(inspected LifecycleRunInspectOutput) (ChangeState, string) {
	if !inspected.Found {
		return LifecycleNeedsHuman, "implementation run failed and its durable outcome is unavailable; operator review is required"
	}
	switch inspected.Result {
	case StateVerificationFailed:
		gates := strings.TrimSpace(strings.Join(inspected.FailingGates, ", "))
		if gates == "" {
			return LifecycleVerificationFailed, "implementation run failed deterministic verification"
		}
		return LifecycleVerificationFailed, "implementation run failed deterministic gates: " + gates
	case StateRejected:
		return LifecycleRejected, "implementation run was rejected"
	case StateCancelled:
		return LifecycleCancelled, "implementation run was cancelled"
	case StateSucceeded:
		return LifecycleNeedsHuman, "implementation run workflow failed but its durable record reports success; operator review is required"
	default:
		return LifecycleNeedsHuman, fmt.Sprintf("implementation run ended as %s; operator review is required", inspected.Result)
	}
}

// recordLifecycleTerminal records one non-review outcome. A failed authoritative
// write fails the workflow: completion is never claimed without a durable state.
func recordLifecycleTerminal(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult, state ChangeState, reason string) (LifecycleResult, error) {
	var out LifecycleStateOutput
	if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.FinishLifecycle, LifecycleFinishInput{
		ChangeID: in.ChangeID,
		Target:   state,
		Actor:    LifecycleSystemActor,
		Reason:   reason,
	}).Get(ctx, &out); err != nil {
		if lifecycleCancelled(ctx) {
			return finishLifecycleCancelled(ctx, acts, in, result, "cancelled while recording the lifecycle outcome")
		}
		return result, fmt.Errorf("record lifecycle outcome %s: %w", state, err)
	}
	result.State = out.State
	result.Detail = reason
	return result, nil
}

// finishLifecycleCancelled records the cancellation with a disconnected context,
// so cancellation of the workflow cannot cancel the write that records it.
//
// The in-flight child's cleanup path runs under the child workflow; the durable
// run record is read here to report what actually happened rather than what was
// requested. No external mutation is dispatched by this workflow yet.
func finishLifecycleCancelled(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult, reason string) (LifecycleResult, error) {
	dctx, _ := workflow.NewDisconnectedContext(ctx)

	detail := reason
	var inspected LifecycleRunInspectOutput
	if err := workflow.ExecuteActivity(lifecycleActivityContext(dctx), acts.InspectRun, LifecycleRunInspectInput{
		RunID: in.RunID,
	}).Get(dctx, &inspected); err == nil && inspected.Found {
		detail = fmt.Sprintf("%s; the implementation run's durable record reports %s", reason, inspected.Result)
	}

	var out LifecycleStateOutput
	if err := workflow.ExecuteActivity(lifecycleActivityContext(dctx), acts.FinishLifecycle, LifecycleFinishInput{
		ChangeID: in.ChangeID,
		Target:   LifecycleCancelled,
		From: []ChangeState{
			LifecycleReady,
			LifecycleImplementing,
			LifecycleVerifying,
			LifecycleReview,
			LifecycleMergeReady,
		},
		Actor:  LifecycleSystemActor,
		Reason: detail,
	}).Get(dctx, &out); err != nil {
		return result, fmt.Errorf("record lifecycle cancellation: %w", err)
	}
	result.State = out.State
	result.Detail = detail
	return result, nil
}

func lifecycleActivityContext(ctx workflow.Context) workflow.Context {
	return workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: lifecycleActivityStartToClose,
		RetryPolicy: &temporal.RetryPolicy{
			InitialInterval:    time.Second,
			BackoffCoefficient: 2.0,
			MaximumAttempts:    3,
		},
	})
}

func validateLifecycleWorkflowInput(in LifecycleWorkflowInput) error {
	var problems []string
	if strings.TrimSpace(in.ChangeID) == "" {
		problems = append(problems, "change_id is required")
	}
	if strings.TrimSpace(in.RunID) == "" {
		problems = append(problems, "run_id is required")
	}
	if strings.TrimSpace(in.FactoryTaskQueue) == "" {
		problems = append(problems, "factory_task_queue is required")
	}
	if in.ApprovalTimeout <= 0 {
		problems = append(problems, "approval_timeout must be positive")
	}
	if len(problems) > 0 {
		return fmt.Errorf("change lifecycle: %s", strings.Join(problems, "; "))
	}
	return nil
}

// lifecycleCancelled reports whether cancellation has been delivered. It is a
// deterministic function of workflow state, so it replays identically.
func lifecycleCancelled(ctx workflow.Context) bool {
	return ctx.Err() != nil
}
