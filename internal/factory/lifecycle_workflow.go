package factory

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	enumspb "go.temporal.io/api/enums/v1"
	workflowservice "go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	"github.com/mitkox/esf/internal/identity"
	"github.com/mitkox/esf/internal/repository"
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

	// 3. The gates passed in the child. The enforceable tier is recomputed from
	// the captured patch, never from the work item or the provisional tier: a
	// low-risk work item can still produce a sensitive patch.
	var risk LifecycleRiskOutput
	if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.EvaluateChangeRisk, LifecycleRiskInput{
		ChangeID: in.ChangeID,
		RunID:    in.RunID,
	}).Get(ctx, &risk); err != nil {
		if lifecycleCancelled(ctx) {
			return finishLifecycleCancelled(ctx, acts, in, result, "cancelled while computing the enforceable risk tier")
		}
		return result, fmt.Errorf("evaluate risk for run %s: %w", in.RunID, err)
	}
	reviewReason := fmt.Sprintf("implementation run %s passed deterministic gates; enforced risk tier %s under risk policy %q (%s)",
		in.RunID, risk.Decision.Tier, risk.PolicyName, risk.PolicyDigest)

	// 4. The lifecycle record moves through VERIFYING to REVIEW. Only the
	// policy's own path or a verified, digest-bound approval can move it
	// further.
	var reviewed LifecycleStateOutput
	if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.AdvanceLifecycle, LifecycleAdvanceInput{
		ChangeID: in.ChangeID,
		Path:     []ChangeState{LifecycleImplementing, LifecycleVerifying, LifecycleReview},
		Actor:    LifecycleSystemActor,
		Reason:   reviewReason,
	}).Get(ctx, &reviewed); err != nil {
		if lifecycleCancelled(ctx) {
			return finishLifecycleCancelled(ctx, acts, in, result, "cancelled before the review gate opened")
		}
		return result, fmt.Errorf("advance lifecycle to review: %w", err)
	}

	// 5. A tier the policy permits to act unattended is approved by the policy
	// with a system attribution, never by a fake human. Everything else waits
	// for a current, digest-bound approval or the approval timer.
	if risk.Decision.AutoApprove {
		var auto LifecycleDecisionResult
		if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.RecordPolicyApproval, LifecyclePolicyApprovalInput{
			ChangeID: in.ChangeID,
		}).Get(ctx, &auto); err != nil {
			if lifecycleCancelled(ctx) {
				return finishLifecycleCancelled(ctx, acts, in, result, "cancelled while recording the policy auto-approval")
			}
			return result, fmt.Errorf("record policy auto-approval: %w", err)
		}
		if auto.Applied {
			result.State = auto.State
			result.Detail = auto.Reason
			return result, nil
		}
		workflow.GetLogger(ctx).Warn("policy auto-approval was refused; waiting for a verified human decision",
			"change_id", in.ChangeID, "reason", auto.Reason)
	}
	return awaitLifecycleDecision(ctx, acts, in, result)
}

// awaitLifecycleDecision waits at REVIEW for a durable, digest-bound approval
// or rejection. Every wait has a timer: expiry records NEEDS_HUMAN, never
// approval. A pending approval keeps the same timer; the workflow does not
// reset it on every signal.
func awaitLifecycleDecision(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult) (LifecycleResult, error) {
	signal := workflow.GetSignalChannel(ctx, LifecycleSignalName)
	timer := workflow.NewTimer(ctx, in.ApprovalTimeout)
	for {
		// Receive into a generic value: a payload that does not match
		// LifecycleActionSignal must be ignored as an unknown action, never
		// block the selector (and with it the approval timer) or fail the
		// workflow.
		var rawSignal any
		received := false
		timedOut := false
		workflow.NewSelector(ctx).
			AddReceive(signal, func(ch workflow.ReceiveChannel, _ bool) {
				ch.Receive(ctx, &rawSignal)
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
			actionID, ok := lifecycleActionIDFromSignal(rawSignal)
			if !ok {
				// An empty or undecodable action id is Unknown: ignore it and
				// keep waiting for a usable durable decision.
				workflow.GetLogger(ctx).Warn("lifecycle signal without a usable action id ignored",
					"payload_type", fmt.Sprintf("%T", rawSignal))
				continue
			}
			var decision LifecycleDecisionResult
			if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.ApplyLifecycleDecision, LifecycleDecisionInput{
				ChangeID:      in.ChangeID,
				ActionID:      actionID,
				ExpectedState: LifecycleReview,
			}).Get(ctx, &decision); err != nil {
				if lifecycleCancelled(ctx) {
					return finishLifecycleCancelled(ctx, acts, in, result, "cancelled while applying a review action")
				}
				return result, fmt.Errorf("apply lifecycle action %q: %w", actionID, err)
			}
			switch {
			case decision.Applied:
				result.State = decision.State
				result.ActionID = actionID
				result.Detail = decision.Reason
				return result, nil
			case decision.Pending:
				workflow.GetLogger(ctx).Info("a required approval was recorded; waiting for the remaining approvals",
					"action_id", actionID, "recorded", decision.Recorded, "required", decision.Required)
			case decision.Expired:
				return recordLifecycleTerminal(ctx, acts, in, result, LifecycleApprovalExpired,
					fmt.Sprintf("approval %q is expired or no longer current: %s", actionID, decision.Reason))
			case decision.Unknown:
				workflow.GetLogger(ctx).Warn("lifecycle signal without a durable decision record ignored",
					"action_id", actionID)
			case decision.Consumed:
				workflow.GetLogger(ctx).Warn("lifecycle action already consumed",
					"action_id", actionID)
			default:
				workflow.GetLogger(ctx).Warn("lifecycle decision refused",
					"action_id", actionID, "reason", decision.Reason)
			}
			continue
		}
		if timedOut {
			timeoutDetail := fmt.Sprintf("approval timeout after %s: no current verified approval was recorded", in.ApprovalTimeout)
			// A timeout is silence, not a decision. Record a visible dead-man
			// entry before the NEEDS_HUMAN outcome so an operator can find it.
			// Delivery to an external paging channel is U6's source writeback.
			if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.RecordLifecycleDeadMan, LifecycleDeadManInput{
				ChangeID: in.ChangeID,
				Timeout:  in.ApprovalTimeout.String(),
				Reason:   timeoutDetail,
			}).Get(ctx, nil); err != nil {
				if lifecycleCancelled(ctx) {
					return finishLifecycleCancelled(ctx, acts, in, result, "cancelled while recording the approval timeout")
				}
				return result, fmt.Errorf("record approval timeout evidence: %w", err)
			}
			return recordLifecycleTerminal(ctx, acts, in, result, LifecycleNeedsHuman,
				timeoutDetail)
		}
	}
}

// lifecycleActionIDFromSignal extracts the action id from a decoded signal
// payload. The workflow receives the payload generically so a signal whose
// shape does not match LifecycleActionSignal is ignored as Unknown instead of
// being dropped by the typed decoder (which would stall the selector while the
// approval timer waits). A missing, non-string or empty id is not usable.
func lifecycleActionIDFromSignal(value any) (string, bool) {
	object, ok := value.(map[string]any)
	if !ok {
		return "", false
	}
	raw, present := object["action_id"]
	if !present {
		return "", false
	}
	actionID, ok := raw.(string)
	if !ok {
		return "", false
	}
	actionID = strings.TrimSpace(actionID)
	if actionID == "" {
		return "", false
	}
	return actionID, true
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

// ── Intake entry ────────────────────────────────────────────────────────────

// ErrLifecycleDisabled reports intake attempted while the lifecycle section is
// disabled. No change is created and no workflow is started: the direct
// `factory run` path stays the only execution path.
var ErrLifecycleDisabled = errors.New("lifecycle: disabled")

// ErrForgeIntakeDisabled reports lifecycle intake attempted while the forge
// connector is disabled. Intake exists only as the lifecycle's connector
// surface; the direct `factory run` path is unchanged.
var ErrForgeIntakeDisabled = errors.New("forge intake: disabled")

// LifecycleWorkflowStarter is the narrow Temporal surface the intake entry
// needs. *client.Client satisfies it; a test can supply a fake without
// reimplementing the whole client interface.
type LifecycleWorkflowStarter interface {
	ExecuteWorkflow(ctx context.Context, options client.StartWorkflowOptions, workflow interface{}, args ...interface{}) (client.WorkflowRun, error)
	// DescribeWorkflowExecution observes an already-addressable execution. The
	// Temporal client returns the existing execution instead of an error when
	// the deterministic workflow id is already started, including when that
	// execution is already closed, so intake must observe its status rather than
	// infer a fresh start from a nil error.
	DescribeWorkflowExecution(ctx context.Context, workflowID, runID string) (*workflowservice.DescribeWorkflowExecutionResponse, error)
}

// LifecycleIntakeRequest is one operator-normalized intake, ready to become a durable
// change and start one lifecycle workflow.
//
// Every execution field is resolved by operator configuration before this
// struct is built; the connector contract in internal/forge refuses or ignores
// payload attempts to select them. Source and Actor are provenance only.
type LifecycleIntakeRequest struct {
	// ChangeID is deterministic from the source work-item revision.
	ChangeID string
	// RunID is the first implementation activation. Empty derives a
	// deterministic id from the change.
	RunID string
	// Source records where the work item came from.
	Source ChangeSource
	// Actor is the identity the intake channel resolved. It is recorded for
	// attribution and never supplies approval authority.
	Actor identity.Actor
	// Sponsor is the operator-configured human owner recorded at intake. It is
	// an accountability record, never an approval.
	Sponsor string
	// WorkType and InputDigest are the triage inputs recorded on the change.
	WorkType    string
	InputDigest string
	// DeliveryID is the provider delivery id, retained in the audit entry.
	DeliveryID string
	// IgnoredSelectors names payload fields that attempted to select execution
	// resources and were ignored in favor of the operator mapping. It is
	// evidence only and is recorded in the change audit detail.
	IgnoredSelectors []string

	// Execution mapping, resolved by operator configuration.
	Repository          string
	BaseBranch          string
	Revision            string
	Harness             string
	VerificationProfile string
	Scope               string
	DeployTarget        string
	Environment         string
	RiskPolicy          string
	Task                string
}

// LifecycleRunIDForChange derives the deterministic first-activation run id for
// a change. A duplicate delivery therefore addresses the same child run rather
// than creating a second one.
func LifecycleRunIDForChange(changeID string) string {
	return "run-" + changeID
}

// SubmitLifecycleIntake creates one change at INTAKE, advances it to TRIAGED
// and READY, and starts ChangeLifecycleWorkflow on the lifecycle task queue.
//
// It requires both the lifecycle and the forge connector to be enabled: intake
// exists only as the connector's entry. It is idempotent by change id: a
// repeated delivery of the same work-item revision returns the existing change
// and does not start a second lifecycle workflow (the deterministic workflow id
// plus the duplicate-reject policy makes the start itself idempotent). A start
// failure, or a deterministic workflow id whose prior execution is already
// closed, is recorded on the change as FAILED with the redacted reason; the
// entry never reports a workflow that was not started.
func SubmitLifecycleIntake(ctx context.Context, cfg Config, changes *ChangeStore, starter LifecycleWorkflowStarter, in LifecycleIntakeRequest, now time.Time) (Change, error) {
	if !cfg.Forge.Enabled {
		return Change{}, ErrForgeIntakeDisabled
	}
	if !cfg.Lifecycle.Enabled {
		return Change{}, ErrLifecycleDisabled
	}
	if changes == nil {
		return Change{}, errors.New("lifecycle intake: change store is required")
	}
	if starter == nil {
		return Change{}, errors.New("lifecycle intake: workflow starter is required")
	}
	if err := validateLifecycleIntake(cfg, in); err != nil {
		return Change{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	runID := strings.TrimSpace(in.RunID)
	if runID == "" {
		runID = LifecycleRunIDForChange(in.ChangeID)
	}

	change, created, err := openIntakeChange(changes, in, now)
	if err != nil {
		return Change{}, err
	}
	if !created {
		switch {
		case !change.HasLifecycle():
			return change, fmt.Errorf("lifecycle intake: change %s exists without a lifecycle record", in.ChangeID)
		case change.Lifecycle.State == LifecycleFailed:
			return change, fmt.Errorf("lifecycle intake: change %s previously failed to start; reopen it before resubmitting", in.ChangeID)
		case change.Lifecycle.State != LifecycleReady:
			// Already active, reconciling or terminal: the delivery is a
			// duplicate and must not start a second lifecycle workflow.
			return change, nil
		}
	}

	// Triage runs before the workflow starts: it resolves the operator policy,
	// records the provisional tier and writes the versioned spec artifact when
	// policy requires one. A missing or invalid policy is recorded as
	// fail-closed rather than refused, so the change still reaches a human
	// decision instead of silently disappearing.
	triage, err := PrepareRiskTriage(cfg, in, now)
	if err != nil {
		return change, fmt.Errorf("lifecycle intake: risk triage: %w", err)
	}
	change, err = changes.RecordTriage(change.ChangeID, triage.WorkType, triage.Provisional.Tier, now)
	if err != nil {
		return change, fmt.Errorf("lifecycle intake: record risk triage: %w", err)
	}

	input := LifecycleWorkflowInput{
		ChangeID: change.ChangeID,
		RunID:    runID,
		Request: RunRequest{
			ChangeID:            change.ChangeID,
			RunID:               runID,
			Scope:               in.Scope,
			Repository:          in.Repository,
			Revision:            in.Revision,
			Task:                in.Task,
			SandboxTemplate:     cfg.Cube.TemplateID,
			AgentHarness:        in.Harness,
			VerificationProfile: in.VerificationProfile,
			AgentTimeout:        cfg.Limits.AgentTimeout.Std(),
			VerificationTimeout: cfg.Limits.VerificationTimeout.Std(),
			TotalTimeout:        cfg.Limits.TotalTimeout.Std(),
		},
		FactoryTaskQueue:    cfg.Temporal.TaskQueue,
		AgentTimeout:        cfg.Limits.AgentTimeout.Std(),
		VerificationTimeout: cfg.Limits.VerificationTimeout.Std(),
		TotalTimeout:        cfg.Limits.TotalTimeout.Std(),
		ApprovalTimeout:     cfg.Lifecycle.ApprovalTimeout.Std(),
	}
	if input.ApprovalTimeout <= 0 {
		input.ApprovalTimeout = DefaultLifecycleApprovalTimeout
	}

	workflowID := LifecycleWorkflowIDForChange(change.ChangeID)
	_, err = starter.ExecuteWorkflow(ctx, client.StartWorkflowOptions{
		ID:        workflowID,
		TaskQueue: cfg.Lifecycle.TaskQueue,
		// The lifecycle workflow id is deterministic per change, so a retried
		// intake cannot start a second workflow. Returning the running handle
		// instead of an AlreadyStarted error keeps the retry idempotent.
		WorkflowIDReusePolicy:                    enumspb.WORKFLOW_ID_REUSE_POLICY_REJECT_DUPLICATE,
		WorkflowExecutionErrorWhenAlreadyStarted: false,
	}, ChangeLifecycleWorkflow, input)
	if err != nil {
		reason := NewRedactor().Redact(strings.TrimSpace(err.Error()))
		if reason == "" {
			reason = "workflow start failed"
		}
		// Record the failure on the change; never claim a started workflow.
		updated, recordErr := changes.AdvanceLifecycle(change.ChangeID, LifecycleFailed, LifecycleSystemActor,
			"lifecycle workflow start failed: "+reason, now)
		auditErr := AppendChangeAudit(cfg.Storage.DataDir, change.ChangeID, intakeAuditEntry(in, "FAILED", reason, err))
		if recordErr != nil {
			return change, fmt.Errorf("lifecycle intake: start workflow: %s; record failure on change: %w", reason, recordErr)
		}
		if auditErr != nil {
			return updated, fmt.Errorf("lifecycle intake: start workflow: %s; record failure audit: %w", reason, auditErr)
		}
		return updated, fmt.Errorf("lifecycle intake: start workflow: %s", reason)
	}

	// The client returns the existing execution handle for a duplicate delivery
	// (the running case, which stays idempotent) and also for a workflow id
	// whose prior execution is already closed. Observe the status so a closed
	// prior run is recorded as FAILED instead of being reported as a start.
	status, err := describeLifecycleStatus(ctx, starter, workflowID)
	if err != nil {
		// The start request succeeded but its durable status could not be
		// observed. Do not claim FAILED: the execution may be running. Report the
		// failure so the provider retries and the observation is repeated.
		return change, fmt.Errorf("lifecycle intake: workflow start could not be verified: %w", err)
	}
	if lifecycleExecutionClosed(status) {
		reason := "the lifecycle workflow for this change is already closed"
		updated, recordErr := changes.AdvanceLifecycle(change.ChangeID, LifecycleFailed, LifecycleSystemActor,
			"lifecycle workflow start refused: "+reason, now)
		auditErr := AppendChangeAudit(cfg.Storage.DataDir, change.ChangeID, intakeAuditEntry(in, "FAILED", reason, nil))
		if recordErr != nil {
			return change, fmt.Errorf("lifecycle intake: %s; record failure on change: %w", reason, recordErr)
		}
		if auditErr != nil {
			return updated, fmt.Errorf("lifecycle intake: %s; record failure audit: %w", reason, auditErr)
		}
		return updated, fmt.Errorf("lifecycle intake: %s; the change is marked FAILED", reason)
	}

	if err := AppendChangeAudit(cfg.Storage.DataDir, change.ChangeID, intakeAuditEntry(in, "SUCCESS", "", nil)); err != nil {
		// The change and workflow are durable; the audit write is reported but
		// does not undo the authoritative intake.
		return change, fmt.Errorf("lifecycle intake: workflow started but the change audit write failed: %w", err)
	}
	return change, nil
}

// describeLifecycleStatus reads the status of the execution addressable by the
// change's deterministic lifecycle workflow id. An empty run id asks the server
// for the current (or most recent) execution with that id.
func describeLifecycleStatus(ctx context.Context, starter LifecycleWorkflowStarter, workflowID string) (enumspb.WorkflowExecutionStatus, error) {
	description, err := starter.DescribeWorkflowExecution(ctx, workflowID, "")
	if err != nil {
		return enumspb.WORKFLOW_EXECUTION_STATUS_UNSPECIFIED, err
	}
	if description == nil || description.WorkflowExecutionInfo == nil {
		return enumspb.WORKFLOW_EXECUTION_STATUS_UNSPECIFIED, errors.New("temporal returned no workflow execution description")
	}
	return description.WorkflowExecutionInfo.Status, nil
}

// lifecycleExecutionClosed reports whether an observed lifecycle execution is
// terminal. RUNNING (and CONTINUED_AS_NEW, whose successor is live) is not
// closed.
func lifecycleExecutionClosed(status enumspb.WorkflowExecutionStatus) bool {
	switch status {
	case enumspb.WORKFLOW_EXECUTION_STATUS_COMPLETED,
		enumspb.WORKFLOW_EXECUTION_STATUS_FAILED,
		enumspb.WORKFLOW_EXECUTION_STATUS_CANCELED,
		enumspb.WORKFLOW_EXECUTION_STATUS_TERMINATED,
		enumspb.WORKFLOW_EXECUTION_STATUS_TIMED_OUT:
		return true
	default:
		return false
	}
}

// validateLifecycleIntake checks every field the change and workflow need. It
// runs before any durable write, so a refused intake leaves no partial change.
func validateLifecycleIntake(cfg Config, in LifecycleIntakeRequest) error {
	var problems []string
	if err := validateLifecyclePathSegment("change id", in.ChangeID); err != nil {
		problems = append(problems, strings.TrimPrefix(err.Error(), "lifecycle action: "))
	}
	if strings.TrimSpace(in.Source.Kind) == "" {
		problems = append(problems, "source kind is required")
	}
	if strings.TrimSpace(in.Source.Requester) == "" {
		problems = append(problems, "requester is required")
	}
	if err := in.Actor.Validate(); err != nil {
		problems = append(problems, err.Error())
	}
	if strings.TrimSpace(in.Sponsor) == "" {
		problems = append(problems, "sponsor is required")
	}
	if strings.TrimSpace(in.Repository) == "" {
		problems = append(problems, "repository is required")
	}
	if err := repository.ValidateRevision(in.Revision); err != nil {
		problems = append(problems, err.Error())
	}
	if strings.TrimSpace(in.Task) == "" {
		problems = append(problems, "task is required")
	}
	if strings.TrimSpace(in.Harness) == "" {
		problems = append(problems, "harness is required")
	}
	if strings.TrimSpace(in.VerificationProfile) == "" {
		problems = append(problems, "verification_profile is required")
	}
	if strings.TrimSpace(cfg.Lifecycle.TaskQueue) == "" {
		problems = append(problems, "lifecycle task_queue is required")
	}
	if strings.TrimSpace(cfg.Temporal.TaskQueue) == "" {
		problems = append(problems, "factory task_queue is required")
	}
	if len(problems) > 0 {
		return fmt.Errorf("lifecycle intake: %s", strings.Join(problems, "; "))
	}
	return nil
}

// openIntakeChange creates the change at INTAKE and advances it to READY, or
// resumes an existing pre-activation change to READY.
func openIntakeChange(changes *ChangeStore, in LifecycleIntakeRequest, now time.Time) (Change, bool, error) {
	lifecycle := NewChangeLifecycle(now)
	lifecycle.Source = &ChangeSource{
		Kind:      strings.TrimSpace(in.Source.Kind),
		ID:        strings.TrimSpace(in.Source.ID),
		Requester: strings.TrimSpace(in.Source.Requester),
	}
	lifecycle.Sponsor = strings.TrimSpace(in.Sponsor)
	lifecycle.WorkType = strings.TrimSpace(in.WorkType)
	for _, state := range []ChangeState{LifecycleTriaged, LifecycleReady} {
		if err := lifecycle.Advance(state, LifecycleSystemActor, "intake normalized from "+strings.TrimSpace(in.Source.Kind), now); err != nil {
			return Change{}, false, fmt.Errorf("lifecycle intake: %w", err)
		}
	}
	change := Change{
		ChangeID:          in.ChangeID,
		Scope:             strings.TrimSpace(in.Scope),
		Repository:        strings.TrimSpace(in.Repository),
		RequestedRevision: strings.TrimSpace(in.Revision),
		Task:              in.Task,
		TaskHash:          repository.HashTask(in.Task),
		CreatedAt:         now,
		UpdatedAt:         now,
		Status:            ChangeOpen,
		Lifecycle:         &lifecycle,
	}
	opened, created, err := changes.OpenChange(change)
	if err != nil {
		return Change{}, false, fmt.Errorf("lifecycle intake: open change: %w", err)
	}
	if created {
		return opened, true, nil
	}
	if !opened.HasLifecycle() {
		return opened, false, nil
	}
	// Resume a crash between the durable change and the workflow start. Only
	// pre-activation states are advanced; an active or terminal change is
	// returned untouched, and FAILED is handled by the caller.
	current := opened.Lifecycle.State
	path := []ChangeState{LifecycleIntake, LifecycleTriaged, LifecycleReady}
	start := -1
	for i, state := range path {
		if state == current {
			start = i
			break
		}
	}
	if start < 0 || current == LifecycleReady {
		return opened, false, nil
	}
	for _, next := range path[start+1:] {
		opened, err = changes.AdvanceLifecycle(opened.ChangeID, next, LifecycleSystemActor,
			"intake resumed from "+string(in.Source.Kind), now)
		if err != nil {
			return Change{}, false, fmt.Errorf("lifecycle intake: resume change to READY: %w", err)
		}
	}
	return opened, false, nil
}

// intakeAuditEntry builds the change-scoped intake audit record.
func intakeAuditEntry(in LifecycleIntakeRequest, outcome, reason string, cause error) AuditEntry {
	detail := map[string]any{
		"source":               strings.TrimSpace(in.Source.Kind),
		"source_id":            strings.TrimSpace(in.Source.ID),
		"requester":            strings.TrimSpace(in.Source.Requester),
		"sponsor":              strings.TrimSpace(in.Sponsor),
		"work_type":            strings.TrimSpace(in.WorkType),
		"input_digest":         strings.TrimSpace(in.InputDigest),
		"repository":           strings.TrimSpace(in.Repository),
		"revision":             strings.TrimSpace(in.Revision),
		"base_branch":          strings.TrimSpace(in.BaseBranch),
		"harness":              strings.TrimSpace(in.Harness),
		"verification_profile": strings.TrimSpace(in.VerificationProfile),
		"scope":                strings.TrimSpace(in.Scope),
		"environment":          strings.TrimSpace(in.Environment),
		"deploy_target":        strings.TrimSpace(in.DeployTarget),
		"risk_policy":          strings.TrimSpace(in.RiskPolicy),
		"delivery_id":          strings.TrimSpace(in.DeliveryID),
	}
	if len(in.IgnoredSelectors) > 0 {
		detail["ignored_selectors"] = append([]string(nil), in.IgnoredSelectors...)
	}
	entry := AuditEntry{
		Action:      AuditSubmit,
		ActorID:     in.Actor.ID,
		ActorSource: in.Actor.Source,
		Verified:    in.Actor.Verified,
		Channel:     strings.TrimSpace(in.Source.Kind),
		Outcome:     outcome,
		Detail:      detail,
		Error:       reason,
	}
	if cause != nil {
		entry.Error = NewRedactor().Redact(strings.TrimSpace(reason + ": " + cause.Error()))
	}
	return entry
}
