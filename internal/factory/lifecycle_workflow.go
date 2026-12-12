package factory

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/api/serviceerror"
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

	// lifecycleDefaultPollInterval bounds the workflow's provider decision
	// poll when the input carries no operator interval.
	lifecycleDefaultPollInterval = 30 * time.Second
	// lifecycleDefaultCITimeout bounds a CI wait when the input carries no
	// configured bound.
	lifecycleDefaultCITimeout = 30 * time.Minute

	// lifecycleForgeDeliveryVersionID is the workflow change id for the U6c
	// publication, CI-wait and promotion commands inserted after the review
	// gate. A lifecycle execution started before this version replays the
	// pre-U6c path (no publication, no provider wait, no promotion) instead of
	// failing on a history that never contained those commands. The lifecycle
	// must be drained or disabled across the upgrade; see the operator guide.
	lifecycleForgeDeliveryVersionID = "change-lifecycle-forge-delivery"
	// lifecycleForgeDeliveryVersion is the version that enables forge
	// publication.
	lifecycleForgeDeliveryVersion = 2
	// lifecycleDeployVersionID is the workflow change id for the U8 deploy phase
	// inserted after a verified merge. An execution started before this version
	// replays its pre-U8 path (a verified merge stops at MERGED) instead of
	// failing on a history that never contained the deploy commands.
	lifecycleDeployVersionID = "change-lifecycle-deploy"
	// lifecycleDeployVersion is the version that enables the deploy phase.
	lifecycleDeployVersion     = 3
	lifecycleRecoveryVersionID = "change-lifecycle-deployment-recovery"
)

// Older histories may already have scheduled a terminal transition instead
// of recovery. Check the version only where the next command changes.
func lifecycleRecoveryEnabled(ctx workflow.Context) bool {
	return workflow.GetVersion(ctx, lifecycleRecoveryVersionID, workflow.DefaultVersion, 1) != workflow.DefaultVersion
}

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
	// CITimeout bounds the wait for authenticated CI on the exact head. A
	// pending or unavailable CI surface at the bound records NEEDS_HUMAN.
	CITimeout time.Duration `json:"ci_timeout,omitempty"`
	// PollInterval bounds how often the workflow polls the provider decision
	// surface. Zero selects the lifecycle default.
	PollInterval time.Duration `json:"poll_interval,omitempty"`
	// BaseBranch is the operator-mapped base branch the review branch is
	// published against. It is required when a forge adapter is configured.
	BaseBranch string `json:"base_branch,omitempty"`
	// DryRun makes the merge phase record the operation it would dispatch
	// without making any external mutation. It is resolved from
	// [lifecycle] dry_run by intake and is never a payload field.
	DryRun bool `json:"dry_run,omitempty"`
	// DeployTimeout bounds the post-dispatch observation window before the
	// change ends in a bounded blocked state. Zero selects
	// DefaultLifecycleDeployTimeout.
	DeployTimeout time.Duration `json:"deploy_timeout,omitempty"`
	// EvidenceEnabled asks the workflow to sign and publish the change evidence
	// bundle after a durable terminal transition. It is resolved from the
	// operator's [evidence] configuration at intake and is never a payload
	// field. A change started while evidence is disabled keeps the pre-U9
	// completion behavior.
	EvidenceEnabled bool `json:"evidence_enabled,omitempty"`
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
	// EvidenceDigest and EvidencePath name the signed bundle written after the
	// terminal transition. They are empty when evidence is not configured.
	EvidenceDigest string `json:"evidence_digest,omitempty"`
	EvidencePath   string `json:"evidence_path,omitempty"`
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
// Current scope: the child implementation run, the verified review gate, a
// verify-gated merge, and the U8 deploy/rollback phase. A verified merge
// continues into deploy when a deploy surface is configured; with no deploy
// target it keeps the merge-only completion. With [lifecycle] dry_run enabled
// the merge and deploy phases record the operation they intended and dispatch
// nothing.
func ChangeLifecycleWorkflow(ctx workflow.Context, in LifecycleWorkflowInput) (LifecycleResult, error) {
	result, err := runChangeLifecycle(ctx, in)
	if err != nil {
		return result, err
	}
	// The bundle is written only after the durable terminal transition. A
	// failure here fails the workflow: completion is never claimed without the
	// signed evidence (R17/R18/R38).
	if !in.EvidenceEnabled || !result.State.Terminal() {
		return result, nil
	}
	return finalizeLifecycleEvidence(ctx, in, result)
}

// runChangeLifecycle is the lifecycle body. The exported workflow wraps it so
// the signed evidence write happens at exactly one place after any terminal
// result, including a cancellation outcome.
func runChangeLifecycle(ctx workflow.Context, in LifecycleWorkflowInput) (LifecycleResult, error) {
	result := LifecycleResult{ChangeID: in.ChangeID, RunID: in.RunID}
	if err := validateLifecycleWorkflowInput(in); err != nil {
		return result, err
	}
	// A zero-valued receiver identifies activity methods. It is never invoked
	// from workflow code; only its method names are used for dispatch.
	acts := &ChangeLifecycleActivities{}
	// Version-gate the commands inserted by U6c so an execution whose history
	// predates them replays its original path. A new execution records the
	// current version and publishes.
	deliveryVersion := workflow.GetVersion(ctx, lifecycleForgeDeliveryVersionID, workflow.DefaultVersion, lifecycleForgeDeliveryVersion)
	forgeDelivery := deliveryVersion >= lifecycleForgeDeliveryVersion
	// Version-gate the U8 deploy phase the same way: a pre-U8 execution keeps
	// its merge-only completion instead of failing on a deploy command that is
	// not in its history. The lifecycle must be drained or disabled across the
	// upgrade; see the operator guide.
	deployVersion := workflow.GetVersion(ctx, lifecycleDeployVersionID, workflow.DefaultVersion, lifecycleDeployVersion)
	deployEnabled := deployVersion >= lifecycleDeployVersion

	// Evidence is resolved from operator configuration at intake. A configured
	// but unusable key fails before any implementation work, so the workflow
	// never reaches a terminal state it cannot evidence.
	if in.EvidenceEnabled {
		var preflight LifecycleEvidenceOutput
		if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.PreflightChangeEvidence, LifecycleEvidenceInput{
			ChangeID: in.ChangeID,
		}).Get(ctx, &preflight); err != nil {
			return result, fmt.Errorf("signed change evidence preflight: %w", err)
		}
		if !preflight.Configured {
			return result, errors.New("signed change evidence is enabled for this change, but the worker did not report an evidence surface")
		}
	}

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

	// 5. Publish the review surface before any wait: the draft branch, the draft
	// pull request carrying the exact artifact and run-evidence digests, the
	// required pending status and the evidence comment. A lifecycle without a
	// configured forge reports Configured=false and keeps the durable
	// approval-only path unchanged.
	var published LifecyclePublicationOutput
	if forgeDelivery {
		if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.PublishReviewSurface, LifecyclePublicationInput{
			ChangeID:   in.ChangeID,
			RunID:      in.RunID,
			Revision:   in.Request.Revision,
			BaseBranch: in.BaseBranch,
		}).Get(ctx, &published); err != nil {
			if lifecycleCancelled(ctx) {
				return finishLifecycleCancelled(ctx, acts, in, result, "cancelled while publishing the review surface")
			}
			return recordLifecycleTerminal(ctx, acts, in, result, LifecycleNeedsHuman,
				"publishing the review surface failed; operator review is required")
		}
	}

	// 6. When CI is configured, wait for an authenticated result on the exact
	// head before a decision is considered. A failure records
	// VERIFICATION_FAILED; a pending or unavailable surface that reaches the
	// bound records NEEDS_HUMAN. Neither is ever read as success.
	if forgeDelivery && published.Configured {
		ciState, ciDetail, err := waitForLifecycleCI(ctx, acts, in)
		if err != nil {
			if lifecycleCancelled(ctx) {
				return finishLifecycleCancelled(ctx, acts, in, result, "cancelled while waiting for external CI")
			}
			return result, err
		}
		if ciState != "" {
			return recordLifecycleTerminal(ctx, acts, in, result, ciState, ciDetail)
		}
	}

	// 7. A tier the policy permits to act unattended is approved by the policy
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
			if forgeDelivery && published.Configured && result.State == LifecycleMergeReady {
				promoted, ok, err := promoteLifecycleReview(ctx, acts, in, result)
				if err != nil {
					return promoted, err
				}
				if !ok {
					return promoted, nil
				}
				return completeLifecycleMerge(ctx, acts, in, promoted, deployEnabled)
			}
			return result, nil
		}
		workflow.GetLogger(ctx).Warn("policy auto-approval was refused; waiting for a verified human decision",
			"change_id", in.ChangeID, "reason", auto.Reason)
	}

	// 8. Wait at REVIEW for a durable decision. When a provider surface was
	// published, the workflow also polls it on a deterministic timer through an
	// activity; the durable approval store remains the only authority.
	result, err := awaitLifecycleDecision(ctx, acts, in, result, forgeDelivery && published.Configured)
	if err != nil || result.State != LifecycleMergeReady || !forgeDelivery || !published.Configured {
		return result, err
	}
	promoted, ok, err := promoteLifecycleReview(ctx, acts, in, result)
	if err != nil {
		return promoted, err
	}
	if !ok {
		return promoted, nil
	}
	return completeLifecycleMerge(ctx, acts, in, promoted, deployEnabled)
}

// completeLifecycleMerge evaluates the merge gate for an approved change and,
// only when every condition holds, dispatches the merge operation. Every step is
// an activity: the workflow decides the next durable state and performs no I/O.
//
// A gate that cannot be satisfied stops the change in the state its outcome
// names (MERGE_READY, BLOCKED, NEEDS_HUMAN or REVIEW for rework); no merge is
// dispatched. A verified merge records the operation receipt and the merge
// commit on the change and advances it to MERGED. A merge observed without a
// lifecycle operation blocks deploy and requires a revert. dry_run records the
// intended operation without any external mutation. Merge is not completion:
// deploy and rollback are later units.
func completeLifecycleMerge(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult, deployEnabled bool) (LifecycleResult, error) {
	var gate LifecycleMergeGateOutput
	if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.EvaluateMergeGate, LifecycleMergeGateInput{
		ChangeID: in.ChangeID,
		DryRun:   in.DryRun,
	}).Get(ctx, &gate); err != nil {
		if lifecycleCancelled(ctx) {
			const reason = "cancelled while evaluating the merge gate"
			// A success status may already be visible even when the response
			// never reached the workflow. Prior histories scheduled InspectRun.
			if !in.DryRun && workflow.GetVersion(ctx, "change-lifecycle-merge-gate-cancellation", workflow.DefaultVersion, 1) != workflow.DefaultVersion {
				return finishMergePhaseCancelled(ctx, acts, in, result, "", reason)
			}
			return finishLifecycleCancelled(ctx, acts, in, result, reason)
		}
		return result, fmt.Errorf("evaluate merge gate: %w", err)
	}
	if !gate.Satisfied {
		return stopForMergeGate(ctx, acts, in, result, gate, deployEnabled)
	}
	if in.DryRun || gate.DryRun {
		// dry_run records the operation the lifecycle would dispatch and makes
		// no external mutation at all: no merge call, no success status and no
		// alert. The change stays at MERGE_READY with a dry-run receipt.
		var recorded LifecycleMergeDryRunOutput
		if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.RecordDryRunMerge, LifecycleMergeDryRunInput{
			ChangeID:    in.ChangeID,
			OperationID: gate.OperationID,
		}).Get(ctx, &recorded); err != nil {
			if lifecycleCancelled(ctx) {
				return finishLifecycleCancelled(ctx, acts, in, result, "cancelled while recording the dry-run merge intent")
			}
			return result, fmt.Errorf("record dry-run merge operation %s: %w", gate.OperationID, err)
		}
		result.State = recorded.State
		result.Detail = recorded.Reason
		return result, nil
	}

	// The change enters MERGING before any external effect, so a crash or an
	// ambiguous provider answer is visible as an in-flight merge, never as a
	// merge-ready change whose operation may already have happened.
	if err := advanceLifecycleFrom(ctx, acts, in, []ChangeState{LifecycleMergeReady, LifecycleMerging},
		"dispatching verify-gated merge operation "+gate.OperationID); err != nil {
		if lifecycleCancelled(ctx) {
			return finishMergePhaseCancelled(ctx, acts, in, result, gate.OperationID, "cancelled before dispatching the merge")
		}
		return result, fmt.Errorf("advance lifecycle to merging: %w", err)
	}

	var dispatched LifecycleMergeDispatchOutput
	if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.MergeApprovedChange, LifecycleMergeDispatchInput{
		ChangeID:    in.ChangeID,
		OperationID: gate.OperationID,
	}).Get(ctx, &dispatched); err != nil {
		if lifecycleCancelled(ctx) {
			return finishMergePhaseCancelled(ctx, acts, in, result, gate.OperationID,
				"cancelled while the merge operation was in flight")
		}
		return result, fmt.Errorf("dispatch merge operation %s: %w", gate.OperationID, err)
	}

	// Older histories may already have scheduled FinishLifecycle for a
	// transient candidate read failure. New executions return to MERGE_READY.
	if dispatched.Outcome == MergeGateCandidateUnavailable &&
		workflow.GetVersion(ctx, "change-lifecycle-merge-candidate-unavailable", workflow.DefaultVersion, 1) != workflow.DefaultVersion {
		dispatched.Outcome = MergeOutcomeGateUnavailable
	}
	switch dispatched.Outcome {
	case MergeOutcomeMerged:
		return finishVerifiedMerge(ctx, acts, in, result, dispatched.OperationID, deployEnabled)
	case MergeOutcomeAmbiguous:
		return reconcileMerge(ctx, acts, in, result, dispatched, deployEnabled)
	case MergeOutcomeExternalMerge:
		blocked, err := recordLifecycleTerminalFrom(ctx, acts, in, result, []ChangeState{LifecycleMerging},
			LifecycleBlocked, dispatched.Reason)
		if err != nil && lifecycleCancelled(ctx) {
			return finishMergePhaseCancelled(ctx, acts, in, result, dispatched.OperationID,
				"cancelled after an external merge was recorded")
		}
		return blocked, err
	case MergeOutcomeClosed, MergeOutcomeConflict:
		// The pull request cannot be merged as reviewed: return it to rework
		// with the recorded reason instead of forcing the merge.
		if err := advanceLifecycleFrom(ctx, acts, in,
			[]ChangeState{LifecycleMerging, LifecycleMergeReady, LifecycleReview}, dispatched.Reason); err != nil {
			if lifecycleCancelled(ctx) {
				return finishMergePhaseCancelled(ctx, acts, in, result, dispatched.OperationID,
					"cancelled while returning the change to review")
			}
			return result, fmt.Errorf("return lifecycle to review after %s: %w", dispatched.Outcome, err)
		}
		result.State = LifecycleReview
		result.Detail = dispatched.Reason
		return result, nil
	case MergeOutcomeBranchProtection:
		blocked, err := recordLifecycleTerminalFrom(ctx, acts, in, result, []ChangeState{LifecycleMerging},
			LifecycleBlocked, dispatched.Reason)
		if err != nil && lifecycleCancelled(ctx) {
			return finishMergePhaseCancelled(ctx, acts, in, result, dispatched.OperationID,
				"cancelled while recording the branch-protection refusal")
		}
		return blocked, err
	case MergeOutcomeHeadMoved, MergeOutcomeBaseMoved, MergeOutcomeGateUnavailable,
		MergeOutcomeProviderError, MergeOutcomeRefused:
		if err := advanceLifecycleFrom(ctx, acts, in,
			[]ChangeState{LifecycleMerging, LifecycleMergeReady}, dispatched.Reason); err != nil {
			if lifecycleCancelled(ctx) {
				return finishMergePhaseCancelled(ctx, acts, in, result, dispatched.OperationID,
					"cancelled while returning the change to merge-ready")
			}
			return result, fmt.Errorf("return lifecycle to merge-ready after %s: %w", dispatched.Outcome, err)
		}
		result.State = LifecycleMergeReady
		result.Detail = dispatched.Reason
		return result, nil
	default:
		reason := "the merge outcome could not be classified; operator review is required"
		if dispatched.Outcome == MergeGatePolicyRefused || dispatched.Outcome == MergeGateStaleApproval {
			reason = dispatched.Reason
		}
		human, err := recordLifecycleTerminalFrom(ctx, acts, in, result, []ChangeState{LifecycleMerging},
			LifecycleNeedsHuman, reason)
		if err != nil && lifecycleCancelled(ctx) {
			return finishMergePhaseCancelled(ctx, acts, in, result, dispatched.OperationID,
				"cancelled after an unclassified merge outcome")
		}
		return human, err
	}
}

// stopForMergeGate records the state a refused merge gate names. A conflict or
// a closed pull request returns to REVIEW; a provider-side refusal blocks; a
// missing approval keeps the change merge-ready for the operator.
func stopForMergeGate(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult, gate LifecycleMergeGateOutput, deployEnabled bool) (LifecycleResult, error) {
	reason := gate.Reason
	switch gate.State {
	case LifecycleReview:
		if err := advanceLifecycleFrom(ctx, acts, in,
			[]ChangeState{LifecycleMergeReady, LifecycleReview}, reason); err != nil {
			return result, fmt.Errorf("return lifecycle to review after a refused merge gate: %w", err)
		}
		result.State = LifecycleReview
		result.Detail = joinLifecycleDetail(result.Detail, reason)
		return result, nil
	case LifecycleMerged:
		// The operation receipt is already a verified merge (a duplicate
		// workflow run): converge on it instead of dispatching again, then
		// continue into the deploy phase when it is enabled.
		return finishVerifiedMerge(ctx, acts, in, result, gate.OperationID, deployEnabled)
	case LifecycleBlocked, LifecycleNeedsHuman, LifecycleApprovalExpired, LifecycleSuperseded:
		return recordLifecycleTerminalFrom(ctx, acts, in, result,
			[]ChangeState{LifecycleMergeReady}, gate.State, reason)
	default:
		state := gate.State
		if state == "" {
			state = LifecycleMergeReady
		}
		result.State = state
		result.Detail = joinLifecycleDetail(result.Detail, reason)
		return result, nil
	}
}

// reconcileMerge advances an ambiguous merge into RECONCILING and reconciles it
// by its durable operation id before any retry. The reconciling activity reads
// the provider's own answer; only when the provider reports no merge does it
// dispatch the same operation id again.
func reconcileMerge(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult, dispatched LifecycleMergeDispatchOutput, deployEnabled bool) (LifecycleResult, error) {
	if err := advanceLifecycleFrom(ctx, acts, in,
		[]ChangeState{LifecycleMerging, LifecycleReconciling}, dispatched.Reason); err != nil {
		if lifecycleCancelled(ctx) {
			return finishMergePhaseCancelled(ctx, acts, in, result, dispatched.OperationID,
				"cancelled while entering merge reconciliation")
		}
		return result, fmt.Errorf("advance lifecycle to reconciling: %w", err)
	}
	var reconciled LifecycleMergeReconcileOutput
	if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.ReconcileMergeOperation, LifecycleMergeReconcileInput{
		ChangeID:    in.ChangeID,
		OperationID: dispatched.OperationID,
	}).Get(ctx, &reconciled); err != nil {
		if lifecycleCancelled(ctx) {
			return finishMergePhaseCancelled(ctx, acts, in, result, dispatched.OperationID,
				"cancelled while reconciling the merge operation")
		}
		return result, fmt.Errorf("reconcile merge operation %s: %w", dispatched.OperationID, err)
	}
	switch reconciled.Outcome {
	case MergeOutcomeMerged:
		return finishVerifiedMerge(ctx, acts, in, result, reconciled.OperationID, deployEnabled)
	case MergeOutcomeExternalMerge:
		blocked, err := recordLifecycleTerminalFrom(ctx, acts, in, result, []ChangeState{LifecycleReconciling},
			LifecycleBlocked, reconciled.Reason)
		if err != nil && lifecycleCancelled(ctx) {
			return finishMergePhaseCancelled(ctx, acts, in, result, reconciled.OperationID,
				"cancelled after reconciling an external merge")
		}
		return blocked, err
	case MergeOutcomeClosed, MergeOutcomeConflict:
		human, err := recordLifecycleTerminalFrom(ctx, acts, in, result, []ChangeState{LifecycleReconciling},
			LifecycleNeedsHuman, reconciled.Reason)
		if err != nil && lifecycleCancelled(ctx) {
			return finishMergePhaseCancelled(ctx, acts, in, result, reconciled.OperationID,
				"cancelled after reconciling a non-mergeable pull request")
		}
		return human, err
	case MergeOutcomeBranchProtection:
		blocked, err := recordLifecycleTerminalFrom(ctx, acts, in, result, []ChangeState{LifecycleReconciling},
			LifecycleBlocked, reconciled.Reason)
		if err != nil && lifecycleCancelled(ctx) {
			return finishMergePhaseCancelled(ctx, acts, in, result, reconciled.OperationID,
				"cancelled after reconciling a branch-protection refusal")
		}
		return blocked, err
	default:
		// Unresolved: the change stays in RECONCILING with its durable operation
		// receipt. An operator recovery action (U10) or a later reconciler
		// resolves it; the workflow never guesses the effect.
		result.State = LifecycleReconciling
		result.Detail = reconciled.Reason
		return result, nil
	}
}

// finishMergePhaseCancelled reconciles a cancelled merge phase before it
// records an outcome. It reads the durable operation receipt and the provider
// with a disconnected context, because the workflow context is already
// cancelled. What actually happened determines the recorded state: a verified
// merge becomes MERGED, an observed external merge becomes BLOCKED, an
// unresolved operation becomes RECONCILING, and a cancellation with no
// external effect becomes CANCELLED.
func finishMergePhaseCancelled(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult, operationID, reason string) (LifecycleResult, error) {
	dctx, _ := workflow.NewDisconnectedContext(ctx)
	var reconciled LifecycleMergeCancelOutput
	if err := workflow.ExecuteActivity(lifecycleActivityContext(dctx), acts.ReconcileMergeCancellation, LifecycleMergeCancelInput{
		ChangeID:    in.ChangeID,
		OperationID: operationID,
	}).Get(dctx, &reconciled); err != nil {
		return result, fmt.Errorf("reconcile cancelled merge operation %s: %w", operationID, err)
	}
	switch reconciled.Outcome {
	case MergeOutcomeMerged:
		var recorded LifecycleMergeRecordOutput
		if err := workflow.ExecuteActivity(lifecycleActivityContext(dctx), acts.RecordVerifiedMerge, LifecycleMergeRecordInput{
			ChangeID:    in.ChangeID,
			OperationID: reconciled.OperationID,
		}).Get(dctx, &recorded); err != nil {
			return result, fmt.Errorf("record verified merge after cancellation: %w", err)
		}
		result.State = recorded.State
		result.Detail = joinLifecycleDetail(reason, "the merge operation was verified before the cancellation: commit "+recorded.MergeCommit)
		return result, nil
	case MergeOutcomeExternalMerge:
		var finished LifecycleStateOutput
		if err := workflow.ExecuteActivity(lifecycleActivityContext(dctx), acts.FinishLifecycle, LifecycleFinishInput{
			ChangeID: in.ChangeID,
			Target:   LifecycleBlocked,
			From:     []ChangeState{LifecycleMerging, LifecycleReconciling},
			Actor:    LifecycleSystemActor,
			Reason:   reconciled.Reason,
		}).Get(dctx, &finished); err != nil {
			return result, fmt.Errorf("record external merge after cancellation: %w", err)
		}
		result.State = finished.State
		result.Detail = joinLifecycleDetail(reason, reconciled.Reason)
		return result, nil
	case MergeOutcomeAmbiguous:
		// The operation receipt cannot prove whether the external effect
		// happened. The change stays RECONCILING with that receipt; an operator
		// recovery action resolves it.
		var advanced LifecycleStateOutput
		if err := workflow.ExecuteActivity(lifecycleActivityContext(dctx), acts.AdvanceLifecycle, LifecycleAdvanceInput{
			ChangeID: in.ChangeID,
			Path:     []ChangeState{LifecycleMergeReady, LifecycleMerging, LifecycleReconciling},
			Actor:    LifecycleSystemActor,
			Reason:   reconciled.Reason,
		}).Get(dctx, &advanced); err != nil {
			return result, fmt.Errorf("record unresolved cancelled merge: %w", err)
		}
		result.State = advanced.State
		result.Detail = joinLifecycleDetail(reason, reconciled.Reason)
		return result, nil
	default:
		var finished LifecycleStateOutput
		if err := workflow.ExecuteActivity(lifecycleActivityContext(dctx), acts.FinishLifecycle, LifecycleFinishInput{
			ChangeID: in.ChangeID,
			Target:   LifecycleCancelled,
			From:     []ChangeState{LifecycleMergeReady, LifecycleMerging, LifecycleReconciling, LifecycleReview},
			Actor:    LifecycleSystemActor,
			Reason:   joinLifecycleDetail(reason, reconciled.Reason),
		}).Get(dctx, &finished); err != nil {
			return result, fmt.Errorf("record lifecycle cancellation after a merge phase: %w", err)
		}
		result.State = finished.State
		result.Detail = joinLifecycleDetail(reason, reconciled.Reason)
		return result, nil
	}
}

// recordVerifiedMerge records one verified merge receipt on the change and
// returns MERGED.
func recordVerifiedMerge(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult, operationID string) (LifecycleResult, error) {
	var recorded LifecycleMergeRecordOutput
	if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.RecordVerifiedMerge, LifecycleMergeRecordInput{
		ChangeID:    in.ChangeID,
		OperationID: operationID,
	}).Get(ctx, &recorded); err != nil {
		if lifecycleCancelled(ctx) {
			return finishMergePhaseCancelled(ctx, acts, in, result, operationID,
				"cancelled while recording the verified merge")
		}
		return result, fmt.Errorf("record verified merge operation %s: %w", operationID, err)
	}
	result.State = recorded.State
	result.Detail = "merge verified: commit " + recorded.MergeCommit + " for revision " + recorded.Revision
	return result, nil
}

// finishVerifiedMerge records one verified merge receipt and, when the U8
// deploy phase is enabled, continues into the deploy path. A verified merge is
// no longer completion by itself when a deploy surface is configured.
func finishVerifiedMerge(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult, operationID string, deployEnabled bool) (LifecycleResult, error) {
	merged, err := recordVerifiedMerge(ctx, acts, in, result, operationID)
	if err != nil || !deployEnabled || merged.State != LifecycleMerged {
		return merged, err
	}
	return completeLifecycleDeploy(ctx, acts, in, merged)
}

// completeLifecycleDeploy is the U8 deploy phase after a verified merge.
//
// Every external read and write is an activity. The phase follows the durable
// state machine: MERGED -> DEPLOYING -> POST_DEPLOY_VERIFY -> DEPLOYED, or the
// rollback path (ROLLED_BACK only with a linked revert or deploy block,
// ROLLBACK_FAILED on a failed rollback, NEEDS_HUMAN for a forward-only or
// unsafe migration, BLOCKED for a bounded blocked target). A change mapped to a
// target with no deploy step completes MERGED_NO_DEPLOY explicitly. dry_run
// records the intended operation and dispatches nothing.
func completeLifecycleDeploy(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult) (LifecycleResult, error) {
	var prepared LifecycleDeployPrepareOutput
	if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.PrepareDeployment, LifecycleDeployPrepareInput{
		ChangeID: in.ChangeID,
		DryRun:   in.DryRun,
	}).Get(ctx, &prepared); err != nil {
		if lifecycleCancelled(ctx) {
			return finishDeployCancelled(ctx, acts, in, result, "cancelled while preparing the deploy phase")
		}
		return result, fmt.Errorf("prepare deployment: %w", err)
	}
	switch prepared.Outcome {
	case DeployOutcomeDisabled:
		// Deploy is off by default. No deploy target is configured, so the
		// verified merge remains the last recorded state and nothing is
		// dispatched.
		result.State = prepared.State
		result.Detail = joinLifecycleDetail(result.Detail, prepared.Reason)
		return result, nil
	case DeployOutcomeAlreadyComplete:
		result.State = prepared.State
		result.Detail = joinLifecycleDetail(result.Detail, prepared.Reason)
		return result, nil
	case DeployOutcomeMergedNoDeploy:
		var recorded LifecycleDeployCompletionOutput
		if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.RecordMergedNoDeploy, LifecycleMergedNoDeployInput{
			ChangeID: in.ChangeID,
		}).Get(ctx, &recorded); err != nil {
			if lifecycleCancelled(ctx) {
				return finishDeployCancelled(ctx, acts, in, result, "cancelled while recording the merged-with-no-deploy completion")
			}
			return result, fmt.Errorf("record merged-with-no-deploy completion: %w", err)
		}
		result.State = recorded.State
		result.Detail = joinLifecycleDetail(result.Detail, firstNonEmptyTrimmed(recorded.Reason, prepared.Reason))
		return result, nil
	case DeployOutcomeRefused:
		return blockLifecycleDeployment(ctx, acts, in, result, prepared, prepared.Reason)
	case DeployOutcomeDryRun:
		var recorded LifecycleDeployOutput
		if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.RecordDryRunDeployment, LifecycleDryRunDeploymentInput{
			ChangeID:    in.ChangeID,
			OperationID: prepared.OperationID,
		}).Get(ctx, &recorded); err != nil {
			if lifecycleCancelled(ctx) {
				return finishDeployCancelled(ctx, acts, in, result, "cancelled while recording the dry-run deploy intent")
			}
			return result, fmt.Errorf("record dry-run deploy intent %s: %w", prepared.OperationID, err)
		}
		result.State = prepared.State
		result.Detail = joinLifecycleDetail(result.Detail, recorded.Reason)
		return result, nil
	case DeployOutcomeDeployed:
		// A verified deployment is already recorded (workflow replay or a
		// resumed execution): converge on it without dispatching again.
		return runDeploymentVerification(ctx, acts, in, result, prepared,
			"resuming the recorded verified deployment "+prepared.OperationID)
	case DeployOutcomeVerify:
		return runDeploymentVerification(ctx, acts, in, result, prepared,
			"resuming the independent verification of deploy operation "+prepared.OperationID)
	case DeployOutcomeReconcile:
		return runDeploymentReconciliation(ctx, acts, in, result, prepared)
	case DeployOutcomeRework:
		result.State = prepared.State
		result.Detail = joinLifecycleDetail(result.Detail, prepared.Reason)
		return result, nil
	case DeployOutcomeAutoDeployRequired:
		// The enforceable risk tier is not permitted to deploy unattended. The
		// verified merge remains the last recorded state and the audited
		// operator deploy action is required (R17/R33).
		result.State = prepared.State
		result.Detail = joinLifecycleDetail(result.Detail, prepared.Reason)
		return result, nil
	case DeployOutcomeRollback:
		return runDeploymentRollback(ctx, acts, in, result, prepared, LifecycleDeployOutput{
			ChangeID:         in.ChangeID,
			OperationID:      prepared.OperationID,
			Outcome:          DeployOutcomeRollback,
			FailureClass:     prepared.FailureClass,
			Reason:           prepared.Reason,
			Target:           prepared.Target,
			Revision:         prepared.Revision,
			ObservedRevision: prepared.Revision,
		})
	case DeployOutcomeDeploy:
		return runDeploymentDispatch(ctx, acts, in, result, prepared)
	default:
		return recordLifecycleTerminalFrom(ctx, acts, in, result, activeDeployStates(), LifecycleNeedsHuman,
			"the deploy phase outcome could not be classified; operator review is required")
	}
}

// A retry after a lost activity response returns the next action from the
// durable receipt. Follow the same path as the original provider result.
func deployReceiptOutcome(ctx workflow.Context, outcome string) string {
	switch outcome {
	case DeployOutcomeReconcile:
		if lifecycleRecoveryEnabled(ctx) {
			return DeployOutcomeAmbiguous
		}
	case DeployOutcomeRollback:
		if lifecycleRecoveryEnabled(ctx) {
			return DeployOutcomeFailed
		}
	}
	return outcome
}

// runDeploymentDispatch dispatches the deploy operation and maps its classified
// outcome. A bounded re-dispatch is allowed only after reconciliation proved the
// target never applied the operation.
func runDeploymentDispatch(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult, prepared LifecycleDeployPrepareOutput) (LifecycleResult, error) {
	for attempt := 0; attempt < maxDeployDispatchAttempts; attempt++ {
		if _, err := advanceDeployPhase(ctx, acts, in, prepared.State, LifecycleDeploying,
			"dispatching deploy operation "+prepared.OperationID); err != nil {
			if lifecycleCancelled(ctx) {
				return result, fmt.Errorf("deploy phase cancelled before dispatch: %w", err)
			}
			return result, fmt.Errorf("advance lifecycle to deploying: %w", err)
		}
		prepared.State = LifecycleDeploying
		var dispatched LifecycleDeployOutput
		if err := workflow.ExecuteActivity(lifecycleDeployActivityContext(ctx, in.DeployTimeout), acts.DeployMergedChange, LifecycleDeployInput{
			ChangeID:        in.ChangeID,
			OperationID:     prepared.OperationID,
			PriorRevision:   prepared.PriorRevision,
			PriorGeneration: prepared.PriorGeneration,
		}).Get(ctx, &dispatched); err != nil {
			if lifecycleCancelled(ctx) {
				return finishDeployPhaseCancelled(ctx, acts, in, result, prepared.OperationID, "cancelled while the deploy operation was in flight")
			}
			return result, fmt.Errorf("dispatch deploy operation %s: %w", prepared.OperationID, err)
		}
		prepared = mergeDeployPreparation(prepared, dispatched)
		switch deployReceiptOutcome(ctx, dispatched.Outcome) {
		case DeployOutcomeDeployed:
			return runDeploymentVerification(ctx, acts, in, result, prepared,
				"independently verifying deploy operation "+prepared.OperationID)
		case DeployOutcomeVerify, DeployOutcomePending, DeployOutcomeUnverified:
			return runDeploymentVerification(ctx, acts, in, result, prepared,
				"waiting for an independent observation of deploy operation "+prepared.OperationID)
		case DeployOutcomeAmbiguous:
			return runDeploymentReconciliation(ctx, acts, in, result, prepared)
		case DeployOutcomeNotApplied:
			prepared.State = LifecycleReconciling
			continue
		case DeployOutcomeFailed, DeployOutcomeMismatch, DeployOutcomeUnhealthy:
			return runDeploymentRollback(ctx, acts, in, result, prepared, dispatched)
		case DeployOutcomeRefused:
			return blockLifecycleDeployment(ctx, acts, in, result, prepared, dispatched.Reason)
		case DeployOutcomeSuperseded:
			return blockLifecycleDeployment(ctx, acts, in, result, prepared,
				joinLifecycleDetail("a newer deployment superseded the recorded deployment", dispatched.Reason))
		default:
			return recordLifecycleTerminalFrom(ctx, acts, in, result, activeDeployStates(), LifecycleNeedsHuman,
				"the deploy dispatch outcome could not be classified; operator review is required")
		}
	}
	// The bounded dispatch attempts are exhausted. Leave the change reconciling
	// for an operator recovery action; never blindly retry again.
	if _, err := advanceDeployPhase(ctx, acts, in, prepared.State, LifecycleReconciling,
		"deploy operation "+prepared.OperationID+" remained unresolved after the bounded attempts"); err != nil {
		return result, fmt.Errorf("advance lifecycle to reconciling: %w", err)
	}
	result.State = LifecycleReconciling
	result.Detail = joinLifecycleDetail(result.Detail,
		"the deploy operation remained unresolved after the bounded attempts; operator reconciliation is required")
	return result, nil
}

// runDeploymentVerification waits, within deploy_timeout, for the factory's own
// observation of the deployed revision, an advanced generation and a healthy
// target. A pending or unobservable target at the bound is a bounded blocked
// state with an alert, never success (R40).
func runDeploymentVerification(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult, prepared LifecycleDeployPrepareOutput, reason string) (LifecycleResult, error) {
	if _, err := advanceDeployPhase(ctx, acts, in, prepared.State, LifecyclePostDeployVerify, reason); err != nil {
		if lifecycleCancelled(ctx) && lifecycleRecoveryEnabled(ctx) {
			return finishDeployPhaseCancelled(ctx, acts, in, result, prepared.OperationID, "cancelled while entering post-deploy verification")
		}
		return result, fmt.Errorf("advance lifecycle to post-deploy verification: %w", err)
	}
	if prepared.Outcome == DeployOutcomeDeployed {
		return recordVerifiedDeploymentPhase(ctx, acts, in, result, prepared)
	}
	timeout := in.DeployTimeout
	if timeout <= 0 {
		timeout = DefaultLifecycleDeployTimeout
	}
	interval := in.PollInterval
	if interval <= 0 {
		interval = lifecycleDefaultPollInterval
	}
	deadline := workflow.Now(ctx).Add(timeout)
	lastDetail := "the deployment was not independently observed"
	for {
		var verified LifecycleDeployVerifyOutput
		if err := workflow.ExecuteActivity(lifecycleDeployActivityContext(ctx, timeout), acts.VerifyDeployment, LifecycleDeployVerifyInput{
			ChangeID:    in.ChangeID,
			OperationID: prepared.OperationID,
		}).Get(ctx, &verified); err != nil {
			if lifecycleCancelled(ctx) {
				return finishDeployPhaseCancelled(ctx, acts, in, result, prepared.OperationID, "cancelled while verifying the deployment")
			}
			return result, fmt.Errorf("verify deploy operation %s: %w", prepared.OperationID, err)
		}
		prepared = mergeDeployPreparation(prepared, verified)
		switch verified.Outcome {
		case DeployOutcomeDeployed:
			return recordVerifiedDeploymentPhase(ctx, acts, in, result, prepared)
		case DeployOutcomePending, DeployOutcomeUnverified:
			lastDetail = firstNonEmptyTrimmed(verified.Detail, verified.Reason, lastDetail)
			remaining := deadline.Sub(workflow.Now(ctx))
			if remaining <= 0 {
				return blockLifecycleDeployment(ctx, acts, in, result, prepared,
					fmt.Sprintf("the deployment was not independently verified within %s: %s", timeout, lastDetail))
			}
			wait := interval
			if wait > remaining {
				wait = remaining
			}
			if err := workflow.NewTimer(ctx, wait).Get(ctx, nil); err != nil {
				if lifecycleCancelled(ctx) {
					return finishDeployPhaseCancelled(ctx, acts, in, result, prepared.OperationID, "cancelled while waiting for the deployment to verify")
				}
				return result, err
			}
		case DeployOutcomeAmbiguous:
			return runDeploymentReconciliation(ctx, acts, in, result, prepared)
		case DeployOutcomeFailed, DeployOutcomeMismatch, DeployOutcomeUnhealthy:
			return runDeploymentRollback(ctx, acts, in, result, prepared, verified)
		case DeployOutcomeRefused, DeployOutcomeSuperseded:
			return blockLifecycleDeployment(ctx, acts, in, result, prepared, verified.Reason)
		default:
			return recordLifecycleTerminalFrom(ctx, acts, in, result, activeDeployStates(), LifecycleNeedsHuman,
				"the deploy verification outcome could not be classified; operator review is required")
		}
	}
}

// runDeploymentReconciliation resolves an ambiguous deploy by operation id
// before any retry. A target with no record of the operation permits one bounded
// re-dispatch of the same id; anything else is left reconciling or rolled back.
func runDeploymentReconciliation(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult, prepared LifecycleDeployPrepareOutput) (LifecycleResult, error) {
	if _, err := advanceDeployPhase(ctx, acts, in, prepared.State, LifecycleReconciling,
		"reconciling deploy operation "+prepared.OperationID+" by operation id"); err != nil {
		if lifecycleCancelled(ctx) {
			return finishDeployPhaseCancelled(ctx, acts, in, result, prepared.OperationID, "cancelled while entering deploy reconciliation")
		}
		return result, fmt.Errorf("advance lifecycle to reconciling: %w", err)
	}
	prepared.State = LifecycleReconciling
	var reconciled LifecycleDeployReconcileOutput
	if err := workflow.ExecuteActivity(lifecycleDeployActivityContext(ctx, in.DeployTimeout), acts.ReconcileDeployment, LifecycleDeployReconcileInput{
		ChangeID:    in.ChangeID,
		OperationID: prepared.OperationID,
	}).Get(ctx, &reconciled); err != nil {
		if lifecycleCancelled(ctx) {
			return finishDeployPhaseCancelled(ctx, acts, in, result, prepared.OperationID, "cancelled while reconciling the deploy operation")
		}
		return result, fmt.Errorf("reconcile deploy operation %s: %w", prepared.OperationID, err)
	}
	prepared = mergeDeployPreparation(prepared, reconciled)
	switch deployReceiptOutcome(ctx, reconciled.Outcome) {
	case DeployOutcomeDeployed:
		return runDeploymentVerification(ctx, acts, in, result, prepared,
			"confirming the reconciled deployment "+prepared.OperationID)
	case DeployOutcomeNotApplied:
		// The target never recorded the operation: one bounded re-dispatch of
		// the same operation id is a reconciled retry, not a blind one.
		return runDeploymentDispatch(ctx, acts, in, result, prepared)
	case DeployOutcomeFailed, DeployOutcomeMismatch, DeployOutcomeUnhealthy:
		return runDeploymentRollback(ctx, acts, in, result, prepared, reconciled)
	case DeployOutcomeRefused, DeployOutcomeSuperseded:
		return blockLifecycleDeployment(ctx, acts, in, result, prepared, reconciled.Reason)
	case DeployOutcomePending, DeployOutcomeUnverified:
		return blockLifecycleDeployment(ctx, acts, in, result, prepared,
			joinLifecycleDetail("the deploy operation could not be reconciled within its bounds", reconciled.Reason))
	default:
		// Unresolved: the durable operation receipt stays; an operator recovery
		// action (U10) or a later reconciler resolves it. The workflow never
		// guesses the external effect.
		result.State = LifecycleReconciling
		result.Detail = joinLifecycleDetail(result.Detail, reconciled.Reason)
		return result, nil
	}
}

// runDeploymentRollback maps the classified rollback outcome onto the lifecycle
// state. A failed rollback is a ROLLBACK_FAILED incident; a forward-only or
// unsafe migration ends NEEDS_HUMAN with the migration outcome; a verified
// rollback stays in rework until the linked revert or durable deploy block is
// recorded.
func runDeploymentRollback(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult, prepared LifecycleDeployPrepareOutput, failure LifecycleDeployOutput) (LifecycleResult, error) {
	failureReason := strings.TrimSpace(failure.Reason)
	if failureReason == "" {
		failureReason = "the deploy did not complete"
	}
	var rolled LifecycleRollbackOutput
	if err := workflow.ExecuteActivity(lifecycleDeployActivityContext(ctx, in.DeployTimeout), acts.RollbackDeployment, LifecycleRollbackInput{
		ChangeID:     in.ChangeID,
		OperationID:  firstNonEmptyTrimmed(failure.OperationID, prepared.OperationID),
		FailureClass: firstNonEmptyTrimmed(failure.FailureClass, prepared.FailureClass),
		Reason:       failureReason,
	}).Get(ctx, &rolled); err != nil {
		if lifecycleCancelled(ctx) {
			return finishRollbackPhaseCancelled(ctx, acts, in, result, prepared,
				firstNonEmptyTrimmed(failure.OperationID, prepared.OperationID),
				"cancelled while rolling the deployment back")
		}
		return result, fmt.Errorf("roll back deploy operation %s: %w", prepared.OperationID, err)
	}
	if lifecycleCancelled(ctx) {
		// Cancellation was delivered after the activity answered. Reconcile the
		// rollback record under a disconnected context before recording the
		// outcome, so a verified or failed rollback is never stranded.
		return finishRollbackPhaseCancelled(ctx, acts, in, result, prepared,
			firstNonEmptyTrimmed(failure.OperationID, prepared.OperationID),
			"cancelled while recording the rollback result")
	}
	detail := joinLifecycleDetail("deploy operation "+prepared.OperationID+" failed: "+failureReason, rolled.Reason)
	switch rolled.Outcome {
	case RollbackOutcomeRolledBack:
		var completed LifecycleRollbackCompletionOutput
		if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.CompleteRollback, LifecycleRollbackCompletionInput{
			ChangeID: in.ChangeID,
		}).Get(ctx, &completed); err != nil {
			if lifecycleCancelled(ctx) {
				return finishRollbackPhaseCancelled(ctx, acts, in, result, prepared,
					firstNonEmptyTrimmed(failure.OperationID, prepared.OperationID),
					"cancelled while completing the verified rollback")
			}
			return result, fmt.Errorf("complete the verified rollback: %w", err)
		}
		if completed.Completed {
			result.State = completed.State
			result.Detail = joinLifecycleDetail(detail, completed.Reason)
			return result, nil
		}
		// The rollback is verified but the change must stay in rework until a
		// durable linked revert or deploy block is recorded (AE20).
		if _, err := advanceDeployPhase(ctx, acts, in, prepared.State, LifecycleReconciling,
			"the rollback is verified and waits for a linked revert or durable deploy block"); err != nil {
			if lifecycleCancelled(ctx) {
				return finishRollbackPhaseCancelled(ctx, acts, in, result, prepared,
					firstNonEmptyTrimmed(failure.OperationID, prepared.OperationID),
					"cancelled while recording the verified rollback rework")
			}
			return result, fmt.Errorf("advance lifecycle to rollback rework: %w", err)
		}
		result.State = LifecycleReconciling
		result.Detail = joinLifecycleDetail(detail, firstNonEmptyTrimmed(completed.Reason,
			"the rollback is verified; a linked revert or durable deploy block is required before completion"))
		return result, nil
	case RollbackOutcomeFailed:
		// ROLLBACK_FAILED is not a legal edge from RECONCILING. A failed
		// rollback after an ambiguous deploy first re-enters the dispatch state
		// (without dispatching) so the incident has a legal durable edge.
		if prepared.State == LifecycleReconciling {
			if _, err := advanceDeployPhase(ctx, acts, in, prepared.State, LifecycleDeploying,
				"recording the failed rollback incident"); err != nil {
				return result, fmt.Errorf("advance lifecycle to record the rollback incident: %w", err)
			}
			prepared.State = LifecycleDeploying
		}
		return recordLifecycleTerminalFrom(ctx, acts, in, result, activeDeployStates(), LifecycleRollbackFailed,
			joinLifecycleDetail(detail, "the rollback failed; completion is blocked and an alert was recorded"))
	case RollbackOutcomeNotSafe:
		migration := strings.TrimSpace(rolled.MigrationOutcome)
		if migration == "" {
			migration = "the rollback class does not permit an automatic rollback"
		}
		return recordLifecycleTerminalFrom(ctx, acts, in, result, activeDeployStates(), LifecycleNeedsHuman,
			joinLifecycleDetail(detail, migration+"; old code was not restored over the migration state"))
	case RollbackOutcomeSuperseded:
		return recordLifecycleTerminalFrom(ctx, acts, in, result, activeDeployStates(), LifecycleNeedsHuman,
			joinLifecycleDetail(detail, "a newer deployment superseded the recorded prior revision; the rollback was refused"))
	case RollbackOutcomeAmbiguous, RollbackOutcomeUnverified:
		if _, err := advanceDeployPhase(ctx, acts, in, prepared.State, LifecycleReconciling,
			"reconciling the rollback operation "+rolled.OperationID); err != nil {
			return result, fmt.Errorf("advance lifecycle to rollback reconciliation: %w", err)
		}
		result.State = LifecycleReconciling
		result.Detail = joinLifecycleDetail(detail, "the rollback result could not be verified; operator reconciliation is required")
		return result, nil
	case RollbackOutcomePending:
		return blockLifecycleDeployment(ctx, acts, in, result, prepared,
			joinLifecycleDetail(detail, "the rollback operation is still pending"))
	case RollbackOutcomeRefused:
		return recordLifecycleTerminalFrom(ctx, acts, in, result, activeDeployStates(), LifecycleNeedsHuman,
			joinLifecycleDetail(detail, rolled.Reason))
	default:
		return recordLifecycleTerminalFrom(ctx, acts, in, result, activeDeployStates(), LifecycleNeedsHuman,
			joinLifecycleDetail(detail, "the rollback outcome could not be classified; operator review is required"))
	}
}

// recordVerifiedDeploymentPhase records the verified deployment on the change.
func recordVerifiedDeploymentPhase(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult, prepared LifecycleDeployPrepareOutput) (LifecycleResult, error) {
	var recorded LifecycleDeployCompletionOutput
	if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.RecordVerifiedDeployment, LifecycleDeployCompletionInput{
		ChangeID:    in.ChangeID,
		OperationID: prepared.OperationID,
	}).Get(ctx, &recorded); err != nil {
		if lifecycleCancelled(ctx) && lifecycleRecoveryEnabled(ctx) {
			return finishDeployPhaseCancelled(ctx, acts, in, result, prepared.OperationID, "cancelled while recording the verified deployment")
		}
		return result, fmt.Errorf("record the verified deployment: %w", err)
	}
	result.State = recorded.State
	result.Detail = "deployment verified: " + firstNonEmptyTrimmed(recorded.Revision, prepared.Revision) +
		" on target " + firstNonEmptyTrimmed(recorded.Target, prepared.Target)
	return result, nil
}

// blockLifecycleDeployment records one durable block and ends the change in the
// bounded BLOCKED state. A pending or unavailable deploy target is blocked with
// an alert, never a verification failure and never completion (R40).
func blockLifecycleDeployment(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult, prepared LifecycleDeployPrepareOutput, reason string) (LifecycleResult, error) {
	var blocked LifecycleDeploymentBlockOutput
	if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.RecordDeploymentBlock, LifecycleDeploymentBlockInput{
		ChangeID:     in.ChangeID,
		Target:       prepared.Target,
		Environment:  prepared.Environment,
		Revision:     prepared.Revision,
		OperationID:  prepared.OperationID,
		FailureClass: firstNonEmptyTrimmed(prepared.FailureClass, DeployBlockTargetUnavailable),
		Reason:       reason,
	}).Get(ctx, &blocked); err != nil {
		if lifecycleCancelled(ctx) {
			return finishDeployPhaseCancelled(ctx, acts, in, result, prepared.OperationID, "cancelled while recording the deploy block")
		}
		return result, fmt.Errorf("record deploy block: %w", err)
	}
	return recordLifecycleTerminalFrom(ctx, acts, in, result, activeDeployStates(), LifecycleBlocked, reason)
}

// finishDeployCancelled records a cancellation that arrived before any deploy
// operation was dispatched. It uses a disconnected context so cancelling the
// workflow cannot cancel the write that records it.
func finishDeployCancelled(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult, reason string) (LifecycleResult, error) {
	dctx, _ := workflow.NewDisconnectedContext(ctx)
	var finished LifecycleStateOutput
	if err := workflow.ExecuteActivity(lifecycleActivityContext(dctx), acts.FinishLifecycle, LifecycleFinishInput{
		ChangeID: in.ChangeID,
		Target:   LifecycleCancelled,
		From:     activeDeployStates(),
		Actor:    LifecycleSystemActor,
		Reason:   reason,
	}).Get(dctx, &finished); err != nil {
		return result, fmt.Errorf("record lifecycle cancellation before deploy: %w", err)
	}
	result.State = finished.State
	result.Detail = reason
	return result, nil
}

// finishDeployPhaseCancelled reconciles an in-flight deploy operation with a
// disconnected context before it records a cancellation outcome. What actually
// happened decides the recorded state: a verified deployment is recorded, and
// an unresolved or failed operation is left BLOCKED for operator reconciliation.
func finishDeployPhaseCancelled(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult, operationID, reason string) (LifecycleResult, error) {
	dctx, _ := workflow.NewDisconnectedContext(ctx)
	var reconciled LifecycleDeployReconcileOutput
	if err := workflow.ExecuteActivity(lifecycleDeployActivityContext(dctx, in.DeployTimeout), acts.ReconcileDeployment, LifecycleDeployReconcileInput{
		ChangeID:    in.ChangeID,
		OperationID: operationID,
	}).Get(dctx, &reconciled); err == nil && reconciled.Outcome == DeployOutcomeDeployed {
		var recorded LifecycleDeployCompletionOutput
		if err := workflow.ExecuteActivity(lifecycleActivityContext(dctx), acts.RecordVerifiedDeployment, LifecycleDeployCompletionInput{
			ChangeID:    in.ChangeID,
			OperationID: operationID,
		}).Get(dctx, &recorded); err != nil {
			return result, fmt.Errorf("record the deployment verified before cancellation: %w", err)
		}
		result.State = recorded.State
		result.Detail = joinLifecycleDetail(reason, "the deploy operation was verified before the cancellation: "+recorded.Revision)
		return result, nil
	}
	var finished LifecycleStateOutput
	if err := workflow.ExecuteActivity(lifecycleActivityContext(dctx), acts.FinishLifecycle, LifecycleFinishInput{
		ChangeID: in.ChangeID,
		Target:   LifecycleBlocked,
		From:     activeDeployStates(),
		Actor:    LifecycleSystemActor,
		Reason:   joinLifecycleDetail(reason, "the external deploy effect could not be reconciled before cancellation"),
	}).Get(dctx, &finished); err != nil {
		return result, fmt.Errorf("record deploy cancellation: %w", err)
	}
	result.State = finished.State
	result.Detail = joinLifecycleDetail(reason, "the external deploy effect could not be reconciled before cancellation; operator review is required")
	return result, nil
}

// finishRollbackPhaseCancelled reconciles a rollback operation that was in
// flight when the workflow was cancelled. The rollback has its own operation
// id, so reconciling only the failed deploy operation would strand a verified
// rollback. What actually happened decides the recorded outcome: a verified
// rollback completes as ROLLED_BACK only with its linked revert or deploy
// block, a failed one records the ROLLBACK_FAILED incident, and an unresolved
// one stays BLOCKED for operator reconciliation.
func finishRollbackPhaseCancelled(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult, prepared LifecycleDeployPrepareOutput, failedOperationID, reason string) (LifecycleResult, error) {
	dctx, _ := workflow.NewDisconnectedContext(ctx)
	var reconciled LifecycleRollbackOutput
	if err := workflow.ExecuteActivity(lifecycleDeployActivityContext(dctx, in.DeployTimeout), acts.ReconcileRollback, LifecycleRollbackReconcileInput{
		ChangeID:          in.ChangeID,
		FailedOperationID: failedOperationID,
	}).Get(dctx, &reconciled); err != nil {
		// The rollback effect cannot be classified. Fall back to the bounded
		// deploy reconciliation, which records BLOCKED rather than guessing.
		return finishDeployPhaseCancelled(ctx, acts, in, result, failedOperationID, reason)
	}
	switch reconciled.Outcome {
	case RollbackOutcomeRolledBack:
		var completed LifecycleRollbackCompletionOutput
		if err := workflow.ExecuteActivity(lifecycleActivityContext(dctx), acts.CompleteRollback, LifecycleRollbackCompletionInput{
			ChangeID: in.ChangeID,
		}).Get(dctx, &completed); err != nil {
			return result, fmt.Errorf("complete the verified rollback after cancellation: %w", err)
		}
		if completed.Completed {
			result.State = completed.State
			result.Detail = joinLifecycleDetail(reason, "the rollback was verified before the cancellation: "+completed.Reason)
			return result, nil
		}
		// A verified rollback without a linked revert or durable deploy block
		// stays in rework, never BLOCKED: the external effect is known.
		if _, err := advanceDeployPhase(dctx, acts, in, prepared.State, LifecycleReconciling,
			"the verified rollback waits for a linked revert or durable deploy block"); err != nil {
			return result, fmt.Errorf("advance lifecycle to rollback rework after cancellation: %w", err)
		}
		result.State = LifecycleReconciling
		result.Detail = joinLifecycleDetail(reason,
			"the rollback was verified before the cancellation; a linked revert or durable deploy block is required before completion")
		return result, nil
	case RollbackOutcomeFailed:
		// ROLLBACK_FAILED is not a legal edge from RECONCILING, and a resumed
		// deploy can still be MERGED when its recorded operation failed. A
		// failed rollback first re-enters the dispatch state (without
		// dispatching) so the incident has a legal durable edge.
		if prepared.State == LifecycleReconciling || prepared.State == LifecycleMerged {
			if _, err := advanceDeployPhase(dctx, acts, in, prepared.State, LifecycleDeploying,
				"recording the failed rollback incident after cancellation"); err != nil {
				return result, fmt.Errorf("advance lifecycle to record the rollback incident after cancellation: %w", err)
			}
		}
		return recordLifecycleTerminalFrom(dctx, acts, in, result, activeDeployStates(), LifecycleRollbackFailed,
			joinLifecycleDetail(reason, "the rollback failed before the cancellation; completion is blocked and an alert was recorded"))
	case RollbackOutcomeAbsent:
		// No rollback operation was prepared: reconcile the failed deploy
		// operation itself, which records the bounded BLOCKED outcome.
		return finishDeployPhaseCancelled(ctx, acts, in, result, failedOperationID, reason)
	case RollbackOutcomeNotSafe:
		migration := strings.TrimSpace(reconciled.MigrationOutcome)
		if migration == "" {
			migration = "the rollback class does not permit an automatic rollback"
		}
		return recordLifecycleTerminalFrom(dctx, acts, in, result, activeDeployStates(), LifecycleNeedsHuman,
			joinLifecycleDetail(reason, migration+"; old code was not restored over the migration state"))
	case RollbackOutcomeSuperseded, RollbackOutcomeRefused:
		return recordLifecycleTerminalFrom(dctx, acts, in, result, activeDeployStates(), LifecycleBlocked,
			joinLifecycleDetail(reason, firstNonEmptyTrimmed(reconciled.Reason,
				"the rollback was refused; operator review is required")))
	default:
		return recordLifecycleTerminalFrom(dctx, acts, in, result, activeDeployStates(), LifecycleBlocked,
			joinLifecycleDetail(reason,
				"the rollback result could not be verified before the cancellation; operator reconciliation is required"))
	}
}

// mergeDeployPreparation folds an activity result's binding facts into the
// workflow's preparation so later helpers see the durable target facts.
func mergeDeployPreparation(prepared LifecycleDeployPrepareOutput, update LifecycleDeployOutput) LifecycleDeployPrepareOutput {
	prepared.OperationID = firstNonEmptyTrimmed(update.OperationID, prepared.OperationID)
	prepared.Target = firstNonEmptyTrimmed(update.Target, prepared.Target)
	prepared.Environment = firstNonEmptyTrimmed(update.Environment, prepared.Environment)
	prepared.Revision = firstNonEmptyTrimmed(update.Revision, prepared.Revision)
	prepared.PriorRevision = firstNonEmptyTrimmed(update.PriorRevision, prepared.PriorRevision)
	if update.PriorGeneration > 0 {
		prepared.PriorGeneration = update.PriorGeneration
	}
	prepared.RollbackClass = update.RollbackClass
	prepared.CompletionClass = update.CompletionClass
	prepared.FailureClass = firstNonEmptyTrimmed(update.FailureClass, prepared.FailureClass)
	prepared.Attempts = update.Attempts
	if update.State != "" {
		prepared.State = update.State
	}
	return prepared
}

// deployPhasePath returns the ordered lifecycle path from one deploy state to
// another. A nil path means the change is already in the target state.
func deployPhasePath(from, to ChangeState) ([]ChangeState, bool) {
	switch to {
	case LifecycleDeploying:
		switch from {
		case LifecycleDeploying:
			return nil, true
		case LifecycleMerged:
			return []ChangeState{LifecycleMerged, LifecycleDeploying}, true
		case LifecycleReconciling:
			return []ChangeState{LifecycleReconciling, LifecycleDeploying}, true
		}
	case LifecyclePostDeployVerify:
		switch from {
		case LifecyclePostDeployVerify:
			return nil, true
		case LifecycleDeploying:
			return []ChangeState{LifecycleDeploying, LifecyclePostDeployVerify}, true
		case LifecycleMerged:
			return []ChangeState{LifecycleMerged, LifecycleDeploying, LifecyclePostDeployVerify}, true
		case LifecycleReconciling:
			return []ChangeState{LifecycleReconciling, LifecycleDeploying, LifecyclePostDeployVerify}, true
		}
	case LifecycleReconciling:
		switch from {
		case LifecycleReconciling:
			return nil, true
		case LifecycleDeploying:
			return []ChangeState{LifecycleDeploying, LifecycleReconciling}, true
		case LifecyclePostDeployVerify:
			return []ChangeState{LifecyclePostDeployVerify, LifecycleReconciling}, true
		case LifecycleMerged:
			return []ChangeState{LifecycleMerged, LifecycleDeploying, LifecycleReconciling}, true
		}
	}
	return nil, false
}

// advanceDeployPhase applies one deploy-phase state path through the activity.
func advanceDeployPhase(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, from, to ChangeState, reason string) (LifecycleStateOutput, error) {
	path, ok := deployPhasePath(from, to)
	if !ok {
		return LifecycleStateOutput{}, fmt.Errorf("deploy phase: no lifecycle path from %q to %q", from, to)
	}
	if path == nil {
		return LifecycleStateOutput{ChangeID: in.ChangeID, State: to, Stage: to.Stage()}, nil
	}
	var out LifecycleStateOutput
	err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.AdvanceLifecycle, LifecycleAdvanceInput{
		ChangeID: in.ChangeID,
		Path:     path,
		Actor:    LifecycleSystemActor,
		Reason:   a1(reason),
	}).Get(ctx, &out)
	return out, err
}

// a1 is a tiny identity helper so an empty reason is replaced by a bounded
// default without repeating the literal at every call site.
func a1(reason string) string {
	if strings.TrimSpace(reason) == "" {
		return "deploy phase transition"
	}
	return reason
}

// activeDeployStates are the states the deploy phase can legitimately finish
// from.
func activeDeployStates() []ChangeState {
	return []ChangeState{LifecycleMerged, LifecycleDeploying, LifecyclePostDeployVerify, LifecycleReconciling}
}

// lifecycleDeployActivityContext bounds a deploy activity. The adapter may poll
// its target for the whole configured observation window, so the start-to-close
// bound is the deploy timeout plus slack. A retry is safe because the durable
// receipt and operation id make it a reconciliation, not a second effect.
func lifecycleDeployActivityContext(ctx workflow.Context, deployTimeout time.Duration) workflow.Context {
	if deployTimeout <= 0 {
		deployTimeout = DefaultLifecycleDeployTimeout
	}
	return workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: deployTimeout + 5*time.Minute,
		RetryPolicy: &temporal.RetryPolicy{
			InitialInterval:    2 * time.Second,
			BackoffCoefficient: 2.0,
			MaximumAttempts:    2,
		},
	})
}

// advanceLifecycleFrom applies an ordered lifecycle path through the activity.
func advanceLifecycleFrom(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, path []ChangeState, reason string) error {
	var out LifecycleStateOutput
	return workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.AdvanceLifecycle, LifecycleAdvanceInput{
		ChangeID: in.ChangeID,
		Path:     path,
		Actor:    LifecycleSystemActor,
		Reason:   reason,
	}).Get(ctx, &out)
}

// joinLifecycleDetail appends one operator-facing reason to the workflow
// result without losing the earlier evidence.
func joinLifecycleDetail(existing, next string) string {
	existing, next = strings.TrimSpace(existing), strings.TrimSpace(next)
	switch {
	case existing == "":
		return next
	case next == "":
		return existing
	default:
		return existing + "; " + next
	}
}

// recordLifecycleTerminalFrom records one non-review outcome from an accepted
// set of current states.
func recordLifecycleTerminalFrom(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult, from []ChangeState, state ChangeState, reason string) (LifecycleResult, error) {
	var out LifecycleStateOutput
	if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.FinishLifecycle, LifecycleFinishInput{
		ChangeID: in.ChangeID,
		Target:   state,
		From:     from,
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

// waitForLifecycleCI waits for an authenticated CI result on the exact head.
//
// It returns a non-empty terminal state when the wait must end the change:
// VERIFICATION_FAILED for a concluded failure and NEEDS_HUMAN when the bound
// expires with no usable result. An empty state means the lifecycle may
// continue (success or no CI surface configured). Every wait is bounded by
// ci_timeout and polls on the deterministic interval.
func waitForLifecycleCI(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput) (ChangeState, string, error) {
	timeout := in.CITimeout
	if timeout <= 0 {
		timeout = lifecycleDefaultCITimeout
	}
	interval := in.PollInterval
	if interval <= 0 {
		interval = lifecycleDefaultPollInterval
	}
	deadline := workflow.Now(ctx).Add(timeout)
	lastDetail := "no authenticated CI result was reported"
	for {
		var read LifecycleCIReadOutput
		err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.ReadCIResult, LifecycleCIReadInput{
			ChangeID: in.ChangeID,
		}).Get(ctx, &read)
		if err != nil {
			// A provider or store read failure is not a CI verdict. Keep
			// waiting until the bound expires, then hand the change to a human.
			workflow.GetLogger(ctx).Warn("external CI read failed; continuing the bounded wait",
				"change_id", in.ChangeID, "detail", "the provider read did not complete")
			lastDetail = "the external CI surface could not be read"
		} else {
			switch read.State {
			case LifecycleCIStateUnconfigured:
				return "", "", nil
			case LifecycleCIStateSuccess:
				return "", "", nil
			case LifecycleCIStateFailure:
				detail := "external CI failed for the reviewed head"
				if strings.TrimSpace(read.Conclusion) != "" {
					detail += ": " + strings.TrimSpace(read.Conclusion)
				}
				if strings.TrimSpace(read.Detail) != "" {
					detail += " (" + strings.TrimSpace(read.Detail) + ")"
				}
				return LifecycleVerificationFailed, detail, nil
			default:
				lastDetail = strings.TrimSpace(read.Detail)
				if lastDetail == "" {
					lastDetail = "the required CI check has not concluded on the reviewed head"
				}
			}
		}
		remaining := deadline.Sub(workflow.Now(ctx))
		if remaining <= 0 {
			return LifecycleNeedsHuman, fmt.Sprintf("external CI did not clear within %s: %s", timeout, lastDetail), nil
		}
		wait := interval
		if wait > remaining {
			wait = remaining
		}
		if err := workflow.NewTimer(ctx, wait).Get(ctx, nil); err != nil {
			return "", "", err
		}
	}
}

// promoteLifecycleReview promotes the published draft pull request to
// ready-for-review. A promotion failure records NEEDS_HUMAN and reports ok=false
// so the caller short-circuits: the merge path must never run for a pull request
// the provider will not accept as ready.
func promoteLifecycleReview(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult) (LifecycleResult, bool, error) {
	var promoted LifecyclePromoteOutput
	if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.PromoteReviewPullRequest, LifecyclePromoteInput{
		ChangeID: in.ChangeID,
	}).Get(ctx, &promoted); err != nil {
		if lifecycleCancelled(ctx) {
			finished, cancelErr := finishLifecycleCancelled(ctx, acts, in, result, "cancelled while promoting the reviewed pull request")
			return finished, false, cancelErr
		}
		// Preserve the provider/store reason in the durable outcome and the
		// workflow result instead of replacing it with a generic message. The
		// finish activity redacts the reason before it is stored.
		reason := "the reviewed pull request could not be promoted to ready for review; operator review is required"
		if detail := strings.TrimSpace(err.Error()); detail != "" {
			reason = joinLifecycleDetail(reason, "promotion failed: "+truncateForError(detail, 240))
		}
		finished, recordErr := recordLifecycleTerminal(ctx, acts, in, result, LifecycleNeedsHuman, reason)
		return finished, false, recordErr
	}
	if result.Detail == "" {
		result.Detail = "the reviewed pull request is ready for review"
	} else {
		result.Detail += "; the reviewed pull request is ready for review"
	}
	return result, true, nil
}

// awaitLifecycleDecision waits at REVIEW for a durable, digest-bound approval
// or rejection. Every wait has a timer: expiry records NEEDS_HUMAN, never
// approval. A pending approval keeps the same timer; the workflow does not
// reset it on every signal. When a provider surface is published, a separate
// deterministic poll timer reads provider decisions through an activity.
func awaitLifecycleDecision(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult, pollProvider bool) (LifecycleResult, error) {
	signal := workflow.GetSignalChannel(ctx, LifecycleSignalName)
	timer := workflow.NewTimer(ctx, in.ApprovalTimeout)
	pollInterval := in.PollInterval
	if pollInterval <= 0 {
		pollInterval = lifecycleDefaultPollInterval
	}
	var pollTimer workflow.Future
	if pollProvider {
		pollTimer = workflow.NewTimer(ctx, pollInterval)
	}
	// resolvedActions remembers every durable action id this wait has already
	// handed to the decision activity. The provider poll returns each current
	// approval on every pass, and re-applying a refused approval would append a
	// duplicate REFUSED audit entry on every poll.
	resolvedActions := map[string]bool{}
	for {
		// Receive into a generic value: a payload that does not match
		// LifecycleActionSignal must be ignored as an unknown action, never
		// block the selector (and with it the approval timer) or fail the
		// workflow.
		var rawSignal any
		received := false
		timedOut := false
		shouldPoll := false
		selector := workflow.NewSelector(ctx)
		selector.AddReceive(signal, func(ch workflow.ReceiveChannel, _ bool) {
			ch.Receive(ctx, &rawSignal)
			received = true
		})
		selector.AddFuture(timer, func(workflow.Future) {
			timedOut = true
		})
		if pollTimer != nil {
			selector.AddFuture(pollTimer, func(workflow.Future) {
				shouldPoll = true
			})
		}
		selector.Select(ctx)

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
			applied, finished, err := resolveLifecycleAction(ctx, acts, in, result, actionID, resolvedActions)
			if err != nil || finished {
				return applied, err
			}
			result = applied
			continue
		}
		if shouldPoll {
			pollTimer = workflow.NewTimer(ctx, pollInterval)
			var polled LifecycleDecisionPollOutput
			err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.PollReviewDecisions, LifecycleDecisionPollInput{
				ChangeID: in.ChangeID,
			}).Get(ctx, &polled)
			if err != nil {
				// The provider surface is an optimization over the durable
				// store. A read failure must not fail the change; keep the
				// approval timer running.
				workflow.GetLogger(ctx).Warn("provider decision poll failed; the durable approval wait continues",
					"change_id", in.ChangeID)
				continue
			}
			if !polled.Configured {
				// The adapter disappeared (configuration changed on replay);
				// stop polling and keep the durable wait.
				pollTimer = nil
			}
			for _, actionID := range polled.ApprovalIDs {
				applied, finished, err := resolveLifecycleAction(ctx, acts, in, result, actionID, resolvedActions)
				if err != nil || finished {
					return applied, err
				}
				result = applied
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

// resolveLifecycleAction applies one durable action id at most once per review
// wait. A duplicate signal or a repeated provider poll converges on the
// already-recorded outcome instead of re-applying (and re-auditing) the same
// decision.
func resolveLifecycleAction(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult, actionID string, resolved map[string]bool) (LifecycleResult, bool, error) {
	if resolved[actionID] {
		return result, false, nil
	}
	resolved[actionID] = true
	return resolveLifecycleDecision(ctx, acts, in, result, actionID)
}

// resolveLifecycleDecision applies one durable decision id and classifies the
// outcome. finished reports that the workflow must stop waiting: the decision
// applied or the approval expired.
func resolveLifecycleDecision(ctx workflow.Context, acts *ChangeLifecycleActivities, in LifecycleWorkflowInput, result LifecycleResult, actionID string) (LifecycleResult, bool, error) {
	var decision LifecycleDecisionResult
	if err := workflow.ExecuteActivity(lifecycleActivityContext(ctx), acts.ApplyLifecycleDecision, LifecycleDecisionInput{
		ChangeID:      in.ChangeID,
		ActionID:      actionID,
		ExpectedState: LifecycleReview,
	}).Get(ctx, &decision); err != nil {
		if lifecycleCancelled(ctx) {
			applied, cancelErr := finishLifecycleCancelled(ctx, acts, in, result, "cancelled while applying a review action")
			return applied, true, cancelErr
		}
		return result, false, fmt.Errorf("apply lifecycle action %q: %w", actionID, err)
	}
	switch {
	case decision.Applied:
		result.State = decision.State
		result.ActionID = actionID
		result.Detail = decision.Reason
		return result, true, nil
	case decision.Pending:
		workflow.GetLogger(ctx).Info("a required approval was recorded; waiting for the remaining approvals",
			"action_id", actionID, "recorded", decision.Recorded, "required", decision.Required)
	case decision.Expired:
		applied, err := recordLifecycleTerminal(ctx, acts, in, result, LifecycleApprovalExpired,
			fmt.Sprintf("approval %q is expired or no longer current: %s", actionID, decision.Reason))
		return applied, true, err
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
	return result, false, nil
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

// finalizeLifecycleEvidence signs and publishes the change evidence bundle
// after a durable terminal transition. It runs under a disconnected context
// when the workflow was cancelled: the cancellation already has a durable
// outcome, and the bundle that records it must still be written. A terminal
// state reached before the post-gate artifact capture (VERIFICATION_FAILED or
// CANCELLED before review) has no complete bundle; that documented limit is
// recorded as a durable no-bundle audit reason and never fails the workflow.
func finalizeLifecycleEvidence(ctx workflow.Context, in LifecycleWorkflowInput, result LifecycleResult) (LifecycleResult, error) {
	acts := &ChangeLifecycleActivities{}
	actx := ctx
	if lifecycleCancelled(ctx) {
		actx, _ = workflow.NewDisconnectedContext(ctx)
	}
	var written LifecycleEvidenceOutput
	if err := workflow.ExecuteActivity(lifecycleActivityContext(actx), acts.FinalizeChangeEvidence, LifecycleEvidenceInput{
		ChangeID: in.ChangeID,
	}).Get(actx, &written); err != nil {
		return result, fmt.Errorf("write signed change evidence for %s: %w", in.ChangeID, err)
	}
	skippedBeforeCapture := written.Skipped && strings.TrimSpace(written.SkipReason) != "" &&
		(result.State == LifecycleVerificationFailed || result.State == LifecycleCancelled)
	if (!written.Configured || (!skippedBeforeCapture && !lifecycleDigestPattern.MatchString(written.BundleDigest))) && lifecycleRecoveryEnabled(ctx) {
		return result, fmt.Errorf("signed change evidence for %s is required but the worker returned no signed bundle or audited pre-capture reason", in.ChangeID)
	}
	if written.Configured && written.BundleDigest != "" {
		result.EvidenceDigest = written.BundleDigest
		result.EvidencePath = written.BundlePath
	}
	if written.BundleDigest != "" {
		result.Detail = joinLifecycleDetail(result.Detail, "signed evidence bundle "+written.BundleDigest)
	}
	if written.Skipped {
		result.Detail = joinLifecycleDetail(result.Detail, "signed evidence unavailable: "+written.SkipReason)
	}
	if written.Partial {
		result.Detail = joinLifecycleDetail(result.Detail, written.SkipReason)
	}
	return result, nil
}

// finishLifecycleCancelled records the cancellation with a disconnected context,
// so cancellation of the workflow cannot cancel the write that records it.
//
// The in-flight child's cleanup path runs under the child workflow; the durable
// run record is read here to report what actually happened rather than what was
// requested. A cancellation that reaches the merge phase is handled by
// finishMergePhaseCancelled, which reconciles the merge operation first.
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
			LifecycleMerging,
			LifecycleReconciling,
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
// plus the duplicate-reject policy makes the start itself idempotent). A lost
// response leaves the change retryable until Temporal confirms the outcome.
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
		CITimeout:           cfg.Lifecycle.CITimeout.Std(),
		PollInterval:        cfg.Lifecycle.DecisionPollInterval.Std(),
		BaseBranch:          strings.TrimSpace(in.BaseBranch),
		DryRun:              cfg.Lifecycle.DryRun,
		DeployTimeout:       cfg.Lifecycle.DeployTimeout.Std(),
		EvidenceEnabled:     cfg.Evidence.Enabled,
	}
	if input.ApprovalTimeout <= 0 {
		input.ApprovalTimeout = DefaultLifecycleApprovalTimeout
	}

	workflowID := LifecycleWorkflowIDForChange(change.ChangeID)
	_, startErr := starter.ExecuteWorkflow(ctx, client.StartWorkflowOptions{
		ID:        workflowID,
		TaskQueue: cfg.Lifecycle.TaskQueue,
		// The lifecycle workflow id is deterministic per change, so a retried
		// intake cannot start a second workflow. Returning the running handle
		// instead of an AlreadyStarted error keeps the retry idempotent.
		WorkflowIDReusePolicy:                    enumspb.WORKFLOW_ID_REUSE_POLICY_REJECT_DUPLICATE,
		WorkflowExecutionErrorWhenAlreadyStarted: false,
	}, ChangeLifecycleWorkflow, input)
	// A timeout may follow acceptance. Look up the deterministic ID even when
	// the response was lost. Absence alone cannot rule out a late acceptance.
	status, err := describeLifecycleStatus(ctx, starter, workflowID)
	var invalid *serviceerror.InvalidArgument
	var missing *serviceerror.NotFound
	if errors.As(startErr, &invalid) && errors.As(err, &missing) {
		reason := NewRedactor().Redact(strings.TrimSpace(startErr.Error()))
		if reason == "" {
			reason = "workflow start failed"
		}
		// Record the failure on the change; never claim a started workflow.
		updated, recordErr := changes.AdvanceLifecycle(change.ChangeID, LifecycleFailed, LifecycleSystemActor,
			"lifecycle workflow start failed: "+reason, now)
		auditErr := AppendChangeAudit(cfg.Storage.DataDir, change.ChangeID, intakeAuditEntry(in, "FAILED", reason, startErr))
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
	if err != nil {
		return change, fmt.Errorf("lifecycle intake: workflow start could not be verified: %s", NewRedactor().Redact(err.Error()))
	}
	if status == enumspb.WORKFLOW_EXECUTION_STATUS_UNSPECIFIED {
		return change, errors.New("lifecycle intake: workflow start could not be verified: unknown execution status")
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
