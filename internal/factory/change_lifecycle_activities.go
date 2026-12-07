package factory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	artifacts "github.com/mitkox/esf/internal/factoryartifacts"
	"github.com/mitkox/esf/internal/identity"
	"github.com/mitkox/esf/internal/verification"
)

// ChangeLifecycleActivities is the durable half of the lifecycle workflow.
//
// Every read of the change store, the action store and the run evidence happens
// here. Workflow code only decides which activity to run next, which keeps it
// deterministic and replayable.
type ChangeLifecycleActivities struct {
	changes   *ChangeStore
	actions   *LifecycleActionStore
	artifacts artifacts.Factory
	redactor  *Redactor
	// delivery wires the optional forge, chat, CI and outbox surfaces. Every
	// one is optional; when they are absent the lifecycle keeps the pre-U6c
	// durable-approval behavior.
	delivery LifecycleDeliveryOptions
	// signaler delivers a durable decision id to the workflow after the record
	// exists. The workflow also polls durably, so a signaler failure cannot lose
	// a decision; a nil signaler is the poll-only path.
	signaler LifecycleSignaler
}

// ChangeLifecycleActivitiesOptions wires the lifecycle activity set.
type ChangeLifecycleActivitiesOptions struct {
	// Changes is the durable change store.
	Changes *ChangeStore
	// Actions is the durable lifecycle action store.
	Actions *LifecycleActionStore
	// Artifacts reads the child run's durable manifest and verification result.
	Artifacts artifacts.Factory
	// Redactor is applied to free-form stored text.
	Redactor *Redactor
	// Delivery wires the optional external review surfaces. A configured
	// adapter that cannot perform its lifecycle operations fails construction
	// instead of producing a half-wired lifecycle.
	Delivery LifecycleDeliveryOptions
	// Signaler transports a durable decision id to the workflow. Nil selects the
	// poll-only path.
	Signaler LifecycleSignaler
}

// NewChangeLifecycleActivities validates and returns the lifecycle activity set.
func NewChangeLifecycleActivities(opts ChangeLifecycleActivitiesOptions) (*ChangeLifecycleActivities, error) {
	if opts.Changes == nil {
		return nil, errors.New("factory: lifecycle change store is required")
	}
	if opts.Actions == nil {
		return nil, errors.New("factory: lifecycle action store is required")
	}
	if opts.Artifacts == nil {
		return nil, errors.New("factory: lifecycle artifact factory is required")
	}
	if opts.Delivery.Forge != nil {
		caps := opts.Delivery.Forge.Capabilities()
		required := map[string]bool{
			"publish_branch":       caps.PublishBranch,
			"publish_pull_request": caps.PublishPullRequest,
			"ready_for_review":     caps.ReadyForReview,
			"publish_status":       caps.PublishStatus,
			"publish_comment":      caps.PublishComment,
			"read_reviews":         caps.ReadReviews,
			"read_permission":      caps.ReadPermission,
			"writeback_evidence":   caps.WritebackEvidence,
		}
		for operation, available := range required {
			if !available {
				return nil, fmt.Errorf("factory: lifecycle forge adapter %q does not implement %s", opts.Delivery.Forge.Name(), operation)
			}
		}
		if opts.Delivery.Outbox == nil {
			return nil, errors.New("factory: lifecycle status writeback requires the durable outbox")
		}
	}
	if opts.Delivery.Deploy != nil {
		if opts.Delivery.Deploy.Store == nil {
			return nil, errors.New("factory: lifecycle deploy surface requires the deployment receipt store")
		}
		for name, binding := range opts.Delivery.Deploy.Targets {
			if strings.TrimSpace(name) == "" || binding.Target.Name != name {
				return nil, fmt.Errorf("factory: deploy target %q does not bind its configured name", name)
			}
			if err := binding.Target.Validate(); err != nil {
				return nil, fmt.Errorf("factory: deploy target %q: %v", name, err)
			}
			if !binding.Target.HasDeployStep() {
				continue
			}
			if binding.Deployer == nil {
				return nil, fmt.Errorf("factory: deploy target %q has a deploy step but no adapter", name)
			}
			caps := binding.Deployer.Capabilities()
			if err := caps.ValidateForTarget(binding.Target); err != nil {
				return nil, fmt.Errorf("factory: deploy target %q: %v", name, err)
			}
			if binding.Target.RollbackClass.AllowsAutomaticRollback() && !caps.Rollback {
				return nil, fmt.Errorf("factory: deploy target %q declares a safe rollback class but its adapter has no rollback capability", name)
			}
		}
	}
	if opts.Delivery.Evidence != nil {
		if err := opts.Delivery.Evidence.Validate(); err != nil {
			return nil, fmt.Errorf("factory: lifecycle evidence: %w", err)
		}
	}
	redactor := opts.Redactor
	if redactor == nil {
		redactor = NewRedactor()
	}
	signaler := opts.Signaler
	if signaler == nil {
		signaler = lifecyclePollOnlySignaler{}
	}
	return &ChangeLifecycleActivities{
		changes:   opts.Changes,
		actions:   opts.Actions,
		artifacts: opts.Artifacts,
		redactor:  redactor,
		delivery:  opts.Delivery,
		signaler:  signaler,
	}, nil
}

// LifecycleStartInput begins one implementation activation.
type LifecycleStartInput struct {
	ChangeID string `json:"change_id"`
	RunID    string `json:"run_id"`
	Task     string `json:"task,omitempty"`
	Scope    string `json:"scope,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// LifecycleAdvanceInput applies an ordered path of normal lifecycle edges.
//
// Path[0] is the state the caller believes the change is in; later entries are
// the edges to apply. The activity is idempotent: a retry resumes from whatever
// entry of the path the change is currently in.
type LifecycleAdvanceInput struct {
	ChangeID string        `json:"change_id"`
	Path     []ChangeState `json:"path"`
	Actor    string        `json:"actor,omitempty"`
	Reason   string        `json:"reason,omitempty"`
}

// LifecycleFinishInput applies one terminal (or recovery) transition from an
// accepted set of current states. An empty From set accepts any current state
// with a legal edge to Target.
type LifecycleFinishInput struct {
	ChangeID string        `json:"change_id"`
	Target   ChangeState   `json:"target"`
	From     []ChangeState `json:"from,omitempty"`
	Actor    string        `json:"actor,omitempty"`
	Reason   string        `json:"reason,omitempty"`
}

// LifecycleActionInput asks the activity to apply one durable action record.
type LifecycleActionInput struct {
	ChangeID      string      `json:"change_id"`
	ActionID      string      `json:"action_id"`
	ExpectedState ChangeState `json:"expected_state"`
}

// LifecycleRunInspectInput names a child run whose durable record is inspected.
type LifecycleRunInspectInput struct {
	RunID string `json:"run_id"`
}

// LifecycleRunInspectOutput is the child run's durable outcome.
//
// Found is false when no manifest exists. That is different from a failed run:
// a missing record cannot establish what happened, so the caller fails closed to
// a human instead of guessing.
type LifecycleRunInspectOutput struct {
	Found           bool     `json:"found"`
	Result          RunState `json:"result,omitempty"`
	FailingGates    []string `json:"failing_gates,omitempty"`
	CleanupOutcome  Outcome  `json:"cleanup_outcome,omitempty"`
	CleanupVerified bool     `json:"cleanup_verified,omitempty"`
	ReviewOutcome   string   `json:"review_outcome,omitempty"`
	Detail          string   `json:"detail,omitempty"`
}

// LifecycleStateOutput is the durable state after one lifecycle activity.
type LifecycleStateOutput struct {
	ChangeID string      `json:"change_id"`
	State    ChangeState `json:"state"`
	Stage    ChangeStage `json:"stage"`
}

// LifecycleActionResult reports what one action record did.
//
// Applied is true when this invocation applied the transition, and
// AlreadyApplied is true when an earlier invocation already applied it.
// Unknown and Consumed describe signals that authorized nothing.
type LifecycleActionResult struct {
	ActionID       string              `json:"action_id"`
	Action         LifecycleActionName `json:"action,omitempty"`
	Applied        bool                `json:"applied"`
	AlreadyApplied bool                `json:"already_applied,omitempty"`
	Unknown        bool                `json:"unknown,omitempty"`
	Consumed       bool                `json:"consumed,omitempty"`
	State          ChangeState         `json:"state,omitempty"`
	Actor          string              `json:"actor,omitempty"`
	Reason         string              `json:"reason,omitempty"`
}

// StartImplementation records the activation on the change and moves it from
// READY to IMPLEMENTING.
//
// The activation is recorded before the transition because the change store
// refuses an active state with no activation: a change record must not claim
// work that never existed. The activity is idempotent by run id, so a retried
// activity cannot double-count the activation.
func (a *ChangeLifecycleActivities) StartImplementation(_ context.Context, in LifecycleStartInput) (LifecycleStateOutput, error) {
	change, err := a.loadChange(in.ChangeID)
	if err != nil {
		return LifecycleStateOutput{}, err
	}
	now := time.Now().UTC()
	reason := a.redactReason(in.Reason)
	if reason == "" {
		reason = "implementation activation started"
	}
	state := change.Lifecycle.State
	switch state {
	case LifecycleImplementing:
		// Retry after a partial start: the transition may already be durable.
		if !changeHasActivation(change, in.RunID) {
			change = AppendActivation(change, in.RunID, "", ActivationInitial, in.Task, in.Scope, now)
			if err := a.changes.Save(change); err != nil {
				return LifecycleStateOutput{}, fmt.Errorf("lifecycle start: record activation: %w", err)
			}
		}
	case LifecycleReady:
		if !changeHasActivation(change, in.RunID) {
			change = AppendActivation(change, in.RunID, "", ActivationInitial, in.Task, in.Scope, now)
			if err := a.changes.Save(change); err != nil {
				return LifecycleStateOutput{}, fmt.Errorf("lifecycle start: record activation: %w", err)
			}
		}
		updated, err := a.changes.AdvanceLifecycle(in.ChangeID, LifecycleImplementing, LifecycleSystemActor, reason, now)
		if err != nil {
			return LifecycleStateOutput{}, fmt.Errorf("lifecycle start: %w", err)
		}
		change = updated
	default:
		return LifecycleStateOutput{}, fmt.Errorf("lifecycle start: change %s is %q, want %q", in.ChangeID, state, LifecycleReady)
	}
	return lifecycleStateOutput(change), nil
}

// AdvanceLifecycle applies an ordered path of normal edges.
//
// Retrying is safe: if the change already reached the last state the activity
// succeeds, and if it stopped on an intermediate state it applies the remaining
// edges only.
func (a *ChangeLifecycleActivities) AdvanceLifecycle(_ context.Context, in LifecycleAdvanceInput) (LifecycleStateOutput, error) {
	if len(in.Path) == 0 {
		return LifecycleStateOutput{}, errors.New("lifecycle advance: path is required")
	}
	change, err := a.loadChange(in.ChangeID)
	if err != nil {
		return LifecycleStateOutput{}, err
	}
	current := change.Lifecycle.State
	target := in.Path[len(in.Path)-1]
	if current == target {
		return lifecycleStateOutput(change), nil
	}
	start := -1
	for i, state := range in.Path {
		if state == current {
			start = i
			break
		}
	}
	if start < 0 {
		return LifecycleStateOutput{}, fmt.Errorf("lifecycle advance: change %s is %q, which is not on the requested path", in.ChangeID, current)
	}
	actor := strings.TrimSpace(in.Actor)
	if actor == "" {
		actor = LifecycleSystemActor
	}
	now := time.Now().UTC()
	for _, next := range in.Path[start+1:] {
		updated, err := a.changes.AdvanceLifecycle(in.ChangeID, next, actor, a.redactReason(in.Reason), now)
		if err != nil {
			return LifecycleStateOutput{}, fmt.Errorf("lifecycle advance: %w", err)
		}
		change = updated
	}
	return lifecycleStateOutput(change), nil
}

// FinishLifecycle applies one transition from an accepted set of current states.
//
// It is the recovery path: cancellation and failure outcomes do not always know
// which active state the change reached, but each of those states has exactly
// one legal edge to the recorded outcome. The change store still enforces the
// transition table, so an illegal edge is refused rather than invented.
func (a *ChangeLifecycleActivities) FinishLifecycle(_ context.Context, in LifecycleFinishInput) (LifecycleStateOutput, error) {
	if in.Target == "" {
		return LifecycleStateOutput{}, errors.New("lifecycle finish: target is required")
	}
	change, err := a.loadChange(in.ChangeID)
	if err != nil {
		return LifecycleStateOutput{}, err
	}
	if change.Lifecycle.State == in.Target {
		return lifecycleStateOutput(change), nil
	}
	if len(in.From) > 0 && !containsChangeState(in.From, change.Lifecycle.State) {
		return LifecycleStateOutput{}, fmt.Errorf("lifecycle finish: change %s is %q, which is not an accepted source state", in.ChangeID, change.Lifecycle.State)
	}
	actor := strings.TrimSpace(in.Actor)
	if actor == "" {
		actor = LifecycleSystemActor
	}
	updated, err := a.changes.AdvanceLifecycle(in.ChangeID, in.Target, actor, a.redactReason(in.Reason), time.Now().UTC())
	if err != nil {
		return LifecycleStateOutput{}, fmt.Errorf("lifecycle finish: %w", err)
	}
	return lifecycleStateOutput(updated), nil
}

// ApplyAction resolves, verifies and consumes one durable action record, then
// applies its transition.
//
// Ordering is deliberate: a record is verified before it is consumed, so an
// action presented at the wrong stage does not burn its authorization, and it is
// consumed before the transition, so two concurrent consumers cannot both
// apply it. A missing record returns Unknown and changes nothing; that is how a
// direct Temporal signal is ignored.
func (a *ChangeLifecycleActivities) ApplyAction(_ context.Context, in LifecycleActionInput) (LifecycleActionResult, error) {
	record, err := a.actions.Load(in.ChangeID, in.ActionID)
	if errors.Is(err, ErrLifecycleActionNotFound) {
		return LifecycleActionResult{
			ActionID: in.ActionID,
			Unknown:  true,
			Reason:   "no durable lifecycle action record exists for this signal",
		}, nil
	}
	if err != nil {
		return LifecycleActionResult{}, err
	}
	change, err := a.loadChange(in.ChangeID)
	if err != nil {
		return LifecycleActionResult{}, err
	}
	current := change.Lifecycle.State
	result := LifecycleActionResult{
		ActionID: in.ActionID,
		Action:   record.Action,
		State:    current,
		Actor:    record.Actor.ID,
	}
	target, ok := lifecycleActionTarget(record.Action)
	if !ok {
		result.Reason = fmt.Sprintf("action %q has no lifecycle target", record.Action)
		return result, nil
	}
	if current == target {
		consumed, err := a.actions.Consumed(in.ChangeID, in.ActionID)
		if err != nil {
			return LifecycleActionResult{}, err
		}
		if consumed {
			result.Applied = true
			result.AlreadyApplied = true
			result.Reason = "action was already applied"
			return result, nil
		}
	}
	if reason := verifyLifecycleAction(record, change, in.ExpectedState); reason != "" {
		result.Reason = reason
		return result, nil
	}
	if _, err := a.actions.Consume(in.ChangeID, in.ActionID); err != nil {
		if errors.Is(err, ErrLifecycleActionConsumed) {
			result.Consumed = true
			result.Reason = "action was already consumed"
			return result, nil
		}
		return LifecycleActionResult{}, err
	}
	reason := a.redactReason(record.Reason)
	if reason == "" {
		reason = "lifecycle action " + string(record.Action) + " by " + record.Actor.ID
	}
	updated, err := a.changes.AdvanceLifecycle(in.ChangeID, target, record.Actor.ID, reason, time.Now().UTC())
	if err != nil {
		return LifecycleActionResult{}, fmt.Errorf("lifecycle action %s: %w", in.ActionID, err)
	}
	result.Applied = true
	result.State = updated.Lifecycle.State
	result.Reason = reason
	return result, nil
}

// InspectRun reads the child run's authoritative manifest and verification
// result. A missing manifest is reported, not treated as success or failure.
func (a *ChangeLifecycleActivities) InspectRun(_ context.Context, in LifecycleRunInspectInput) (LifecycleRunInspectOutput, error) {
	if strings.TrimSpace(in.RunID) == "" {
		return LifecycleRunInspectOutput{}, errors.New("lifecycle inspect: run id is required")
	}
	manifest, err := ReadManifest(a.artifacts, in.RunID)
	if err != nil {
		return LifecycleRunInspectOutput{Found: false, Detail: err.Error()}, nil
	}
	out := LifecycleRunInspectOutput{
		Found:           true,
		Result:          manifest.FactoryResult,
		CleanupOutcome:  manifest.CleanupResult.Outcome,
		CleanupVerified: manifest.CleanupResult.Verified,
		ReviewOutcome:   manifest.HumanResult,
		Detail:          manifest.Error,
	}
	if data, err := ReadArtifact(a.artifacts, in.RunID, ArtifactVerificationResult); err == nil {
		var result verification.Result
		if err := json.Unmarshal(data, &result); err == nil {
			out.FailingGates = result.FailingSteps()
		}
	}
	return out, nil
}

func (a *ChangeLifecycleActivities) loadChange(changeID string) (Change, error) {
	if strings.TrimSpace(changeID) == "" {
		return Change{}, errors.New("lifecycle: change id is required")
	}
	change, err := a.changes.Load(changeID)
	if err != nil {
		return Change{}, fmt.Errorf("lifecycle: load change %s: %w", changeID, err)
	}
	if !change.HasLifecycle() {
		return Change{}, fmt.Errorf("lifecycle: change %s has no lifecycle record", changeID)
	}
	return change, nil
}

// redactReason applies the evidence redactor to an actor-supplied reason before
// it is stored in the change history.
func (a *ChangeLifecycleActivities) redactReason(reason string) string {
	return a.redactor.Redact(strings.TrimSpace(reason))
}

// lifecycleActionTarget maps an action to the state it produces.
func lifecycleActionTarget(action LifecycleActionName) (ChangeState, bool) {
	switch action {
	case LifecycleActionApprove:
		return LifecycleMergeReady, true
	case LifecycleActionReject:
		return LifecycleRejected, true
	case LifecycleActionCancel:
		return LifecycleCancelled, true
	default:
		return "", false
	}
}

// verifyLifecycleAction re-checks the record against the durable change. It
// returns an empty string when the action is authorized.
//
// The record was validated on write; this second check is the one that binds it
// to the current change state, role and revision, so a stale or replayed record
// cannot move a change it no longer describes.
func verifyLifecycleAction(record LifecycleActionRecord, change Change, expected ChangeState) string {
	if record.ChangeID != change.ChangeID {
		return "action record names a different change"
	}
	if expected == "" {
		return "expected lifecycle state is required"
	}
	if record.ExpectedState != expected {
		return fmt.Sprintf("action is bound to stage %q but the workflow waits at %q", record.ExpectedState, expected)
	}
	if change.Lifecycle.State != expected {
		return fmt.Sprintf("change is in %q, not the expected %q", change.Lifecycle.State, expected)
	}
	switch record.Action {
	case LifecycleActionApprove, LifecycleActionReject:
		if !record.Actor.HumanApprovalEligible() {
			return "decision requires a provider-verified human actor"
		}
		if record.Role != identity.RoleOperator {
			return fmt.Sprintf("decision requires the operator role, not %q", record.Role)
		}
	case LifecycleActionCancel:
		if !identity.Allowed(record.Role, identity.ActionCancel) {
			return fmt.Sprintf("role %q may not cancel a lifecycle change", record.Role)
		}
	default:
		return fmt.Sprintf("action %q is not a lifecycle action", record.Action)
	}
	if record.ExpectedRevision != "" && change.RequestedRevision != "" && record.ExpectedRevision != change.RequestedRevision {
		return "action is bound to a different revision than the change"
	}
	return ""
}

func lifecycleStateOutput(change Change) LifecycleStateOutput {
	return LifecycleStateOutput{
		ChangeID: change.ChangeID,
		State:    change.Lifecycle.State,
		Stage:    change.Lifecycle.State.Stage(),
	}
}

func changeHasActivation(change Change, runID string) bool {
	for _, activation := range change.Activations {
		if activation.RunID == runID {
			return true
		}
	}
	return false
}

func containsChangeState(states []ChangeState, target ChangeState) bool {
	for _, state := range states {
		if state == target {
			return true
		}
	}
	return false
}
