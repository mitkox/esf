package factory

// V2 coordinator workflow (KTD7).
//
// The V2 order has one deterministic Temporal event loop bound to the signed
// journal. Workflow code performs no I/O: every journal read and write is a
// narrow activity, so replay reconstructs the same decisions. The loop selects
// ready work from the journal in stable order up to the approved parallel
// limit, runs each admitted attempt as its own child workflow with a unique
// attempt identity and cancellation handle, and settles each child as it
// finishes.
//
// Everything that crosses Temporal is an opaque reference, a digest or a
// bounded status: an order id, attempt id, cancellation handle, subject digest,
// stage name, counter and closed reason code. Prompts, patches, expected
// results, fixtures, trial input and credentials never appear in a workflow
// input, activity request, child result, signal or error.
//
// A committed journal action schedules a durable wake-up: the coordinator scans
// pending starts after a restart and periodically, a stable workflow id makes a
// duplicate start reconcile against the recorded execution, a signal prompts a
// reread and a durable timer recovers a lost signal. None of those paths grant
// authority; only the journal does.
//
// History stays bounded: with a command reserve left, the loop stops new
// dispatch, settles the outstanding children and activities, drains wake hints
// and continues as new with only compact references. The new run reconciles
// from the journal on entry, so it never needs a live child future.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/repository"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/sandbox/cube"
	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/api/serviceerror"
	"go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/worker"
	"go.temporal.io/sdk/workflow"
)

const (
	// V2OrderWorkflowName is the registered V2 coordinator workflow type. It is
	// deliberately distinct from OrderWorkflow so a V1 execution can never be
	// reinterpreted by V2 code or the reverse.
	V2OrderWorkflowName = "V2OrderWorkflow"
	// V2AttemptWorkflowName is the registered per-attempt child workflow type.
	V2AttemptWorkflowName = "V2AttemptWorkflow"
	// V2FlowSignalName is the wake signal. It prompts a journal reread only.
	V2FlowSignalName = "v2-order-wake"

	v2OrderFlowPrefix    = "order-v2-"
	v2AttemptFlowPrefix  = "attempt-v2-"
	v2FlowSchema         = "esf/order/flow/v2"
	v2FlowInputSchema    = "esf/order/flow/input/v2"
	v2FlowSnapshotSchema = "esf/order/flow/snapshot/v2"
	v2FlowOutcomeSchema  = "esf/order/flow/outcome/v2"

	// v2FlowDefaultCommands bounds how many Temporal commands one coordinator
	// run may append. The operator can lower it; a stored input above the
	// supported ceiling is clamped so a ticket cannot pin a huge history.
	v2FlowDefaultCommands = 2048
	v2FlowMaxCommands     = 8192
	// v2FlowFinishReserve keeps room to settle the in-flight children, drain
	// hints and append the continue-as-new command.
	v2FlowFinishReserve = 24

	// v2FlowWake is the periodic journal reread that recovers a lost signal.
	v2FlowWake = 30 * time.Second
	// v2FlowLongWake bounds a human wait that the journal gives no deadline.
	v2FlowLongWake = 15 * time.Minute
	// v2FlowRecoveryStale bounds the recovery probe's staleness horizon.
	v2FlowRecoveryStale = 30 * time.Minute

	v2FlowActivityTimeout  = 2 * time.Minute
	v2FlowAttemptTimeout   = 8 * time.Hour
	v2FlowAttemptHeartbeat = time.Minute
)

// The closed set of fence reasons the loop may write as its own hold. The hold
// stays a reason code: the private explanation lives in the journal record the
// operator reads, never in the code that crosses Temporal.
const (
	v2FenceJournalUnavailable  = "journal-unavailable"
	v2FenceStartUnavailable    = "start-unavailable"
	v2FenceBudgetUnavailable   = "budget-unavailable"
	v2FenceAllowanceExhausted  = "allowance-exhausted"
	v2FenceAttemptUnreported   = "attempt-unreported"
	v2FenceReconciliation      = "reconciliation-required"
	v2FenceCheckpointExpired   = "checkpoint-expired"
	v2FenceAuthorityExpired    = "authority-expired"
	v2FenceVerification        = "verification-unavailable"
	v2FenceVerificationBlocked = "verification-blocked"
	v2FenceTrialUnavailable    = "trial-unavailable"
	v2FenceTrialBlocked        = "trial-blocked"
	v2FenceUnknownStage        = "unknown-stage"
	v2FenceOperatorStop        = "operator-stop"
	v2FenceGateUnavailable     = "gate-routing-unavailable"
	v2FenceGateUnroutable      = "gate-unroutable"
	v2FenceRiskHold            = "risk-hold"
	v2FenceUnreportedOutcome   = "attempt-unreported"
	v2FenceUnconfirmedAttempt  = "attempt-unconfirmed"
	v2FencePlanningUnavailable = "planning-unavailable"
	v2FencePlanningBlocked     = "planning-blocked"
	v2FlowHoldPrefix           = "flow:"
)

var v2FlowFences = []string{
	v2FenceJournalUnavailable, v2FenceStartUnavailable, v2FenceBudgetUnavailable,
	v2FenceAllowanceExhausted, v2FenceAttemptUnreported, v2FenceReconciliation,
	v2FenceCheckpointExpired, v2FenceAuthorityExpired, v2FenceVerification,
	v2FenceVerificationBlocked, v2FenceTrialUnavailable, v2FenceTrialBlocked,
	v2FenceUnknownStage, v2FenceOperatorStop, v2FenceGateUnavailable,
	v2FenceGateUnroutable, v2FenceRiskHold, v2FenceUnconfirmedAttempt,
	v2FencePlanningUnavailable, v2FencePlanningBlocked,
}

// Additional bounded statuses the flow uses on top of the execution states.
const (
	V2FlowOutcomeUnknown = "unknown"
)

var (
	// errV2FlowFenced marks a run that stopped because the journal cannot
	// authorize further work. The message is deliberately generic: the reason
	// code is logged and recorded in the journal's hold.
	errV2FlowFenced = errors.New("V2 order requires reconciliation")
	// errV2FlowUnavailable marks an unwired seam. It never carries the private
	// reason.
	errV2FlowUnavailable = errors.New("V2 flow seam is unavailable")
	// ErrV2LifecycleUnavailable marks a genuinely unconfigured sub-seam (for
	// example a verification or trial registration that its owning unit has not
	// supplied yet). Entrypoints fail closed on it before starting a poller.
	ErrV2LifecycleUnavailable = errors.New("V2 lifecycle seam is not configured")
)

// ── identity ────────────────────────────────────────────────────────────────

// V2OrderFlowID derives the stable coordinator workflow id for one order. The
// id is a pure function of the order reference, so a duplicate start lands on
// the recorded execution instead of a second one.
func V2OrderFlowID(order string) string {
	return v2OrderFlowPrefix + strings.TrimPrefix(digestOf(order), "sha256:")
}

// V2AttemptFlowID derives the stable child workflow id for one attempt. Each
// admitted attempt has its own identity, so cancelling one child cannot disturb
// a sibling.
func V2AttemptFlowID(attempt string) string {
	return v2AttemptFlowPrefix + strings.TrimPrefix(digestOf(attempt), "sha256:")
}

// ── compact Temporal-visible types ──────────────────────────────────────────

// V2FlowInput is the complete replayable coordinator input. It carries the
// opaque order reference, the isolated execution queue and the remaining
// command budget. Nothing else crosses a continue-as-new boundary.
type V2FlowInput struct {
	Schema            string `json:"schema"`
	Order             string `json:"order"`
	ExecutionQueue    string `json:"execution_queue"`
	VerificationQueue string `json:"verification_queue,omitempty"`
	Commands          int    `json:"commands,omitempty"`
	// Decision enables the production package-review, feedback and rework
	// lifecycle dispatch. Production starts set it; legacy library tests and
	// inputs that predate the decision unit leave it false and keep the
	// execution-only loop behavior.
	Decision bool `json:"decision,omitempty"`
}

// V2FlowRef names one order for a read-only journal activity.
type V2FlowRef struct {
	Order string `json:"order"`
}

// V2FlowBeginRequest names the dispatch a run acknowledges. At is the same
// deterministic workflow time on every activity retry, so the recorded event
// bytes match.
type V2FlowBeginRequest struct {
	Order string    `json:"order"`
	At    time.Time `json:"at"`
}

// V2FlowAttemptRef is one attempt's opaque identity and its own cancellation
// handle. Status is bound to the journal record, not to a worker claim.
type V2FlowAttemptRef struct {
	ID      string    `json:"id"`
	Task    string    `json:"task"`
	Kind    string    `json:"kind"`
	Cancel  string    `json:"cancel"`
	Status  string    `json:"status"`
	Started time.Time `json:"started,omitempty"`
}

// V2FlowGateRef is one open checkpoint decision. Subject is the opaque digest
// of the sample subject; Deadline is empty until the gate is routed.
type V2FlowGateRef struct {
	Checkpoint string    `json:"checkpoint"`
	Subject    string    `json:"subject"`
	Deadline   time.Time `json:"deadline,omitempty"`
	Routed     bool      `json:"routed,omitempty"`
	Expired    bool      `json:"expired,omitempty"`
}

// V2FlowSnapshot is the compact journal projection the workflow decides from.
// It is derived from the signed journal on every reread and never from process
// memory or a worker claim.
type V2FlowSnapshot struct {
	Schema     string             `json:"schema"`
	Order      string             `json:"order"`
	Stage      string             `json:"stage"`
	Candidate  string             `json:"candidate,omitempty"`
	Held       bool               `json:"held,omitempty"`
	Revision   uint64             `json:"revision"`
	Generation uint64             `json:"generation"`
	Grant      string             `json:"grant,omitempty"`
	GrantEnds  time.Time          `json:"grant_ends,omitempty"`
	Parallel   int                `json:"parallel,omitempty"`
	Ready      int                `json:"ready,omitempty"`
	Active     []V2FlowAttemptRef `json:"active,omitempty"`
	Uncertain  []string           `json:"uncertain,omitempty"`
	Cancelled  []string           `json:"cancelled,omitempty"`
	Open       []V2FlowGateRef    `json:"open,omitempty"`
	Credited   int                `json:"credited,omitempty"`
	Tasks      int                `json:"tasks,omitempty"`
	Renewal    bool               `json:"renewal,omitempty"`
	Terminal   bool               `json:"terminal,omitempty"`
	Wake       time.Time          `json:"wake,omitempty"`
}

func (s V2FlowSnapshot) active(attempt string) bool {
	for _, ref := range s.Active {
		if ref.ID == attempt {
			return true
		}
	}
	return false
}

func (s V2FlowSnapshot) expiredGate() bool {
	for _, gate := range s.Open {
		if gate.Expired {
			return true
		}
	}
	return false
}

// V2FlowAdmitRequest asks the journal to admit the next ready work in stable
// order. Seed is the deterministic admission identity, so a retried activity
// recovers the same attempts.
type V2FlowAdmitRequest struct {
	Order string    `json:"order"`
	Seed  string    `json:"seed"`
	At    time.Time `json:"at"`
}

// V2FlowAdmission reports the attempts that were admitted and the bounded
// reason when nothing could start.
type V2FlowAdmission struct {
	Snapshot V2FlowSnapshot     `json:"snapshot"`
	Attempts []V2FlowAttemptRef `json:"attempts,omitempty"`
	Reason   string             `json:"reason,omitempty"` // "", "blocked", "parallel", "limit", "budget"
}

// V2FlowOutcome is one settled attempt, recovered or new. It carries only the
// journal's sanitized status, never worker output.
type V2FlowOutcome struct {
	Schema      string `json:"schema"`
	Order       string `json:"order"`
	Attempt     string `json:"attempt"`
	Status      string `json:"status"`
	Credited    bool   `json:"credited,omitempty"`
	Held        bool   `json:"held,omitempty"`
	Uncertain   bool   `json:"uncertain,omitempty"`
	Recovered   bool   `json:"recovered,omitempty"`
	UsageMicros int64  `json:"usage_micros,omitempty"`
	Digest      string `json:"digest,omitempty"`
}

// V2FlowOutcomeRequest names one attempt for the execution seam.
type V2FlowOutcomeRequest struct {
	Order   string `json:"order"`
	Attempt string `json:"attempt"`
}

// V2FlowReconcileRequest asks the coordinator to settle claims that outlived
// their Temporal execution. A child terminated by its parent's close leaves no
// terminal report, so the claim becomes visibly uncertain instead of retryable.
type V2FlowReconcileRequest struct {
	Order string `json:"order"`
}

// V2FlowReconcileResult reports the reconciled claim count.
type V2FlowReconcileResult struct {
	Order      string `json:"order"`
	Reconciled int    `json:"reconciled,omitempty"`
}

// V2FlowHoldRequest records one bounded fence reason.
type V2FlowHoldRequest struct {
	Order string    `json:"order"`
	Fence string    `json:"fence"`
	At    time.Time `json:"at"`
}

// V2FlowGateRequest names one checkpoint gate.
type V2FlowGateRequest struct {
	Order      string    `json:"order"`
	Checkpoint string    `json:"checkpoint"`
	At         time.Time `json:"at"`
}

// V2FlowGateResult reports the gate's routed state.
type V2FlowGateResult struct {
	Order      string    `json:"order"`
	Checkpoint string    `json:"checkpoint"`
	Subject    string    `json:"subject,omitempty"`
	Deadline   time.Time `json:"deadline,omitempty"`
	Routed     bool      `json:"routed,omitempty"`
	Blocked    bool      `json:"blocked,omitempty"`
}

// V2FlowSealRequest asks the verification seam for one sealed candidate.
type V2FlowSealRequest struct {
	Order string `json:"order"`
	Seed  string `json:"seed"`
}

// V2FlowSealResult reports the qualification outcome. Configured distinguishes
// an unwired seam from a failed seal.
type V2FlowSealResult struct {
	Order      string `json:"order"`
	Candidate  string `json:"candidate,omitempty"`
	Ready      bool   `json:"ready,omitempty"`
	Configured bool   `json:"configured,omitempty"`
}

// V2FlowTrialRequest asks the trial seam to open one candidate trial or to
// record a worker session observation for a pending lease.
type V2FlowTrialRequest struct {
	Order       string                     `json:"order"`
	Candidate   string                     `json:"candidate,omitempty"`
	Seed        string                     `json:"seed,omitempty"`
	Observation *V2VerificationTrialResult `json:"observation,omitempty"`
}

// V2TrialJobRequest is the opaque Temporal job payload for one async trial
// session. The verification worker resolves the bytes from its input mount by
// manifest digest; no secret or candidate content crosses Temporal.
type V2TrialJobRequest struct {
	Order          string `json:"order"`
	Session        string `json:"session"`
	JobID          string `json:"job_id"`
	ManifestDigest string `json:"manifest_digest"`
	Candidate      string `json:"candidate,omitempty"`
	Reviewer       string `json:"reviewer,omitempty"`
	Assignment     string `json:"assignment,omitempty"`
}

func (j V2TrialJobRequest) Request() V2VerificationTrialRequest {
	return V2VerificationTrialRequest{
		Schema: OrderV2VerificationTrialRequestSchema, Order: j.Order, Session: j.Session,
		JobID: j.JobID, ManifestDigest: j.ManifestDigest, Candidate: j.Candidate,
		Reviewer: j.Reviewer, Assignment: j.Assignment,
	}
}

// V2FlowTrialResult reports the trial outcome. Waiting means no prepared
// session is pending yet; the workflow waits for the reviewer begin wake.
type V2FlowTrialResult struct {
	Order      string             `json:"order"`
	Opened     bool               `json:"opened,omitempty"`
	Waiting    bool               `json:"waiting,omitempty"`
	Configured bool               `json:"configured,omitempty"`
	Job        *V2TrialJobRequest `json:"job,omitempty"`
	Wake       time.Time          `json:"wake,omitempty"`
}

// V2FlowRecovery is the compact reconciliation report. Alerts are health codes.
type V2FlowRecovery struct {
	Order           string   `json:"order"`
	Anchored        bool     `json:"anchored,omitempty"`
	Healthy         bool     `json:"healthy,omitempty"`
	Configured      bool     `json:"configured,omitempty"`
	OpenClaims      int      `json:"open_claims,omitempty"`
	OwnedGuests     int      `json:"owned_guests,omitempty"`
	OpenCharges     int      `json:"open_charges,omitempty"`
	AvailableMicros int64    `json:"available_micros,omitempty"`
	Alerts          []string `json:"alerts,omitempty"`
}

// ── seams ───────────────────────────────────────────────────────────────────

// V2FlowAttemptRunner is the trusted execution seam for one admitted attempt.
// The default coordinator runner settles the journal; a later slice moves the
// staging and harness callout to the execution role without changing the
// workflow. Implementations must be idempotent: a retried call after a lost
// reply returns the recorded settlement instead of repeating the effect.
type V2FlowAttemptRunner interface {
	V2RunFlowAttempt(ctx context.Context, req V2FlowOutcomeRequest) (V2FlowOutcome, error)
}

// V2FlowQualifier is the verification seam. No production implementation is
// wired in this build; library tests inject their own seam.
type V2FlowQualifier interface {
	V2SealFlow(ctx context.Context, req V2FlowSealRequest) (V2FlowSealResult, error)
}

// V2FlowTrialLauncher is the trial seam. No production implementation is
// wired in this build; library tests inject their own seam.
type V2FlowTrialLauncher interface {
	V2OpenFlowTrial(ctx context.Context, req V2FlowTrialRequest) (V2FlowTrialResult, error)
}

// V2FlowRecoveryProbe is the reconciliation seam. It reads claims, guests and
// usage and returns only compact counts and alert codes.
type V2FlowRecoveryProbe interface {
	V2ProbeFlow(ctx context.Context, order string) (V2FlowRecovery, error)
}

// V2FlowBudget is the project-ledger seam. The admit activity reserves each
// attempt's ceiling before any work starts; settlement with the signed final
// measurement lands with the observer/meter integration.
type V2FlowBudget interface {
	V2FundFlow(ctx context.Context, ref V2FlowAttemptRef, order string) error
}

// V2FlowActivities is the coordinator activity set. A genuinely unconfigured
// seam returns an explicit lifecycle-unavailable error instead of inventing a
// result, while activation mode is enforced by the shared capability matrix.
type V2FlowActivities struct {
	Desk     *V2Desk
	Attempts V2FlowAttemptRunner
	Qualify  V2FlowQualifier
	Trial    V2FlowTrialLauncher
	Recover  V2FlowRecoveryProbe
	Budget   V2FlowBudget
	// Triage optionally supplies the production feedback triage producer. A
	// nil producer keeps new gateway contributions in a visible pending-triage
	// hold until an explicit owner/gateway feedback action reconciles them.
	Triage V2FeedbackTriageProducer
	// Gates routes checkpoint decisions. Nil leaves routing unavailable.
	Gates OrderAuthority
	// Guests supplies authenticated provider guest inventory to the default
	// recovery probe and claim reconciliation. Nil makes the probe report
	// guest_inventory_unavailable whenever guest cleanup matters.
	Guests func(context.Context) ([]sandbox.Info, error)
	// Lifecycle is the pinned planning lifecycle program used to advance
	// Intake, Draft and ScopeReview. Nil leaves legacy library desks waiting;
	// a profile-configured coordinator requires it.
	Lifecycle V2LifecyclePlanner
}

// ── journal projection ──────────────────────────────────────────────────────

// v2FlowTerminal reports a stage no coordinator run should act on.
func v2FlowTerminal(stage string) bool {
	return oneOf(stage, V2StageAccepted, V2StageRejected, V2StageCancelled)
}

// v2FlowFinished reports a stage whose execution loop has no further work in
// this unit (qualification and trial callers arrive with the verification and
// trial units). Planning, scope review, package review and returned work are
// journal-driven waits so the scan may start a durable workflow for them.
func v2FlowFinished(stage string) bool {
	return oneOf(stage, V2StageVerified)
}

func v2FlowAttemptRef(attempt V2Attempt) V2FlowAttemptRef {
	started := attempt.Started
	if started.IsZero() {
		started = attempt.Admitted
	}
	return V2FlowAttemptRef{ID: attempt.ID, Task: attempt.Task, Kind: attempt.Kind, Cancel: attempt.Cancel, Status: attempt.Status, Started: started}
}

// v2FlowSnapshotFor projects the signed journal into the compact snapshot. It
// is a read: it takes no lock the journal does not already take and writes
// nothing.
func (d *V2Desk) v2FlowSnapshotFor(orderID string) (V2FlowSnapshot, error) {
	order, _, err := d.Load(orderID)
	if err != nil {
		return V2FlowSnapshot{}, errors.New("V2 journal unavailable")
	}
	now := d.Now()
	snap := V2FlowSnapshot{
		Schema: v2FlowSnapshotSchema, Order: order.ID, Stage: order.Stage,
		Held: order.Hold != "", Revision: order.Revision, Generation: order.Generation,
		Terminal: v2FlowTerminal(order.Stage),
	}
	if current, ok, currentErr := order.CurrentCandidate(); currentErr == nil && ok {
		snap.Candidate = current.Digest
	}
	var decisionState V2DecisionState
	_ = order.Unit(v2DecisionUnit, &decisionState)
	decisionState.init()

	grant, grantErr := v2CurrentGrant(order, now)
	if grantErr == nil {
		snap.Grant, snap.GrantEnds = grant.ID, grant.Expires
	} else if oneOf(order.Stage, V2StageApproved, V2StageRunning) {
		// The journal distinguishes "no current authority" from a read
		// failure. A missing or expired grant never becomes permission.
		snap.Renewal = true
	}

	if v2FlowFinished(order.Stage) || snap.Terminal || snap.Renewal {
		return snap, nil
	}
	proposal, err := v2AttemptProposal(order)
	if err != nil {
		if oneOf(order.Stage, V2StageApproved, V2StageRunning) {
			return V2FlowSnapshot{}, errors.New("V2 order has no sealed scope")
		}
		return snap, nil
	}
	state, err := v2ExecutionState(&order)
	if err != nil {
		return V2FlowSnapshot{}, errors.New("V2 execution state is unreadable")
	}
	snap.Tasks = len(proposal.Frozen.Tasks)
	snap.Credited = len(state.Outputs)
	snap.Parallel = v2MinPositive(d.policy.Limits.Parallel, proposal.Envelope.Limits.Parallel)
	if snap.Parallel <= 0 {
		snap.Parallel = 1
	}
	for _, attempt := range state.Attempts {
		if attempt.Generation != order.Generation && attempt.Generation != 0 {
			continue
		}
		switch attempt.Status {
		case V2AttemptAdmitted, V2AttemptRunning:
			snap.Active = append(snap.Active, v2FlowAttemptRef(attempt))
			if attempt.Uncertain {
				snap.Uncertain = append(snap.Uncertain, attempt.ID)
			}
		case V2AttemptCancelled:
			// A recorded cancellation is the one case where the coordinator
			// interrupts its own child. A normal completion is never cancelled.
			snap.Cancelled = append(snap.Cancelled, attempt.ID)
			if attempt.Uncertain {
				snap.Uncertain = append(snap.Uncertain, attempt.ID)
			}
		default:
			if attempt.Uncertain {
				snap.Uncertain = append(snap.Uncertain, attempt.ID)
			}
		}
	}
	slices.SortFunc(snap.Active, func(a, b V2FlowAttemptRef) int { return strings.Compare(a.ID, b.ID) })
	slices.Sort(snap.Uncertain)
	if grantErr == nil {
		rev := grant.ScopeRevision
		snap.Ready = len(v2ReadyTasks(state, decisionState, proposal.Frozen.Tasks, v2TaskIndex(proposal.Frozen.Tasks), proposal.Frozen.Digest, rev, order.Generation))
		if gated := v2FlowGateRefs(order, proposal, state, decisionState, rev, now); len(gated) > 0 {
			snap.Open = gated
			for _, gate := range gated {
				if gate.Expired || gate.Deadline.IsZero() {
					continue
				}
				if snap.Wake.IsZero() || gate.Deadline.Before(snap.Wake) {
					snap.Wake = gate.Deadline
				}
			}
		}
	}
	if !snap.GrantEnds.IsZero() && (snap.Wake.IsZero() || snap.GrantEnds.Before(snap.Wake)) {
		snap.Wake = snap.GrantEnds
	}
	return snap, nil
}

// v2FlowPendingStart returns the first committed start request that has not
// been acknowledged by a coordinator run.
func v2FlowPendingStart(order V2Order, state V2DecisionState, now time.Time) (V2Dispatch, bool) {
	keys := make([]string, 0, len(state.Dispatch))
	for key := range state.Dispatch {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		dispatch := state.Dispatch[key]
		if dispatch.Status != "pending" {
			continue
		}
		if grant, ok := v2FlowGrantByID(state, dispatch.Grant); ok && grant.Order == order.ID &&
			grant.Generation == order.Generation && now.Before(grant.Expires) {
			return dispatch, true
		}
	}
	return V2Dispatch{}, false
}

// v2FlowGrantByID finds the grant a dispatch names. Grants are keyed by their
// decision subject, so the current grant is the one whose id matches.
func v2FlowGrantByID(state V2DecisionState, id string) (V2Grant, bool) {
	if id == "" {
		return V2Grant{}, false
	}
	for _, grant := range state.Grants {
		if grant.ID == id {
			return grant, true
		}
	}
	return V2Grant{}, false
}

// v2FlowGateRefs lists the checkpoint gates that still need a current decision.
// A gate is open only while a current sample exists; a retired sample or an
// approved decision is not a gate.
func v2FlowGateRefs(order V2Order, proposal V2ProposalState, state V2ExecutionState, decisions V2DecisionState, scopeRevision uint64, now time.Time) []V2FlowGateRef {
	var gates []V2FlowGateRef
	for _, checkpoint := range proposal.Frozen.Checkpoints {
		if v2CheckpointApproved(state, decisions, checkpoint.ID, proposal.Frozen.Digest, scopeRevision, order.Generation) {
			continue
		}
		record, ok := state.Samples[checkpoint.ID]
		if !ok || record.Retired != "" {
			continue
		}
		subject := record.subject()
		gate := V2FlowGateRef{Checkpoint: checkpoint.ID, Subject: digestOf(subject)}
		for key, packet := range decisions.Presentations {
			if packet.Checkpoint == nil || *packet.Checkpoint != subject || key != packet.SubjectDigest {
				continue
			}
			gate.Routed = true
			for _, assignment := range decisions.Assignments {
				if assignment.SubjectDigest != key || assignment.Purpose != chat.V2DecisionCheckpoint || assignment.Resolved {
					continue
				}
				delivery, ok := decisions.Deliveries[assignment.Delivery]
				if !ok || delivery.Retired != "" || !delivery.Acknowledged.IsZero() || delivery.Recipient != assignment.Owner {
					continue
				}
				if gate.Deadline.IsZero() || delivery.Deadline.Before(gate.Deadline) {
					gate.Deadline = delivery.Deadline
				}
			}
		}
		gate.Expired = !gate.Deadline.IsZero() && !now.Before(gate.Deadline)
		gates = append(gates, gate)
	}
	slices.SortFunc(gates, func(a, b V2FlowGateRef) int { return strings.Compare(a.Checkpoint, b.Checkpoint) })
	return gates
}

// v2FlowAttemptPhase maps an attempt to its project-ledger phase.
func (d *V2Desk) v2FlowAttemptPhase(attempt V2Attempt) string {
	order, _, err := d.Load(attempt.Order)
	if err != nil {
		return V2PhaseAttempt
	}
	state, err := v2ExecutionState(&order)
	if err != nil {
		return V2PhaseAttempt
	}
	if attempt.Kind != "code" {
		return V2PhaseVerification
	}
	if v2TaskNeedsRepair(state, attempt.Task) {
		return V2PhaseRepair
	}
	return V2PhaseAttempt
}

// v2FlowAttemptFor loads one attempt's durable record.
func (d *V2Desk) v2FlowAttemptFor(orderID, attemptID string) (V2Attempt, error) {
	order, _, err := d.Load(orderID)
	if err != nil {
		return V2Attempt{}, errors.New("V2 journal unavailable")
	}
	state, err := v2ExecutionState(&order)
	if err != nil {
		return V2Attempt{}, errors.New("V2 execution state is unreadable")
	}
	attempt, ok := state.Attempts[attemptID]
	if !ok {
		return V2Attempt{}, errors.New("unknown V2 attempt")
	}
	return attempt, nil
}

// ── activity implementations ────────────────────────────────────────────────

// V2FlowSnapshotActivity rereads the journal. It is the only source of truth
// the workflow has.
func (a *V2FlowActivities) V2FlowSnapshot(ctx context.Context, ref V2FlowRef) (V2FlowSnapshot, error) {
	if a.Desk == nil {
		return V2FlowSnapshot{}, errV2FlowUnavailable
	}
	return a.Desk.v2FlowSnapshotFor(ref.Order)
}

// V2FlowBegin commits the acknowledged start of a recorded dispatch. One
// transition marks the request started and moves the order to Running; a retry
// returns the recorded outcome instead of starting twice.
func (a *V2FlowActivities) V2FlowBegin(ctx context.Context, req V2FlowBeginRequest) (V2FlowSnapshot, error) {
	if a.Desk == nil {
		return V2FlowSnapshot{}, errV2FlowUnavailable
	}
	order, _, err := a.Desk.Load(req.Order)
	if err != nil {
		return V2FlowSnapshot{}, errV2FlowUnavailable
	}
	if order.Stage != V2StageApproved {
		return a.Desk.v2FlowSnapshotFor(req.Order)
	}
	if _, err = v2CurrentGrant(order, a.Desk.Now()); err != nil {
		return a.Desk.v2FlowSnapshotFor(req.Order)
	}
	caps, err := a.Desk.ActivationCapabilities()
	if err != nil {
		return V2FlowSnapshot{}, errV2FlowUnavailable
	}
	if err = caps.Require(V2CapabilityProtectedAttempt); err != nil {
		return V2FlowSnapshot{}, err
	}
	var decisionState V2DecisionState
	_ = order.Unit(v2DecisionUnit, &decisionState)
	decisionState.init()
	dispatch, pending := v2FlowPendingStart(order, decisionState, a.Desk.Now())
	if !pending {
		return a.Desk.v2FlowSnapshotFor(req.Order)
	}
	at := req.At.UTC()
	if at.IsZero() {
		return V2FlowSnapshot{}, errV2FlowUnavailable
	}
	event, eventErr := NewV2Event("flow_start", "coordinator", a.Desk.Project(), at, map[string]string{"dispatch": dispatch.EventID})
	if eventErr != nil {
		return V2FlowSnapshot{}, errV2FlowUnavailable
	}
	if eventErr = event.WithEventID("flow-start-" + strings.TrimPrefix(digestOf(dispatch.EventID), "sha256:")[:32]); eventErr != nil {
		return V2FlowSnapshot{}, errV2FlowUnavailable
	}
	_, err = a.Desk.Update(order.ID, event, func(current *V2Order) (string, error) {
		if current.Stage != V2StageApproved {
			return "already-started", nil
		}
		var state V2DecisionState
		if err = current.Unit(v2DecisionUnit, &state); err != nil {
			return "", err
		}
		state.init()
		changed := false
		for id, recorded := range state.Dispatch {
			if recorded.EventID == dispatch.EventID && recorded.Status == "pending" {
				recorded.Status = "started"
				state.Dispatch[id] = recorded
				changed = true
			}
		}
		if !changed {
			return "", errors.New("V2 start request is no longer pending")
		}
		if err = current.PutUnit(v2DecisionUnit, state); err != nil {
			return "", err
		}
		return "started", current.Transition(V2StageRunning, "coordinator started", event)
	})
	if err != nil && !errors.Is(err, errV2Conflict) {
		return V2FlowSnapshot{}, errors.New("V2 start is unavailable")
	}
	return a.Desk.v2FlowSnapshotFor(req.Order)
}

// V2FlowAdmit admits the next ready attempts and reserves their project
// ceilings. An attempt whose ceiling cannot be reserved is cancelled before any
// work starts, so the journal never carries an unfunded claim.
func (a *V2FlowActivities) V2FlowAdmit(ctx context.Context, req V2FlowAdmitRequest) (V2FlowAdmission, error) {
	var admission V2FlowAdmission
	if a.Desk == nil {
		return admission, errV2FlowUnavailable
	}
	caps, err := a.Desk.ActivationCapabilities()
	if err != nil {
		return admission, errV2FlowUnavailable
	}
	if err = caps.Require(V2CapabilityProtectedAttempt); err != nil {
		return admission, err
	}
	at := req.At.UTC()
	if at.IsZero() {
		return admission, errV2FlowUnavailable
	}
	event, err := NewV2Event("admit", "coordinator", a.Desk.Project(), at, map[string]string{"seed": req.Seed})
	if err != nil {
		return admission, errV2FlowUnavailable
	}
	if err = event.WithEventID(v2FlowEventID("admit", req.Seed)); err != nil {
		return admission, errV2FlowUnavailable
	}
	attempts, admitErr := a.Desk.V2AdmitAttempts(req.Order, event)
	err = admitErr
	if err != nil {
		snapshot, snapErr := a.Desk.v2FlowSnapshotFor(req.Order)
		if snapErr != nil {
			return admission, errV2FlowUnavailable
		}
		admission.Snapshot = snapshot
		admission.Reason = v2FlowAdmitReason(err)
		return admission, nil
	}
	for _, attempt := range attempts {
		if a.Budget == nil {
			continue
		}
		ref := v2FlowAttemptRef(attempt)
		if err = a.Budget.V2FundFlow(ctx, ref, req.Order); err != nil {
			// Reservation failed: close the admitted attempt before it can
			// start. It never ran, so no usage or cleanup is owed.
			cancelEvent := a.Desk.v2InternalEvent("cancel", attempt.ID, map[string]string{"attempt": attempt.ID, "reason": v2FenceBudgetUnavailable})
			_, _ = a.Desk.V2CancelAttempt(req.Order, cancelEvent, V2AttemptCancellation{
				Attempt: attempt.ID, Cancel: attempt.Cancel, Reason: v2FenceBudgetUnavailable,
				Usage: V2AttemptUsage{Micros: 0, Receipt: v2NoUsageReceipt}, Cleanup: true,
			})
			snapshot, snapErr := a.Desk.v2FlowSnapshotFor(req.Order)
			if snapErr != nil {
				return admission, errV2FlowUnavailable
			}
			admission.Snapshot = snapshot
			admission.Reason = "budget"
			return admission, nil
		}
	}
	snapshot, err := a.Desk.v2FlowSnapshotFor(req.Order)
	if err != nil {
		return admission, errV2FlowUnavailable
	}
	admission.Snapshot = snapshot
	for _, attempt := range attempts {
		admission.Attempts = append(admission.Attempts, v2FlowAttemptRef(attempt))
	}
	return admission, nil
}

// v2FlowAdmitReason maps an admission refusal to a bounded reason. The journal's
// own error text never reaches Temporal.
func v2FlowAdmitReason(err error) string {
	text := err.Error()
	switch {
	case strings.Contains(text, "no V2 task is ready"):
		return "blocked"
	case strings.Contains(text, "saturated"):
		return "parallel"
	case strings.Contains(text, "exhausted"), strings.Contains(text, "insufficient"):
		return "limit"
	case strings.Contains(text, "not admitting"):
		return "blocked"
	default:
		return "unavailable"
	}
}

// V2FlowRunAttempt runs or recovers exactly one admitted attempt. The runner is
// idempotent by attempt identity; the activity wrapper never forwards a private
// failure detail.
func (a *V2FlowActivities) V2FlowRunAttempt(ctx context.Context, req V2FlowOutcomeRequest) (V2FlowOutcome, error) {
	if a.Desk != nil {
		caps, err := a.Desk.ActivationCapabilities()
		if err != nil {
			return V2FlowOutcome{}, errV2FlowUnavailable
		}
		if err = caps.Require(V2CapabilityProtectedAttempt); err != nil {
			return V2FlowOutcome{}, err
		}
		if err = caps.Require(V2CapabilityGuestCreation); err != nil {
			return V2FlowOutcome{}, err
		}
	}
	if a.Desk == nil || a.Attempts == nil {
		return V2FlowOutcome{}, errV2FlowUnavailable
	}
	hang := v2FlowHeartbeat(ctx)
	defer hang()
	out, err := a.Attempts.V2RunFlowAttempt(ctx, req)
	if err != nil {
		return V2FlowOutcome{}, errV2FlowUnavailable
	}
	out.Schema = v2FlowOutcomeSchema
	out.Order, out.Attempt = req.Order, req.Attempt
	return out, nil
}

// v2FlowHeartbeat records a heartbeat while a long attempt runs so a live
// worker keeps its claim and a dead one is detected.
func v2FlowHeartbeat(ctx context.Context) func() {
	return v2FlowHeartbeatEvery(ctx, 10*time.Second)
}

func v2FlowHeartbeatEvery(ctx context.Context, every time.Duration) func() {
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				if activity.IsActivity(ctx) {
					activity.RecordHeartbeat(ctx)
				}
			}
		}
	}()
	return func() {
		close(done)
		<-stopped
	}
}

// V2FlowHold records one bounded fence reason. A run that cannot authorize
// further work leaves a visible, durable hold instead of a silent stop.
func (a *V2FlowActivities) V2FlowHold(ctx context.Context, req V2FlowHoldRequest) error {
	if a.Desk == nil {
		return errV2FlowUnavailable
	}
	caps, err := a.Desk.ActivationCapabilities()
	if err != nil {
		return errV2FlowUnavailable
	}
	if err = caps.Require(V2CapabilityCancellation); err != nil {
		return err
	}
	fence := v2FlowFenceCode(req.Fence)
	// A repeated stop or fence is idempotent: the order already carries this
	// durable hold, so no second hold event with a new timestamp is needed.
	if order, _, loadErr := a.Desk.Load(req.Order); loadErr == nil {
		if v2FlowTerminal(order.Stage) || order.Hold == v2FlowHoldPrefix+fence {
			return nil
		}
	}
	at := req.At.UTC()
	if at.IsZero() {
		return errV2FlowUnavailable
	}
	event, err := NewV2Event("flow_hold", "coordinator", a.Desk.Project(), at, map[string]string{"fence": fence})
	if err != nil {
		return errV2FlowUnavailable
	}
	if err = event.WithEventID(v2FlowEventID("flow_hold", fence)); err != nil {
		return errV2FlowUnavailable
	}
	_, err = a.Desk.Update(req.Order, event, func(order *V2Order) (string, error) {
		if v2FlowTerminal(order.Stage) {
			return "terminal", nil
		}
		if order.Hold == "" {
			order.Hold = v2FlowHoldPrefix + fence
		}
		if order.Stage == V2StageHeld {
			return "held", nil
		}
		return "held", order.Transition(V2StageHeld, v2FlowHoldPrefix+fence, event)
	})
	if err != nil {
		return errV2FlowUnavailable
	}
	return nil
}

// v2FlowFenceCode keeps the journal hold on the closed reason set.
func v2FlowFenceCode(fence string) string {
	if slices.Contains(v2FlowFences, fence) {
		return fence
	}
	return v2FenceReconciliation
}

// V2FlowRouteGate routes one open checkpoint decision to its eligible owner.
// Routing only opens a decision; it grants no authority.
func (a *V2FlowActivities) V2FlowRouteGate(ctx context.Context, req V2FlowGateRequest) (V2FlowGateResult, error) {
	result := V2FlowGateResult{Order: req.Order, Checkpoint: req.Checkpoint}
	if a.Desk == nil {
		return result, errV2FlowUnavailable
	}
	caps, err := a.Desk.ActivationCapabilities()
	if err != nil {
		return result, errV2FlowUnavailable
	}
	if err = caps.Require(V2CapabilityDecision); err != nil {
		return result, err
	}
	subject, err := a.Desk.V2SampleSubject(req.Order, req.Checkpoint)
	if err != nil {
		result.Blocked = true
		return result, nil
	}
	result.Subject = digestOf(subject)
	at := req.At.UTC()
	if at.IsZero() {
		return result, errV2FlowUnavailable
	}
	event, err := NewV2Event(v2DecisionRoutes, "coordinator", a.Desk.Project(), at, subject)
	if err != nil {
		return result, errV2FlowUnavailable
	}
	if err = event.WithEventID(v2FlowEventID("route", digestOf(subject))); err != nil {
		return result, errV2FlowUnavailable
	}
	route, err := a.Desk.V2Route(ctx, a.Gates, req.Order, event, V2DecisionTarget{Purpose: chat.V2DecisionCheckpoint, Checkpoint: subject})
	switch {
	case err == nil:
	case errors.Is(err, errV2DecisionUnavailable):
		return result, errV2FlowUnavailable
	case errors.Is(err, errV2DecisionUnrouted):
		result.Routed = true
		result.Blocked = true
		return result, nil
	default:
		return result, errV2FlowUnavailable
	}
	result.Routed = true
	for _, delivery := range route.Deliveries {
		if delivery.Retired != "" || !delivery.Acknowledged.IsZero() {
			continue
		}
		if result.Deadline.IsZero() || delivery.Deadline.Before(result.Deadline) {
			result.Deadline = delivery.Deadline
		}
	}
	return result, nil
}

// V2FlowSeal requests one sealed candidate from the verification seam.
func (a *V2FlowActivities) V2FlowSeal(ctx context.Context, req V2FlowSealRequest) (V2FlowSealResult, error) {
	result := V2FlowSealResult{Order: req.Order}
	if a.Desk != nil {
		caps, err := a.Desk.ActivationCapabilities()
		if err != nil {
			return result, errV2FlowUnavailable
		}
		if err = caps.Require(V2CapabilityQualification); err != nil {
			return result, err
		}
	}
	if a.Qualify == nil {
		return result, fmt.Errorf("%w: qualification seam is not configured", ErrV2LifecycleUnavailable)
	}
	sealed, err := a.Qualify.V2SealFlow(ctx, req)
	if err != nil {
		return result, errV2FlowUnavailable
	}
	sealed.Order = req.Order
	return sealed, nil
}

// V2FlowTrial requests one candidate trial from the trial seam.
func (a *V2FlowActivities) V2FlowTrial(ctx context.Context, req V2FlowTrialRequest) (V2FlowTrialResult, error) {
	result := V2FlowTrialResult{Order: req.Order}
	if a.Desk != nil {
		caps, err := a.Desk.ActivationCapabilities()
		if err != nil {
			return result, errV2FlowUnavailable
		}
		if err = caps.Require(V2CapabilityTrial); err != nil {
			return result, err
		}
	}
	if a.Trial == nil {
		return result, fmt.Errorf("%w: trial seam is not configured", ErrV2LifecycleUnavailable)
	}
	opened, err := a.Trial.V2OpenFlowTrial(ctx, req)
	if err != nil {
		if errors.Is(err, ErrV2ActivationRefused) {
			return result, err
		}
		return result, fmt.Errorf("%w: %v", errV2FlowUnavailable, err)
	}
	opened.Order = req.Order
	return opened, nil
}

// V2FlowRecover probes claims, guests and usage. The default probe reads the
// V2 health surface, which reports an unavailable source as an alert instead of
// a clean result.
func (a *V2FlowActivities) V2FlowRecover(ctx context.Context, ref V2FlowRef) (V2FlowRecovery, error) {
	recovery := V2FlowRecovery{Order: ref.Order}
	if a.Desk == nil {
		return recovery, errV2FlowUnavailable
	}
	caps, err := a.Desk.ActivationCapabilities()
	if err != nil {
		return recovery, errV2FlowUnavailable
	}
	if err = caps.Require(V2CapabilityReconciliation); err != nil {
		return recovery, err
	}
	if a.Recover != nil {
		probe, err := a.Recover.V2ProbeFlow(ctx, ref.Order)
		if err != nil {
			return recovery, errV2FlowUnavailable
		}
		probe.Order, probe.Configured = ref.Order, true
		return probe, nil
	}
	probe := V2InventoryRecoveryProbe{Desk: a.Desk, StaleAfter: v2FlowRecoveryStale}
	if a.Guests != nil {
		source := a.Guests
		probe.Guests = func() ([]sandbox.Info, error) { return source(ctx) }
	}
	return probe.V2ProbeFlow(ctx, ref.Order)
}

// v2FlowCriticalAlerts keeps only the alerts that make new work unsafe. An
// unavailable measurement stays visible in the probe but does not by itself
// prove an unsafe effect.
func v2FlowCriticalAlerts(alerts []string) []string {
	critical := map[string]bool{
		V2AlertActivationInvalid: true,
		V2AlertInventoryMismatch: true,
		V2AlertBudgetUnavailable: true,
		V2AlertBudgetUnbalanced:  true,
		V2AlertBudgetExhausted:   true,
		V2AlertChargesUnknown:    true,
		V2AlertOrphanLease:       true,
		V2AlertOrphanGuest:       true,
		V2AlertGuestMissing:      true,
		V2AlertGuestUnknown:      true,
		V2AlertObserverStalled:   true,
		V2AlertCreationStalled:   true,
		V2AlertDecisionStateBad:  true,
		V2AlertDispatchMissing:   true,
		V2AlertStaleDispatch:     true,
		V2AlertOlderDecision:     true,
		V2AlertOlderGrant:        true,
		V2AlertAnchorMismatch:    true,
		V2AlertBalanceMismatch:   true,
	}
	var found []string
	for _, alert := range alerts {
		if critical[alert] {
			found = append(found, alert)
		}
	}
	slices.Sort(found)
	return found
}

// V2FlowReconcileClaims closes the journal-active attempts of a run that no
// longer exists. An unconfirmed claim is never proof that a retry is safe.
func (a *V2FlowActivities) V2FlowReconcileClaims(ctx context.Context, req V2FlowReconcileRequest) (V2FlowReconcileResult, error) {
	result := V2FlowReconcileResult{Order: req.Order}
	if a.Desk == nil {
		return result, errV2FlowUnavailable
	}
	caps, err := a.Desk.ActivationCapabilities()
	if err != nil {
		return result, errV2FlowUnavailable
	}
	if err = caps.Require(V2CapabilityReconciliation); err != nil {
		return result, err
	}
	order, _, err := a.Desk.Load(req.Order)
	if err != nil {
		return result, errV2FlowUnavailable
	}
	state, err := v2ExecutionState(&order)
	if err != nil {
		return result, errV2FlowUnavailable
	}
	ids := make([]string, 0, len(state.Attempts))
	for id, attempt := range state.Attempts {
		if attempt.Status == V2AttemptAdmitted || attempt.Status == V2AttemptRunning {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	for _, id := range ids {
		attempt := state.Attempts[id]
		event := a.Desk.v2InternalEvent("cancel", attempt.ID, map[string]string{"attempt": attempt.ID, "reason": "orchestrator-restarted"})
		settlement, cancelErr := a.Desk.V2CancelAttempt(req.Order, event, V2AttemptCancellation{
			Attempt: attempt.ID, Cancel: attempt.Cancel, Reason: "orchestrator-restarted",
			Usage: V2AttemptUsage{Micros: 0, Receipt: v2NoUsageReceipt}, Cleanup: false,
		})
		if cancelErr != nil || settlement.Status != V2AttemptCancelled {
			continue
		}
		result.Reconciled++
	}
	// Reconcile owned creation claims from authenticated provider inventory. A
	// unique owned guest binds its reservation; ambiguity or unavailable
	// inventory leaves every ceiling held.
	if a.Guests != nil {
		if infos, inventoryErr := a.Guests(ctx); inventoryErr == nil && len(infos) <= v2GuestInventoryMax {
			if latest, _, loadErr := a.Desk.Load(req.Order); loadErr == nil {
				if budget, budgetErr := v2OrderBudget(&latest); budgetErr == nil {
					var effects []string
					for _, claim := range budget.Claims {
						if claim.Kind != V2ClaimCreation ||
							claim.Status == V2FirstUseStarted || claim.Status == V2FirstUseClosed {
							continue
						}
						effects = append(effects, claim.EffectID)
					}
					slices.Sort(effects)
					effects = slices.Compact(effects)
					for _, effect := range effects {
						claim, reconcileErr := a.Desk.ReconcileCreation(req.Order, effect, infos, nil)
						if reconcileErr == nil && claim.Status == V2FirstUseStarted {
							result.Reconciled++
						}
					}
				}
			}
		}
	}
	return result, nil
}

// ── the event loop ──────────────────────────────────────────────────────────

// v2FlowChild is one live child workflow with its own cancellation handle.
type v2FlowChild struct {
	future  workflow.ChildWorkflowFuture
	cancel  workflow.CancelFunc
	attempt string
}

// v2FlowWorkflowState is the loop-local state that never crosses a continue-as-
// new boundary: live children and undrained outcomes.
type v2FlowWorkflowState struct {
	children map[string]*v2FlowChild
	outcomes []V2FlowOutcome
}

// V2OrderWorkflow is the V2 coordinator. It is bound to one order through the
// stable workflow id and derives every decision from the signed journal.
func V2OrderWorkflow(ctx workflow.Context, in V2FlowInput) error {
	info := workflow.GetInfo(ctx)
	if !orderName.MatchString(in.Order) || !orderName.MatchString(in.ExecutionQueue) ||
		info.WorkflowExecution.ID != V2OrderFlowID(in.Order) || in.ExecutionQueue == info.TaskQueueName {
		return errors.New("invalid V2 coordinator identity")
	}
	if in.VerificationQueue != "" && (!orderName.MatchString(in.VerificationQueue) ||
		in.VerificationQueue == info.TaskQueueName || in.VerificationQueue == in.ExecutionQueue) {
		return errors.New("invalid V2 coordinator verification queue")
	}
	commands := in.Commands
	if commands <= 0 {
		commands = v2FlowDefaultCommands
	}
	if commands > v2FlowMaxCommands {
		commands = v2FlowMaxCommands
	}
	state := &v2FlowWorkflowState{children: map[string]*v2FlowChild{}}
	wake := workflow.GetSignalChannel(ctx, V2FlowSignalName)

	// Reconcile claims, guests and usage from the journal on entry. A restart
	// never assumes that the previous process finished cleanly.
	var recovery V2FlowRecovery
	if err := v2FlowExecute(ctx, (*V2FlowActivities).V2FlowRecover, V2FlowRef{Order: in.Order}, &recovery); err != nil {
		if v2FlowCancelled(ctx) {
			return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
		}
		return v2FlowFence(ctx, in, state, v2FenceReconciliation)
	}
	commands--
	if recovery.Configured && !recovery.Healthy {
		return v2FlowFence(ctx, in, state, v2FenceReconciliation)
	}

	for {
		if v2FlowCancelled(ctx) {
			return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
		}
		at := workflow.Now(ctx).UTC()
		if commands <= v2FlowFinishReserveFor(commands) || info.GetContinueAsNewSuggested() {
			return v2FlowContinueAsNew(ctx, in, state, wake)
		}
		if drained := v2FlowDrain(ctx, state); drained > 0 {
			commands -= drained
		}
		fence, stop := v2FlowOutcomeFence(state)
		state.outcomes = nil
		if stop {
			return v2FlowFence(ctx, in, state, v2FenceUnreportedOutcome)
		}
		if fence != "" {
			if err := v2FlowSettle(ctx, state); err != nil && v2FlowCancelled(ctx) {
				return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
			}
			return v2FlowFence(ctx, in, state, fence)
		}

		var snap V2FlowSnapshot
		if err := v2FlowExecute(ctx, (*V2FlowActivities).V2FlowSnapshot, V2FlowRef{Order: in.Order}, &snap); err != nil {
			if v2FlowCancelled(ctx) {
				return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
			}
			return v2FlowFence(ctx, in, state, v2FenceJournalUnavailable)
		}
		commands--

		if snap.Terminal {
			return nil
		}
		if snap.Renewal {
			// The authority that admitted the work expired. Do not dispatch or
			// cancel authorized work: settle what runs, then ask the operator
			// for renewed authority.
			if err := v2FlowSettle(ctx, state); err != nil && v2FlowCancelled(ctx) {
				return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
			}
			return v2FlowFence(ctx, in, state, v2FenceAuthorityExpired)
		}
		if snap.expiredGate() {
			return v2FlowFence(ctx, in, state, v2FenceCheckpointExpired)
		}
		if len(snap.Uncertain) > 0 {
			return v2FlowFence(ctx, in, state, v2FenceReconciliation)
		}
		if len(snap.Active) > 0 && len(state.children) == 0 {
			// The journal claims an attempt but this run has no child for it.
			// The previous execution closed without a terminal report; settle
			// the claim as uncertain and require reconciliation.
			var reconciled V2FlowReconcileResult
			if err := v2FlowExecute(ctx, (*V2FlowActivities).V2FlowReconcileClaims, V2FlowReconcileRequest{Order: in.Order}, &reconciled); err != nil {
				if v2FlowCancelled(ctx) {
					return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
				}
				return v2FlowFence(ctx, in, state, v2FenceReconciliation)
			}
			commands--
			return v2FlowFence(ctx, in, state, v2FenceReconciliation)
		}
		if len(snap.Open) > 0 {
			v2FlowCancelRecorded(ctx, state, snap)
			routed := false
			for _, gate := range snap.Open {
				if gate.Routed {
					continue
				}
				var route V2FlowGateResult
				if err := v2FlowExecute(ctx, (*V2FlowActivities).V2FlowRouteGate, V2FlowGateRequest{Order: in.Order, Checkpoint: gate.Checkpoint, At: at}, &route); err != nil {
					if v2FlowCancelled(ctx) {
						return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
					}
					return v2FlowFence(ctx, in, state, v2FenceGateUnavailable)
				}
				commands--
				if route.Blocked {
					return v2FlowFence(ctx, in, state, v2FenceGateUnroutable)
				}
				routed = true
			}
			if routed {
				continue
			}
		}
		if in.Decision {
			if oneOf(snap.Stage, V2StageIntake, V2StageDraft, V2StageScopeReview, V2StageRunning,
				V2StageHeld, V2StageVerified, V2StageTrial, V2StageReview, V2StageReturned) {
				var lifecycle V2FlowLifecycleResult
				seed := v2FlowEventID("lifecycle", fmt.Sprintf("%s:%d", snap.Stage, snap.Revision))
				req := V2FlowLifecycleRequest{Order: in.Order, Seed: seed, At: at}
				if err := v2FlowExecute(ctx, (*V2FlowActivities).V2FlowLifecycle, req, &lifecycle); err != nil {
					if v2FlowCancelled(ctx) {
						return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
					}
					if errors.Is(err, ErrV2ActivationRefused) {
						return v2FlowFence(ctx, in, state, v2FencePlanningBlocked)
					}
					return v2FlowFence(ctx, in, state, v2FencePlanningUnavailable)
				}
				commands--
				if lifecycle.Changed {
					continue
				}
				if lifecycle.TrialsPending && oneOf(snap.Stage, V2StageVerified, V2StageTrial) && len(state.children) == 0 {
					fence, done, reload := v2FlowRunTrialSession(ctx, in, state, wake, &commands,
						v2FlowSealSeed(in.Order, snap.Generation, snap.Grant), snap.Candidate)
					if v2FlowCancelled(ctx) {
						return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
					}
					if fence != "" {
						return v2FlowFence(ctx, in, state, fence)
					}
					if reload {
						continue
					}
					if done {
						continue
					}
				}
				if snap.Stage != V2StageRunning || lifecycle.Held || snap.Held {
					deadline := workflow.Now(ctx).Add(v2FlowWake)
					if err := v2FlowWait(ctx, state, wake, deadline); err != nil {
						if v2FlowCancelled(ctx) {
							return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
						}
						return v2FlowFence(ctx, in, state, v2FenceJournalUnavailable)
					}
					commands--
					continue
				}
			}
		}
		if snap.Held && !in.Decision {
			if err := v2FlowWait(ctx, state, wake, snap.Wake); err != nil {
				if v2FlowCancelled(ctx) {
					return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
				}
				return v2FlowFence(ctx, in, state, v2FenceJournalUnavailable)
			}
			commands--
			continue
		}
		if !in.Decision && oneOf(snap.Stage, V2StageIntake, V2StageDraft, V2StageScopeReview) {
			var lifecycle V2FlowLifecycleResult
			seed := v2FlowEventID("lifecycle", fmt.Sprintf("%s:%d", snap.Stage, snap.Revision))
			req := V2FlowLifecycleRequest{Order: in.Order, Seed: seed, At: at}
			if err := v2FlowExecute(ctx, (*V2FlowActivities).V2FlowLifecycle, req, &lifecycle); err != nil {
				if v2FlowCancelled(ctx) {
					return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
				}
				if errors.Is(err, ErrV2ActivationRefused) {
					return v2FlowFence(ctx, in, state, v2FencePlanningBlocked)
				}
				return v2FlowFence(ctx, in, state, v2FencePlanningUnavailable)
			}
			commands--
			if lifecycle.Changed {
				continue
			}
		}
		if !in.Decision && v2FlowFinished(snap.Stage) {
			// Verification, trial, review and rework are separate units. The
			// execution loop stops once its work is complete.
			return nil
		}
		if !in.Decision && len(snap.Open) > 0 {
			if err := v2FlowWait(ctx, state, wake, snap.Wake); err != nil {
				if v2FlowCancelled(ctx) {
					return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
				}
				return v2FlowFence(ctx, in, state, v2FenceJournalUnavailable)
			}
			commands--
			continue
		}
		if !in.Decision && snap.Stage != V2StageRunning && snap.Stage != V2StageApproved && snap.Stage != V2StageTrial {
			// Planning and scope review are driven by their own units. Wait for
			// the journal's scope decision; the timer is the lost-signal path.
			if err := v2FlowWait(ctx, state, wake, time.Time{}); err != nil {
				if v2FlowCancelled(ctx) {
					return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
				}
				return v2FlowFence(ctx, in, state, v2FenceJournalUnavailable)
			}
			commands--
			continue
		}
		if snap.Stage == V2StageApproved {
			var begun V2FlowSnapshot
			if err := v2FlowExecute(ctx, (*V2FlowActivities).V2FlowBegin, V2FlowBeginRequest{Order: in.Order, At: at}, &begun); err != nil {
				if v2FlowCancelled(ctx) {
					return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
				}
				return v2FlowFence(ctx, in, state, v2FenceStartUnavailable)
			}
			commands--
			if begun.Stage != V2StageRunning {
				return v2FlowFence(ctx, in, state, v2FenceStartUnavailable)
			}
			continue
		}
		v2FlowCancelRecorded(ctx, state, snap)
		if snap.Ready > 0 && len(state.children) < snap.Parallel {
			var admitted V2FlowAdmission
			seed := v2FlowAdmitSeed(in.Order, snap.Generation, snap.Revision)
			if err := v2FlowExecute(ctx, (*V2FlowActivities).V2FlowAdmit, V2FlowAdmitRequest{Order: in.Order, Seed: seed, At: at}, &admitted); err != nil {
				if v2FlowCancelled(ctx) {
					return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
				}
				return v2FlowFence(ctx, in, state, v2FenceJournalUnavailable)
			}
			commands--
			switch admitted.Reason {
			case "":
				for _, ref := range admitted.Attempts {
					v2FlowStartChild(ctx, in, info.TaskQueueName, state, ref)
				}
				commands -= len(admitted.Attempts)
				continue
			case "limit":
				return v2FlowFence(ctx, in, state, v2FenceAllowanceExhausted)
			case "budget":
				return v2FlowFence(ctx, in, state, v2FenceBudgetUnavailable)
			case "parallel":
				// The journal disagrees with the in-flight count for one
				// iteration; reread after the next completion.
			default:
				// Nothing more can start now. Wait for a committed action.
			}
		}
		if !in.Decision && snap.Stage == V2StageTrial && len(state.children) == 0 {
			fence, done, reload := v2FlowRunTrialSession(ctx, in, state, wake, &commands,
				v2FlowSealSeed(in.Order, snap.Generation, snap.Grant), snap.Candidate)
			if v2FlowCancelled(ctx) {
				return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
			}
			if fence != "" {
				return v2FlowFence(ctx, in, state, fence)
			}
			if reload {
				continue
			}
			if done {
				return nil
			}
		}
		if snap.Tasks > 0 && snap.Credited >= snap.Tasks && len(state.children) == 0 {
			var sealed V2FlowSealResult
			if in.VerificationQueue != "" {
				// Split production qualification: coordinator prepare/reserve,
				// verification worker execution on its isolated queue, then
				// coordinator verify/import/seal/record/publish.
				var prepared V2FlowQualifPrepared
				if err := v2FlowExecute(ctx, (*V2FlowActivities).V2FlowQualifPrepare, V2FlowSealRequest{Order: in.Order, Seed: v2FlowSealSeed(in.Order, snap.Generation, snap.Grant)}, &prepared); err != nil {
					if v2FlowCancelled(ctx) {
						return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
					}
					if errors.Is(err, ErrV2ActivationRefused) {
						return v2FlowFence(ctx, in, state, v2FenceVerificationBlocked)
					}
					return v2FlowFence(ctx, in, state, v2FenceVerification)
				}
				commands--
				if !prepared.Configured || prepared.Order != in.Order || !orderName.MatchString(prepared.JobID) ||
					!orderV2QualifDigest(prepared.ManifestDigest) ||
					prepared.Request.Schema != OrderV2VerificationRequestSchema || prepared.Request.Order != in.Order ||
					prepared.Request.JobID != prepared.JobID || prepared.Request.ManifestDigest != prepared.ManifestDigest {
					return v2FlowFence(ctx, in, state, v2FenceVerificationBlocked)
				}
				var verified V2VerificationResult
				if err := v2FlowExecuteOnQueue(ctx, in.VerificationQueue, (*V2VerificationActivities).V2VerificationQualify, prepared.Request, &verified); err != nil {
					if v2FlowCancelled(ctx) {
						return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
					}
					return v2FlowFence(ctx, in, state, v2FenceVerification)
				}
				commands--
				if verified.Schema != OrderV2VerificationResultSchema || verified.Order != in.Order ||
					verified.JobID != prepared.JobID || verified.ManifestDigest != prepared.ManifestDigest ||
					!orderV2QualifDigest(verified.ResultDigest) {
					return v2FlowFence(ctx, in, state, v2FenceVerificationBlocked)
				}
				if err := v2FlowExecute(ctx, (*V2FlowActivities).V2FlowQualifRecord, V2FlowQualifRecordRequest{
					Schema: orderV2VerificationPreparedSchema, Order: in.Order, JobID: prepared.JobID,
					ManifestDigest: prepared.ManifestDigest, ResultDigest: verified.ResultDigest,
				}, &sealed); err != nil {
					if v2FlowCancelled(ctx) {
						return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
					}
					if errors.Is(err, ErrV2ActivationRefused) {
						return v2FlowFence(ctx, in, state, v2FenceVerificationBlocked)
					}
					return v2FlowFence(ctx, in, state, v2FenceVerification)
				}
				commands--
			} else {
				// Legacy library seam kept for existing workflow tests.
				if err := v2FlowExecute(ctx, (*V2FlowActivities).V2FlowSeal, V2FlowSealRequest{Order: in.Order, Seed: v2FlowSealSeed(in.Order, snap.Generation, snap.Grant)}, &sealed); err != nil {
					if v2FlowCancelled(ctx) {
						return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
					}
					return v2FlowFence(ctx, in, state, v2FenceVerification)
				}
				commands--
			}
			if !sealed.Configured {
				return v2FlowFence(ctx, in, state, v2FenceVerification)
			}
			if !sealed.Ready {
				return v2FlowFence(ctx, in, state, v2FenceVerificationBlocked)
			}
			if in.Decision {
				continue
			}
			fence, done, reload := v2FlowRunTrialSession(ctx, in, state, wake, &commands,
				v2FlowSealSeed(in.Order, snap.Generation, snap.Grant), sealed.Candidate)
			if v2FlowCancelled(ctx) {
				return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
			}
			if fence != "" {
				return v2FlowFence(ctx, in, state, fence)
			}
			if reload {
				continue
			}
			if done {
				return nil
			}
		}
		if err := v2FlowWait(ctx, state, wake, snap.Wake); err != nil {
			if v2FlowCancelled(ctx) {
				return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
			}
			return v2FlowFence(ctx, in, state, v2FenceJournalUnavailable)
		}
		commands--
	}
}

// v2FlowRunTrialSession drives the asynchronous trial protocol from the
// workflow: the coordinator V2FlowTrial activity either reports a prepared
// opaque job, dispatches it to the verification queue's V2VerificationTrial
// activity, records the returned digest through a follow-up V2FlowTrial call,
// or waits for an eligible reviewer's gateway trial begin wake. The legacy
// injected V2FlowTrial seam returns Opened immediately and completes here.
func v2FlowRunTrialSession(ctx workflow.Context, in V2FlowInput, state *v2FlowWorkflowState, wake workflow.ReceiveChannel, commands *int, seed, candidate string) (string, bool, bool) {
	var observation *V2VerificationTrialResult
	for {
		if v2FlowCancelled(ctx) {
			return v2FenceOperatorStop, false, false
		}
		if *commands <= 4 {
			return v2FenceTrialUnavailable, false, false
		}
		var trial V2FlowTrialResult
		req := V2FlowTrialRequest{Order: in.Order, Candidate: candidate, Seed: seed, Observation: observation}
		if err := v2FlowExecute(ctx, (*V2FlowActivities).V2FlowTrial, req, &trial); err != nil {
			if v2FlowCancelled(ctx) {
				return v2FenceOperatorStop, false, false
			}
			if errors.Is(err, ErrV2ActivationRefused) {
				return v2FenceTrialBlocked, false, false
			}
			if v2FlowTrialStageSuperseded(ctx, in.Order, commands) {
				return "", false, true
			}
			return v2FenceTrialUnavailable, false, false
		}
		*commands--
		observation = nil
		if !trial.Configured {
			if v2FlowTrialStageSuperseded(ctx, in.Order, commands) {
				return "", false, true
			}
			return v2FenceTrialUnavailable, false, false
		}
		if trial.Job != nil {
			if in.VerificationQueue == "" {
				return v2FenceTrialUnavailable, false, false
			}
			job := trial.Job
			if job.Order != in.Order || !orderName.MatchString(job.JobID) || !orderName.MatchString(job.Session) ||
				!orderV2QualifDigest(job.ManifestDigest) {
				return v2FenceTrialBlocked, false, false
			}
			var verified V2VerificationTrialResult
			if err := v2FlowExecuteOnQueue(ctx, in.VerificationQueue, (*V2VerificationActivities).V2VerificationTrial, job.Request(), &verified); err != nil {
				if v2FlowCancelled(ctx) {
					return v2FenceOperatorStop, false, false
				}
				if v2FlowTrialStageSuperseded(ctx, in.Order, commands) {
					return "", false, true
				}
				return v2FenceTrialBlocked, false, false
			}
			*commands--
			if verified.Schema != OrderV2VerificationTrialResultSchema || verified.Order != in.Order ||
				verified.JobID != job.JobID || verified.ManifestDigest != job.ManifestDigest ||
				!orderV2QualifDigest(verified.ResultDigest) {
				return v2FenceTrialBlocked, false, false
			}
			observation = &verified
			continue
		}
		if trial.Waiting {
			if err := v2FlowWait(ctx, state, wake, trial.Wake); err != nil {
				if v2FlowCancelled(ctx) {
					return v2FenceOperatorStop, false, false
				}
				return v2FenceJournalUnavailable, false, false
			}
			*commands--
			continue
		}
		if !trial.Opened {
			return v2FenceTrialBlocked, false, false
		}
		return "", true, false
	}
}

// v2FlowTrialStageSuperseded reads the journal after a trial activity cannot
// continue and reports whether a concurrent package decision (return, reject or
// accept) moved the order out of the trial-bearing stages. The caller reloads
// the snapshot and lets lifecycle handle that decision instead of fencing the
// workflow with trial-unavailable.
func v2FlowTrialStageSuperseded(ctx workflow.Context, order string, commands *int) bool {
	var fresh V2FlowSnapshot
	if err := v2FlowExecute(ctx, (*V2FlowActivities).V2FlowSnapshot, V2FlowRef{Order: order}, &fresh); err != nil {
		return false
	}
	*commands--
	return fresh.Stage != V2StageVerified && fresh.Stage != V2StageTrial
}

// v2FlowFinishReserveFor keeps room to finish inside the operator's command
// budget. A small budget shrinks the reserve so the run still does useful work
// before it continues as new.
func v2FlowFinishReserveFor(commands int) int {
	reserve := commands / 4
	if reserve > v2FlowFinishReserve {
		reserve = v2FlowFinishReserve
	}
	if reserve < 2 {
		reserve = 2
	}
	return reserve
}

// v2FlowExecute schedules one journal activity with the coordinator options.
// Journal activities are safe to retry (they recover a recorded receipt), so a
// transient store error does not fence the order.
func v2FlowExecute(ctx workflow.Context, fn any, arg any, out any) error {
	options := workflow.ActivityOptions{
		ScheduleToCloseTimeout: v2FlowActivityTimeout,
		WaitForCancellation:    true,
		RetryPolicy:            &temporal.RetryPolicy{InitialInterval: time.Second, MaximumAttempts: 3},
	}
	return workflow.ExecuteActivity(workflow.WithActivityOptions(ctx, options), fn, arg).Get(ctx, out)
}

// v2FlowExecuteOnQueue dispatches one activity to the isolated verification
// queue. Its bounded retry reuses the recorded job/result; first-use claims and
// output staging keep a retry from creating a second guest.
func v2FlowExecuteOnQueue(ctx workflow.Context, queue string, fn any, arg any, out any) error {
	options := workflow.ActivityOptions{
		TaskQueue:              queue,
		ScheduleToCloseTimeout: v2FlowAttemptTimeout,
		StartToCloseTimeout:    v2FlowAttemptTimeout,
		HeartbeatTimeout:       v2FlowAttemptHeartbeat,
		WaitForCancellation:    true,
		RetryPolicy:            &temporal.RetryPolicy{InitialInterval: 15 * time.Second, MaximumAttempts: 2},
	}
	return workflow.ExecuteActivity(workflow.WithActivityOptions(ctx, options), fn, arg).Get(ctx, out)
}

// v2FlowStartChild starts one admitted attempt as its own child workflow on the
// isolated execution queue.
func v2FlowStartChild(ctx workflow.Context, in V2FlowInput, control string, state *v2FlowWorkflowState, ref V2FlowAttemptRef) {
	if _, live := state.children[ref.ID]; live {
		return
	}
	childCtx, cancel := workflow.WithCancel(ctx)
	options := workflow.ChildWorkflowOptions{
		WorkflowID: V2AttemptFlowID(ref.ID), TaskQueue: in.ExecutionQueue,
		WaitForCancellation: true, WorkflowExecutionTimeout: v2FlowAttemptTimeout + time.Hour,
	}
	future := workflow.ExecuteChildWorkflow(workflow.WithChildOptions(childCtx, options), V2AttemptWorkflow, V2FlowAttemptJob{
		Order: in.Order, Attempt: ref.ID, Cancel: ref.Cancel, ControlQueue: control,
	})
	state.children[ref.ID] = &v2FlowChild{future: future, cancel: cancel, attempt: ref.ID}
}

// v2FlowDrain consumes every completed child. The journal remains the record of
// what the outcome was; the child result only says the report arrived.
func v2FlowDrain(ctx workflow.Context, state *v2FlowWorkflowState) int {
	ids := make([]string, 0, len(state.children))
	for id := range state.children {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	drained := 0
	for _, id := range ids {
		child := state.children[id]
		if !child.future.IsReady() {
			continue
		}
		var outcome V2FlowOutcome
		err := child.future.Get(ctx, &outcome)
		child.cancel()
		delete(state.children, id)
		drained++
		if err != nil || outcome.Attempt != id {
			state.outcomes = append(state.outcomes, V2FlowOutcome{Status: V2FlowOutcomeUnknown, Attempt: id})
			continue
		}
		state.outcomes = append(state.outcomes, outcome)
	}
	return drained
}

// v2FlowOutcomeFence turns the drained child outcomes into at most one fence.
func v2FlowOutcomeFence(state *v2FlowWorkflowState) (string, bool) {
	fence := ""
	for _, outcome := range state.outcomes {
		switch {
		case outcome.Status == V2FlowOutcomeUnknown:
			return "", true
		case outcome.Uncertain:
			fence = v2FenceReconciliation
		case outcome.Held && fence == "":
			fence = v2FenceRiskHold
		}
	}
	return fence, false
}

// v2FlowCancelRecorded requests cancellation of the children whose journal
// record was explicitly cancelled. A child that completed normally is left to
// report; cancelling it would turn a recorded result into an unknown outcome.
// Each child has its own cancel handle, so a sibling is unaffected.
func v2FlowCancelRecorded(ctx workflow.Context, state *v2FlowWorkflowState, snap V2FlowSnapshot) {
	if len(snap.Cancelled) == 0 {
		return
	}
	ids := make([]string, 0, len(state.children))
	for id := range state.children {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		child := state.children[id]
		if child.future.IsReady() || !slices.Contains(snap.Cancelled, id) {
			continue
		}
		child.cancel()
	}
}

// v2FlowWait blocks until a wake signal, a journal deadline or a child
// completes. It grants nothing: every path only causes another journal reread.
func v2FlowWait(ctx workflow.Context, state *v2FlowWorkflowState, wake workflow.ReceiveChannel, until time.Time) error {
	selector := workflow.NewSelector(ctx)
	if wake != nil {
		selector.AddReceive(wake, func(channel workflow.ReceiveChannel, _ bool) {
			var raw any
			channel.Receive(ctx, &raw)
		})
	}
	wait := v2FlowLongWake
	if !until.IsZero() {
		if remaining := until.Sub(workflow.Now(ctx)); remaining < wait {
			wait = remaining
		}
	}
	if wait <= 0 {
		wait = time.Second
	}
	selector.AddFuture(workflow.NewTimer(ctx, wait), func(workflow.Future) {})
	ids := make([]string, 0, len(state.children))
	for id := range state.children {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		selector.AddFuture(state.children[id].future, func(workflow.Future) {})
	}
	selector.Select(ctx)
	return nil
}

// v2FlowSettle waits for the in-flight children to report and drains their
// outcomes. Cancellation is separate: this only lets authorized work finish.
func v2FlowSettle(ctx workflow.Context, state *v2FlowWorkflowState) error {
	for len(state.children) > 0 {
		if v2FlowCancelled(ctx) {
			return errors.New("cancelled")
		}
		if v2FlowDrain(ctx, state) > 0 {
			continue
		}
		if err := v2FlowWait(ctx, state, nil, time.Time{}); err != nil {
			return err
		}
	}
	return nil
}

// v2FlowContinueAsNew bounds history: stop new dispatch, settle what runs,
// drain wake hints and carry only the compact input.
func v2FlowContinueAsNew(ctx workflow.Context, in V2FlowInput, state *v2FlowWorkflowState, wake workflow.ReceiveChannel) error {
	if err := v2FlowSettle(ctx, state); err != nil {
		return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
	}
	if v2FlowCancelled(ctx) {
		return v2FlowStopped(ctx, in, state, v2FenceOperatorStop)
	}
	// Drain hints: a reread after the new run starts supersedes all of them.
	for {
		var hint any
		if !wake.ReceiveAsync(&hint) {
			break
		}
	}
	next := V2FlowInput{Schema: v2FlowInputSchema, Order: in.Order, ExecutionQueue: in.ExecutionQueue, VerificationQueue: in.VerificationQueue, Decision: in.Decision}
	return workflow.NewContinueAsNewError(ctx, V2OrderWorkflowName, next)
}

// v2FlowFence stops new dispatch, settles outstanding children, records one
// bounded hold and ends the run. The journal, not Temporal, carries the reason
// an operator must reconcile.
func v2FlowFence(ctx workflow.Context, in V2FlowInput, state *v2FlowWorkflowState, fence string) error {
	fence = v2FlowFenceCode(fence)
	cleanup, cancel := workflow.NewDisconnectedContext(ctx)
	defer cancel()
	if err := v2FlowSettle(cleanup, state); err != nil {
		workflow.GetLogger(ctx).Warn("V2 order stopped before every child reported", "fence", fence)
	}
	if err := v2FlowExecute(cleanup, (*V2FlowActivities).V2FlowHold, V2FlowHoldRequest{Order: in.Order, Fence: fence, At: workflow.Now(ctx).UTC()}, nil); err != nil {
		workflow.GetLogger(ctx).Warn("V2 order hold was not recorded", "fence", fence)
		return errV2FlowFenced
	}
	workflow.GetLogger(ctx).Info("V2 order fenced", "fence", fence)
	return errV2FlowFenced
}

// v2FlowStopped handles an operator stop: fence first, cancel each child with
// its own handle, wait for the terminal reports, reconcile once and end the
// execution as cancelled.
func v2FlowStopped(ctx workflow.Context, in V2FlowInput, state *v2FlowWorkflowState, fence string) error {
	cleanup, cancel := workflow.NewDisconnectedContext(ctx)
	defer cancel()
	// Fence before cancellation so a fenced order never admits new work.
	holdErr := v2FlowExecute(cleanup, (*V2FlowActivities).V2FlowHold, V2FlowHoldRequest{Order: in.Order, Fence: v2FlowFenceCode(fence), At: workflow.Now(ctx).UTC()}, nil)
	ids := make([]string, 0, len(state.children))
	for id := range state.children {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		state.children[id].cancel()
	}
	// Wait for the terminal reports in the disconnected context so the
	// cancellation itself cannot skip reconciliation.
	reportCtx := cleanup
	for len(state.children) > 0 {
		if v2FlowDrain(reportCtx, state) > 0 {
			continue
		}
		if err := v2FlowWait(reportCtx, state, nil, time.Time{}); err != nil {
			break
		}
	}
	var recovery V2FlowRecovery
	_ = v2FlowExecute(cleanup, (*V2FlowActivities).V2FlowRecover, V2FlowRef{Order: in.Order}, &recovery)
	if holdErr != nil {
		workflow.GetLogger(ctx).Warn("V2 operator stop did not record its hold")
	}
	return temporal.NewCanceledError("V2 order stopped")
}

// v2FlowCancelled reports whether cancellation reached the workflow.
func v2FlowCancelled(ctx workflow.Context) bool {
	return ctx.Err() != nil
}

// v2FlowEventID derives a stable internal event id from an action and seed. It
// stays inside the orderName grammar the journal accepts.
func v2FlowEventID(action, seed string) string {
	return "flow-" + strings.TrimPrefix(digestOf([]string{action, seed}), "sha256:")[:48]
}

// v2FlowAdmitSeed derives a deterministic admission identity from the journal
// position: the same reread produces the same event id, so a retried activity
// settles the same attempts.
func v2FlowAdmitSeed(order string, generation, revision uint64) string {
	return fmt.Sprintf("%s/%d/%d", order, generation, revision)
}

// v2FlowSealSeed derives the verification/trial identity for one authority.
func v2FlowSealSeed(order string, generation uint64, grant string) string {
	return fmt.Sprintf("%s/%d/%s", order, generation, grant)
}

// ── child workflow ──────────────────────────────────────────────────────────

// V2FlowAttemptJob is the child workflow input. It names one attempt and the
// isolation queues; it carries no task text, patch or expectation.
type V2FlowAttemptJob struct {
	Order   string `json:"order"`
	Attempt string `json:"attempt"`
	Cancel  string `json:"cancel"`
	// ControlQueue runs the journal-writing attempt activity. The attempt
	// workflow keeps the execution queue; protected work and settlement stay on
	// the coordinator until the staging callout is split.
	ControlQueue string `json:"control_queue"`
}

// V2AttemptWorkflow runs one admitted attempt in a child of its own. It returns
// a compact outcome; an activity failure is reported as an unknown outcome and
// the parent reconciles rather than retrying an unproven effect.
func V2AttemptWorkflow(ctx workflow.Context, job V2FlowAttemptJob) (V2FlowOutcome, error) {
	info := workflow.GetInfo(ctx)
	if !orderName.MatchString(job.Order) || !orderName.MatchString(job.Attempt) ||
		info.ParentWorkflowExecution == nil || info.ParentWorkflowExecution.ID != V2OrderFlowID(job.Order) ||
		info.WorkflowExecution.ID != V2AttemptFlowID(job.Attempt) {
		return V2FlowOutcome{}, errors.New("missing parent grant")
	}
	options := workflow.ActivityOptions{
		TaskQueue:              job.ControlQueue,
		ScheduleToCloseTimeout: v2FlowAttemptTimeout,
		StartToCloseTimeout:    v2FlowAttemptTimeout,
		HeartbeatTimeout:       v2FlowAttemptHeartbeat,
		WaitForCancellation:    true,
		// One retry is allowed because the runner recovers the recorded
		// settlement by attempt identity before running anything again.
		RetryPolicy: &temporal.RetryPolicy{InitialInterval: 15 * time.Second, MaximumAttempts: 2},
	}
	ctx = workflow.WithActivityOptions(ctx, options)
	var outcome V2FlowOutcome
	err := workflow.ExecuteActivity(ctx, (&V2FlowActivities{}).V2FlowRunAttempt, V2FlowOutcomeRequest{Order: job.Order, Attempt: job.Attempt}).Get(ctx, &outcome)
	if err != nil {
		return V2FlowOutcome{Schema: v2FlowOutcomeSchema, Order: job.Order, Attempt: job.Attempt, Status: V2FlowOutcomeUnknown}, nil
	}
	return outcome, nil
}

// ── coordinator runner (default execution seam) ─────────────────────────────

// V2FlowRunner is the default attempt runner. It recovers a terminal journal
// settlement before running, and it fences an attempt that was claimed but has
// no terminal report instead of assuming a retry is safe.
type V2FlowRunner struct {
	Desk *V2Desk
	// Environment is the production seam: one trusted environment creates the
	// admitted guest, stages the approved projection and runs the pinned
	// installed harness, then confirms teardown. Settlement stays here.
	Environment V2AttemptEnvironmentFactory
	// Stage and Execute are the split test seams. Production wiring uses
	// Environment so the guest lifecycle is owned by one callout.
	Stage   func(attempt V2Attempt) (V2Stager, error)
	Execute func(attempt V2Attempt) (V2AttemptExecutor, error)
}

// V2RunFlowAttempt implements V2FlowAttemptRunner.
func (r V2FlowRunner) V2RunFlowAttempt(ctx context.Context, req V2FlowOutcomeRequest) (out V2FlowOutcome, err error) {
	out = V2FlowOutcome{Schema: v2FlowOutcomeSchema, Order: req.Order, Attempt: req.Attempt}
	if r.Desk == nil || (r.Environment == nil && (r.Stage == nil || r.Execute == nil)) {
		return out, errV2FlowUnavailable
	}
	attempt, err := r.Desk.v2FlowAttemptFor(req.Order, req.Attempt)
	if err != nil {
		return out, errV2FlowUnavailable
	}
	switch attempt.Status {
	case V2AttemptSucceeded, V2AttemptFailed, V2AttemptBlocked, V2AttemptCancelled, V2AttemptHeld, V2AttemptResolved:
		return v2FlowRecordedOutcome(attempt, true), nil
	case V2AttemptRunning:
		// A previous invocation held the claim but recorded no terminal report.
		// An empty packet proves the harness never received work, but a guest
		// may already have been created before packet binding, so cleanup is not
		// confirmed until reconciliation. A bound packet may have run, so both
		// crash states stay visibly uncertain.
		if attempt.Packet == "" {
			return r.v2FlowFailUnstarted(req)
		}
		return r.v2FlowFenceUnproven(req)
	case V2AttemptAdmitted:
	default:
		return out, errV2FlowUnavailable
	}
	var stager V2Stager
	var executor V2AttemptExecutor
	if r.Environment != nil {
		environment, openErr := r.Environment(ctx, attempt)
		if openErr != nil || environment == nil {
			return out, errV2FlowUnavailable
		}
		// The environment owns the guest even when staging or settlement fails
		// before V2RunAttempt takes its cleanup path. A release failure is
		// propagated instead of discarded so the activity boundary sees it.
		defer func() {
			if releaseErr := environment.V2Release(context.WithoutCancel(ctx)); releaseErr != nil {
				wrapped := fmt.Errorf("%w: %v", errV2FlowUnavailable, releaseErr)
				if err == nil {
					err = wrapped
				} else {
					err = errors.Join(err, wrapped)
				}
			}
		}()
		stager, executor = environment, v2FlowBoundPacket{inner: environment}
	} else {
		var stageErr, executeErr error
		stager, stageErr = r.Stage(attempt)
		if stageErr != nil || stager == nil {
			return out, errV2FlowUnavailable
		}
		executed, executeErr := r.Execute(attempt)
		if executeErr != nil || executed == nil {
			return out, errV2FlowUnavailable
		}
		executor = v2FlowBoundPacket{inner: executed}
	}
	settlement, err := r.Desk.V2RunAttempt(ctx, req.Order, req.Attempt, stager, executor)
	if err != nil {
		// The activity boundary replaces this detail with a bounded error; it
		// stays available to the trusted runner for its own diagnostics.
		return out, fmt.Errorf("%w: %v", errV2FlowUnavailable, err)
	}
	if settlement.Receipt.EventID == "" {
		return out, errV2FlowUnavailable
	}
	out.Status, out.Credited, out.Held, out.Uncertain = settlement.Status, settlement.Credited, settlement.Hold != "", settlement.Uncertain
	out.UsageMicros = settlement.Usage.Micros
	out.Digest = settlement.Receipt.EventDigest
	return out, nil
}

// v2FlowBoundPacket keeps the attempt's packet identity stable. v2BindPacket
// records the packet during the trusted stage; V2RunAttempt then recomputes it
// from the current remaining-limits state for the worker. A concurrent sibling
// settlement can move those derived counters, which would make the settle
// comparison reject a credited attempt. This wrapper accepts only the exact
// packet the coordinator itself recomputed and maps it to the digest the
// journal bound, so the settlement compares the recorded identity.
//
// FIXME: compute the packet once in v2BindPacket and hand that record to
// the executor; this wrapper then disappears.
type v2FlowBoundPacket struct {
	inner V2AttemptExecutor
}

func (e v2FlowBoundPacket) V2Execute(ctx context.Context, req V2AttemptExecution) (V2AttemptResult, error) {
	result, err := e.inner.V2Execute(ctx, req)
	if err != nil {
		return result, err
	}
	if req.Attempt.Packet != "" && result.Packet == req.Packet.Digest {
		result.Packet = req.Attempt.Packet
	}
	return result, nil
}

// v2FlowFailUnstarted settles a claim whose packet was never bound. The harness
// could not have run, but the claimant may have created a guest before binding
// failed, so cleanup is unconfirmed and the failure stays uncertain until
// reconciliation proves the guest is gone.
func (r V2FlowRunner) v2FlowFailUnstarted(req V2FlowOutcomeRequest) (V2FlowOutcome, error) {
	out := V2FlowOutcome{Schema: v2FlowOutcomeSchema, Order: req.Order, Attempt: req.Attempt}
	event := r.Desk.v2InternalEvent("settle", req.Attempt, map[string]string{"attempt": req.Attempt})
	settlement, err := r.Desk.V2SettleAttempt(req.Order, event, V2AttemptResult{
		Attempt: req.Attempt, Outcome: V2OutcomeFailure, Failure: "stage-failed",
		Observation: V2AttemptObservation{Receipt: digestOfBytes([]byte("attempt-failed")), Phases: []string{"agent"}, Cleanup: false},
		Usage:       V2AttemptUsage{Micros: 0, Receipt: v2NoUsageReceipt},
	})
	if err != nil {
		return out, errV2FlowUnavailable
	}
	out.Status, out.Credited, out.Uncertain = settlement.Status, false, settlement.Uncertain
	return out, nil
}

// v2FlowFenceUnproven settles an unproven claim as uncertain without crediting
// it and without a cleanup claim the journal cannot support.
func (r V2FlowRunner) v2FlowFenceUnproven(req V2FlowOutcomeRequest) (V2FlowOutcome, error) {
	out := V2FlowOutcome{Schema: v2FlowOutcomeSchema, Order: req.Order, Attempt: req.Attempt}
	attempt, err := r.Desk.v2FlowAttemptFor(req.Order, req.Attempt)
	if err != nil {
		return out, errV2FlowUnavailable
	}
	event := r.Desk.v2InternalEvent("cancel", attempt.ID, map[string]string{"attempt": attempt.ID, "reason": v2FenceAttemptUnreported})
	settlement, err := r.Desk.V2CancelAttempt(req.Order, event, V2AttemptCancellation{
		Attempt: attempt.ID, Cancel: attempt.Cancel, Reason: v2FenceAttemptUnreported,
		Usage: V2AttemptUsage{Micros: 0, Receipt: v2NoUsageReceipt}, Cleanup: false,
	})
	if err != nil {
		return out, errV2FlowUnavailable
	}
	out.Status, out.Credited, out.Uncertain = settlement.Status, false, settlement.Uncertain
	return out, nil
}

// v2FlowRecordedOutcome projects a terminal attempt for the workflow.
func v2FlowRecordedOutcome(attempt V2Attempt, recovered bool) V2FlowOutcome {
	return V2FlowOutcome{
		Schema: v2FlowOutcomeSchema, Order: attempt.Order, Attempt: attempt.ID,
		Status: attempt.Status, Credited: attempt.Status == V2AttemptSucceeded,
		Held: attempt.Status == V2AttemptHeld, Uncertain: attempt.Uncertain, Recovered: recovered,
		UsageMicros: attempt.Usage.Micros,
	}
}

// ── project-ledger seam ─────────────────────────────────────────────────────

// v2FlowDeskBudget reserves one attempt's phase ceiling in the committed
// project ledger before any work starts. Closing the reservation needs the
// observer's signed final measurement, which the meter integration supplies;
// until then the ceiling stays outstanding rather than being booked twice.
type v2FlowDeskBudget struct {
	desk *V2Desk
}

// V2FundFlow reserves the attempt's ceiling in the project ledger.
func (b v2FlowDeskBudget) V2FundFlow(_ context.Context, ref V2FlowAttemptRef, order string) error {
	if b.desk == nil {
		return errV2FlowUnavailable
	}
	policy, err := b.desk.BudgetPolicy()
	if err != nil {
		return err
	}
	attempt, err := b.desk.v2FlowAttemptFor(order, ref.ID)
	if err != nil {
		return err
	}
	if attempt.ReservedMicros <= 0 {
		return errors.New("V2 attempt has no funded ceiling")
	}
	_, err = b.desk.Reserve(V2ReserveRequest{
		Order: order, EffectID: attempt.ID, Phase: b.desk.v2FlowAttemptPhase(attempt),
		Lease: attempt.Lease, Account: policy.Account, Principal: "coordinator",
		Micros: attempt.ReservedMicros, At: b.desk.Now(),
	})
	return err
}

// ── production worker wiring ────────────────────────────────────────────────

// v2FlowAttemptRunner builds the attempt seam from explicit host dependencies.
// Tests inject a fake provider and harness through the same constructor the
// shipped worker uses.
func v2FlowAttemptRunner(deps V2AttemptHostDeps) (V2FlowRunner, error) {
	factory, err := NewV2AttemptEnvironmentFactory(deps)
	if err != nil {
		return V2FlowRunner{}, err
	}
	return V2FlowRunner{Desk: deps.Desk, Environment: factory}, nil
}

// v2FlowDefaultAttemptHost builds the shipped execution dependencies: the
// admitted Cube provider with its creation guard, the pinned harness registry,
// the projection provider over registered local mirrors, and the observer meter
// carried by the order policy.
func v2FlowDefaultAttemptHost(cfg Config, desk *V2Desk) (V2AttemptHostDeps, error) {
	var deps V2AttemptHostDeps
	guard := NewV2CreateGuard()
	provider, err := cube.New(cfg.Cube, cube.WithCreateGuard(guard.Check))
	if err != nil {
		return deps, errors.New("V2 execution requires a reachable admitted Cube provider")
	}
	harnesses, err := cfg.BuildHarnesses()
	if err != nil {
		return deps, err
	}
	repos := repository.New(cfg.Repositories.Allowed, repository.WithLocalPaths(cfg.Repositories.LocalPaths))
	return V2AttemptHostDeps{
		Desk: desk, Config: cfg, Provider: provider, Repos: repos, Harnesses: harnesses, Guard: guard,
		RequireFundingSettlement: true, SettleFunds: v2FlowFundSettlement(desk),
	}, nil
}

// v2FlowFundSettlement books the observer's signed measurement in the project
// ledger. The reservation stores the attempt lease token verbatim, so the token
// is the canonical binding and the meter proves it.
func v2FlowFundSettlement(desk *V2Desk) func(context.Context, string, V2Attempt, OrderUsage) error {
	return func(_ context.Context, orderID string, attempt V2Attempt, usage OrderUsage) error {
		_, err := desk.Settle(V2Settlement{
			Order: orderID, EffectID: attempt.ID, Final: true,
			Usage: &usage, LeaseToken: attempt.Lease, Model: desk.Policy().Runtime.Model,
		})
		return err
	}
}

// v2FlowWorkerWiring assembles the coordinator activity set exactly as the
// shipped worker does. Protected mode wires the full attempt host. Shadow and
// drain do not wire protected attempts; their activities consult the shared
// activation capabilities and explicitly refuse protected effects instead of
// treating a nil seam as the mode behavior.
func v2FlowWorkerWiring(cfg Config, desk *V2Desk, host V2AttemptHostDeps) (*V2FlowActivities, error) {
	acts := &V2FlowActivities{Desk: desk, Budget: v2FlowDeskBudget{desk: desk}}
	acts.Trial = &v2FlowProductionTrial{Desk: desk}
	gate, err := v2FlowAuthority(cfg)
	if err != nil {
		return nil, err
	}
	acts.Gates = gate
	caps, err := desk.ActivationCapabilities()
	if err != nil {
		return nil, err
	}
	if !caps.Allows(V2CapabilityProtectedAttempt) {
		acts.Guests = v2LazyInventorySource(cfg)
		if desk != nil && desk.hasV2Profile() && strings.TrimSpace(cfg.Cube.APIURL) != "" && strings.TrimSpace(cfg.Cube.TemplateID) != "" {
			planner, planErr := NewV2ProductionLifecyclePlanner(cfg, desk)
			if planErr != nil {
				return nil, planErr
			}
			acts.Lifecycle = planner
		}
		return acts, nil
	}
	host.Desk, host.Config = desk, cfg
	runner, err := v2FlowAttemptRunner(host)
	if err != nil {
		return nil, err
	}
	if host.Provider != nil {
		acts.Guests = host.Provider.List
	} else {
		acts.Guests = v2LazyInventorySource(cfg)
	}
	acts.Attempts = runner
	if desk != nil && desk.hasV2Profile() && strings.TrimSpace(cfg.Cube.APIURL) != "" && strings.TrimSpace(cfg.Cube.TemplateID) != "" {
		planner, planErr := NewV2ProductionLifecyclePlanner(cfg, desk)
		if planErr != nil {
			return nil, planErr
		}
		acts.Lifecycle = planner
	}
	return acts, nil
}

// ── worker registration ─────────────────────────────────────────────────────

// v2FlowRegistrar is the narrow worker surface registration needs. The
// Temporal worker.Worker satisfies it; tests record the exact names registered
// for one role.
type v2FlowRegistrar interface {
	RegisterWorkflowWithOptions(workflow any, options workflow.RegisterOptions)
	RegisterActivityWithOptions(activity any, options activity.RegisterOptions)
}

// registerWorker installs the activities and workflows for one V2 role. It is
// deliberately unexported: an activity struct must expose only activity methods
// so a wholesale registration cannot pick up a non-activity method. It returns
// an error for a role whose registration is not configured yet so no poller
// starts for it.
func (a *V2FlowActivities) registerWorker(w v2FlowRegistrar, role string) error {
	switch role {
	case V2RoleCoordinator:
		v2FlowRegisterCoordinator(a, w)
	case V2RoleExecution:
		v2FlowRegisterExecution(w)
	case V2RoleVerification:
		// Verification activity registration is supplied by the verification
		// and trial units. The queue stays reserved and fails closed.
		return fmt.Errorf("%w: verification worker activity registration is not configured", ErrV2LifecycleUnavailable)
	default:
		return errors.New("unknown V2 worker role")
	}
	return nil
}

// v2FlowRegisterCoordinator registers the coordinator workflow and all of its
// journal/lifecycle activities. Attempt workflows are registered here too so
// one coordinator deployment serves the whole loop.
func v2FlowRegisterCoordinator(a *V2FlowActivities, w v2FlowRegistrar) {
	w.RegisterWorkflowWithOptions(V2OrderWorkflow, workflow.RegisterOptions{Name: V2OrderWorkflowName})
	w.RegisterWorkflowWithOptions(V2AttemptWorkflow, workflow.RegisterOptions{Name: V2AttemptWorkflowName})
	w.RegisterActivityWithOptions(a.V2FlowSnapshot, activity.RegisterOptions{Name: "V2FlowSnapshot"})
	w.RegisterActivityWithOptions(a.V2FlowBegin, activity.RegisterOptions{Name: "V2FlowBegin"})
	w.RegisterActivityWithOptions(a.V2FlowAdmit, activity.RegisterOptions{Name: "V2FlowAdmit"})
	w.RegisterActivityWithOptions(a.V2FlowRunAttempt, activity.RegisterOptions{Name: "V2FlowRunAttempt"})
	w.RegisterActivityWithOptions(a.V2FlowHold, activity.RegisterOptions{Name: "V2FlowHold"})
	w.RegisterActivityWithOptions(a.V2FlowRouteGate, activity.RegisterOptions{Name: "V2FlowRouteGate"})
	w.RegisterActivityWithOptions(a.V2FlowSeal, activity.RegisterOptions{Name: "V2FlowSeal"})
	w.RegisterActivityWithOptions(a.V2FlowQualifPrepare, activity.RegisterOptions{Name: "V2FlowQualifPrepare"})
	w.RegisterActivityWithOptions(a.V2FlowQualifRecord, activity.RegisterOptions{Name: "V2FlowQualifRecord"})
	w.RegisterActivityWithOptions(a.V2FlowTrial, activity.RegisterOptions{Name: "V2FlowTrial"})
	w.RegisterActivityWithOptions(a.V2FlowRecover, activity.RegisterOptions{Name: "V2FlowRecover"})
	w.RegisterActivityWithOptions(a.V2FlowReconcileClaims, activity.RegisterOptions{Name: "V2FlowReconcileClaims"})
	w.RegisterActivityWithOptions(a.V2FlowLifecycle, activity.RegisterOptions{Name: "V2FlowLifecycle"})
}

// v2FlowRegisterExecution registers only the attempt workflow. The execution
// role holds no journal key and therefore no activity that writes it.
func v2FlowRegisterExecution(w v2FlowRegistrar) {
	w.RegisterWorkflowWithOptions(V2AttemptWorkflow, workflow.RegisterOptions{Name: V2AttemptWorkflowName})
}

// RunV2OrderWorker serves one V2 role on its isolated queue. Every role,
// activation, queue, credential, mount and expected-environment check runs
// before a Temporal poller is registered. The verification role opens no
// journal desk and registers only verification worker activities.
func RunV2OrderWorker(ctx context.Context, cfg Config, role string) error {
	return runV2OrderWorker(ctx, cfg, role, nil)
}

func runV2OrderWorker(ctx context.Context, cfg Config, role string, activities *V2FlowActivities) error {
	if err := cfg.ValidateV2Worker(role); err != nil {
		return err
	}
	if cfg.Lifecycle.Enabled || cfg.ForgeConnector.Enabled || cfg.ForgeConnector.GitHub.Enabled || cfg.Evidence.Enabled {
		return errors.New("V2 order workers must not carry delivery capabilities")
	}
	queues, err := cfg.V2Queues()
	if err != nil {
		return err
	}
	if mode := os.Getenv("ESF_EXPECT_V2_MODE"); mode != "" && mode != cfg.Orders.V2Mode {
		return errors.New("unexpected V2 orders mode")
	}
	if queue := os.Getenv("ESF_EXPECT_V2_QUEUE"); queue != "" && queue != queues.Coordinator {
		return errors.New("unexpected V2 coordinator queue")
	}
	if queue := os.Getenv("ESF_EXPECT_V2_EXECUTION_QUEUE"); queue != "" && queue != queues.Execution {
		return errors.New("unexpected V2 execution queue")
	}
	if queue := os.Getenv("ESF_EXPECT_V2_VERIFICATION_QUEUE"); queue != "" && queue != queues.Verification {
		return errors.New("unexpected V2 verification queue")
	}
	if role == V2RoleVerification {
		return runV2VerificationWorker(ctx, cfg, queues)
	}
	writer := role == V2RoleCoordinator
	var desk *V2Desk
	if writer {
		desk, err = OpenV2OrderDesk(cfg, writer)
		if err != nil {
			return err
		}
		if project := os.Getenv("ESF_EXPECT_ORDER_PROJECT"); project != "" && project != desk.Project() {
			return errors.New("unexpected order project")
		}
		if strings.TrimSpace(cfg.Orders.V2ProfileFile) == "" {
			return errors.New("V2 coordinator requires orders.v2_profile_file")
		}
	}
	acts := activities
	if acts == nil {
		if role == V2RoleExecution {
			// The execution role holds no journal key and registers only the
			// attempt workflow; journal-write settlement stays on the
			// coordinator queue defined by V2FlowAttemptJob.ControlQueue. It
			// opens no V2 desk and mounts no policy, data or audit volume.
			acts = &V2FlowActivities{}
		} else if cfg.Orders.V2Mode == V2Protected {
			host, hostErr := v2FlowDefaultAttemptHost(cfg, desk)
			if hostErr != nil {
				return hostErr
			}
			acts, err = v2FlowWorkerWiring(cfg, desk, host)
			if err != nil {
				return err
			}
		} else {
			acts, err = v2FlowWorkerWiring(cfg, desk, V2AttemptHostDeps{})
			if err != nil {
				return err
			}
		}
	}
	if acts.Desk == nil && desk != nil {
		acts.Desk = desk
	}
	var stopGateway func()
	if role == V2RoleCoordinator && cfg.Orders.V2CommandSocket != "" {
		stopGateway, err = startV2CommandSocket(ctx, cfg, desk)
		if err != nil {
			return err
		}
		defer stopGateway()
	}
	if role == V2RoleCoordinator && cfg.Orders.V2AdmissionSocket != "" {
		stopAdmission, admissionErr := startV2AdmissionSocket(ctx, cfg, desk)
		if admissionErr != nil {
			return admissionErr
		}
		defer stopAdmission()
	}
	if role == V2RoleCoordinator && cfg.Orders.V2TrialSocket != "" {
		stopTrial, trialErr := startV2TrialSocket(ctx, cfg, desk)
		if trialErr != nil {
			return trialErr
		}
		defer stopTrial()
	}
	c, err := NewTemporalClient(cfg, nil)
	if err != nil {
		return err
	}
	defer c.Close()
	queue := queues.Coordinator
	switch role {
	case V2RoleExecution:
		queue = queues.Execution
	case V2RoleVerification:
		queue = queues.Verification
	}
	w := worker.New(c, queue, worker.Options{WorkerStopTimeout: 2 * time.Minute})
	if err = acts.registerWorker(w, role); err != nil {
		return err
	}
	if err = w.Start(); err != nil {
		return err
	}
	defer w.Stop()
	if role == V2RoleCoordinator {
		// The committed-action wake-up: scan pending starts after a restart and
		// periodically, including orders with no workflow yet.
		go v2FlowScanLoop(ctx, desk, c, queues.Coordinator)
	}
	<-ctx.Done()
	return nil
}

// runV2VerificationWorker starts the dedicated credential-free verification
// worker on its isolated queue. It never opens a V2 desk/journal and rejects
// every forbidden role field before a Temporal poller is created.
func runV2VerificationWorker(ctx context.Context, cfg Config, queues V2QueueSet) error {
	acts, err := NewV2VerificationActivities(cfg)
	if err != nil {
		return err
	}
	if project := os.Getenv("ESF_EXPECT_ORDER_PROJECT"); project != "" && project != acts.project {
		return errors.New("unexpected order project")
	}
	c, err := NewTemporalClient(cfg, nil)
	if err != nil {
		return err
	}
	defer c.Close()
	w := worker.New(c, queues.Verification, worker.Options{WorkerStopTimeout: 2 * time.Minute})
	acts.registerWorker(w)
	if err = w.Start(); err != nil {
		return err
	}
	defer w.Stop()
	<-ctx.Done()
	return nil
}

// v2FlowAuthority builds the read-only permission surface checkpoint routing
// needs. Without it the coordinator refuses to route rather than guessing an
// eligible owner.
func v2FlowAuthority(cfg Config) (OrderAuthority, error) {
	if cfg.Orders.PermissionTokenFile == "" {
		return nil, nil
	}
	github := cfg.ForgeConnector.GitHub
	github.Enabled = true
	github.TokenFile = cfg.Orders.PermissionTokenFile
	return forge.NewGitHub(github)
}

// ── durable start and wake-up ───────────────────────────────────────────────

// V2FlowStart names one order whose journal permits a coordinator run.
type V2FlowStart struct {
	Order  string `json:"order"`
	Reason string `json:"reason"` // planning, scope, review, returned, dispatch, running or decision
}

// V2FlowStartResult reports one start attempt.
type V2FlowStartResult struct {
	Order      string `json:"order"`
	Started    bool   `json:"started,omitempty"`
	Reconciled bool   `json:"reconciled,omitempty"`
	Run        string `json:"run,omitempty"`
}

// V2FlowClient is the narrow Temporal client surface the coordinator needs. A
// client.Client satisfies it; tests use a fake.
type V2FlowClient interface {
	ExecuteWorkflow(ctx context.Context, options client.StartWorkflowOptions, workflow any, args ...any) (client.WorkflowRun, error)
	DescribeWorkflowExecution(ctx context.Context, workflowID, runID string) (*workflowservice.DescribeWorkflowExecutionResponse, error)
	CancelWorkflow(ctx context.Context, workflowID, runID string) error
}

// v2TrialHasPendingWork reports whether a Trial-stage order still needs the
// coordinator workflow. Once every required assignment has a clean receipt
// for the current candidate the trial stage is complete; restarting the
// workflow would just observe the same receipt again.
func (d *V2Desk) v2TrialHasPendingWork(order V2Order) bool {
	state, err := order.trialState()
	if err != nil {
		return true
	}
	assignments := d.v2TrialRequiredAssignments(order)
	if len(assignments) == 0 {
		if len(state.Sessions) == 0 {
			return true
		}
		for _, lease := range state.Sessions {
			if lease.State == V2TrialArtifactReady && !lease.Retired && lease.EndRequestedAt.IsZero() {
				return true
			}
		}
		return len(state.Receipts) == 0
	}
	current, ok, currentErr := order.CurrentCandidate()
	if currentErr != nil || !ok {
		return true
	}
	for _, assignment := range assignments {
		latest, found := v2TrialLatestLease(state, assignment.ID)
		if !found || latest.Retired || latest.State != V2TrialClosed || !latest.CleanupConfirmed ||
			latest.CandidateDigest != current.Digest {
			return true
		}
		receipt, hasReceipt := v2TrialReceipt(state, latest.Session)
		if !hasReceipt || receipt.Retired || !receipt.Teardown.Confirmed || receipt.CandidateDigest != current.Digest {
			return true
		}
		if _, roleErr := d.trialReviewer(assignment); roleErr != nil {
			return true
		}
	}
	return false
}

// FlowStarts scans durable V2 orders that still need a coordinator workflow.
// FlowStarts lists the orders whose journal permits a coordinator run. It reads
// only the signed journal; a live execution is a separate question the starter
// reconciles.
func (d *V2Desk) FlowStarts() ([]V2FlowStart, error) {
	entries, err := os.ReadDir(d.journal.root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	entries = slices.DeleteFunc(entries, func(entry os.DirEntry) bool { return !entry.IsDir() })
	slices.SortFunc(entries, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	now := d.Now()
	var starts []V2FlowStart
	for _, entry := range entries {
		var order V2Order
		if _, err = d.journal.load(entry.Name(), &order); err != nil {
			return nil, errors.New("V2 order journal is unreadable")
		}
		if order.Schema != V2Schema || order.ID != entry.Name() || order.Project != d.policy.Project {
			return nil, errors.New("mismatched V2 order project")
		}
		if v2FlowTerminal(order.Stage) || (v2FlowFinished(order.Stage) && !d.hasV2Profile()) {
			continue
		}
		var decisions V2DecisionState
		_ = order.Unit(v2DecisionUnit, &decisions)
		decisions.init()
		switch order.Stage {
		case V2StageIntake, V2StageDraft:
			// Planning and draft work resumes from the journal; a workflow with
			// no caller yet waits on the durable wake signal instead of being
			// fenced.
			starts = append(starts, V2FlowStart{Order: order.ID, Reason: "planning"})
		case V2StageScopeReview:
			starts = append(starts, V2FlowStart{Order: order.ID, Reason: "scope"})
		case V2StageReview:
			starts = append(starts, V2FlowStart{Order: order.ID, Reason: "review"})
		case V2StageReturned:
			starts = append(starts, V2FlowStart{Order: order.ID, Reason: "returned"})
		case V2StageApproved:
			if _, pending := v2FlowPendingStart(order, decisions, now); pending {
				starts = append(starts, V2FlowStart{Order: order.ID, Reason: "dispatch"})
			}
		case V2StageRunning:
			starts = append(starts, V2FlowStart{Order: order.ID, Reason: "running"})
		case V2StageVerified:
			if d.hasV2Profile() {
				reason := "review"
				if d.v2TrialHasPendingWork(order) {
					reason = "trial"
				}
				starts = append(starts, V2FlowStart{Order: order.ID, Reason: reason})
			}
		case V2StageTrial:
			if d.hasV2Profile() || d.v2TrialHasPendingWork(order) {
				starts = append(starts, V2FlowStart{Order: order.ID, Reason: "trial"})
			}
		case V2StageHeld:
			// A held order needs a run only while a current decision window is
			// open; an expired one waits for a fresh route and must not spin.
			if d.hasV2Profile() || v2FlowCurrentDelivery(decisions, now) {
				starts = append(starts, V2FlowStart{Order: order.ID, Reason: "decision"})
			}
		}
	}
	return starts, nil
}

// v2FlowCurrentDelivery reports an open, unexpired invitation.
func v2FlowCurrentDelivery(state V2DecisionState, now time.Time) bool {
	for _, delivery := range state.Deliveries {
		if delivery.Retired != "" || !delivery.Acknowledged.IsZero() {
			continue
		}
		if now.Before(delivery.Deadline) {
			return true
		}
	}
	return false
}

// v2FlowStartOrder starts one coordinator run under the stable workflow id. A
// duplicate start reconciles against the recorded execution instead of failing
// the scan: the recorded run already owns the order.
func (d *V2Desk) v2FlowStartOrder(ctx context.Context, flow V2FlowClient, queue, order string) (V2FlowStartResult, error) {
	result := V2FlowStartResult{Order: order}
	queues, queueErr := d.cfg.V2Queues()
	if flow == nil || queueErr != nil || !orderName.MatchString(queue) || queue != queues.Coordinator {
		return result, errors.New("V2 coordinator start is unavailable")
	}
	run, err := flow.ExecuteWorkflow(ctx, client.StartWorkflowOptions{
		ID: V2OrderFlowID(order), TaskQueue: queues.Coordinator,
		WorkflowIDReusePolicy:                    enumspb.WORKFLOW_ID_REUSE_POLICY_ALLOW_DUPLICATE,
		WorkflowIDConflictPolicy:                 enumspb.WORKFLOW_ID_CONFLICT_POLICY_FAIL,
		WorkflowExecutionErrorWhenAlreadyStarted: true,
	}, V2OrderWorkflowName, V2FlowInput{Schema: v2FlowInputSchema, Order: order, ExecutionQueue: queues.Execution, VerificationQueue: queues.Verification, Decision: true})
	if err == nil {
		result.Started = true
		if run != nil {
			result.Run = run.GetRunID()
		}
		return result, nil
	}
	var started *serviceerror.WorkflowExecutionAlreadyStarted
	if !errors.As(err, &started) {
		return result, errors.New("V2 coordinator start failed")
	}
	// A duplicate start is evidence of the recorded execution, not of a second
	// one. Confirm the recorded workflow is the V2 coordinator before treating
	// the reply as reconciled.
	info, describeErr := flow.DescribeWorkflowExecution(ctx, V2OrderFlowID(order), "")
	if describeErr != nil {
		var absent *serviceerror.NotFound
		if errors.As(describeErr, &absent) {
			// The previous run closed between the start and the describe. A new
			// run needs a fresh committed start request; the next scan retries.
			return result, errors.New("V2 coordinator execution was not observable")
		}
		return result, errors.New("V2 coordinator execution is unreadable")
	}
	execution := info.GetWorkflowExecutionInfo()
	if execution == nil || execution.GetType().GetName() != V2OrderWorkflowName || execution.GetExecution().GetWorkflowId() != V2OrderFlowID(order) {
		return result, errors.New("another workflow owns the V2 order id")
	}
	result.Reconciled = true
	result.Run = execution.GetExecution().GetRunId()
	return result, nil
}

// StartV2Flow starts or reconciles the coordinator for one order from the
// journal's committed start request.
func StartV2Flow(ctx context.Context, cfg Config, order string) (V2FlowStartResult, error) {
	var result V2FlowStartResult
	if err := validateV2Orders(cfg); err != nil {
		return result, err
	}
	queues, err := cfg.V2Queues()
	if err != nil {
		return result, err
	}
	desk, err := OpenV2OrderDesk(cfg, true)
	if err != nil {
		return result, err
	}
	c, err := NewTemporalClient(cfg, nil)
	if err != nil {
		return result, err
	}
	defer c.Close()
	return desk.v2FlowStartOrder(ctx, c, queues.Coordinator, order)
}

// ScanV2FlowStarts starts every order whose journal permits a run. It returns
// the per-order results so an operator command can show what happened.
func ScanV2FlowStarts(ctx context.Context, cfg Config) ([]V2FlowStartResult, error) {
	if err := validateV2Orders(cfg); err != nil {
		return nil, err
	}
	queues, err := cfg.V2Queues()
	if err != nil {
		return nil, err
	}
	desk, err := OpenV2OrderDesk(cfg, true)
	if err != nil {
		return nil, err
	}
	c, err := NewTemporalClient(cfg, nil)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return v2FlowScan(ctx, desk, c, queues.Coordinator)
}

// v2FlowScan starts the pending runs in stable order. A failure on one order is
// reported, never silently dropped, and does not hide the other starts.
func v2FlowScan(ctx context.Context, desk *V2Desk, flow V2FlowClient, queue string) ([]V2FlowStartResult, error) {
	starts, err := desk.FlowStarts()
	if err != nil {
		return nil, err
	}
	results := make([]V2FlowStartResult, 0, len(starts))
	var failures []string
	for _, start := range starts {
		result, err := desk.v2FlowStartOrder(ctx, flow, queue, start.Order)
		if err != nil {
			failures = append(failures, err.Error())
			// Report every pending order, including an independent failure, so
			// an operator sees the full scan result.
			results = append(results, V2FlowStartResult{Order: start.Order})
			continue
		}
		results = append(results, result)
	}
	if len(failures) > 0 {
		return results, fmt.Errorf("V2 coordinator scan: %d start(s) failed", len(failures))
	}
	return results, nil
}

// v2FlowScanLoop is the periodic durable wake-up in the coordinator worker.
func v2FlowScanLoop(ctx context.Context, desk *V2Desk, flow V2FlowClient, queue string) {
	ticker := time.NewTicker(v2FlowWake)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := v2FlowScan(ctx, desk, flow, queue); err != nil {
				// The scanner is an optimization; the journal keeps the start
				// request. Operators see the failure through health and can run
				// the explicit scan command.
				continue
			}
		}
	}
}

// V2FlowWakeClient is the narrow Temporal wake-up surface. A client.Client
// satisfies it; tests use a fake.
type V2FlowWakeClient interface {
	SignalWithStartWorkflow(ctx context.Context, workflowID string, signalName string, signalArg any, options client.StartWorkflowOptions, workflow any, workflowArgs ...any) (client.WorkflowRun, error)
}

// WakeV2Flow signals one coordinator to reread the journal. The signal grants
// no authority: it only prompts the journal reread the timer would reach.
func WakeV2Flow(ctx context.Context, cfg Config, order string) error {
	if err := validateV2Orders(cfg); err != nil {
		return err
	}
	if _, err := cfg.V2Queues(); err != nil {
		return err
	}
	c, err := NewTemporalClient(cfg, nil)
	if err != nil {
		return err
	}
	defer c.Close()
	return wakeV2FlowWith(ctx, cfg, order, c)
}

func wakeV2FlowWith(ctx context.Context, cfg Config, order string, flow V2FlowWakeClient) error {
	if err := validateV2Orders(cfg); err != nil {
		return err
	}
	queues, err := cfg.V2Queues()
	if err != nil {
		return err
	}
	if flow == nil {
		return errors.New("V2 wake-up is unavailable")
	}
	_, err = flow.SignalWithStartWorkflow(ctx, V2OrderFlowID(order), V2FlowSignalName, nil, client.StartWorkflowOptions{
		ID: V2OrderFlowID(order), TaskQueue: queues.Coordinator,
		WorkflowIDReusePolicy: enumspb.WORKFLOW_ID_REUSE_POLICY_ALLOW_DUPLICATE,
	}, V2OrderWorkflowName, V2FlowInput{Schema: v2FlowInputSchema, Order: order, ExecutionQueue: queues.Execution, VerificationQueue: queues.Verification, Decision: true})
	if err != nil {
		return errors.New("V2 wake-up is unavailable")
	}
	return nil
}

// V2FlowCanceller is the narrow Temporal cancellation surface used by stop.
type V2FlowCanceller interface {
	CancelWorkflow(ctx context.Context, workflowID, runID string) error
}

// fencedV2Stop records the durable operator-stop hold before any cancellation
// is requested.
func fencedV2Stop(ctx context.Context, cfg Config, order string) error {
	if err := validateV2Orders(cfg); err != nil {
		return err
	}
	desk, err := OpenV2OrderDesk(cfg, true)
	if err != nil {
		return err
	}
	acts := &V2FlowActivities{Desk: desk}
	if err = acts.V2FlowHold(ctx, V2FlowHoldRequest{Order: order, Fence: v2FenceOperatorStop, At: desk.Now()}); err != nil {
		return errors.New("V2 stop could not fence the order")
	}
	return nil
}

func cancelV2FlowWith(ctx context.Context, flow V2FlowCanceller, order string) error {
	if flow == nil {
		return errors.New("V2 stop could not request cancellation")
	}
	err := flow.CancelWorkflow(ctx, V2OrderFlowID(order), "")
	if err != nil {
		var absent *serviceerror.NotFound
		if !errors.As(err, &absent) {
			return errors.New("V2 stop could not request cancellation")
		}
	}
	return nil
}

// StopV2Flow fences the order before requesting cancellation, then waits for
// the terminal reports. A lost cancellation reply cannot make the order
// eligible for a later grant because the hold is already durable.
func StopV2Flow(ctx context.Context, cfg Config, order string) error {
	if err := fencedV2Stop(ctx, cfg, order); err != nil {
		return err
	}
	c, err := NewTemporalClient(cfg, nil)
	if err != nil {
		return err
	}
	defer c.Close()
	return cancelV2FlowWith(ctx, c, order)
}

// stopV2FlowWith is the test seam for the production stop order: the hold is
// recorded before the injected canceller runs.
func stopV2FlowWith(ctx context.Context, cfg Config, order string, flow V2FlowCanceller) error {
	if err := fencedV2Stop(ctx, cfg, order); err != nil {
		return err
	}
	return cancelV2FlowWith(ctx, flow, order)
}
