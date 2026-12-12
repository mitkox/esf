package factory

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// The change lifecycle is the factory's durable state machine for a unit of
// work from intake to a terminal outcome. It is stored on the Change record
// beside the legacy run-derived Status: the lifecycle is authoritative for what
// happened to the change, while Status keeps the older meaning for records and
// consumers that predate it.
//
// A legacy change (one written before the lifecycle existed) has no lifecycle
// block at all. Its Status remains the only state, DONE keeps its "a human
// approved the patch" meaning, and it never acquires lifecycle behaviour
// retroactively.

// ChangeStage is the class a lifecycle state belongs to. The class is derived
// from the state rather than configured independently, so the two can never
// disagree in a record this binary writes.
type ChangeStage string

const (
	// StagePreActivation covers intake, triage and spec review: the change is
	// known but no implementation activation exists yet.
	StagePreActivation ChangeStage = "PRE_ACTIVATION"
	// StageActive covers implementation through post-deploy verification.
	StageActive ChangeStage = "ACTIVE"
	// StageReconciling covers an ambiguous external result that must be
	// resolved before the lifecycle can continue.
	StageReconciling ChangeStage = "RECONCILING"
	// StageSuccessfulTerminal covers DEPLOYED, MERGED_NO_DEPLOY and ROLLED_BACK.
	StageSuccessfulTerminal ChangeStage = "SUCCESSFUL_TERMINAL"
	// StageRecoveryTerminal covers the states a change stops in without a
	// successful completion.
	StageRecoveryTerminal ChangeStage = "RECOVERY_TERMINAL"
	// StageLegacy marks a change with no lifecycle record; its state is the
	// legacy Status value.
	StageLegacy ChangeStage = "LEGACY"
	// StageUnknown marks a lifecycle state this binary does not recognise. It
	// is preserved and surfaced, never dropped or coerced.
	StageUnknown ChangeStage = "UNKNOWN"
)

// ChangeState is one durable lifecycle state.
type ChangeState string

const (
	// Pre-activation. A change can be saved in these states before its first
	// implementation activation.
	LifecycleIntake     ChangeState = "INTAKE"
	LifecycleTriaged    ChangeState = "TRIAGED"
	LifecycleSpecReview ChangeState = "SPEC_REVIEW"
	LifecycleReady      ChangeState = "READY"

	// Active and reconciling.
	LifecycleImplementing     ChangeState = "IMPLEMENTING"
	LifecycleVerifying        ChangeState = "VERIFYING"
	LifecycleReview           ChangeState = "REVIEW"
	LifecycleMergeReady       ChangeState = "MERGE_READY"
	LifecycleMerging          ChangeState = "MERGING"
	LifecycleMerged           ChangeState = "MERGED"
	LifecycleDeploying        ChangeState = "DEPLOYING"
	LifecyclePostDeployVerify ChangeState = "POST_DEPLOY_VERIFY"
	LifecycleReconciling      ChangeState = "RECONCILING"

	// Successful terminal states.
	LifecycleDeployed       ChangeState = "DEPLOYED"
	LifecycleMergedNoDeploy ChangeState = "MERGED_NO_DEPLOY"
	LifecycleRolledBack     ChangeState = "ROLLED_BACK"

	// Recovery terminal states.
	LifecycleRollbackFailed     ChangeState = "ROLLBACK_FAILED"
	LifecycleVerificationFailed ChangeState = "VERIFICATION_FAILED"
	LifecycleNeedsHuman         ChangeState = "NEEDS_HUMAN"
	LifecycleBlocked            ChangeState = "BLOCKED"
	LifecycleRejected           ChangeState = "REJECTED"
	LifecycleApprovalExpired    ChangeState = "APPROVAL_EXPIRED"
	LifecycleSuperseded         ChangeState = "SUPERSEDED"
	LifecycleAbandoned          ChangeState = "ABANDONED"
	LifecycleCancelled          ChangeState = "CANCELLED"
	LifecycleFailed             ChangeState = "FAILED"

	// Legacy display states. These are valid ChangeStatus values, never valid
	// lifecycle record values: a lifecycle record must not be rewritten with a
	// run-derived legacy state.
	LifecycleLegacyOpen     ChangeState = "OPEN"
	LifecycleLegacyInReview ChangeState = "IN_REVIEW"
	LifecycleLegacyDone     ChangeState = "DONE"
)

// changeStateStages is the single state-to-stage table. A state missing here is
// unknown by construction.
var changeStateStages = map[ChangeState]ChangeStage{
	LifecycleIntake:     StagePreActivation,
	LifecycleTriaged:    StagePreActivation,
	LifecycleSpecReview: StagePreActivation,
	LifecycleReady:      StagePreActivation,

	LifecycleImplementing:     StageActive,
	LifecycleVerifying:        StageActive,
	LifecycleReview:           StageActive,
	LifecycleMergeReady:       StageActive,
	LifecycleMerging:          StageActive,
	LifecycleMerged:           StageActive,
	LifecycleDeploying:        StageActive,
	LifecyclePostDeployVerify: StageActive,
	LifecycleReconciling:      StageReconciling,

	LifecycleDeployed:       StageSuccessfulTerminal,
	LifecycleMergedNoDeploy: StageSuccessfulTerminal,
	LifecycleRolledBack:     StageSuccessfulTerminal,

	LifecycleRollbackFailed:     StageRecoveryTerminal,
	LifecycleVerificationFailed: StageRecoveryTerminal,
	LifecycleNeedsHuman:         StageRecoveryTerminal,
	LifecycleBlocked:            StageRecoveryTerminal,
	LifecycleRejected:           StageRecoveryTerminal,
	LifecycleApprovalExpired:    StageRecoveryTerminal,
	LifecycleSuperseded:         StageRecoveryTerminal,
	LifecycleAbandoned:          StageRecoveryTerminal,
	LifecycleCancelled:          StageRecoveryTerminal,
	LifecycleFailed:             StageRecoveryTerminal,

	LifecycleLegacyOpen:     StageLegacy,
	LifecycleLegacyInReview: StageLegacy,
	LifecycleLegacyDone:     StageLegacy,
}

// allowedLifecycleTransitions is the only normal edge set. Operator reopen and
// supersede are separate audited transitions, and a legacy or unknown state is
// never a transition source or target.
var allowedLifecycleTransitions = map[ChangeState]map[ChangeState]bool{
	LifecycleIntake: {
		LifecycleTriaged: true, LifecycleRejected: true, LifecycleAbandoned: true,
		LifecycleCancelled: true, LifecycleBlocked: true, LifecycleFailed: true,
	},
	LifecycleTriaged: {
		LifecycleSpecReview: true, LifecycleReady: true, LifecycleRejected: true,
		LifecycleAbandoned: true, LifecycleCancelled: true, LifecycleBlocked: true, LifecycleFailed: true,
	},
	LifecycleSpecReview: {
		LifecycleReady: true, LifecycleRejected: true, LifecycleAbandoned: true,
		LifecycleCancelled: true, LifecycleBlocked: true, LifecycleFailed: true,
	},
	LifecycleReady: {
		LifecycleImplementing: true, LifecycleAbandoned: true, LifecycleCancelled: true,
		LifecycleBlocked: true, LifecycleFailed: true,
	},
	LifecycleImplementing: {
		LifecycleVerifying: true, LifecycleVerificationFailed: true, LifecycleNeedsHuman: true,
		LifecycleBlocked: true, LifecycleCancelled: true, LifecycleAbandoned: true, LifecycleFailed: true,
	},
	LifecycleVerifying: {
		LifecycleReview: true, LifecycleVerificationFailed: true, LifecycleNeedsHuman: true,
		LifecycleBlocked: true, LifecycleCancelled: true, LifecycleAbandoned: true, LifecycleFailed: true,
	},
	LifecycleReview: {
		// Authenticated CI runs against the published head during review.
		LifecycleMergeReady: true, LifecycleVerificationFailed: true,
		LifecycleRejected: true, LifecycleApprovalExpired: true,
		LifecycleNeedsHuman: true, LifecycleBlocked: true, LifecycleCancelled: true, LifecycleAbandoned: true, LifecycleFailed: true,
	},
	LifecycleMergeReady: {
		LifecycleMerging: true, LifecycleReview: true, LifecycleApprovalExpired: true,
		LifecycleNeedsHuman: true, LifecycleBlocked: true, LifecycleCancelled: true, LifecycleAbandoned: true, LifecycleFailed: true,
	},
	LifecycleMerging: {
		LifecycleMerged: true, LifecycleMergeReady: true, LifecycleReconciling: true,
		LifecycleNeedsHuman: true, LifecycleBlocked: true, LifecycleCancelled: true,
		LifecycleFailed: true,
	},
	LifecycleMerged: {
		LifecycleDeploying: true, LifecycleMergedNoDeploy: true, LifecycleReconciling: true,
		LifecycleCancelled: true, LifecycleNeedsHuman: true, LifecycleBlocked: true, LifecycleFailed: true,
	},
	LifecycleDeploying: {
		LifecyclePostDeployVerify: true, LifecycleReconciling: true, LifecycleRolledBack: true,
		LifecycleRollbackFailed: true, LifecycleNeedsHuman: true, LifecycleBlocked: true, LifecycleFailed: true,
	},
	LifecyclePostDeployVerify: {
		LifecycleDeployed: true, LifecycleReconciling: true, LifecycleRolledBack: true,
		LifecycleRollbackFailed: true, LifecycleNeedsHuman: true, LifecycleBlocked: true, LifecycleFailed: true,
	},
	LifecycleReconciling: {
		LifecycleMerged: true, LifecycleDeploying: true, LifecycleDeployed: true,
		LifecycleMergedNoDeploy: true, LifecycleRolledBack: true, LifecycleBlocked: true,
		LifecycleCancelled: true, LifecycleNeedsHuman: true, LifecycleFailed: true,
	},
}

// Valid reports whether s is a state this binary understands. Legacy display
// states count as valid so a reader can label them, but they are not valid
// lifecycle record values; ChangeLifecycle.Validate enforces that distinction.
func (s ChangeState) Valid() bool {
	_, ok := changeStateStages[s]
	return ok
}

// Stage returns the state class. An unrecognised state is StageUnknown rather
// than a zero value or an error, because display must not lose it.
func (s ChangeState) Stage() ChangeStage {
	if stage, ok := changeStateStages[s]; ok {
		return stage
	}
	return StageUnknown
}

// PreActivation reports whether a change in this state has not yet started an
// implementation activation.
func (s ChangeState) PreActivation() bool { return s.Stage() == StagePreActivation }

// Terminal reports whether this state ends the lifecycle. Reopening a
// reopenable terminal state is an audited operator transition; superseding is
// always available for a terminal change except when it is already superseded.
func (s ChangeState) Terminal() bool {
	switch s.Stage() {
	case StageSuccessfulTerminal, StageRecoveryTerminal:
		return true
	default:
		return false
	}
}

// Reopenable reports whether an operator may reopen a terminal state. A
// superseded change is not reopened: the superseding change is the live record.
func (s ChangeState) Reopenable() bool {
	if !s.Terminal() {
		return false
	}
	return s != LifecycleSuperseded
}

// ValidLifecycleTransition reports whether to is a legal normal edge from
// from. Reopen and supersede are not normal edges and are handled by their own
// audited methods.
func ValidLifecycleTransition(from, to ChangeState) bool {
	edges, ok := allowedLifecycleTransitions[from]
	if !ok {
		return false
	}
	return edges[to]
}

// LifecycleAction names the kind of transition recorded in the history.
type LifecycleAction string

const (
	// LifecycleActionCreate is the initial entry when the record is created.
	LifecycleActionCreate LifecycleAction = "CREATE"
	// LifecycleActionAdvance is a workflow-driven state edge.
	LifecycleActionAdvance LifecycleAction = "ADVANCE"
	// LifecycleActionReopen is an audited operator reopen.
	LifecycleActionReopen LifecycleAction = "REOPEN"
	// LifecycleActionSupersede is an audited operator supersede.
	LifecycleActionSupersede LifecycleAction = "SUPERSEDE"
)

// LifecycleTransition is one audited edge. The append-only history is part of
// the change evidence: it answers who moved the change, when, and why.
type LifecycleTransition struct {
	PriorEvidence *ChangeEvidence `json:"prior_evidence,omitempty"`
	From          ChangeState     `json:"from,omitempty"`
	To            ChangeState     `json:"to"`
	Action        LifecycleAction `json:"action"`
	Actor         string          `json:"actor,omitempty"`
	Reason        string          `json:"reason,omitempty"`
	At            time.Time       `json:"at"`
}

// LifecyclePrior preserves the state and reason a reopen or supersede moved
// away from. The full history remains in History; Prior is the operator-facing
// fact that the current state was produced by an exceptional transition.
type LifecyclePrior struct {
	Evidence *ChangeEvidence `json:"evidence,omitempty"`
	State    ChangeState     `json:"state"`
	Reason   string          `json:"reason,omitempty"`
	Actor    string          `json:"actor,omitempty"`
	At       time.Time       `json:"at"`
}

// ChangeSource records where a change request came from. Payload fields never
// select execution resources; this is attribution only.
type ChangeSource struct {
	Kind      string `json:"kind,omitempty"`
	ID        string `json:"id,omitempty"`
	Requester string `json:"requester,omitempty"`
}

// ChangeApproval is the durable, additive approval record shape. Approval
// validation belongs to the lifecycle workflow; this type only keeps the
// fact and its invalidation attached to the change.
type ChangeApproval struct {
	Actor              string     `json:"actor,omitempty"`
	Decision           string     `json:"decision,omitempty"`
	Channel            string     `json:"channel,omitempty"`
	ArtifactDigest     string     `json:"artifact_digest,omitempty"`
	ApprovedHead       string     `json:"approved_head,omitempty"`
	PolicyDigest       string     `json:"policy_digest,omitempty"`
	ApprovedAt         *time.Time `json:"approved_at,omitempty"`
	ExpiresAt          *time.Time `json:"expires_at,omitempty"`
	InvalidatedAt      *time.Time `json:"invalidated_at,omitempty"`
	InvalidationReason string     `json:"invalidation_reason,omitempty"`
}

// ChangeMerge records the merge receipt facts the lifecycle observed.
type ChangeMerge struct {
	OperationID string     `json:"operation_id,omitempty"`
	Commit      string     `json:"commit,omitempty"`
	Revision    string     `json:"revision,omitempty"`
	At          *time.Time `json:"at,omitempty"`
}

// ChangeDeploy records the deployment receipt facts the lifecycle observed.
type ChangeDeploy struct {
	OperationID   string     `json:"operation_id,omitempty"`
	Environment   string     `json:"environment,omitempty"`
	Target        string     `json:"target,omitempty"`
	Revision      string     `json:"revision,omitempty"`
	DeploymentID  string     `json:"deployment_id,omitempty"`
	Generation    string     `json:"generation,omitempty"`
	PriorRevision string     `json:"prior_revision,omitempty"`
	At            *time.Time `json:"at,omitempty"`
}

// ChangeRollback records a rollback receipt and its declared class.
type ChangeRollback struct {
	OperationID    string     `json:"operation_id,omitempty"`
	Class          string     `json:"class,omitempty"`
	TargetRevision string     `json:"target_revision,omitempty"`
	Reason         string     `json:"reason,omitempty"`
	At             *time.Time `json:"at,omitempty"`
}

// ChangeEvidence points at the signed change-level evidence bundle.
type ChangeEvidence struct {
	BundleDigest string `json:"bundle_digest,omitempty"`
	Path         string `json:"path,omitempty"`
	// KeyID is the stable fingerprint of the public key that signed the
	// bundle. KeyRef is the operator's stable label for that key. Both are
	// additive: a record written before they existed still loads, and the
	// signed bundle's own signature block remains authoritative.
	KeyID    string     `json:"key_id,omitempty"`
	KeyRef   string     `json:"key_ref,omitempty"`
	SignedAt *time.Time `json:"signed_at,omitempty"`
}

// ChangeLifecycle is the authoritative lifecycle record on a Change.
//
// Every field except state and time is additive and optional, so records
// written by older binaries load and records written by newer binaries remain
// readable. Standard JSON decoding does not preserve unknown fields across a
// read-modify-write, so a rolling upgrade is read-compatible, not
// unknown-field-preserving.
type ChangeLifecycle struct {
	Stage    ChangeStage `json:"stage,omitempty"`
	State    ChangeState `json:"state,omitempty"`
	WorkType string      `json:"work_type,omitempty"`
	RiskTier string      `json:"risk_tier,omitempty"`
	Sponsor  string      `json:"sponsor,omitempty"`

	Source    *ChangeSource    `json:"source,omitempty"`
	Approvals []ChangeApproval `json:"approvals,omitempty"`
	Merge     *ChangeMerge     `json:"merge,omitempty"`
	Deploy    *ChangeDeploy    `json:"deploy,omitempty"`
	Rollback  *ChangeRollback  `json:"rollback,omitempty"`
	Evidence  *ChangeEvidence  `json:"evidence,omitempty"`

	UpdatedAt time.Time `json:"updated_at,omitempty"`
	// History is append-only. Every normal edge, reopen and supersede lands
	// here with its actor and reason.
	History []LifecycleTransition `json:"history,omitempty"`
	// Prior preserves the state a reopen or supersede moved away from.
	Prior *LifecyclePrior `json:"prior,omitempty"`

	SupersededBy       string `json:"superseded_by,omitempty"`
	SupersededRevision string `json:"superseded_revision,omitempty"`
}

// NewChangeLifecycle returns a lifecycle record at intake.
func NewChangeLifecycle(now time.Time) ChangeLifecycle {
	at := now.UTC()
	return ChangeLifecycle{
		Stage:     StagePreActivation,
		State:     LifecycleIntake,
		UpdatedAt: at,
		History:   []LifecycleTransition{{To: LifecycleIntake, Action: LifecycleActionCreate, At: at}},
	}
}

// Validate rejects a lifecycle record that cannot be authoritative. An unknown
// state written by a newer binary is accepted; a legacy run-derived status is
// not, because storing it here would confuse the two meanings the model keeps
// apart.
func (l ChangeLifecycle) Validate() error {
	if l.State == "" {
		return errors.New("lifecycle: state is required")
	}
	if l.State.Stage() == StageLegacy {
		return fmt.Errorf("lifecycle: legacy status %q cannot be stored as a lifecycle state", l.State)
	}
	return nil
}

// AllowsNoActivations reports whether the record can legitimately exist before
// its first implementation activation. A change may be rejected, abandoned,
// blocked, cancelled or failed during intake, triage or spec review; those are
// real outcomes even though no run ever started. An active, reconciling or
// successful terminal state with no activation is inconsistent and is refused.
func (l ChangeLifecycle) AllowsNoActivations() bool {
	if !l.State.PreActivation() && !l.State.Terminal() {
		return false
	}
	for _, transition := range l.History {
		switch transition.To.Stage() {
		case StageActive, StageReconciling, StageSuccessfulTerminal:
			return false
		}
	}
	return true
}

// Advance applies one normal lifecycle edge. It is the only way workflow code
// should move a change between non-terminal states: an illegal edge leaves the
// record untouched.
func (l *ChangeLifecycle) Advance(to ChangeState, actor, reason string, now time.Time) error {
	if l == nil {
		return errors.New("lifecycle: no lifecycle record")
	}
	from := l.State
	if !ValidLifecycleTransition(from, to) {
		return fmt.Errorf("lifecycle: illegal transition %q -> %q", from, to)
	}
	l.record(from, to, LifecycleActionAdvance, actor, reason, now)
	return nil
}

// Reopen returns a reopenable terminal change to READY as an audited operator
// action. The prior state and the operator's reason are preserved.
func (l *ChangeLifecycle) Reopen(actor, reason string, now time.Time) error {
	if l == nil {
		return errors.New("lifecycle: no lifecycle record")
	}
	if !l.State.Terminal() {
		return fmt.Errorf("lifecycle: cannot reopen %q: it is not terminal", l.State)
	}
	if !l.State.Reopenable() {
		return fmt.Errorf("lifecycle: %q is not reopenable", l.State)
	}
	actor, reason = strings.TrimSpace(actor), strings.TrimSpace(reason)
	if actor == "" {
		return errors.New("lifecycle: reopen requires an actor")
	}
	if reason == "" {
		return errors.New("lifecycle: reopen requires a reason")
	}
	l.Prior = &LifecyclePrior{State: l.State, Reason: reason, Actor: actor, At: now.UTC(), Evidence: l.Evidence}
	l.record(l.State, LifecycleReady, LifecycleActionReopen, actor, reason, now)
	return nil
}

// Supersede marks a terminal change as replaced by a newer change and
// invalidates every approval that was still pending. The prior state and the
// operator's reason are preserved.
func (l *ChangeLifecycle) Supersede(supersededBy, revision, actor, reason string, now time.Time) error {
	if l == nil {
		return errors.New("lifecycle: no lifecycle record")
	}
	if !l.State.Terminal() {
		return fmt.Errorf("lifecycle: cannot supersede %q: it is not terminal", l.State)
	}
	if l.State == LifecycleSuperseded {
		return errors.New("lifecycle: change is already superseded")
	}
	supersededBy, revision = strings.TrimSpace(supersededBy), strings.TrimSpace(revision)
	actor, reason = strings.TrimSpace(actor), strings.TrimSpace(reason)
	if supersededBy == "" && revision == "" {
		return errors.New("lifecycle: supersede requires the superseding change or revision")
	}
	if actor == "" {
		return errors.New("lifecycle: supersede requires an actor")
	}
	if reason == "" {
		return errors.New("lifecycle: supersede requires a reason")
	}
	at := now.UTC()
	l.Prior = &LifecyclePrior{State: l.State, Reason: reason, Actor: actor, At: at, Evidence: l.Evidence}
	l.SupersededBy = supersededBy
	l.SupersededRevision = revision
	l.invalidateApprovals("superseded by "+strings.TrimSpace(supersededBy+" "+revision), at)
	l.record(l.State, LifecycleSuperseded, LifecycleActionSupersede, actor, reason, now)
	return nil
}

// record applies one already-authorized edge. The stage is derived from the
// target state so a record written here can never carry a contradictory class.
func (l *ChangeLifecycle) record(from, to ChangeState, action LifecycleAction, actor, reason string, now time.Time) {
	at := now.UTC()
	l.State = to
	l.Stage = to.Stage()
	l.UpdatedAt = at
	l.History = append(l.History, LifecycleTransition{
		From: from, To: to, Action: action, Actor: actor, Reason: reason, At: at,
		PriorEvidence: l.Evidence,
	})
	l.Evidence = nil
}

// invalidateApprovals marks every still-current approval as superseded. The
// approval is retained as evidence; only its authority is withdrawn.
func (l *ChangeLifecycle) invalidateApprovals(reason string, now time.Time) {
	for i := range l.Approvals {
		if l.Approvals[i].InvalidatedAt != nil {
			continue
		}
		at := now
		l.Approvals[i].InvalidatedAt = &at
		l.Approvals[i].InvalidationReason = reason
	}
}
