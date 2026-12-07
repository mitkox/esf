// Package deploy defines the provider-agnostic deployment contract and the
// generic HTTP deploy adapter.
//
// The package stays below internal/factory: it validates and transports
// deployment facts, but it never writes factory truth, never decides whether a
// change may ship, and never treats a provider acceptance as proof. The
// lifecycle maps a receipt onto durable change state.
//
// The contract is deliberately small:
//
//   - A Deployer declares its capabilities before a target may be enabled. The
//     required capabilities are idempotency-key acceptance, an operation-status
//     query, and an independent post-deploy observation. Rollback is a
//     separately declared capability.
//   - Every mutation carries a deterministic operation id as its idempotency
//     key. A lost or ambiguous response is classified ambiguous and reconciled
//     by that id, never blindly retried.
//   - A 2xx response is not deployment success. A deployment completes only
//     when an independent status read observes the matching revision and a
//     deployment generation that advanced past the recorded prior generation,
//     plus a healthy deployment state.
//   - A rollback restores the prior revision and generation only when the
//     deploy declared the safe rollback class and a prior baseline exists. A
//     forward-only or unsafe migration is refused, never auto-restored.
//   - Every credential is a bounded private file read through internal/secretfile
//     and is never stored on a type, returned, logged or serialized.
package deploy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// ProviderHTTP is the provider name the generic HTTP adapter records.
const ProviderHTTP = "http"

// CompletionClass is how a change to a target completes (R37). A target
// declares its configured class; a verified rollback records rolled-back.
type CompletionClass string

const (
	// CompletionDeployedAndVerified is the normal completion of a target with
	// a deploy step: the deployed revision and generation were observed and the
	// deployment is healthy.
	CompletionDeployedAndVerified CompletionClass = "deployed-and-verified"
	// CompletionMergedNoDeploy is the explicit completion of a target with no
	// deploy step. Such a target is never dispatched to.
	CompletionMergedNoDeploy CompletionClass = "merged-with-no-deploy-step"
	// CompletionRolledBack is the completion recorded after a verified
	// rollback. The lifecycle still requires a linked revert or deploy block
	// before the change completes (R16); that is outside this package.
	CompletionRolledBack CompletionClass = "rolled-back"
)

// Valid reports whether the completion class is one this binary understands.
func (c CompletionClass) Valid() bool {
	switch c {
	case CompletionDeployedAndVerified, CompletionMergedNoDeploy, CompletionRolledBack:
		return true
	default:
		return false
	}
}

// HasDeployStep reports whether a target with this completion class has a
// deploy step. Only a deployed-and-verified target may be dispatched to.
func (c CompletionClass) HasDeployStep() bool { return c == CompletionDeployedAndVerified }

// RollbackClass declares the migration semantics of a deployment (R15).
type RollbackClass string

const (
	// RollbackSafe permits automatic restoration of the prior revision and
	// generation after a failed deploy or failed post-deploy verification.
	RollbackSafe RollbackClass = "safe"
	// RollbackForwardOnly permits a successful deploy but never an automatic
	// code rollback over a forward-only migration. A failure ends with the
	// operator (NEEDS_HUMAN or ROLLBACK_FAILED).
	RollbackForwardOnly RollbackClass = "forward-only"
	// RollbackUnsafe never permits an automatic rollback. A failure ends with
	// the operator and the migration outcome is recorded.
	RollbackUnsafe RollbackClass = "unsafe"
)

// Valid reports whether the rollback class is one this binary understands.
func (r RollbackClass) Valid() bool {
	switch r {
	case RollbackSafe, RollbackForwardOnly, RollbackUnsafe:
		return true
	default:
		return false
	}
}

// AllowsAutomaticRollback reports whether an automatic rollback may be
// dispatched for this class.
func (r RollbackClass) AllowsAutomaticRollback() bool { return r == RollbackSafe }

// Health is the independently observed state of a deployment after dispatch.
type Health string

const (
	HealthHealthy   Health = "healthy"
	HealthUnhealthy Health = "unhealthy"
	// HealthUnknown is the fail-closed default. Unknown is never healthy and
	// never completes a deployment.
	HealthUnknown Health = "unknown"
)

// Valid reports whether the health value is one this binary understands.
func (h Health) Valid() bool {
	switch h {
	case HealthHealthy, HealthUnhealthy, HealthUnknown:
		return true
	default:
		return false
	}
}

// Healthy reports whether the deployment is observably healthy.
func (h Health) Healthy() bool { return h == HealthHealthy }

// OperationState is the target-reported state of one dispatched operation.
type OperationState string

const (
	OperationPending    OperationState = "pending"
	OperationSucceeded  OperationState = "succeeded"
	OperationFailed     OperationState = "failed"
	OperationRolledBack OperationState = "rolled-back"
)

// Valid reports whether the operation state is one this binary understands.
func (s OperationState) Valid() bool {
	switch s {
	case OperationPending, OperationSucceeded, OperationFailed, OperationRolledBack:
		return true
	default:
		return false
	}
}

// Status is the lifecycle-facing outcome of an adapter operation.
//
// It is not the target's raw operation state: mismatch, unhealthy and
// unverified describe an observed target that did not prove completion.
type Status string

const (
	// StatusPending reports that the operation has not reached a terminal
	// state within the adapter's bounded observation window, or that the
	// target remains unavailable. It is a bounded blocked state, never
	// success (R40).
	StatusPending Status = "pending"
	// StatusDeployed reports a deploy whose matching revision and advanced
	// generation were observed on a healthy target.
	StatusDeployed Status = "deployed"
	// StatusRolledBack reports a rollback whose prior revision and generation
	// were observed on a healthy target.
	StatusRolledBack Status = "rolled-back"
	// StatusFailed reports that the target reported the operation failed, or
	// that the adapter could not dispatch the operation.
	StatusFailed Status = "failed"
	// StatusAmbiguous reports a lost or ambiguous mutation response. The
	// caller reconciles by operation id before any retry.
	StatusAmbiguous Status = "ambiguous"
	// StatusMismatch reports that the target observed a different revision or
	// generation than the dispatch bound.
	StatusMismatch Status = "mismatch"
	// StatusUnhealthy reports that the target observed the expected revision
	// but is not healthy.
	StatusUnhealthy Status = "unhealthy"
	// StatusUnverified reports that the independent observation could not be
	// made. It is a bounded blocked state, never success.
	StatusUnverified Status = "unverified"
)

// Valid reports whether the status is one this binary understands.
func (s Status) Valid() bool {
	switch s {
	case StatusPending, StatusDeployed, StatusRolledBack, StatusFailed,
		StatusAmbiguous, StatusMismatch, StatusUnhealthy, StatusUnverified:
		return true
	default:
		return false
	}
}

// Verified reports whether the status records a verified external outcome.
func (s Status) Verified() bool { return s == StatusDeployed || s == StatusRolledBack }

// Failure classes recorded on a receipt. A class is a bounded identifier, not
// free text; diagnostics live in the receipt's redacted Detail field.
const (
	FailureRequestRejected         = "request-rejected"
	FailureUnauthorized            = "unauthorized"
	FailureRefused                 = "refused"
	FailureTargetError             = "target-error"
	FailureTimeout                 = "timeout"
	FailureAmbiguous               = "ambiguous"
	FailureObservedMismatch        = "observed-mismatch"
	FailurePostDeployUnhealthy     = "post-deploy-unhealthy"
	FailureStatusPending           = "status-pending"
	FailureVerificationUnavailable = "verification-unavailable"
	FailureRollbackFailed          = "rollback-failed"
	FailureSuperseded              = "superseded"
)

// Refusal sentinels. Callers classify with errors.Is. Every message is bounded
// and contains no credential, raw payload or provider response body.
var (
	// ErrCapabilityUnavailable reports that the adapter does not declare the
	// capability an operation requires, or that the target's completion class
	// needs a capability the adapter does not have.
	ErrCapabilityUnavailable = errors.New("deploy: adapter capability is unavailable")
	// ErrInvalidRequest reports a request whose binding is incomplete or
	// malformed.
	ErrInvalidRequest = errors.New("deploy: invalid deploy request")
	// ErrNoDeployStep reports a deploy dispatched to a target whose completion
	// class has no deploy step.
	ErrNoDeployStep = errors.New("deploy: target has no deploy step")
	// ErrNoPriorReceipt reports that no current prior deployment receipt (or
	// operator-recorded baseline) records the rollback target. The deploy or
	// rollback is refused before dispatch (R37).
	ErrNoPriorReceipt = errors.New("deploy: no prior deployment receipt records the rollback baseline")
	// ErrRollbackNotSafe reports that the rollback class is forward-only or
	// unsafe. Old code is never restored over a changed migration state.
	ErrRollbackNotSafe = errors.New("deploy: rollback class does not permit automatic rollback")
	// ErrSuperseded reports that the target's observed current revision or
	// generation is neither the recorded prior baseline nor the failed
	// deployment, so a newer deployment superseded the receipt (R42).
	ErrSuperseded = errors.New("deploy: a newer deployment superseded the recorded baseline")
	// ErrAmbiguous reports that a mutation may or may not have been applied.
	// The caller reconciles by operation id before any retry (R34).
	ErrAmbiguous = errors.New("deploy: external deploy effect is ambiguous; reconcile by operation id")
	// ErrDeploymentMismatch reports that the observed deployment does not bind
	// to the dispatched revision or an advanced generation.
	ErrDeploymentMismatch = errors.New("deploy: observed deployment does not match the dispatch")
	// ErrDeploymentFailed reports that the target reported the deploy failed.
	ErrDeploymentFailed = errors.New("deploy: target reported the deployment failed")
	// ErrRollbackFailed reports that the target reported the rollback failed.
	// It is an incident and blocks completion (AE12).
	ErrRollbackFailed = errors.New("deploy: target reported the rollback failed")
	// ErrStatusPending reports that the operation was still pending when the
	// bounded observation window closed, or that the operation record could
	// not be observed. It is a blocked state, not a verification failure and
	// not completion (R40).
	ErrStatusPending = errors.New("deploy: target operation is still pending")
	// ErrPostDeployUnhealthy reports that the deployment is not observably
	// healthy. Unknown health fails closed.
	ErrPostDeployUnhealthy = errors.New("deploy: post-deploy verification is not healthy")
	// ErrTimeout reports a bounded request timeout.
	ErrTimeout = errors.New("deploy: target request timed out")
	// ErrUnauthorized reports that the target rejected the configured
	// credential. The credential itself is never echoed.
	ErrUnauthorized = errors.New("deploy: target rejected the deploy credential")
	// ErrRefused reports a definitive target refusal of the request.
	ErrRefused = errors.New("deploy: target refused the deploy request")
	// ErrOperationNotFound reports that the target has no record of the
	// operation. It is a definitive answer used by reconciliation.
	ErrOperationNotFound = errors.New("deploy: target has no record of the operation")
	// ErrInvalidResponse reports a malformed or unrecognized target response.
	ErrInvalidResponse = errors.New("deploy: target response is invalid")
	// ErrVerificationUnavailable reports that an independent observation could
	// not be made. It is a bounded blocked state, never success.
	ErrVerificationUnavailable = errors.New("deploy: deployment could not be observed")
)

// OperationKind distinguishes the two external mutations this package
// dispatches.
type OperationKind string

const (
	OperationDeploy   OperationKind = "deploy"
	OperationRollback OperationKind = "rollback"
)

// AmbiguousError carries the operation id a caller must reconcile before it
// may retry. It matches ErrAmbiguous with errors.Is and also unwraps to the
// underlying cause (so a timeout is still visible).
type AmbiguousError struct {
	OperationID string
	Kind        OperationKind
	Cause       error
}

// Error renders a bounded diagnostic. It never contains a credential.
func (e *AmbiguousError) Error() string {
	detail := ""
	if e.Cause != nil {
		detail = ": " + e.Cause.Error()
	}
	return fmt.Sprintf("deploy: %s operation %q has an ambiguous result; reconcile by operation id before retrying%s",
		e.Kind, e.OperationID, detail)
}

// Unwrap exposes the underlying cause for errors.Is/errors.As.
func (e *AmbiguousError) Unwrap() error { return e.Cause }

// Is reports the ambiguous sentinel.
func (e *AmbiguousError) Is(target error) bool { return target == ErrAmbiguous }

// Capabilities declares what a deploy adapter can guarantee for a target.
//
// The generic HTTP adapter cannot infer provider semantics, so its operator
// configuration must declare them. A target is not enabled unless the adapter
// declares idempotency-key acceptance, an operation-status query and an
// independent post-deploy observation (R34/R13). Rollback is required only for
// a target whose configured class permits automatic rollback.
type Capabilities struct {
	// IdempotencyKey reports that the target accepts a deterministic operation
	// id as its idempotency key, so a retried dispatch converges on one effect.
	IdempotencyKey bool `json:"idempotency_key"`
	// OperationStatus reports that the adapter can query an operation and the
	// target's current deployment state after dispatch.
	OperationStatus bool `json:"operation_status"`
	// PostDeployVerification reports that the status read is an independent
	// observation of the deployed revision, generation and health, not a field
	// echoed from the deploy response.
	PostDeployVerification bool `json:"post_deploy_verification"`
	// Rollback reports that the adapter can dispatch a rollback to a prior
	// revision and generation.
	Rollback bool `json:"rollback"`
}

// Enabled reports whether the required deployment capabilities are declared.
func (c Capabilities) Enabled() bool {
	return c.IdempotencyKey && c.OperationStatus && c.PostDeployVerification
}

// ValidateForTarget checks the capabilities one target's completion class
// requires. A target with no deploy step needs no deploy capability.
func (c Capabilities) ValidateForTarget(t Target) error {
	if err := t.Validate(); err != nil {
		return err
	}
	if !t.CompletionClass.HasDeployStep() {
		return nil
	}
	if c.Enabled() {
		return nil
	}
	var missing []string
	if !c.IdempotencyKey {
		missing = append(missing, "idempotency_key")
	}
	if !c.OperationStatus {
		missing = append(missing, "operation_status")
	}
	if !c.PostDeployVerification {
		missing = append(missing, "post_deploy_verification")
	}
	return fmt.Errorf("%w: target %q cannot be enabled: missing %s",
		ErrCapabilityUnavailable, t.Name, strings.Join(missing, ", "))
}

// Target is one operator-configured deploy target: a stable name bound to one
// environment, its completion class, and its migration semantics.
type Target struct {
	// Name is the operator's stable target identifier. It is a bounded,
	// path-safe name, not a hostname or an endpoint, so a provider response can
	// never select a different deployment surface.
	Name string `json:"name"`
	// Environment is the configured environment this target deploys into.
	Environment string `json:"environment"`
	// CompletionClass declares how a change to this target completes. A
	// deployed-and-verified target has a deploy step; the other classes do not
	// and are never dispatched to.
	CompletionClass CompletionClass `json:"completion_class"`
	// RollbackClass is the target's declared migration semantics.
	RollbackClass RollbackClass `json:"rollback_class"`
}

// Validate rejects a target that cannot bind one safe deployment surface.
func (t Target) Validate() error {
	var problems []string
	if err := validateName("target name", t.Name); err != nil {
		problems = append(problems, err.Error())
	}
	if err := validateName("environment", t.Environment); err != nil {
		problems = append(problems, err.Error())
	}
	if !t.CompletionClass.Valid() {
		problems = append(problems, fmt.Sprintf("completion class %q is unknown", t.CompletionClass))
	}
	if t.CompletionClass.HasDeployStep() {
		if !t.RollbackClass.Valid() {
			problems = append(problems, fmt.Sprintf("rollback class %q is required for a deploy target", t.RollbackClass))
		}
	} else if t.RollbackClass != "" && !t.RollbackClass.Valid() {
		problems = append(problems, fmt.Sprintf("rollback class %q is unknown", t.RollbackClass))
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidRequest, strings.Join(problems, "; "))
	}
	return nil
}

// HasDeployStep reports whether a change to this target has a deploy step.
func (t Target) HasDeployStep() bool { return t.CompletionClass.HasDeployStep() }

// DeploymentBaseline is the recorded current deployment a deploy or rollback
// is measured against: the revision and the deployment generation the operator
// recorded before enablement, or the prior receipt's values.
type DeploymentBaseline struct {
	Revision   string `json:"revision"`
	Generation int64  `json:"generation"`
}

// Validate rejects a baseline that cannot identify a prior deployment.
func (b DeploymentBaseline) Validate() error {
	if err := validateCommit("prior revision", b.Revision); err != nil {
		return err
	}
	if b.Generation < 0 {
		return errors.New("prior generation must not be negative")
	}
	return nil
}

// DeployRequest is one deploy dispatch. The binding mirrors the receipt so a
// receipt cannot authorize a different target, revision, artifact or policy.
type DeployRequest struct {
	Target         Target
	Revision       string
	ArtifactDigest string
	EvidenceDigest string
	Approver       string
	PolicyDigest   string
	// OperationID is the deterministic idempotency key of the external effect.
	OperationID string
	// Prior is the current deployment this deploy replaces. It is required: a
	// deploy with no recorded rollback baseline is refused before dispatch
	// (R37).
	Prior DeploymentBaseline
	// RollbackClass declares the migration semantics of this deploy. It must
	// match the target's configured class.
	RollbackClass RollbackClass
	RequestedAt   time.Time
}

// Validate rejects a deploy request whose binding is incomplete.
func (r DeployRequest) Validate() error {
	if err := r.Target.Validate(); err != nil {
		return err
	}
	if !r.Target.HasDeployStep() {
		return fmt.Errorf("%w: target %q declares completion class %q",
			ErrNoDeployStep, r.Target.Name, r.Target.CompletionClass)
	}
	if err := r.Prior.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrNoPriorReceipt, err)
	}
	var problems []string
	if err := validateCommit("revision", r.Revision); err != nil {
		problems = append(problems, err.Error())
	}
	if err := validateDigest("artifact digest", r.ArtifactDigest); err != nil {
		problems = append(problems, err.Error())
	}
	if err := validateDigest("evidence digest", r.EvidenceDigest); err != nil {
		problems = append(problems, err.Error())
	}
	if err := validateDigest("policy digest", r.PolicyDigest); err != nil {
		problems = append(problems, err.Error())
	}
	if err := validateOperationID(r.OperationID); err != nil {
		problems = append(problems, err.Error())
	}
	if r.Approver != "" {
		if err := validateAccount("approver", r.Approver); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if !r.RollbackClass.Valid() {
		problems = append(problems, fmt.Sprintf("rollback class %q is unknown", r.RollbackClass))
	} else if r.RollbackClass != r.Target.RollbackClass {
		problems = append(problems, fmt.Sprintf("rollback class %q does not match the target's declared class %q",
			r.RollbackClass, r.Target.RollbackClass))
	}
	if r.RequestedAt.IsZero() {
		problems = append(problems, "requested_at is required")
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidRequest, strings.Join(problems, "; "))
	}
	return nil
}

// DeploymentReceipt is the durable, authoritative record of one deploy
// dispatch and the independent observation that followed it.
type DeploymentReceipt struct {
	Provider           string          `json:"provider"`
	Target             Target          `json:"target"`
	Environment        string          `json:"environment"`
	Revision           string          `json:"revision"`
	ArtifactDigest     string          `json:"artifact_digest"`
	EvidenceDigest     string          `json:"evidence_digest"`
	Approver           string          `json:"approver,omitempty"`
	PolicyDigest       string          `json:"policy_digest"`
	OperationID        string          `json:"operation_id"`
	ExternalDeployID   string          `json:"external_deploy_id,omitempty"`
	PriorRevision      string          `json:"prior_revision"`
	PriorGeneration    int64           `json:"prior_generation"`
	ObservedRevision   string          `json:"observed_revision,omitempty"`
	ObservedGeneration int64           `json:"observed_generation,omitempty"`
	ObservedHealth     Health          `json:"observed_health,omitempty"`
	RollbackClass      RollbackClass   `json:"rollback_class"`
	Completion         CompletionClass `json:"completion,omitempty"`
	Status             Status          `json:"status"`
	FailureClass       string          `json:"failure_class,omitempty"`
	Detail             string          `json:"detail,omitempty"`
	// Reconciled reports that the receipt was read back by operation id
	// instead of dispatched in this call.
	Reconciled   bool      `json:"reconciled,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	DispatchedAt time.Time `json:"dispatched_at,omitempty"`
	ObservedAt   time.Time `json:"observed_at,omitempty"`
	FinishedAt   time.Time `json:"finished_at,omitempty"`
}

// Validate rejects a deploy receipt that cannot be authoritative evidence.
func (r DeploymentReceipt) Validate() error {
	var problems []string
	if strings.TrimSpace(r.Provider) == "" {
		problems = append(problems, "provider is required")
	}
	if err := r.Target.Validate(); err != nil {
		problems = append(problems, err.Error())
	}
	if r.Environment == "" || r.Environment != r.Target.Environment {
		problems = append(problems, "environment must match the target's environment")
	}
	if err := validateCommit("revision", r.Revision); err != nil {
		problems = append(problems, err.Error())
	}
	for field, value := range map[string]string{
		"artifact digest": r.ArtifactDigest,
		"evidence digest": r.EvidenceDigest,
		"policy digest":   r.PolicyDigest,
	} {
		if err := validateDigest(field, value); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if err := validateOperationID(r.OperationID); err != nil {
		problems = append(problems, err.Error())
	}
	if r.Approver != "" {
		if err := validateAccount("approver", r.Approver); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if err := validateCommit("prior revision", r.PriorRevision); err != nil {
		problems = append(problems, err.Error())
	}
	if r.PriorGeneration < 0 {
		problems = append(problems, "prior generation must not be negative")
	}
	if !r.RollbackClass.Valid() {
		problems = append(problems, fmt.Sprintf("rollback class %q is unknown", r.RollbackClass))
	} else if r.RollbackClass != r.Target.RollbackClass {
		problems = append(problems, "rollback class must match the target's declared class")
	}
	if !r.Status.Valid() {
		problems = append(problems, fmt.Sprintf("status %q is unknown", r.Status))
	}
	if r.CreatedAt.IsZero() {
		problems = append(problems, "created_at is required")
	}

	if r.Status == StatusDeployed {
		if r.Completion != CompletionDeployedAndVerified {
			problems = append(problems, "a deployed receipt requires the deployed-and-verified completion class")
		}
		if r.ObservedRevision != r.Revision {
			problems = append(problems, "observed revision does not match the dispatched revision")
		}
		if r.ObservedGeneration <= r.PriorGeneration {
			problems = append(problems, "observed generation did not advance past the prior generation")
		}
		if !r.ObservedHealth.Healthy() {
			problems = append(problems, "observed health must be healthy")
		}
		if r.ObservedAt.IsZero() {
			problems = append(problems, "observed_at is required for a verified deployment")
		}
		if !r.Reconciled && r.DispatchedAt.IsZero() {
			problems = append(problems, "dispatched_at is required for a dispatched deployment")
		}
		if r.FinishedAt.IsZero() {
			problems = append(problems, "finished_at is required for a verified deployment")
		}
	} else {
		if r.Completion != "" {
			problems = append(problems, "only a verified deployment carries a completion class")
		}
		if r.Status == StatusRolledBack {
			problems = append(problems, "a deploy receipt cannot complete as rolled-back; use a rollback receipt")
		}
		if err := validateFailureClass(r.FailureClass); err != nil {
			problems = append(problems, err.Error())
		}
		switch r.Status {
		case StatusMismatch, StatusUnhealthy:
			if r.ObservedAt.IsZero() {
				problems = append(problems, "observed_at is required for an observed failure")
			}
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidRequest, strings.Join(problems, "; "))
	}
	return nil
}

// RollbackRequest is one rollback dispatch. It restores exactly the prior
// revision and generation recorded on the failed deployment.
type RollbackRequest struct {
	Target            Target
	FailedOperationID string
	FailedRevision    string
	FailedGeneration  int64
	ArtifactDigest    string
	EvidenceDigest    string
	PolicyDigest      string
	// OperationID is the deterministic idempotency key of the rollback effect.
	OperationID string
	// Prior is the deployment to restore.
	Prior DeploymentBaseline
	// RollbackClass must be safe; a forward-only or unsafe request is refused.
	RollbackClass RollbackClass
	Reason        string
	RequestedAt   time.Time
}

// Validate rejects a rollback request that cannot identify a safe restore.
func (r RollbackRequest) Validate() error {
	if err := r.Target.Validate(); err != nil {
		return err
	}
	if !r.RollbackClass.Valid() {
		return fmt.Errorf("%w: rollback class %q is unknown", ErrInvalidRequest, r.RollbackClass)
	}
	if !r.RollbackClass.AllowsAutomaticRollback() || !r.Target.RollbackClass.AllowsAutomaticRollback() {
		return fmt.Errorf("%w: target %q declares rollback class %q",
			ErrRollbackNotSafe, r.Target.Name, r.Target.RollbackClass)
	}
	if err := r.Prior.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrNoPriorReceipt, err)
	}
	var problems []string
	if err := validateOperationID(r.OperationID); err != nil {
		problems = append(problems, err.Error())
	}
	if err := validateOperationID(r.FailedOperationID); err != nil {
		problems = append(problems, "failed operation: "+err.Error())
	}
	if r.OperationID != "" && r.OperationID == r.FailedOperationID {
		problems = append(problems, "rollback operation id must differ from the failed deploy operation id")
	}
	if err := validateCommit("failed revision", r.FailedRevision); err != nil {
		problems = append(problems, err.Error())
	}
	if r.FailedGeneration < 0 {
		problems = append(problems, "failed generation must not be negative")
	}
	if err := validateDigest("artifact digest", r.ArtifactDigest); err != nil {
		problems = append(problems, err.Error())
	}
	if err := validateDigest("evidence digest", r.EvidenceDigest); err != nil {
		problems = append(problems, err.Error())
	}
	if err := validateDigest("policy digest", r.PolicyDigest); err != nil {
		problems = append(problems, err.Error())
	}
	if r.RollbackClass != r.Target.RollbackClass {
		problems = append(problems, fmt.Sprintf("rollback class %q does not match the target's declared class %q",
			r.RollbackClass, r.Target.RollbackClass))
	}
	if len(r.Reason) > 1024 {
		problems = append(problems, "reason must be at most 1024 bytes")
	}
	if r.RequestedAt.IsZero() {
		problems = append(problems, "requested_at is required")
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidRequest, strings.Join(problems, "; "))
	}
	return nil
}

// RollbackReceipt is the durable record of one rollback dispatch and the
// independent observation that restored the prior deployment.
type RollbackReceipt struct {
	Provider           string          `json:"provider"`
	Target             Target          `json:"target"`
	Environment        string          `json:"environment"`
	OperationID        string          `json:"operation_id"`
	FailedOperationID  string          `json:"failed_operation_id"`
	FailedRevision     string          `json:"failed_revision"`
	FailedGeneration   int64           `json:"failed_generation"`
	ExternalDeployID   string          `json:"external_deploy_id,omitempty"`
	Revision           string          `json:"revision"`
	ArtifactDigest     string          `json:"artifact_digest"`
	EvidenceDigest     string          `json:"evidence_digest"`
	PolicyDigest       string          `json:"policy_digest"`
	PriorRevision      string          `json:"prior_revision"`
	PriorGeneration    int64           `json:"prior_generation"`
	ObservedRevision   string          `json:"observed_revision,omitempty"`
	ObservedGeneration int64           `json:"observed_generation,omitempty"`
	ObservedHealth     Health          `json:"observed_health,omitempty"`
	RollbackClass      RollbackClass   `json:"rollback_class"`
	Completion         CompletionClass `json:"completion,omitempty"`
	Status             Status          `json:"status"`
	FailureClass       string          `json:"failure_class,omitempty"`
	Detail             string          `json:"detail,omitempty"`
	Reconciled         bool            `json:"reconciled,omitempty"`
	CreatedAt          time.Time       `json:"created_at"`
	DispatchedAt       time.Time       `json:"dispatched_at,omitempty"`
	ObservedAt         time.Time       `json:"observed_at,omitempty"`
	FinishedAt         time.Time       `json:"finished_at,omitempty"`
}

// Validate rejects a rollback receipt that cannot be authoritative evidence.
func (r RollbackReceipt) Validate() error {
	var problems []string
	if strings.TrimSpace(r.Provider) == "" {
		problems = append(problems, "provider is required")
	}
	if err := r.Target.Validate(); err != nil {
		problems = append(problems, err.Error())
	}
	if r.Environment == "" || r.Environment != r.Target.Environment {
		problems = append(problems, "environment must match the target's environment")
	}
	if err := validateOperationID(r.OperationID); err != nil {
		problems = append(problems, err.Error())
	}
	if err := validateOperationID(r.FailedOperationID); err != nil {
		problems = append(problems, "failed operation: "+err.Error())
	}
	if r.OperationID != "" && r.OperationID == r.FailedOperationID {
		problems = append(problems, "rollback operation id must differ from the failed deploy operation id")
	}
	if err := validateCommit("failed revision", r.FailedRevision); err != nil {
		problems = append(problems, err.Error())
	}
	if r.FailedGeneration < 0 {
		problems = append(problems, "failed generation must not be negative")
	}
	for field, value := range map[string]string{
		"artifact digest": r.ArtifactDigest,
		"evidence digest": r.EvidenceDigest,
		"policy digest":   r.PolicyDigest,
	} {
		if err := validateDigest(field, value); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if err := validateCommit("prior revision", r.PriorRevision); err != nil {
		problems = append(problems, err.Error())
	}
	if r.PriorGeneration < 0 {
		problems = append(problems, "prior generation must not be negative")
	}
	if r.Revision != "" && r.Revision != r.PriorRevision {
		problems = append(problems, "revision must be the restored prior revision")
	}
	if !r.RollbackClass.Valid() || !r.RollbackClass.AllowsAutomaticRollback() {
		problems = append(problems, fmt.Sprintf("rollback class %q cannot produce a rollback receipt", r.RollbackClass))
	}
	if !r.Status.Valid() {
		problems = append(problems, fmt.Sprintf("status %q is unknown", r.Status))
	}
	if r.CreatedAt.IsZero() {
		problems = append(problems, "created_at is required")
	}

	if r.Status == StatusRolledBack {
		if r.Completion != CompletionRolledBack {
			problems = append(problems, "a rolled-back receipt requires the rolled-back completion class")
		}
		if r.ObservedRevision != r.PriorRevision {
			problems = append(problems, "observed revision is not the restored prior revision")
		}
		if r.ObservedGeneration < r.PriorGeneration {
			problems = append(problems, "observed generation is older than the prior generation")
		}
		if !r.ObservedHealth.Healthy() {
			problems = append(problems, "observed health must be healthy")
		}
		if r.ObservedAt.IsZero() {
			problems = append(problems, "observed_at is required for a verified rollback")
		}
		if !r.Reconciled && r.DispatchedAt.IsZero() {
			problems = append(problems, "dispatched_at is required for a dispatched rollback")
		}
		if r.FinishedAt.IsZero() {
			problems = append(problems, "finished_at is required for a verified rollback")
		}
	} else {
		if r.Completion != "" {
			problems = append(problems, "only a verified rollback carries a completion class")
		}
		if r.Status == StatusDeployed {
			problems = append(problems, "a rollback receipt cannot report deployed status")
		}
		if err := validateFailureClass(r.FailureClass); err != nil {
			problems = append(problems, err.Error())
		}
		switch r.Status {
		case StatusMismatch, StatusUnhealthy:
			if r.ObservedAt.IsZero() {
				problems = append(problems, "observed_at is required for an observed failure")
			}
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidRequest, strings.Join(problems, "; "))
	}
	return nil
}

// Observation is one read of an operation or of a target's current deployment
// state. A current-state read (StatusQuery.OperationID empty) leaves State
// empty and reports only the deployed revision, generation and health.
type Observation struct {
	OperationID      string
	ExternalDeployID string
	State            OperationState
	Revision         string
	Generation       int64
	Health           Health
	FailureClass     string
	Detail           string
	ObservedAt       time.Time
}

// Validate rejects an observation that cannot be evidence.
func (o Observation) Validate() error {
	var problems []string
	if o.OperationID != "" {
		if err := validateOperationID(o.OperationID); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if o.State != "" && !o.State.Valid() {
		problems = append(problems, fmt.Sprintf("operation state %q is unknown", o.State))
	}
	if o.Revision != "" {
		if err := validateRevision("observed revision", o.Revision); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if o.Generation < 0 {
		problems = append(problems, "observed generation must not be negative")
	}
	if o.Health != "" && !o.Health.Valid() {
		problems = append(problems, fmt.Sprintf("health %q is unknown", o.Health))
	}
	if o.FailureClass != "" {
		if err := validateFailureClass(o.FailureClass); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if len(o.Detail) > 4096 {
		problems = append(problems, "detail must be at most 4096 bytes")
	}
	if o.ObservedAt.IsZero() {
		problems = append(problems, "observed_at is required")
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidRequest, strings.Join(problems, "; "))
	}
	return nil
}

// StatusQuery selects one operation, or the target's current deployment state
// when OperationID is empty.
type StatusQuery struct {
	Target      Target
	OperationID string
}

// Validate rejects a query that cannot select one read.
func (q StatusQuery) Validate() error {
	if err := q.Target.Validate(); err != nil {
		return err
	}
	if q.OperationID != "" {
		if err := validateOperationID(q.OperationID); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidRequest, err)
		}
	}
	return nil
}

// Deployer is the provider-agnostic deploy contract.
//
// Every method validates the request and fails closed with
// ErrCapabilityUnavailable when the adapter does not declare the capability it
// needs. Deploy and Rollback return the receipt they recorded even when they
// return an error, so the lifecycle can persist the observed facts.
type Deployer interface {
	// Name is the configured provider name recorded on each receipt.
	Name() string
	// Capabilities reports what this adapter supports.
	Capabilities() Capabilities
	// Deploy dispatches one deploy by operation id and observes the result.
	// A 2xx dispatch response is not success; only a matching revision, an
	// advanced generation and healthy state complete it.
	Deploy(ctx context.Context, request DeployRequest) (DeploymentReceipt, error)
	// Status reads one operation or the target's current deployment state.
	Status(ctx context.Context, query StatusQuery) (Observation, error)
	// Rollback dispatches one safe rollback and observes the restored state.
	Rollback(ctx context.Context, request RollbackRequest) (RollbackReceipt, error)
}

// VerifyDeployment decides whether an observation proves a deploy. It requires
// the adapter's independent post-deploy verification capability; a 2xx
// dispatch response can never substitute for it.
func VerifyDeployment(caps Capabilities, request DeployRequest, observation Observation) error {
	if !caps.PostDeployVerification {
		return fmt.Errorf("%w: independent post-deploy verification", ErrCapabilityUnavailable)
	}
	if err := request.Validate(); err != nil {
		return err
	}
	if err := observation.Validate(); err != nil {
		return err
	}
	switch observation.State {
	case OperationPending:
		return fmt.Errorf("%w: operation %q", ErrStatusPending, request.OperationID)
	case OperationFailed:
		return fmt.Errorf("%w: operation %q", ErrDeploymentFailed, request.OperationID)
	case OperationRolledBack:
		return fmt.Errorf("%w: target reports the deployment was rolled back", ErrDeploymentMismatch)
	case OperationSucceeded:
	default:
		return fmt.Errorf("%w: operation state %q cannot prove a deployment", ErrInvalidResponse, observation.State)
	}
	if observation.Revision != request.Revision {
		return fmt.Errorf("%w: observed revision %q is not the dispatched revision %q",
			ErrDeploymentMismatch, observation.Revision, request.Revision)
	}
	if observation.Generation <= request.Prior.Generation {
		return fmt.Errorf("%w: observed generation %d did not advance past the prior generation %d",
			ErrDeploymentMismatch, observation.Generation, request.Prior.Generation)
	}
	if !observation.Health.Healthy() {
		return fmt.Errorf("%w: observed health %q", ErrPostDeployUnhealthy, observation.Health)
	}
	return nil
}

// VerifyRollback decides whether an observation proves a rollback restored the
// recorded prior revision and generation.
func VerifyRollback(caps Capabilities, request RollbackRequest, observation Observation) error {
	if !caps.Rollback {
		return fmt.Errorf("%w: rollback", ErrCapabilityUnavailable)
	}
	if err := request.Validate(); err != nil {
		return err
	}
	if err := observation.Validate(); err != nil {
		return err
	}
	switch observation.State {
	case OperationPending:
		return fmt.Errorf("%w: operation %q", ErrStatusPending, request.OperationID)
	case OperationFailed:
		return fmt.Errorf("%w: operation %q", ErrRollbackFailed, request.OperationID)
	case OperationRolledBack, OperationSucceeded:
	default:
		return fmt.Errorf("%w: operation state %q cannot prove a rollback", ErrInvalidResponse, observation.State)
	}
	if observation.Revision != request.Prior.Revision {
		return fmt.Errorf("%w: observed revision %q is not the restored prior revision %q",
			ErrDeploymentMismatch, observation.Revision, request.Prior.Revision)
	}
	if observation.Generation < request.Prior.Generation {
		return fmt.Errorf("%w: observed generation %d is older than the prior generation %d",
			ErrDeploymentMismatch, observation.Generation, request.Prior.Generation)
	}
	if !observation.Health.Healthy() {
		return fmt.Errorf("%w: observed health %q", ErrPostDeployUnhealthy, observation.Health)
	}
	return nil
}

// DeployOperationID derives the deterministic operation id for one target and
// revision. A duplicate event or workflow replay produces the same id and
// therefore converges on one deployment and one receipt (R14).
func DeployOperationID(targetName, revision string) string {
	sum := sha256.Sum256([]byte("esf-lifecycle-deploy\x00" +
		strings.TrimSpace(targetName) + "\x00" + strings.TrimSpace(revision)))
	return "deploy-" + hex.EncodeToString(sum[:8])
}

// RollbackOperationID derives the deterministic rollback operation id from the
// failed deploy operation id.
func RollbackOperationID(deployOperationID string) string {
	sum := sha256.Sum256([]byte("esf-lifecycle-rollback\x00" + strings.TrimSpace(deployOperationID)))
	return "rollback-" + hex.EncodeToString(sum[:8])
}

// ── Validation helpers ──────────────────────────────────────────────────────

var (
	digestPattern           = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	commitPattern           = regexp.MustCompile(`^[0-9a-f]{40,64}$`)
	operationIDPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	namePattern             = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	accountPattern          = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@\[\]-]{0,127}$`)
	observedRevisionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$`)
	failureClassPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

func validateDigest(field, value string) error {
	trimmed := strings.TrimSpace(value)
	if trimmed != value || !digestPattern.MatchString(trimmed) {
		return fmt.Errorf("%s must be a sha256:<64 hex> digest", field)
	}
	return nil
}

func validateCommit(field, value string) error {
	trimmed := strings.TrimSpace(value)
	if trimmed != value || !commitPattern.MatchString(trimmed) {
		return fmt.Errorf("%s must be a lowercase commit sha", field)
	}
	return nil
}

func validateOperationID(value string) error {
	trimmed := strings.TrimSpace(value)
	if trimmed != value || !operationIDPattern.MatchString(trimmed) {
		return fmt.Errorf("operation id %q must be a bounded identifier", value)
	}
	return nil
}

func validateName(field, value string) error {
	trimmed := strings.TrimSpace(value)
	if trimmed != value || !namePattern.MatchString(trimmed) {
		return fmt.Errorf("%s %q must be a bounded identifier", field, value)
	}
	return nil
}

func validateAccount(field, value string) error {
	trimmed := strings.TrimSpace(value)
	if trimmed != value || !accountPattern.MatchString(trimmed) {
		return fmt.Errorf("%s %q must be a provider account name", field, value)
	}
	return nil
}

func validateRevision(field, value string) error {
	trimmed := strings.TrimSpace(value)
	if trimmed != value || !observedRevisionPattern.MatchString(trimmed) {
		return fmt.Errorf("%s %q must be a bounded revision identifier", field, value)
	}
	return nil
}

func validateFailureClass(value string) error {
	if value == "" {
		return errors.New("a non-verified receipt requires a failure class")
	}
	if !failureClassPattern.MatchString(value) {
		return fmt.Errorf("failure class %q must be a bounded identifier", value)
	}
	return nil
}
