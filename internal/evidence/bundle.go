// Package evidence defines the signed, portable change evidence bundle and the
// offline verifier for it.
//
// A bundle is the change-level record the factory publishes for one lifecycle
// outcome: the change identity, its work item, task and spec hashes, the
// baseline and resulting commits, deterministic gate and CI results, the
// resolved policy digest, approvals, merge, deploy and rollback records, the
// per-stage timestamps, explicit non-claims and the attachment digests.
//
// Approvals, merge, deploy and rollback are authoritative records. They are
// kept in their own sections and never substituted by deterministic, AI,
// human or deployment evidence of another class: a review note is not an
// approval, a green gate is not a merge, and an adapter's acceptance response
// is not an observed deployment.
//
// # Dependency direction
//
// This package is deliberately lower-level than internal/factory, internal/
// deploy and internal/forge. The factory writes bundles, so importing it here
// would create a cycle, and a portable verifier must not drift with mutable
// adapter code. The small wire vocabularies below therefore mirror the factory
// and deploy record shapes as frozen values; the accompanying ADR records the
// duplication and the migration rule.
package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mitkox/esf/internal/identity"
)

const (
	// SchemaVersion is the only bundle schema this binary writes and verifies.
	// A different version fails closed; the migration rule is recorded in
	// docs/adr/0013-signed-change-evidence.md.
	SchemaVersion = "esf.change-evidence/v1"

	// SignatureAlgorithmEd25519 is the only signature algorithm v1 accepts.
	SignatureAlgorithmEd25519 = "ed25519"

	// RedactionMask replaces a scrubbed value, matching the factory's mask.
	RedactionMask = "[REDACTED]"
)

// Bounds. A bundle is a bounded machine record, not a document store.
const (
	// MaxBundleBytes bounds a bundle document read from disk or stdin.
	MaxBundleBytes int64 = 16 << 20
	// MaxKeyFileBytes bounds a public or private key file.
	MaxKeyFileBytes int64 = 1 << 20
	// MaxAttachmentBytes bounds one attachment hashed by the verifier.
	MaxAttachmentBytes int64 = 1 << 30
	// MaxTextFieldBytes bounds one free-text evidence field.
	MaxTextFieldBytes = 16 << 10
	// MaxIdentifierBytes bounds an identifier field.
	MaxIdentifierBytes = 256
	// MaxDocumentBytes bounds a bundle document written by this package.
	MaxDocumentBytes = MaxBundleBytes
)

// Sentinel errors. Callers and the CLI use errors.Is, so a failure keeps its
// class even when the message adds actionable detail.
var (
	// ErrInvalidBundle reports a bundle that violates the v1 contract. A
	// verifier rejects it even when the signature is valid.
	ErrInvalidBundle = errors.New("evidence: invalid bundle")
	// ErrUnsupportedSchemaVersion reports a missing or unknown schema version.
	ErrUnsupportedSchemaVersion = errors.New("evidence: unsupported schema version")
	// ErrMissingSignature reports a document with no signature block.
	ErrMissingSignature = errors.New("evidence: missing signature")
	// ErrUnsupportedSignatureAlgorithm reports a signature algorithm other
	// than Ed25519.
	ErrUnsupportedSignatureAlgorithm = errors.New("evidence: unsupported signature algorithm")
	// ErrInvalidSignature reports a signature that does not verify.
	ErrInvalidSignature = errors.New("evidence: signature does not verify")
	// ErrTamperedBundle reports that the canonical bundle digest differs from
	// the digest the signature covers.
	ErrTamperedBundle = errors.New("evidence: bundle digest does not match the signed digest")
	// ErrMissingPublicKey reports that no verification key was supplied.
	ErrMissingPublicKey = errors.New("evidence: no public key supplied")
	// ErrUnknownSigningKey reports that no supplied public key matches the
	// key id recorded in the bundle.
	ErrUnknownSigningKey = errors.New("evidence: no supplied public key matches the signing key")
	// ErrMissingSigningKey reports that signing was attempted without a key.
	ErrMissingSigningKey = errors.New("evidence: signing key is required")
	// ErrInvalidSigningKey reports an unusable private key file.
	ErrInvalidSigningKey = errors.New("evidence: invalid signing key")
	// ErrInvalidPublicKey reports an unusable public key file or value.
	ErrInvalidPublicKey = errors.New("evidence: invalid public key")
	// ErrAttachmentMismatch reports an attachment whose content digest
	// differs from the signed digest.
	ErrAttachmentMismatch = errors.New("evidence: attachment digest mismatch")
	// ErrInvalidAttachmentPath reports an attachment path that is not a plain
	// relative path, or one that escapes the attachment root.
	ErrInvalidAttachmentPath = errors.New("evidence: invalid attachment path")
	// ErrInvalidPath reports an invalid bundle or key output path.
	ErrInvalidPath = errors.New("evidence: invalid path")
	// ErrNotImplemented is a development sentinel; it is never returned by a
	// released implementation.
	ErrNotImplemented = errors.New("evidence: not implemented")
)

// FinalState is the terminal lifecycle outcome the bundle records. It mirrors
// the lifecycle terminal vocabulary and is closed: an unknown value fails
// closed instead of being displayed as a completion.
type FinalState string

const (
	FinalStateDeployed           FinalState = "DEPLOYED"
	FinalStateMergedNoDeploy     FinalState = "MERGED_NO_DEPLOY"
	FinalStateRolledBack         FinalState = "ROLLED_BACK"
	FinalStateRollbackFailed     FinalState = "ROLLBACK_FAILED"
	FinalStateVerificationFailed FinalState = "VERIFICATION_FAILED"
	FinalStateNeedsHuman         FinalState = "NEEDS_HUMAN"
	FinalStateBlocked            FinalState = "BLOCKED"
	FinalStateRejected           FinalState = "REJECTED"
	FinalStateApprovalExpired    FinalState = "APPROVAL_EXPIRED"
	FinalStateSuperseded         FinalState = "SUPERSEDED"
	FinalStateAbandoned          FinalState = "ABANDONED"
	FinalStateCancelled          FinalState = "CANCELLED"
	FinalStateFailed             FinalState = "FAILED"
)

// Valid reports whether s is a terminal outcome this schema understands.
func (s FinalState) Valid() bool {
	switch s {
	case FinalStateDeployed, FinalStateMergedNoDeploy, FinalStateRolledBack,
		FinalStateRollbackFailed, FinalStateVerificationFailed,
		FinalStateNeedsHuman, FinalStateBlocked, FinalStateRejected,
		FinalStateApprovalExpired, FinalStateSuperseded, FinalStateAbandoned,
		FinalStateCancelled, FinalStateFailed:
		return true
	default:
		return false
	}
}

// MergeRequired reports whether the outcome cannot be true without a merge
// record.
func (s FinalState) MergeRequired() bool {
	switch s {
	case FinalStateDeployed, FinalStateMergedNoDeploy, FinalStateRolledBack, FinalStateRollbackFailed:
		return true
	default:
		return false
	}
}

// DeployRequired reports whether the outcome cannot be true without a deploy
// record.
func (s FinalState) DeployRequired() bool {
	switch s {
	case FinalStateDeployed, FinalStateRolledBack, FinalStateRollbackFailed:
		return true
	default:
		return false
	}
}

// RollbackRequired reports whether the outcome cannot be true without a
// rollback record.
func (s FinalState) RollbackRequired() bool {
	return s == FinalStateRolledBack || s == FinalStateRollbackFailed
}

// GateStatus is the verdict of one deterministic gate. The verdict comes from
// the exit code, never from prose.
type GateStatus string

const (
	GatePassed  GateStatus = "passed"
	GateFailed  GateStatus = "failed"
	GateSkipped GateStatus = "skipped"
)

// Valid reports whether s is a gate status this schema understands.
func (s GateStatus) Valid() bool {
	return s == GatePassed || s == GateFailed || s == GateSkipped
}

// CIConclusion is the provider-reported conclusion of one CI check.
type CIConclusion string

const (
	CISuccess        CIConclusion = "success"
	CIFailure        CIConclusion = "failure"
	CINeutral        CIConclusion = "neutral"
	CICancelled      CIConclusion = "cancelled"
	CISkipped        CIConclusion = "skipped"
	CITimedOut       CIConclusion = "timed_out"
	CIActionRequired CIConclusion = "action_required"
)

// Valid reports whether c is a CI conclusion this schema understands.
func (c CIConclusion) Valid() bool {
	switch c {
	case CISuccess, CIFailure, CINeutral, CICancelled, CISkipped, CITimedOut, CIActionRequired:
		return true
	default:
		return false
	}
}

// DeploymentStatus is the lifecycle-facing outcome of one deploy operation.
// It mirrors the deploy status vocabulary except for "rolled-back", which is
// only valid on a rollback record.
type DeploymentStatus string

const (
	DeploymentPending   DeploymentStatus = "pending"
	DeploymentDeployed  DeploymentStatus = "deployed"
	DeploymentFailed    DeploymentStatus = "failed"
	DeploymentAmbiguous DeploymentStatus = "ambiguous"
	DeploymentMismatch  DeploymentStatus = "mismatch"
	DeploymentUnhealthy DeploymentStatus = "unhealthy"
)

// Valid reports whether s is a deploy status this schema understands.
func (s DeploymentStatus) Valid() bool {
	switch s {
	case DeploymentPending, DeploymentDeployed, DeploymentFailed, DeploymentAmbiguous,
		DeploymentMismatch, DeploymentUnhealthy:
		return true
	default:
		return false
	}
}

// RollbackStatus is the lifecycle-facing outcome of one rollback operation.
type RollbackStatus string

const (
	RollbackRestored  RollbackStatus = "rolled-back"
	RollbackPending   RollbackStatus = "pending"
	RollbackFailed    RollbackStatus = "failed"
	RollbackAmbiguous RollbackStatus = "ambiguous"
	RollbackMismatch  RollbackStatus = "mismatch"
	RollbackUnhealthy RollbackStatus = "unhealthy"
)

// Valid reports whether s is a rollback status this schema understands.
func (s RollbackStatus) Valid() bool {
	switch s {
	case RollbackRestored, RollbackPending, RollbackFailed, RollbackAmbiguous,
		RollbackMismatch, RollbackUnhealthy:
		return true
	default:
		return false
	}
}

// Health is the independently observed health of a target.
type Health string

const (
	HealthHealthy   Health = "healthy"
	HealthUnhealthy Health = "unhealthy"
	HealthUnknown   Health = "unknown"
)

// Valid reports whether h is a health value this schema understands.
func (h Health) Valid() bool { return h == HealthHealthy || h == HealthUnhealthy || h == HealthUnknown }

// RollbackClass is the declared migration semantics of a deploy target.
type RollbackClass string

const (
	RollbackSafe        RollbackClass = "safe"
	RollbackForwardOnly RollbackClass = "forward-only"
	RollbackUnsafe      RollbackClass = "unsafe"
)

// Valid reports whether c is a rollback class this schema understands.
func (c RollbackClass) Valid() bool {
	return c == RollbackSafe || c == RollbackForwardOnly || c == RollbackUnsafe
}

// WorkItemKind is the source kind of the change's work item.
type WorkItemKind string

const (
	WorkItemForge    WorkItemKind = "forge"
	WorkItemTracker  WorkItemKind = "tracker"
	WorkItemSchedule WorkItemKind = "schedule"
	WorkItemCLI      WorkItemKind = "cli"
	WorkItemIncident WorkItemKind = "incident"
)

// Valid reports whether k is a work-item kind this schema understands.
func (k WorkItemKind) Valid() bool {
	switch k {
	case WorkItemForge, WorkItemTracker, WorkItemSchedule, WorkItemCLI, WorkItemIncident:
		return true
	default:
		return false
	}
}

// AttachmentKind classifies one attachment digest.
type AttachmentKind string

const (
	AttachmentPatch           AttachmentKind = "patch"
	AttachmentRunManifest     AttachmentKind = "run_manifest"
	AttachmentGateLog         AttachmentKind = "gate_log"
	AttachmentCIResult        AttachmentKind = "ci_result"
	AttachmentSpec            AttachmentKind = "spec"
	AttachmentDeployLog       AttachmentKind = "deploy_log"
	AttachmentReviewFindings  AttachmentKind = "review_findings"
	AttachmentChangeRecord    AttachmentKind = "change_record"
	AttachmentOtherAttachment AttachmentKind = "other"
)

// Valid reports whether k is an attachment kind this schema understands.
func (k AttachmentKind) Valid() bool {
	switch k {
	case AttachmentPatch, AttachmentRunManifest, AttachmentGateLog, AttachmentCIResult,
		AttachmentSpec, AttachmentDeployLog, AttachmentReviewFindings,
		AttachmentChangeRecord, AttachmentOtherAttachment:
		return true
	default:
		return false
	}
}

// Bundle is the canonical, signed change-level evidence document.
type Bundle struct {
	SchemaVersion string `json:"schema_version"`
	// Change identifies the lifecycle change and its terminal outcome.
	Change ChangeIdentity `json:"change"`
	// WorkItem is the normalized source item, attribution only.
	WorkItem WorkItem `json:"work_item"`
	// TaskHash is the digest of the change task text (repository.HashTask).
	TaskHash string `json:"task_hash"`
	// SpecHash is the approved spec digest; required when the policy requires
	// a spec.
	SpecHash string `json:"spec_hash,omitempty"`
	// ArtifactDigest is the digest of the artifact the approvals and merge
	// bind.
	ArtifactDigest string `json:"artifact_digest"`
	BaselineCommit string `json:"baseline_commit"`
	ResultCommit   string `json:"result_commit"`

	// Policy is the resolved operator policy digest the change ran under.
	Policy PolicyEvidence `json:"policy"`
	// Verification is deterministic and external-CI evidence, kept separate
	// from approvals and deployment records.
	Verification VerificationEvidence `json:"verification"`
	// AgentReview is advisory AI evidence. It never satisfies a gate or an
	// approval.
	AgentReview *AdvisoryReview `json:"agent_review,omitempty"`

	// Approval, merge, deploy and rollback records are authoritative.
	Approvals []Approval      `json:"approvals"`
	Merge     *MergeRecord    `json:"merge,omitempty"`
	Deploy    *DeployRecord   `json:"deploy,omitempty"`
	Rollback  *RollbackRecord `json:"rollback,omitempty"`

	// Stages records per-stage timestamps from intake through completion.
	Stages []StageTimestamp `json:"stage_timestamps"`
	// NonClaims states what the bundle does not prove.
	NonClaims []string `json:"non_claims"`
	// Attachments are digests of the durable evidence files.
	Attachments []Attachment `json:"attachments"`
}

// ChangeIdentity is the durable change the bundle describes.
type ChangeIdentity struct {
	ID                string     `json:"id"`
	Scope             string     `json:"scope,omitempty"`
	Repository        string     `json:"repository"`
	RequestedRevision string     `json:"requested_revision,omitempty"`
	WorkType          string     `json:"work_type,omitempty"`
	RiskTier          string     `json:"risk_tier,omitempty"`
	FinalState        FinalState `json:"final_state"`
}

// WorkItem is the normalized source work item. It is attribution only: no
// field here selects an execution resource.
type WorkItem struct {
	Kind        WorkItemKind `json:"kind"`
	ID          string       `json:"id"`
	Requester   string       `json:"requester,omitempty"`
	Sponsor     string       `json:"sponsor,omitempty"`
	URL         string       `json:"url,omitempty"`
	InputDigest string       `json:"input_digest,omitempty"`
}

// PolicyEvidence is the resolved operator policy.
type PolicyEvidence struct {
	Name              string `json:"name"`
	Digest            string `json:"digest"`
	Tier              string `json:"tier,omitempty"`
	RequiredApprovals int    `json:"required_approvals"`
	RequiresSpec      bool   `json:"requires_spec,omitempty"`
}

// VerificationEvidence keeps deterministic gate results and external CI
// results separate. Neither is an approval.
type VerificationEvidence struct {
	Gates []GateResult `json:"gates"`
	CI    []CIResult   `json:"ci,omitempty"`
}

// GateResult is one deterministic gate execution.
type GateResult struct {
	Name         string     `json:"name"`
	Command      []string   `json:"command"`
	ExitCode     int        `json:"exit_code"`
	Status       GateStatus `json:"status"`
	Mandatory    bool       `json:"mandatory"`
	StartedAt    time.Time  `json:"started_at"`
	FinishedAt   time.Time  `json:"finished_at"`
	OutputDigest string     `json:"output_digest,omitempty"`
	Detail       string     `json:"detail,omitempty"`
}

// CIResult is one authenticated external CI result, keyed by provider, run,
// commit and check context.
type CIResult struct {
	Provider     string       `json:"provider"`
	Repository   string       `json:"repository"`
	RunID        string       `json:"run_id"`
	Commit       string       `json:"commit"`
	CheckContext string       `json:"check_context"`
	Conclusion   CIConclusion `json:"conclusion"`
	Actor        string       `json:"actor,omitempty"`
	ObservedAt   time.Time    `json:"observed_at"`
	ResultDigest string       `json:"result_digest,omitempty"`
}

// AdvisoryReview is agent or reviewer output. It is explicitly advisory.
type AdvisoryReview struct {
	Reviewer   string    `json:"reviewer,omitempty"`
	Findings   []string  `json:"findings"`
	RecordedAt time.Time `json:"recorded_at"`
}

// Approval is one durable, digest-bound human decision. Actor must be a
// provider-verified human account; an AI, service or CLI actor is rejected.
type Approval struct {
	ApprovalID         string         `json:"approval_id"`
	Decision           string         `json:"decision"`
	Actor              identity.Actor `json:"actor"`
	AccountType        string         `json:"account_type"`
	Permission         string         `json:"permission"`
	PermissionVerified bool           `json:"permission_verified"`
	Channel            string         `json:"channel"`
	ArtifactDigest     string         `json:"artifact_digest,omitempty"`
	ApprovedHead       string         `json:"approved_head,omitempty"`
	SpecHash           string         `json:"spec_hash,omitempty"`
	PolicyDigest       string         `json:"policy_digest"`
	Tier               string         `json:"tier"`
	DeploymentTarget   string         `json:"deployment_target,omitempty"`
	Reason             string         `json:"reason,omitempty"`
	Early              bool           `json:"early,omitempty"`
	ApprovedAt         time.Time      `json:"approved_at"`
	ExpiresAt          time.Time      `json:"expires_at"`
	InvalidatedAt      *time.Time     `json:"invalidated_at,omitempty"`
	InvalidationReason string         `json:"invalidation_reason,omitempty"`
}

// Approve reports whether the record is an approval decision.
func (a Approval) Approve() bool { return a.Decision == "approve" }

// Reject reports whether the record is a rejection decision.
func (a Approval) Reject() bool { return a.Decision == "reject" }

// Current reports whether the approval was not invalidated.
func (a Approval) Current() bool { return a.InvalidatedAt == nil }

// MergeRecord is the authoritative merge receipt the factory observed.
type MergeRecord struct {
	OperationID    string    `json:"operation_id"`
	Provider       string    `json:"provider,omitempty"`
	Repository     string    `json:"repository"`
	Revision       string    `json:"revision"`
	MergeCommit    string    `json:"merge_commit"`
	BaseCommit     string    `json:"base_commit,omitempty"`
	ArtifactDigest string    `json:"artifact_digest"`
	PolicyDigest   string    `json:"policy_digest"`
	MergedAt       time.Time `json:"merged_at"`
	MergedBy       string    `json:"merged_by,omitempty"`
	AutoApproved   bool      `json:"auto_approved,omitempty"`
	Verification   string    `json:"verification,omitempty"`
}

// DeployRecord is the authoritative deployment receipt and independent
// observation. EvidenceDigest is the evidence available when the deploy was
// dispatched; the final signed-bundle digest is written back afterwards.
type DeployRecord struct {
	OperationID        string           `json:"operation_id"`
	Provider           string           `json:"provider"`
	Target             string           `json:"target"`
	Environment        string           `json:"environment"`
	Revision           string           `json:"revision"`
	ArtifactDigest     string           `json:"artifact_digest"`
	EvidenceDigest     string           `json:"evidence_digest"`
	PolicyDigest       string           `json:"policy_digest"`
	Approver           string           `json:"approver,omitempty"`
	PriorRevision      string           `json:"prior_revision"`
	PriorGeneration    int64            `json:"prior_generation"`
	ObservedRevision   string           `json:"observed_revision,omitempty"`
	ObservedGeneration int64            `json:"observed_generation,omitempty"`
	ObservedHealth     Health           `json:"observed_health,omitempty"`
	RollbackClass      RollbackClass    `json:"rollback_class"`
	Status             DeploymentStatus `json:"status"`
	FailureClass       string           `json:"failure_class,omitempty"`
	Detail             string           `json:"detail,omitempty"`
	DispatchedAt       time.Time        `json:"dispatched_at,omitempty"`
	ObservedAt         time.Time        `json:"observed_at,omitempty"`
	FinishedAt         time.Time        `json:"finished_at,omitempty"`
}

// RollbackRecord is the authoritative rollback receipt and observation.
type RollbackRecord struct {
	OperationID        string         `json:"operation_id"`
	FailedOperationID  string         `json:"failed_operation_id"`
	Provider           string         `json:"provider"`
	Target             string         `json:"target"`
	Environment        string         `json:"environment"`
	FailedRevision     string         `json:"failed_revision"`
	FailedGeneration   int64          `json:"failed_generation"`
	RestoredRevision   string         `json:"restored_revision"`
	RestoredGeneration int64          `json:"restored_generation"`
	ObservedRevision   string         `json:"observed_revision,omitempty"`
	ObservedGeneration int64          `json:"observed_generation,omitempty"`
	ObservedHealth     Health         `json:"observed_health,omitempty"`
	RollbackClass      RollbackClass  `json:"rollback_class"`
	Status             RollbackStatus `json:"status"`
	FailureClass       string         `json:"failure_class,omitempty"`
	Detail             string         `json:"detail,omitempty"`
	DispatchedAt       time.Time      `json:"dispatched_at,omitempty"`
	ObservedAt         time.Time      `json:"observed_at,omitempty"`
	FinishedAt         time.Time      `json:"finished_at,omitempty"`
}

// StageTimestamp is one lifecycle stage and when the change entered it. The
// list runs from INTAKE through the terminal outcome.
type StageTimestamp struct {
	Stage string    `json:"stage"`
	At    time.Time `json:"at"`
}

// Attachment is the digest of one durable evidence file. The digest is over
// the post-redaction bytes actually stored.
type Attachment struct {
	Path     string         `json:"path"`
	Kind     AttachmentKind `json:"kind"`
	Digest   string         `json:"digest"`
	Size     int64          `json:"size"`
	Redacted bool           `json:"redacted,omitempty"`
}

// Signature is the Ed25519 signature block. Algorithm, key id, key reference,
// schema version, signing time and bundle digest are all covered by the signed
// payload; only Value is the signature itself.
type Signature struct {
	Algorithm    string    `json:"algorithm"`
	KeyID        string    `json:"key_id"`
	KeyRef       string    `json:"key_ref"`
	SignedAt     time.Time `json:"signed_at"`
	BundleDigest string    `json:"bundle_digest"`
	Value        string    `json:"value"`
}

// DefaultNonClaims returns the v1 non-claims a bundle should state. The
// lifecycle integration may add domain-specific non-claims, but must not drop
// the general limits they record.
func DefaultNonClaims() []string {
	return []string{
		"The bundle records what the factory observed; it is not a production qualification or an independent security attestation.",
		"Deployment evidence is the adapter's recorded observation of the target, not a live health check performed by this verifier.",
		"Agent and reviewer output is advisory evidence; it never satisfies a deterministic gate or a human approval.",
		"Attachment digests cover the post-redaction bytes actually stored; the bundle does not prove the pre-redaction content.",
		"The bundle grants no future authority; approvals are single-use and bound to the artifact, head and policy recorded here.",
	}
}

// Validation patterns. They mirror the factory and deploy record validators so
// a bundle carries the same identifier and digest vocabulary as the records it
// represents.
var (
	digestPattern     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	taskHashPattern   = regexp.MustCompile(`^(?:sha256:)?[0-9a-f]{64}$`)
	commitPattern     = regexp.MustCompile(`^[0-9a-f]{40,64}$`)
	tokenPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@#-]{0,255}$`)
	namePattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	accountPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@\[\]-]{0,127}$`)
	operationPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	failureClassPatt  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	jsonNumberPattern = regexp.MustCompile(`^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$`)
	repositoryPerms   = map[string]bool{"read": true, "triage": true, "write": true, "maintain": true, "admin": true}
	riskTiers         = map[string]bool{"low": true, "human-approval": true, "high": true}
	allowedStageNames = map[string]bool{}
)

func init() {
	// Every terminal and intermediate lifecycle state can appear as a stage,
	// but the legacy run-derived display states cannot: a signed bundle records
	// the lifecycle, not the older Status value.
	for _, stage := range []string{
		"INTAKE", "TRIAGED", "SPEC_REVIEW", "READY",
		"IMPLEMENTING", "VERIFYING", "REVIEW", "MERGE_READY", "MERGING", "MERGED",
		"DEPLOYING", "POST_DEPLOY_VERIFY", "RECONCILING",
		"DEPLOYED", "MERGED_NO_DEPLOY", "ROLLED_BACK",
		"ROLLBACK_FAILED", "VERIFICATION_FAILED", "NEEDS_HUMAN", "BLOCKED", "REJECTED",
		"APPROVAL_EXPIRED", "SUPERSEDED", "ABANDONED", "CANCELLED", "FAILED",
	} {
		allowedStageNames[stage] = true
	}
}

// Validate rejects a bundle that cannot be authoritative evidence. A verifier
// calls it after the signature check, so a key holder still cannot produce a
// bundle that misstates the lifecycle.
func (b Bundle) Validate() error {
	_, err := b.validateAndCountApprovals()
	return err
}

// Keep the verifier's reported count identical to the one enforcing policy.
func (b Bundle) validateAndCountApprovals() (int, error) {
	if b.SchemaVersion != SchemaVersion {
		return 0, fmt.Errorf("%w: bundle schema is %q; this binary writes and verifies %q only (migration rule: docs/adr/0013-signed-change-evidence.md)",
			ErrUnsupportedSchemaVersion, b.SchemaVersion, SchemaVersion)
	}

	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	addErr := func(err error) {
		if err != nil {
			problems = append(problems, err.Error())
		}
	}

	// ── Change, work item and hashes ────────────────────────────────────────
	addErr(validateToken("change id", b.Change.ID))
	addErr(validateText("repository", b.Change.Repository, 1024, true))
	addErr(validateText("scope", b.Change.Scope, 128, false))
	addErr(validateText("requested revision", b.Change.RequestedRevision, 256, false))
	addErr(validateText("work type", b.Change.WorkType, 128, false))
	if b.Change.RiskTier != "" && !riskTiers[b.Change.RiskTier] {
		add("risk tier %q is unknown", b.Change.RiskTier)
	}
	if !b.Change.FinalState.Valid() {
		add("final_state %q is unknown", b.Change.FinalState)
	}

	if !b.WorkItem.Kind.Valid() {
		add("work_item kind %q is unknown", b.WorkItem.Kind)
	}
	addErr(validateText("work_item id", b.WorkItem.ID, 512, true))
	addErr(validateText("work_item requester", b.WorkItem.Requester, 256, false))
	addErr(validateText("work_item sponsor", b.WorkItem.Sponsor, 256, false))
	addErr(validateText("work_item url", b.WorkItem.URL, 2048, false))
	if b.WorkItem.InputDigest != "" {
		addErr(validateDigest("work_item input digest", b.WorkItem.InputDigest))
	}

	if !taskHashPattern.MatchString(b.TaskHash) {
		add("task_hash must be a sha256 hex digest")
	}
	if b.SpecHash != "" {
		addErr(validateDigest("spec_hash", b.SpecHash))
	}
	addErr(validateDigest("artifact_digest", b.ArtifactDigest))
	addErr(validateCommit("baseline_commit", b.BaselineCommit))
	addErr(validateCommit("result_commit", b.ResultCommit))

	// ── Policy ──────────────────────────────────────────────────────────────
	addErr(validateName("policy name", b.Policy.Name))
	addErr(validateDigest("policy digest", b.Policy.Digest))
	if b.Policy.Tier != "" && !riskTiers[b.Policy.Tier] {
		add("policy tier %q is unknown", b.Policy.Tier)
	}
	if b.Change.RiskTier != "" && b.Policy.Tier != "" && b.Change.RiskTier != b.Policy.Tier {
		add("change risk tier does not match the enforced policy tier")
	}
	if b.Policy.RequiredApprovals < 0 {
		add("policy required_approvals must not be negative")
	}
	if b.Policy.RequiresSpec && strings.TrimSpace(b.SpecHash) == "" {
		add("spec_hash is required when the policy requires a spec")
	}

	// ── Deterministic and CI evidence ───────────────────────────────────────
	validateGates(&problems, b.Verification.Gates, b.Merge != nil)
	validateCI(&problems, b.Verification.CI, b.Change.Repository, b.ResultCommit, b.Merge != nil)

	// ── Approvals ───────────────────────────────────────────────────────────
	currentApprovals := validateApprovals(&problems, b)
	if b.Merge != nil && currentApprovals < b.Policy.RequiredApprovals {
		add("merge requires %d current human approval(s), found %d", b.Policy.RequiredApprovals, currentApprovals)
	}
	if b.Merge != nil && b.Merge.AutoApproved && b.Policy.RequiredApprovals > 0 {
		add("merge is marked auto-approved but the policy requires %d human approval(s)", b.Policy.RequiredApprovals)
	}

	// ── Authoritative records ───────────────────────────────────────────────
	if b.Change.FinalState.MergeRequired() && b.Merge == nil {
		add("final state %s requires a merge record", b.Change.FinalState)
	}
	if b.Change.FinalState.DeployRequired() && b.Deploy == nil {
		add("final state %s requires a deploy record", b.Change.FinalState)
	}
	if b.Change.FinalState.RollbackRequired() && b.Rollback == nil {
		add("final state %s requires a rollback record", b.Change.FinalState)
	}
	if b.Merge == nil && b.Deploy != nil {
		add("deploy record without a merge record")
	}
	if b.Deploy == nil && b.Rollback != nil {
		add("rollback record requires a deploy record")
	}
	if b.Rollback != nil && !b.Change.FinalState.RollbackRequired() {
		add("rollback record is inconsistent with final state %s", b.Change.FinalState)
	}
	if b.Merge != nil && !mergeOutcomePossible(b.Change.FinalState) {
		add("merge record is inconsistent with final state %s", b.Change.FinalState)
	}
	if b.Change.FinalState == FinalStateMergedNoDeploy && b.Deploy != nil {
		add("final state MERGED_NO_DEPLOY must not carry a deploy record")
	}
	if b.Change.FinalState == FinalStateDeployed && b.Deploy != nil && b.Deploy.Status != DeploymentDeployed {
		add("final state DEPLOYED requires a deployed deploy receipt")
	}
	if b.Change.FinalState == FinalStateRolledBack && b.Rollback != nil && b.Rollback.Status != RollbackRestored {
		add("final state ROLLED_BACK requires a restored rollback receipt")
	}
	if b.Change.FinalState == FinalStateRollbackFailed && b.Rollback != nil && b.Rollback.Status == RollbackRestored {
		add("final state ROLLBACK_FAILED requires a failed rollback receipt")
	}
	if b.Merge != nil {
		validateMerge(&problems, b)
	}
	if b.Deploy != nil {
		validateDeploy(&problems, b)
	}
	if b.Rollback != nil {
		validateRollback(&problems, b)
	}

	// ── Stages, non-claims and attachments ─────────────────────────────────
	if len(b.Stages) == 0 {
		add("stage_timestamps are required")
	} else {
		if b.Stages[0].Stage != "INTAKE" {
			add("stage_timestamps must start at INTAKE")
		}
		var previous time.Time
		for index, stage := range b.Stages {
			if !allowedStageNames[stage.Stage] {
				add("stage %q is unknown", stage.Stage)
			}
			if stage.At.IsZero() {
				add("stage %q timestamp is required", stage.Stage)
			}
			if index > 0 && stage.At.Before(previous) {
				add("stage %q timestamp is before the previous stage", stage.Stage)
			}
			previous = stage.At
		}
		if last := b.Stages[len(b.Stages)-1]; last.Stage != string(b.Change.FinalState) {
			add("stage_timestamps must end at the final state %q", b.Change.FinalState)
		}
	}

	if len(b.NonClaims) == 0 {
		add("explicit non-claims are required")
	}
	for index, claim := range b.NonClaims {
		if strings.TrimSpace(claim) == "" {
			add("non-claims[%d] must not be empty", index)
			continue
		}
		addErr(validateText(fmt.Sprintf("non-claims[%d]", index), claim, MaxTextFieldBytes, true))
	}

	seenAttachments := map[string]bool{}
	for index, attachment := range b.Attachments {
		prefix := fmt.Sprintf("attachment %d", index+1)
		if err := validateAttachmentPath(attachment.Path); err != nil {
			add("%s: %v", prefix, err)
		}
		if seenAttachments[attachment.Path] {
			add("%s path %q is duplicated", prefix, attachment.Path)
		}
		seenAttachments[attachment.Path] = true
		if !attachment.Kind.Valid() {
			add("%s kind %q is unknown", prefix, attachment.Kind)
		}
		addErr(validateDigest(prefix+" digest", attachment.Digest))
		if attachment.Size < 0 || attachment.Size > MaxAttachmentBytes {
			add("%s size %d is outside the supported range", prefix, attachment.Size)
		}
	}

	if len(problems) == 0 {
		return currentApprovals, nil
	}
	return 0, fmt.Errorf("%w: %s", ErrInvalidBundle, strings.Join(problems, "; "))
}

// mergeOutcomePossible reports whether the lifecycle can reach this terminal
// state after a verified merge. A gate or review failure that ends before
// merge cannot carry a merge record.
func mergeOutcomePossible(state FinalState) bool {
	switch state {
	case FinalStateDeployed, FinalStateMergedNoDeploy, FinalStateRolledBack, FinalStateRollbackFailed,
		FinalStateBlocked, FinalStateNeedsHuman, FinalStateCancelled, FinalStateFailed:
		return true
	default:
		return false
	}
}

func validateGates(problems *[]string, gates []GateResult, merging bool) {
	add := func(format string, args ...any) { *problems = append(*problems, fmt.Sprintf(format, args...)) }
	addErr := func(err error) {
		if err != nil {
			*problems = append(*problems, err.Error())
		}
	}
	for index, gate := range gates {
		prefix := fmt.Sprintf("gate %d", index+1)
		addErr(validateName(prefix+" name", gate.Name))
		if len(gate.Command) == 0 {
			add("%s command is required", prefix)
		}
		for _, argument := range gate.Command {
			if strings.TrimSpace(argument) == "" {
				add("%s command contains an empty argument", prefix)
			}
			addErr(validateText(prefix+" argument", argument, 4096, true))
		}
		if !gate.Status.Valid() {
			add("%s status %q is unknown", prefix, gate.Status)
			continue
		}
		switch gate.Status {
		case GatePassed:
			if gate.ExitCode != 0 {
				add("%s status passed disagrees with exit code %d", prefix, gate.ExitCode)
			}
		case GateFailed:
			if gate.ExitCode == 0 {
				add("%s status failed disagrees with exit code 0", prefix)
			}
		case GateSkipped:
			if gate.Mandatory {
				add("%s is mandatory but was skipped", prefix)
			}
		}
		if gate.StartedAt.IsZero() || gate.FinishedAt.IsZero() {
			add("%s started_at and finished_at are required", prefix)
		} else if gate.FinishedAt.Before(gate.StartedAt) {
			add("%s finished before it started", prefix)
		}
		if gate.OutputDigest != "" {
			addErr(validateDigest(prefix+" output digest", gate.OutputDigest))
		}
		addErr(validateText(prefix+" detail", gate.Detail, MaxTextFieldBytes, false))
	}
	if merging {
		if len(gates) == 0 {
			add("merge record requires a deterministic gate result")
		}
		for _, gate := range gates {
			if gate.Mandatory && gate.Status != GatePassed {
				add("mandatory gate %q did not pass", gate.Name)
			}
		}
	}
}

func validateCI(problems *[]string, results []CIResult, repository, resultCommit string, merging bool) {
	add := func(format string, args ...any) { *problems = append(*problems, fmt.Sprintf(format, args...)) }
	addErr := func(err error) {
		if err != nil {
			*problems = append(*problems, err.Error())
		}
	}
	for index, result := range results {
		prefix := fmt.Sprintf("CI result %d", index+1)
		addErr(validateText(prefix+" provider", result.Provider, 128, true))
		addErr(validateText(prefix+" repository", result.Repository, 1024, true))
		if result.Repository != "" && result.Repository != repository {
			add("%s repository does not match the change repository", prefix)
		}
		addErr(validateText(prefix+" run id", result.RunID, 256, true))
		addErr(validateCommit(prefix+" commit", result.Commit))
		addErr(validateText(prefix+" check context", result.CheckContext, 256, true))
		if !result.Conclusion.Valid() {
			add("%s conclusion %q is unknown", prefix, result.Conclusion)
		}
		if result.ObservedAt.IsZero() {
			add("%s observed_at is required", prefix)
		}
		if result.ResultDigest != "" {
			addErr(validateDigest(prefix+" result digest", result.ResultDigest))
		}
		if merging {
			if result.Commit != resultCommit {
				add("%s is for commit %s, not the result commit %s", prefix, result.Commit, resultCommit)
			}
			if result.Conclusion != CISuccess {
				add("%s conclusion %q is not success", prefix, result.Conclusion)
			}
		}
	}
}

// validateApprovals validates every record and returns how many current
// approvals may count toward the policy requirement.
func validateApprovals(problems *[]string, b Bundle) int {
	add := func(format string, args ...any) { *problems = append(*problems, fmt.Sprintf(format, args...)) }
	addErr := func(err error) {
		if err != nil {
			*problems = append(*problems, err.Error())
		}
	}
	ids := make(map[string]bool)
	actors := make(map[string]bool)
	normalize := func(subject string) string { return strings.ToLower(strings.TrimSpace(subject)) }
	requester, sponsor := normalize(b.WorkItem.Requester), normalize(b.WorkItem.Sponsor)
	var target string
	if b.Deploy != nil {
		target = b.Deploy.Target
	}
	for index, approval := range b.Approvals {
		prefix := fmt.Sprintf("approval %d", index+1)
		addErr(validateToken(prefix+" id", approval.ApprovalID))
		if ids[approval.ApprovalID] {
			add("%s repeats an approval id", prefix)
		}
		ids[approval.ApprovalID] = true
		if !approval.Approve() && !approval.Reject() {
			add("%s decision %q must be approve or reject", prefix, approval.Decision)
		}
		if err := approval.Actor.Validate(); err != nil {
			add("%s actor: %v", prefix, err)
		} else if !accountPattern.MatchString(approval.Actor.ID) {
			add("%s actor id is not a bounded account name", prefix)
		}
		if approval.AccountType == "" {
			add("%s account_type is required", prefix)
		} else if approval.AccountType != "User" {
			add("%s account type %q cannot satisfy a human approval", prefix, approval.AccountType)
		}
		if approval.Approve() && !approval.Actor.HumanApprovalEligible() {
			add("%s was approved by %q, which is not a provider-verified human", prefix, approval.Actor.ID)
		}
		if !approval.PermissionVerified {
			add("%s permission must be verified by the provider", prefix)
		} else if !repositoryPerms[approval.Permission] {
			add("%s permission %q is unknown", prefix, approval.Permission)
		}
		addErr(validateText(prefix+" channel", approval.Channel, 128, true))
		addErr(validateDigest(prefix+" policy digest", approval.PolicyDigest))
		if approval.Tier != "" && !riskTiers[approval.Tier] {
			add("%s tier %q is unknown", prefix, approval.Tier)
		}
		if approval.ApprovedAt.IsZero() {
			add("%s approved_at is required", prefix)
		}
		if approval.ExpiresAt.IsZero() {
			add("%s expires_at is required", prefix)
		} else if !approval.ExpiresAt.After(approval.ApprovedAt) {
			add("%s expires_at must be after approved_at", prefix)
		}
		if approval.InvalidatedAt != nil {
			if approval.InvalidatedAt.Before(approval.ApprovedAt) {
				add("%s invalidated_at is before approved_at", prefix)
			}
			if strings.TrimSpace(approval.InvalidationReason) == "" {
				add("%s invalidation reason is required when the approval is invalidated", prefix)
			}
		}
		if !approval.Early {
			addErr(validateDigest(prefix+" artifact digest", approval.ArtifactDigest))
			addErr(validateCommit(prefix+" approved head", approval.ApprovedHead))
		}

		if !countableApproval(approval) {
			continue
		}
		actor := normalize(approval.Actor.ID)
		if actor == requester || actor == sponsor {
			add("%s cannot be granted by the requester or sponsor", prefix)
			continue
		}
		if approval.Tier == "" || approval.Tier != b.Policy.Tier {
			add("%s tier does not match the enforced policy tier", prefix)
			continue
		}
		if approval.SpecHash != b.SpecHash {
			add("%s spec hash does not match the bundle spec", prefix)
			continue
		}
		// A merge without a deployment receipt still needs every approving
		// human to have reviewed the same target.
		if b.Deploy == nil && len(actors) == 0 {
			target = approval.DeploymentTarget
		}
		if approval.DeploymentTarget != target {
			add("%s deployment target does not match the approved deployment", prefix)
			continue
		}
		if approval.ArtifactDigest != b.ArtifactDigest {
			add("%s artifact digest does not match the bundle artifact", prefix)
			continue
		}
		if approval.ApprovedHead != b.ResultCommit {
			add("%s approved head does not match the result commit", prefix)
			continue
		}
		if approval.PolicyDigest != b.Policy.Digest {
			add("%s policy digest does not match the bundle policy", prefix)
			continue
		}
		if b.Merge != nil {
			if approval.ApprovedAt.After(b.Merge.MergedAt) || !approval.ExpiresAt.After(b.Merge.MergedAt) {
				add("%s was not current at merge time", prefix)
				continue
			}
		}
		actors[actor] = true
	}
	return len(actors)
}

// countableApproval reports whether a record could satisfy a human-required
// policy requirement: a current, non-early approve decision by a
// provider-verified forge human with a verified repository permission.
func countableApproval(approval Approval) bool {
	return approval.Current() && !approval.Early && approval.Approve() &&
		approval.AccountType == "User" && approval.PermissionVerified &&
		repositoryPerms[approval.Permission] && approval.Actor.HumanApprovalEligible()
}

func validateMerge(problems *[]string, b Bundle) {
	add := func(format string, args ...any) { *problems = append(*problems, fmt.Sprintf(format, args...)) }
	addErr := func(err error) {
		if err != nil {
			*problems = append(*problems, err.Error())
		}
	}
	merge := b.Merge
	addErr(validateOperation("merge operation id", merge.OperationID))
	addErr(validateText("merge provider", merge.Provider, 128, false))
	addErr(validateText("merge repository", merge.Repository, 1024, true))
	if merge.Repository != "" && merge.Repository != b.Change.Repository {
		add("merge repository does not match the change repository")
	}
	addErr(validateCommit("merge revision", merge.Revision))
	if merge.Revision != b.ResultCommit {
		add("merge revision is not the result commit")
	}
	addErr(validateCommit("merge commit", merge.MergeCommit))
	if merge.BaseCommit != "" {
		addErr(validateCommit("merge base commit", merge.BaseCommit))
	}
	addErr(validateDigest("merge artifact digest", merge.ArtifactDigest))
	if merge.ArtifactDigest != b.ArtifactDigest {
		add("merge artifact digest does not match the bundle artifact")
	}
	addErr(validateDigest("merge policy digest", merge.PolicyDigest))
	if merge.PolicyDigest != b.Policy.Digest {
		add("merge policy digest does not match the bundle policy")
	}
	if merge.MergedAt.IsZero() {
		add("merge merged_at is required")
	}
	addErr(validateText("merge merged_by", merge.MergedBy, 256, false))
	addErr(validateText("merge verification", merge.Verification, MaxTextFieldBytes, false))
}

func validateDeploy(problems *[]string, b Bundle) {
	add := func(format string, args ...any) { *problems = append(*problems, fmt.Sprintf(format, args...)) }
	addErr := func(err error) {
		if err != nil {
			*problems = append(*problems, err.Error())
		}
	}
	deploy := b.Deploy
	addErr(validateOperation("deploy operation id", deploy.OperationID))
	addErr(validateText("deploy provider", deploy.Provider, 128, true))
	addErr(validateName("deploy target", deploy.Target))
	addErr(validateName("deploy environment", deploy.Environment))
	addErr(validateCommit("deploy revision", deploy.Revision))
	if b.Merge != nil && deploy.Revision != b.Merge.MergeCommit {
		add("deploy revision is not the merged revision")
	}
	addErr(validateDigest("deploy artifact digest", deploy.ArtifactDigest))
	if deploy.ArtifactDigest != b.ArtifactDigest {
		add("deploy artifact digest does not match the bundle artifact")
	}
	addErr(validateDigest("deploy evidence digest", deploy.EvidenceDigest))
	addErr(validateDigest("deploy policy digest", deploy.PolicyDigest))
	if deploy.PolicyDigest != b.Policy.Digest {
		add("deploy policy digest does not match the bundle policy")
	}
	if deploy.Approver != "" && !accountPattern.MatchString(deploy.Approver) {
		add("deploy approver is not a bounded account name")
	}
	addErr(validateCommit("deploy prior revision", deploy.PriorRevision))
	if deploy.PriorGeneration < 0 {
		add("deploy prior_generation must not be negative")
	}
	if !deploy.RollbackClass.Valid() {
		add("deploy rollback class %q is unknown", deploy.RollbackClass)
	}
	if !deploy.Status.Valid() {
		add("deploy status %q is unknown", deploy.Status)
		return
	}
	addErr(validateText("deploy detail", deploy.Detail, MaxTextFieldBytes, false))
	if deploy.Status == DeploymentDeployed {
		if deploy.ObservedRevision != deploy.Revision {
			add("deployed receipt observed revision does not match the dispatched revision")
		}
		if deploy.ObservedGeneration <= deploy.PriorGeneration {
			add("deployed receipt observed generation %d did not advance past prior generation %d", deploy.ObservedGeneration, deploy.PriorGeneration)
		}
		if deploy.ObservedHealth != HealthHealthy {
			add("deployed receipt observed health %q is not healthy", deploy.ObservedHealth)
		}
		if deploy.DispatchedAt.IsZero() || deploy.ObservedAt.IsZero() || deploy.FinishedAt.IsZero() {
			add("deployed receipt requires dispatched_at, observed_at and finished_at")
		}
		if deploy.FailureClass != "" {
			add("deployed receipt must not carry a failure class")
		}
		return
	}
	if deploy.FailureClass == "" {
		add("non-deployed receipt requires a failure class")
	} else if !failureClassPatt.MatchString(deploy.FailureClass) {
		add("deploy failure class %q is not a bounded identifier", deploy.FailureClass)
	}
}

func validateRollback(problems *[]string, b Bundle) {
	add := func(format string, args ...any) { *problems = append(*problems, fmt.Sprintf(format, args...)) }
	addErr := func(err error) {
		if err != nil {
			*problems = append(*problems, err.Error())
		}
	}
	rollback := b.Rollback
	addErr(validateOperation("rollback operation id", rollback.OperationID))
	addErr(validateOperation("rollback failed operation id", rollback.FailedOperationID))
	if b.Deploy != nil && rollback.FailedOperationID != b.Deploy.OperationID {
		add("rollback failed operation does not match the deploy record")
	}
	addErr(validateText("rollback provider", rollback.Provider, 128, true))
	addErr(validateName("rollback target", rollback.Target))
	addErr(validateName("rollback environment", rollback.Environment))
	addErr(validateCommit("rollback failed revision", rollback.FailedRevision))
	addErr(validateCommit("rollback restored revision", rollback.RestoredRevision))
	if rollback.FailedGeneration < 0 || rollback.RestoredGeneration < 0 {
		add("rollback generations must not be negative")
	}
	addErr(validateText("rollback detail", rollback.Detail, MaxTextFieldBytes, false))
	if b.Deploy != nil {
		deploy := b.Deploy
		if rollback.Target != deploy.Target || rollback.Environment != deploy.Environment {
			add("rollback target does not match the deploy record")
		}
		if rollback.FailedRevision != deploy.Revision {
			add("rollback failed revision does not match the deploy revision")
		}
		if rollback.RestoredRevision != deploy.PriorRevision {
			add("rollback restored revision is not the deploy's prior revision")
		}
		if rollback.RollbackClass != deploy.RollbackClass {
			add("rollback class does not match the deploy record")
		}
	}
	if !rollback.RollbackClass.Valid() {
		add("rollback class %q is unknown", rollback.RollbackClass)
	}
	if !rollback.Status.Valid() {
		add("rollback status %q is unknown", rollback.Status)
		return
	}
	if rollback.Status == RollbackRestored {
		if rollback.ObservedRevision != rollback.RestoredRevision {
			add("restored receipt observed revision is not the restored revision")
		}
		if rollback.ObservedGeneration < rollback.RestoredGeneration {
			add("restored receipt observed generation is before the restored generation")
		}
		if rollback.ObservedHealth != HealthHealthy {
			add("restored receipt observed health %q is not healthy", rollback.ObservedHealth)
		}
		if rollback.DispatchedAt.IsZero() || rollback.ObservedAt.IsZero() || rollback.FinishedAt.IsZero() {
			add("restored receipt requires dispatched_at, observed_at and finished_at")
		}
		if rollback.FailureClass != "" {
			add("restored rollback receipt must not carry a failure class")
		}
		return
	}
	if rollback.FailureClass == "" {
		add("non-restored rollback receipt requires a failure class")
	} else if !failureClassPatt.MatchString(rollback.FailureClass) {
		add("rollback failure class %q is not a bounded identifier", rollback.FailureClass)
	}
}

// ── Field helpers ───────────────────────────────────────────────────────────

func validateToken(field, value string) error {
	if value == "" {
		return fmt.Errorf("%s is required", field)
	}
	if len(value) > MaxIdentifierBytes || !tokenPattern.MatchString(value) {
		return fmt.Errorf("%s %q is not a bounded identifier", field, value)
	}
	return nil
}

func validateName(field, value string) error {
	if value == "" {
		return fmt.Errorf("%s is required", field)
	}
	if !namePattern.MatchString(value) {
		return fmt.Errorf("%s %q is not a bounded identifier", field, value)
	}
	return nil
}

func validateText(field, value string, max int, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("%s is required", field)
		}
		return nil
	}
	if len(value) > max {
		return fmt.Errorf("%s exceeds %d bytes", field, max)
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("%s is not valid UTF-8", field)
	}
	for _, r := range value {
		if r == '\n' || r == '\r' || r == '\t' {
			continue
		}
		if unicode.IsControl(r) {
			return fmt.Errorf("%s contains a control character", field)
		}
	}
	return nil
}

func validateDigest(field, value string) error {
	if value == "" {
		return fmt.Errorf("%s is required", field)
	}
	if !digestPattern.MatchString(value) {
		return fmt.Errorf("%s must be a sha256:<64 lowercase hex> digest", field)
	}
	return nil
}

func validateCommit(field, value string) error {
	if value == "" {
		return fmt.Errorf("%s is required", field)
	}
	if !commitPattern.MatchString(value) {
		return fmt.Errorf("%s must be a lowercase commit sha", field)
	}
	return nil
}

func validateOperation(field, value string) error {
	if value == "" {
		return fmt.Errorf("%s is required", field)
	}
	if !operationPattern.MatchString(value) {
		return fmt.Errorf("%s %q is not a bounded operation identifier", field, value)
	}
	return nil
}

func validateAttachmentPath(path string) error {
	if path == "" {
		return fmt.Errorf("attachment path is required")
	}
	if len(path) > 1024 {
		return fmt.Errorf("attachment path exceeds 1024 bytes")
	}
	if strings.Contains(path, `\`) || strings.HasPrefix(path, "/") || strings.HasPrefix(path, "./") {
		return fmt.Errorf("attachment path %q must be a clean relative slash path", path)
	}
	cleaned := strings.TrimSuffix(path, "/")
	if cleaned != path {
		return fmt.Errorf("attachment path %q must not end in a slash", path)
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return fmt.Errorf("attachment path %q must not contain empty or traversal segments", path)
		}
	}
	for _, r := range path {
		if unicode.IsControl(r) {
			return fmt.Errorf("attachment path contains a control character")
		}
	}
	return nil
}

// ── Canonical encoding ──────────────────────────────────────────────────────

// Marshal returns the canonical, redacted JSON bytes of the bundle. Signing
// uses the same encoding, so the digest recorded in a signature and the bytes
// a verifier canonicalizes cannot disagree about formatting.
func Marshal(b Bundle) ([]byte, error) {
	return marshalBundle(b, nil)
}

// marshalBundle is Marshal plus operator-registered literal secrets.
func marshalBundle(b Bundle, secrets []string) ([]byte, error) {
	if b.SchemaVersion == "" {
		b.SchemaVersion = SchemaVersion
	}
	if b.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("%w: bundle schema is %q; this binary writes %q only", ErrUnsupportedSchemaVersion, b.SchemaVersion, SchemaVersion)
	}
	if err := b.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, fmt.Errorf("evidence: encode bundle: %w", err)
	}
	tree, err := decodeJSONTree(raw)
	if err != nil {
		return nil, fmt.Errorf("evidence: decode encoded bundle: %w", err)
	}
	redacted := redactValue(tree, NewRedactor(secrets...))
	canonical, err := encodeCanonicalTree(redacted)
	if err != nil {
		return nil, fmt.Errorf("evidence: canonicalize bundle: %w", err)
	}
	// Redaction must never turn a bundle into an invalid one silently.
	var checked Bundle
	if err := decodeStrictBundle(canonical, &checked); err != nil {
		return nil, fmt.Errorf("%w: redacted bundle cannot be decoded: %v", ErrInvalidBundle, err)
	}
	if err := checked.Validate(); err != nil {
		return nil, fmt.Errorf("evidence: redacted bundle no longer validates: %w", err)
	}
	return canonical, nil
}

// Canonicalize returns the JSON encoding with object keys sorted and no
// insignificant whitespace. It rejects duplicate object keys, trailing data and
// malformed numbers, so two different byte strings can never canonicalize to
// the same signed payload and a duplicate key can never hide a field.
func Canonicalize(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("evidence: canonicalize: empty document")
	}
	if int64(len(data)) > MaxBundleBytes {
		return nil, fmt.Errorf("evidence: canonicalize: document exceeds %d bytes", MaxBundleBytes)
	}
	tree, err := decodeJSONTree(data)
	if err != nil {
		return nil, err
	}
	return encodeCanonicalTree(tree)
}

func decodeJSONTree(data []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	tree, err := decodeJSONValue(decoder, 0)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("evidence: unexpected trailing JSON data")
		}
		return nil, fmt.Errorf("evidence: trailing JSON data: %w", err)
	}
	return tree, nil
}

func decodeJSONValue(decoder *json.Decoder, depth int) (any, error) {
	if depth > 128 {
		return nil, errors.New("evidence: JSON nesting exceeds the supported depth")
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, fmt.Errorf("evidence: decode JSON: %w", err)
	}
	switch typed := token.(type) {
	case json.Delim:
		switch typed {
		case '{':
			object := make(map[string]any)
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return nil, fmt.Errorf("evidence: decode object key: %w", err)
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, errors.New("evidence: object key is not a string")
				}
				if _, duplicate := object[key]; duplicate {
					return nil, fmt.Errorf("evidence: duplicate object key %q", key)
				}
				value, err := decodeJSONValue(decoder, depth+1)
				if err != nil {
					return nil, err
				}
				object[key] = value
			}
			if _, err := decoder.Token(); err != nil {
				return nil, fmt.Errorf("evidence: close object: %w", err)
			}
			return object, nil
		case '[':
			var array []any
			for decoder.More() {
				value, err := decodeJSONValue(decoder, depth+1)
				if err != nil {
					return nil, err
				}
				array = append(array, value)
			}
			if _, err := decoder.Token(); err != nil {
				return nil, fmt.Errorf("evidence: close array: %w", err)
			}
			return array, nil
		default:
			return nil, fmt.Errorf("evidence: unexpected JSON delimiter %q", typed)
		}
	case string:
		return typed, nil
	case json.Number:
		if !jsonNumberPattern.MatchString(string(typed)) {
			return nil, fmt.Errorf("evidence: invalid JSON number %q", typed)
		}
		return typed, nil
	case bool:
		return typed, nil
	case nil:
		return nil, nil
	default:
		return nil, fmt.Errorf("evidence: unsupported JSON token %T", token)
	}
}

func encodeCanonicalTree(tree any) ([]byte, error) {
	var buffer bytes.Buffer
	if err := writeCanonicalValue(&buffer, tree, 0); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func writeCanonicalValue(buffer *bytes.Buffer, value any, depth int) error {
	if depth > 128 {
		return errors.New("evidence: JSON nesting exceeds the supported depth")
	}
	switch typed := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		buffer.WriteByte('{')
		for index, key := range keys {
			if index > 0 {
				buffer.WriteByte(',')
			}
			encodedKey, err := json.Marshal(key)
			if err != nil {
				return fmt.Errorf("evidence: encode object key: %w", err)
			}
			buffer.Write(encodedKey)
			buffer.WriteByte(':')
			if err := writeCanonicalValue(buffer, typed[key], depth+1); err != nil {
				return err
			}
		}
		buffer.WriteByte('}')
		return nil
	case []any:
		buffer.WriteByte('[')
		for index, item := range typed {
			if index > 0 {
				buffer.WriteByte(',')
			}
			if err := writeCanonicalValue(buffer, item, depth+1); err != nil {
				return err
			}
		}
		buffer.WriteByte(']')
		return nil
	case string:
		encoded, err := json.Marshal(typed)
		if err != nil {
			return fmt.Errorf("evidence: encode string: %w", err)
		}
		buffer.Write(encoded)
		return nil
	case json.Number:
		if !jsonNumberPattern.MatchString(string(typed)) {
			return fmt.Errorf("evidence: invalid JSON number %q", typed)
		}
		buffer.WriteString(string(typed))
		return nil
	case bool:
		if typed {
			buffer.WriteString("true")
		} else {
			buffer.WriteString("false")
		}
		return nil
	case nil:
		buffer.WriteString("null")
		return nil
	default:
		return fmt.Errorf("evidence: unsupported canonical JSON value %T", value)
	}
}

// decodeStrictBundle decodes a canonical bundle and refuses fields the v1
// schema does not know, so a newer document cannot be silently projected onto
// an older schema.
func decodeStrictBundle(data []byte, out *Bundle) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("unexpected trailing JSON data")
		}
		return err
	}
	return nil
}

// digestOfBytes returns the canonical content digest used throughout evidence.
func digestOfBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}
