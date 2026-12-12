package factory

// The deterministic merge gate and the durable merge operation record.
//
// This is the only place the lifecycle may merge. The gate re-derives its
// decision from durable truth — the enforceable risk tier, the accepted
// approvals and their provider bindings, the captured artifact and policy
// digests, the published pull request, and a fresh provider read of the merge
// candidate — and never from a name, label or caller assertion. It then writes
// one deterministic operation receipt before dispatch, so a lost or ambiguous
// provider response can be reconciled by operation id instead of blindly
// retried.
//
// Merges are serialized per repository through a durable file lock under the
// artifact root, so two lifecycle workers sharing one factory cannot merge in
// the same repository at the same time while changes in other repositories
// proceed independently.
//
// The required merge-gate status stays pending while the gate does not hold. It
// is set to success through the durable outbox only when every condition holds,
// and before the merge is dispatched, so branch protection that requires the
// context can permit the verified merge. A definitive refusal returns it to
// failure with the recorded reason. A merge the lifecycle did not dispatch —
// including a provider PreExisting receipt — is recorded as external: deploy is
// blocked, a revert is required and a failing alert is published.
//
// A dry-run lifecycle records the operation it intended to dispatch and makes no
// provider call. A cancelled merge phase is reconciled with a disconnected
// context before the outcome is recorded. Merge is not completion: the
// lifecycle stops at MERGED. Deploy, rollback and the signed evidence bundle are
// later units.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/identity"
)

// MergeStage is the stage component of the deterministic merge operation id.
const MergeStage = "merge"

// Merge-gate outcomes. They are recorded on the gate record and drive the
// workflow's stop state.
const (
	MergeGateSatisfied            = "satisfied"
	MergeGateRefused              = "refused"
	MergeGateNoAdapter            = "no-merge-adapter"
	MergeGateNoPolicy             = "no-policy"
	MergeGateNoApproval           = "no-approval"
	MergeGateStaleApproval        = "stale-approval"
	MergeGatePolicyRefused        = "policy-refused"
	MergeGateNotPromoted          = "not-promoted"
	MergeGateDraft                = "draft"
	MergeGateHeadMoved            = "head-moved"
	MergeGateBaseMoved            = "base-moved"
	MergeGateConflict             = "conflict"
	MergeGateClosed               = "closed"
	MergeGateBranchProtection     = "branch-protection"
	MergeGateCandidateUnavailable = "candidate-unavailable"
	MergeGateExternalMerge        = "external-merge"
	MergeGatePublicationMismatch  = "publication-mismatch"
)

// Merge dispatch and reconciliation outcomes, mapped by the workflow onto the
// next durable lifecycle state.
const (
	MergeOutcomeMerged           = "merged"
	MergeOutcomeAmbiguous        = "ambiguous"
	MergeOutcomeExternalMerge    = "external-merge"
	MergeOutcomeClosed           = "closed"
	MergeOutcomeConflict         = "conflict"
	MergeOutcomeBranchProtection = "branch-protection"
	MergeOutcomeHeadMoved        = "head-moved"
	MergeOutcomeBaseMoved        = "base-moved"
	MergeOutcomeProviderError    = "provider-error"
	MergeOutcomeGateUnavailable  = "gate-unavailable"
	MergeOutcomeRefused          = "refused"
	// MergeOutcomeCancelled reports that a cancelled merge phase was
	// reconciled and no external effect exists.
	MergeOutcomeCancelled = "cancelled"
	// MergeOutcomeDryRun reports that dry_run recorded the intended merge
	// operation and receipt without dispatching anything.
	MergeOutcomeDryRun = "dry-run"
)

// Merge failure classes recorded on the operation receipt.
const (
	MergeFailureProviderError    = "provider-error"
	MergeFailureBranchProtection = "branch-protection"
	MergeFailureConflict         = "conflict"
	MergeFailureClosed           = "closed"
	MergeFailureHeadMoved        = "head-moved"
	MergeFailureBaseMoved        = "base-moved"
	MergeFailureDraft            = "draft"
	MergeFailureAmbiguous        = "ambiguous"
	MergeFailureExternalMerge    = "external-merge"
	MergeFailureGate             = "gate-refused"
	// MergeFailureCancelled records that the merge phase was cancelled before
	// any provider-confirmed merge.
	MergeFailureCancelled = "cancelled"
)

// Merge operation states recorded on the durable receipt.
const (
	MergeOperationDispatched = "dispatched"
	MergeOperationMerged     = "merged"
	MergeOperationAmbiguous  = "ambiguous"
	MergeOperationFailed     = "failed"
	MergeOperationExternal   = "external-merge"
	// MergeOperationDryRun is the recorded intent of a dry-run merge. It is
	// never a merge: no provider call was made and no success status exists.
	MergeOperationDryRun = "dry-run"
)

// Bounds for merge diagnostics stored as evidence.
const (
	mergeStatusDescriptionBytes = 140
	mergeErrorTextBytes         = 1024
)

// mergeCandidatePendingStates are the provider mergeability states the gate
// treats as "keep waiting": the provider has not finished computing, or a
// provider-side condition may still change. They never clear the gate.
var mergeCandidatePendingStates = map[string]bool{"": true, "unknown": true}
var mergeCandidateCleanStates = map[string]bool{"clean": true, "unstable": true, "has_hooks": true, "behind": true}
var mergeCandidateConflictStates = map[string]bool{"dirty": true, "conflict": true}
var mergeCandidateBlockedStates = map[string]bool{"blocked": true}

// mergeOperationIDPattern is the generated operation id shape. A caller-supplied
// id is validated against it before it can address a stored receipt.
var mergeOperationIDPattern = regexp.MustCompile(`^merge-[0-9a-f]{16}$`)

// MergeOperationID derives the deterministic operation id for one change,
// revision and stage. The same verified head always produces the same id, so a
// retried activity or a duplicate signal converges on one external effect and
// one receipt; a moved head produces a different id and can never be merged
// under the old approval.
func MergeOperationID(changeID, revision string) string {
	sum := sha256.Sum256([]byte("esf-lifecycle-merge\x00" + MergeStage + "\x00" + strings.TrimSpace(changeID) + "\x00" + strings.TrimSpace(revision)))
	return "merge-" + hex.EncodeToString(sum[:8])
}

// ── Merge adapter seam ──────────────────────────────────────────────────────

// LifecycleMergeAdapter is the narrow merge surface the merge activities drive.
// A first-party forge adapter with merge support satisfies it directly; an
// external executor is adapted to it by SignedMergeAdapter and WithMergeAdapter.
type LifecycleMergeAdapter interface {
	// Merge merges the approved head and returns a provider-verified receipt.
	Merge(ctx context.Context, request forge.MergeRequest) (forge.MergeReceipt, error)
	// ReadMergeCandidate reports the pull request's pre-merge state.
	ReadMergeCandidate(ctx context.Context, query forge.MergeCandidateQuery) (forge.MergeCandidate, error)
}

// mergeReceiptReader is implemented by an adapter that can read a receipt back
// by operation id (the signed executor path). A first-party adapter reconciles
// by re-reading the pull request instead.
type mergeReceiptReader interface {
	ReadMergeReceipt(ctx context.Context, query forge.MergeReceiptQuery) (forge.MergeReceipt, error)
}

// mergeAdapterForge keeps the configured forge's publication and read surface
// and delegates the merge operations to an adapter. The lifecycle wiring wraps
// a forge with it when the merge is executed by an external runtime.
type mergeAdapterForge struct {
	forge.Forge
	adapter LifecycleMergeAdapter
}

// Merge delegates to the merge adapter instead of the embedded forge.
func (f *mergeAdapterForge) Merge(ctx context.Context, request forge.MergeRequest) (forge.MergeReceipt, error) {
	return f.adapter.Merge(ctx, request)
}

// ReadMergeCandidate delegates the pre-merge read to the merge adapter.
func (f *mergeAdapterForge) ReadMergeCandidate(ctx context.Context, query forge.MergeCandidateQuery) (forge.MergeCandidate, error) {
	return f.adapter.ReadMergeCandidate(ctx, query)
}

// ReadMergeReceipt reads a receipt from an adapter that supports it. A
// first-party merge adapter does not, and reports ErrCapabilityUnavailable so
// the caller falls back to reading the pull-request state.
func (f *mergeAdapterForge) ReadMergeReceipt(ctx context.Context, query forge.MergeReceiptQuery) (forge.MergeReceipt, error) {
	reader, ok := f.adapter.(mergeReceiptReader)
	if !ok {
		return forge.MergeReceipt{}, fmt.Errorf("%w: merge adapter cannot read receipts", forge.ErrCapabilityUnavailable)
	}
	return reader.ReadMergeReceipt(ctx, query)
}

// WithMergeAdapter returns a forge whose merge operations are executed by the
// adapter while publication and review reads keep using the base adapter. It is
// the seam the worker wiring and tests use to select the direct or signed
// executor path without changing the delivery options.
func WithMergeAdapter(base forge.Forge, adapter LifecycleMergeAdapter) forge.Forge {
	if adapter == nil || base == nil {
		return base
	}
	return &mergeAdapterForge{Forge: base, adapter: adapter}
}

// SignedMergeAdapter sends a signed merge request to an external merge executor
// and reads candidate state from the configured forge adapter. It is the only
// factory-side type that holds the executor signing key, and it never stores or
// prints it: the key is unexported so no JSON encoding, structured log field or
// error can carry it.
type SignedMergeAdapter struct {
	// Executor is the signed external merge executor transport.
	Executor forge.MergeExecutor
	// Candidate reads the pre-merge pull-request state. It may be nil, in
	// which case the gate refuses to merge through this adapter.
	Candidate forge.MergeCandidateReader
	// signingKey is the operator-held HMAC key. It is at least 32 bytes.
	signingKey []byte
}

// NewSignedMergeAdapter builds the signed merge adapter around one executor,
// the first-party candidate reader and the operator-held signing key. The key
// is never returned by the adapter.
func NewSignedMergeAdapter(executor forge.MergeExecutor, candidate forge.MergeCandidateReader, signingKey []byte) *SignedMergeAdapter {
	return &SignedMergeAdapter{Executor: executor, Candidate: candidate, signingKey: signingKey}
}

// String renders the adapter without its signing key. It keeps the key out of
// incidental structured logging.
func (a *SignedMergeAdapter) String() string {
	if a == nil {
		return "factory.SignedMergeAdapter(nil)"
	}
	return "factory.SignedMergeAdapter{executor: " + a.executorName() + ", signing_key: redacted}"
}

// GoString keeps the signing key out of %#v formatting.
func (a *SignedMergeAdapter) GoString() string { return a.String() }

// executorName reports the configured executor name without touching the key.
func (a *SignedMergeAdapter) executorName() string {
	if a == nil || a.Executor == nil {
		return "none"
	}
	return a.Executor.Name()
}

// Merge signs the dispatch and delegates it to the external executor.
func (a *SignedMergeAdapter) Merge(ctx context.Context, request forge.MergeRequest) (forge.MergeReceipt, error) {
	if a == nil || a.Executor == nil {
		return forge.MergeReceipt{}, fmt.Errorf("%w: no signed merge executor is configured", forge.ErrCapabilityUnavailable)
	}
	signed, err := forge.SignMergeRequest(a.signingKey, request)
	if err != nil {
		return forge.MergeReceipt{}, err
	}
	receipt, err := a.Executor.RequestMerge(ctx, signed)
	if err != nil {
		return forge.MergeReceipt{}, err
	}
	// The factory re-validates the receipt against its own dispatch record. An
	// executor's 2xx answer is not authority.
	if err := forge.ValidateMergeReceipt(request, receipt); err != nil {
		return forge.MergeReceipt{}, err
	}
	return receipt, nil
}

// ReadMergeCandidate delegates the pre-merge provider read.
func (a *SignedMergeAdapter) ReadMergeCandidate(ctx context.Context, query forge.MergeCandidateQuery) (forge.MergeCandidate, error) {
	if a == nil || a.Candidate == nil {
		return forge.MergeCandidate{}, fmt.Errorf("%w: no forge adapter can report the merge candidate", forge.ErrCapabilityUnavailable)
	}
	return a.Candidate.ReadMergeCandidate(ctx, query)
}

// ReadMergeReceipt delegates the reconciling read to the executor.
func (a *SignedMergeAdapter) ReadMergeReceipt(ctx context.Context, query forge.MergeReceiptQuery) (forge.MergeReceipt, error) {
	if a == nil || a.Executor == nil {
		return forge.MergeReceipt{}, fmt.Errorf("%w: no signed merge executor is configured", forge.ErrCapabilityUnavailable)
	}
	return a.Executor.ReadMergeReceipt(ctx, query)
}

// ── Durable records ─────────────────────────────────────────────────────────

// MergeGateRecord is the durable result of one merge-gate evaluation. It binds
// the decision to the exact revision, artifact, policy and provider facts the
// gate verified, so a later dispatch, audit or evidence bundle can prove what
// was decided without re-reading workflow history.
type MergeGateRecord struct {
	ChangeID    string `json:"change_id"`
	Stage       string `json:"stage"`
	OperationID string `json:"operation_id"`
	Satisfied   bool   `json:"satisfied"`
	Outcome     string `json:"outcome"`
	Reason      string `json:"reason,omitempty"`

	Repository     string   `json:"repository,omitempty"`
	Revision       string   `json:"revision"`
	ArtifactDigest string   `json:"artifact_digest"`
	PolicyDigest   string   `json:"policy_digest"`
	SpecDigest     string   `json:"spec_digest,omitempty"`
	Tier           RiskTier `json:"tier,omitempty"`
	PolicyName     string   `json:"policy_name,omitempty"`

	RequiredApprovals int      `json:"required_approvals"`
	RecordedApprovals int      `json:"recorded_approvals"`
	ApprovalIDs       []string `json:"approval_ids,omitempty"`
	AutoApproved      bool     `json:"auto_approved,omitempty"`

	// Candidate is the provider read the decision used. It is evidence only.
	Candidate *forge.MergeCandidate `json:"candidate,omitempty"`

	StatusContext string `json:"status_context,omitempty"`
	StatusState   string `json:"status_state,omitempty"`
	StatusEntryID string `json:"status_entry_id,omitempty"`
	// A repeated decision reuses its transition across retries and restarts.
	StatusTransition uint64 `json:"status_transition,omitempty"`
	// Cancellation may precede the very first evaluation of this revision.
	Cancelled bool `json:"cancelled,omitempty"`
	// DryRun records that the gate decision was evaluated by a dry-run
	// lifecycle: no status write was made and no merge may be dispatched.
	DryRun bool `json:"dry_run,omitempty"`
	// BaseSHA is the base revision the provider evaluated the candidate head
	// against. The dispatch re-read must observe the same base, or the gate is
	// re-evaluated instead of merging onto a moved base.
	BaseSHA string `json:"base_sha,omitempty"`

	EvaluatedAt time.Time `json:"evaluated_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Validate rejects a gate record that cannot be authoritative evidence.
func (r MergeGateRecord) Validate() error {
	if err := validateLifecyclePathSegment("change id", r.ChangeID); err != nil {
		return err
	}
	if r.Stage != MergeStage {
		return fmt.Errorf("merge gate: stage %q is not %q", r.Stage, MergeStage)
	}
	if !mergeOperationIDPattern.MatchString(r.OperationID) {
		return fmt.Errorf("merge gate: operation id %q is not a generated merge operation id", r.OperationID)
	}
	if r.EvaluatedAt.IsZero() {
		return errors.New("merge gate: evaluated_at is required")
	}
	if r.Satisfied && (strings.TrimSpace(r.Revision) == "" || strings.TrimSpace(r.ArtifactDigest) == "" ||
		strings.TrimSpace(r.PolicyDigest) == "" || strings.TrimSpace(r.BaseSHA) == "") {
		return errors.New("merge gate: a satisfied gate must bind a revision, artifact digest, policy digest and base revision")
	}
	return nil
}

// MergeOperationRecord is the durable receipt of one merge operation. It is
// written before dispatch, updated with the provider's answer, and read by the
// reconciling path. Exactly one record exists per operation id.
type MergeOperationRecord struct {
	ChangeID    string `json:"change_id"`
	Stage       string `json:"stage"`
	OperationID string `json:"operation_id"`
	State       string `json:"state"`
	// Attempts counts dispatch attempts, including a bounded reconciling retry.
	Attempts int `json:"attempts"`

	Provider          string   `json:"provider,omitempty"`
	Repository        string   `json:"repository"`
	PullRequestNumber int      `json:"pull_request_number"`
	Revision          string   `json:"revision"`
	ArtifactDigest    string   `json:"artifact_digest"`
	PolicyDigest      string   `json:"policy_digest"`
	Tier              RiskTier `json:"tier,omitempty"`

	DispatchedAt *time.Time `json:"dispatched_at,omitempty"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`

	MergeCommit  string    `json:"merge_commit,omitempty"`
	ObservedHead string    `json:"observed_head,omitempty"`
	MergedAt     time.Time `json:"merged_at,omitempty"`
	MergedBy     string    `json:"merged_by,omitempty"`
	PreExisting  bool      `json:"pre_existing,omitempty"`
	Verification string    `json:"verification,omitempty"`

	Mergeability string `json:"mergeability,omitempty"`
	CloseReason  string `json:"close_reason,omitempty"`
	FailureClass string `json:"failure_class,omitempty"`
	Detail       string `json:"detail,omitempty"`

	// RevertRequired and DeployBlocked record that the observed merge was not
	// the lifecycle's operation. Deploy must not proceed and a revert is
	// required before completion.
	RevertRequired bool `json:"revert_required,omitempty"`
	DeployBlocked  bool `json:"deploy_blocked,omitempty"`

	Receipt *forge.MergeReceipt `json:"receipt,omitempty"`
}

// Validate rejects an operation record that cannot be authoritative evidence.
func (r MergeOperationRecord) Validate() error {
	if err := validateLifecyclePathSegment("change id", r.ChangeID); err != nil {
		return err
	}
	if r.Stage != MergeStage {
		return fmt.Errorf("merge operation: stage %q is not %q", r.Stage, MergeStage)
	}
	if !mergeOperationIDPattern.MatchString(r.OperationID) {
		return fmt.Errorf("merge operation: operation id %q is not a generated merge operation id", r.OperationID)
	}
	switch r.State {
	case MergeOperationDispatched, MergeOperationMerged, MergeOperationAmbiguous,
		MergeOperationFailed, MergeOperationExternal, MergeOperationDryRun:
	default:
		return fmt.Errorf("merge operation: unknown state %q", r.State)
	}
	if r.CreatedAt.IsZero() {
		return errors.New("merge operation: created_at is required")
	}
	if r.State == MergeOperationMerged && (strings.TrimSpace(r.MergeCommit) == "" || r.Receipt == nil) {
		return errors.New("merge operation: a merged record requires a merge commit and a receipt")
	}
	return nil
}

// VerifiedMerge checks the provider receipt against its persisted dispatch.
func (r MergeOperationRecord) VerifiedMerge() bool {
	if r.State != MergeOperationMerged || r.Validate() != nil || r.Receipt.PreExisting ||
		r.Receipt.MergeCommit != r.MergeCommit || r.Receipt.ObservedHead != r.Revision {
		return false
	}
	request := mergeRequestForRecord(r, mergeGateFacts{}, time.Time{})
	return forge.ValidateMergeReceipt(request, *r.Receipt) == nil
}

// Merge-record refusal sentinels.
var (
	// ErrMergeGateNotFound reports that no gate has been evaluated for a change.
	ErrMergeGateNotFound = errors.New("merge gate: record not found")
	// ErrMergeOperationNotFound reports that no operation receipt exists.
	ErrMergeOperationNotFound = errors.New("merge operation: record not found")
)

// mergeStoreDir resolves one merge store directory, creating it for a writer.
func mergeStoreDir(artifactRoot string, create bool, parts ...string) (string, error) {
	if strings.TrimSpace(artifactRoot) == "" {
		return "", errors.New("merge store: artifact root is required")
	}
	abs, err := filepath.Abs(artifactRoot)
	if err != nil {
		return "", fmt.Errorf("merge store: resolve root %q: %w", artifactRoot, err)
	}
	path := filepath.Join(append([]string{abs, ChangeDirName, "merge"}, parts...)...)
	if create {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return "", fmt.Errorf("merge store: create %s: %w", path, err)
		}
	}
	return path, nil
}

// mergeGatePath resolves the gate record path for one change.
func mergeGatePath(artifactRoot, changeID string) (string, error) {
	if err := validateLifecyclePathSegment("change id", changeID); err != nil {
		return "", err
	}
	dir, err := mergeStoreDir(artifactRoot, false, "gate")
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, changeID+".json"), nil
}

// ReadMergeGate reads one durable merge-gate record. It creates nothing.
func ReadMergeGate(artifactRoot, changeID string) (MergeGateRecord, error) {
	path, err := mergeGatePath(artifactRoot, changeID)
	if err != nil {
		return MergeGateRecord{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return MergeGateRecord{}, ErrMergeGateNotFound
		}
		return MergeGateRecord{}, fmt.Errorf("merge gate: read %s: %w", changeID, err)
	}
	var record MergeGateRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return MergeGateRecord{}, fmt.Errorf("merge gate: decode %s: %w", changeID, err)
	}
	return record, nil
}

// writeMergeGate stores one gate record atomically with owner-only permissions.
func writeMergeGate(artifactRoot string, record MergeGateRecord) error {
	if err := record.Validate(); err != nil {
		return err
	}
	dir, err := mergeStoreDir(artifactRoot, true, "gate")
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return fmt.Errorf("merge gate: encode %s: %w", record.ChangeID, err)
	}
	return writeOwnerOnlyAtomic(filepath.Join(dir, record.ChangeID+".json"), data)
}

// mergeOperationDir resolves the per-change operation directory.
func mergeOperationDir(artifactRoot, changeID string, create bool) (string, error) {
	if err := validateLifecyclePathSegment("change id", changeID); err != nil {
		return "", err
	}
	return mergeStoreDir(artifactRoot, create, "operations", changeID)
}

// mergeOperationPath resolves one operation receipt path.
func mergeOperationPath(artifactRoot, changeID, operationID string) (string, error) {
	if !mergeOperationIDPattern.MatchString(strings.TrimSpace(operationID)) {
		return "", fmt.Errorf("merge operation: invalid operation id %q", operationID)
	}
	dir, err := mergeOperationDir(artifactRoot, changeID, false)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, strings.TrimSpace(operationID)+".json"), nil
}

// ReadMergeOperation reads one durable merge operation receipt.
func ReadMergeOperation(artifactRoot, changeID, operationID string) (MergeOperationRecord, error) {
	path, err := mergeOperationPath(artifactRoot, changeID, operationID)
	if err != nil {
		return MergeOperationRecord{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return MergeOperationRecord{}, ErrMergeOperationNotFound
		}
		return MergeOperationRecord{}, fmt.Errorf("merge operation: read %s: %w", operationID, err)
	}
	var record MergeOperationRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return MergeOperationRecord{}, fmt.Errorf("merge operation: decode %s: %w", operationID, err)
	}
	if record.ChangeID != changeID || record.OperationID != operationID {
		return MergeOperationRecord{}, errors.New("merge operation: receipt identity does not match path")
	}
	return record, nil
}

// ReadMergeOperations reads every operation receipt for a change, oldest first.
func ReadMergeOperations(artifactRoot, changeID string) ([]MergeOperationRecord, error) {
	dir, err := mergeOperationDir(artifactRoot, changeID, false)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("merge operation: list %s: %w", changeID, err)
	}
	records := make([]MergeOperationRecord, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		operationID := strings.TrimSuffix(entry.Name(), ".json")
		record, err := ReadMergeOperation(artifactRoot, changeID, operationID)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	sortMergeOperations(records)
	return records, nil
}

// sortMergeOperations orders receipts by creation time, then operation id, so
// two receipts written in the same instant still report deterministically.
func sortMergeOperations(records []MergeOperationRecord) {
	for i := 1; i < len(records); i++ {
		for j := i; j > 0 && mergeOperationBefore(records[j], records[j-1]); j-- {
			records[j], records[j-1] = records[j-1], records[j]
		}
	}
}

func mergeOperationBefore(a, b MergeOperationRecord) bool {
	if !a.CreatedAt.Equal(b.CreatedAt) {
		return a.CreatedAt.Before(b.CreatedAt)
	}
	return a.OperationID < b.OperationID
}

// writeMergeOperation stores one operation receipt atomically.
func writeMergeOperation(artifactRoot string, record MergeOperationRecord) error {
	if err := record.Validate(); err != nil {
		return err
	}
	dir, err := mergeOperationDir(artifactRoot, record.ChangeID, true)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return fmt.Errorf("merge operation: encode %s: %w", record.OperationID, err)
	}
	return writeOwnerOnlyAtomic(filepath.Join(dir, record.OperationID+".json"), data)
}

// ── Durable per-repository merge lock ──────────────────────────────────────

// acquireMergeRepoLock takes the durable per-repository merge lock. The lock is
// an advisory whole-file lock on an owner-only file under the artifact root, so
// it serializes separate worker processes as well as goroutines and leaves no
// in-memory state behind. The wait is bounded by ctx; a change in another
// repository takes a different lock file and proceeds independently.
func acquireMergeRepoLock(ctx context.Context, artifactRoot, repository string) (func(), error) {
	if strings.TrimSpace(repository) == "" {
		return nil, errors.New("merge lock: repository is required")
	}
	dir, err := mergeStoreDir(artifactRoot, true, "locks")
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte("esf-merge-repository\x00" + repository))
	path := filepath.Join(dir, "repo-"+hex.EncodeToString(sum[:12])+".lock")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("merge lock: open %s: %w", path, err)
	}
	for {
		if err := ctx.Err(); err != nil {
			_ = file.Close()
			return nil, err
		}
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
				_ = file.Close()
			}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			_ = file.Close()
			return nil, fmt.Errorf("merge lock: lock %s: %w", path, err)
		}
		timer := time.NewTimer(5 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			_ = file.Close()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

// ── Gate evaluation ────────────────────────────────────────────────────────

// LifecycleMergeGateInput asks the activity to evaluate the merge gate.
type LifecycleMergeGateInput struct {
	ChangeID string `json:"change_id"`
	// DryRun records the gate decision and the intended operation without
	// publishing any status. A dry-run gate can be satisfied, but the workflow
	// records the intent and never dispatches it.
	DryRun bool `json:"dry_run,omitempty"`
}

// LifecycleMergeGateOutput reports the gate decision and, when it is not
// satisfied, the state the workflow must stop in.
type LifecycleMergeGateOutput struct {
	Satisfied bool        `json:"satisfied"`
	Outcome   string      `json:"outcome"`
	State     ChangeState `json:"state,omitempty"`
	Reason    string      `json:"reason,omitempty"`

	OperationID    string `json:"operation_id,omitempty"`
	Revision       string `json:"revision,omitempty"`
	ArtifactDigest string `json:"artifact_digest,omitempty"`
	PolicyDigest   string `json:"policy_digest,omitempty"`
	// BaseSHA is the base revision the gate verified. Dispatch must observe the
	// same base or the gate is re-evaluated.
	BaseSHA string   `json:"base_sha,omitempty"`
	Tier    RiskTier `json:"tier,omitempty"`
	DryRun  bool     `json:"dry_run,omitempty"`

	RequiredApprovals int      `json:"required_approvals,omitempty"`
	RecordedApprovals int      `json:"recorded_approvals,omitempty"`
	ApprovalIDs       []string `json:"approval_ids,omitempty"`

	StatusContext string `json:"status_context,omitempty"`
	StatusState   string `json:"status_state,omitempty"`
	StatusEntryID string `json:"status_entry_id,omitempty"`
}

// mergeGateFacts are the durable records one gate decision is derived from.
type mergeGateFacts struct {
	change         Change
	triage         RiskTriageRecord
	publication    LifecyclePublicationRecord
	now            time.Time
	approvalExpiry time.Time
}

// mergeGateProblem is a refused gate condition.
type mergeGateProblem struct {
	Outcome           string
	State             ChangeState
	Reason            string
	RequiredApprovals int
	RecordedApprovals int
	ApprovalIDs       []string
	AutoApproved      bool
	ExternalMerge     bool
	MergeCommit       string
	MergedBy          string
}

// mergeAdapter returns the configured merge adapter, or nil when the forge
// adapter cannot merge under the gate. Failures are reported, not skipped.
func (a *ChangeLifecycleActivities) mergeAdapter() LifecycleMergeAdapter {
	if a == nil || a.delivery.Forge == nil {
		return nil
	}
	adapter, ok := a.delivery.Forge.(LifecycleMergeAdapter)
	if !ok {
		return nil
	}
	return adapter
}

// loadMergeGateFacts reads the durable records a gate decision needs.
func (a *ChangeLifecycleActivities) loadMergeGateFacts(changeID string) (mergeGateFacts, error) {
	change, err := a.loadChange(changeID)
	if err != nil {
		return mergeGateFacts{}, err
	}
	triageStore, err := NewRiskTriageStore(a.artifacts.Root())
	if err != nil {
		return mergeGateFacts{}, err
	}
	triage, err := triageStore.Load(changeID)
	if err != nil {
		return mergeGateFacts{}, fmt.Errorf("merge gate: load risk triage: %w", err)
	}
	publication, err := readLifecyclePublication(a.artifacts.Root(), changeID)
	if err != nil {
		return mergeGateFacts{}, err
	}
	return mergeGateFacts{change: change, triage: triage, publication: publication, now: time.Now().UTC()}, nil
}

// EvaluateMergeGate evaluates the merge gate from durable truth and a fresh
// provider read, records the decision, and maintains the required pending
// status. It performs no state transition: the workflow decides the next state
// from the reported outcome.
func (a *ChangeLifecycleActivities) EvaluateMergeGate(ctx context.Context, in LifecycleMergeGateInput) (LifecycleMergeGateOutput, error) {
	output := LifecycleMergeGateOutput{}
	facts, err := a.loadMergeGateFacts(in.ChangeID)
	if err != nil {
		if errors.Is(err, ErrLifecyclePublicationNotFound) {
			output.Outcome = MergeGatePublicationMismatch
			output.State = LifecycleNeedsHuman
			output.Reason = "the change has no published review surface to merge"
			return output, nil
		}
		return output, err
	}
	if facts.change.Lifecycle.State != LifecycleMergeReady {
		output.Outcome = MergeGateRefused
		output.State = facts.change.Lifecycle.State
		output.Reason = a.redactReason(fmt.Sprintf("the change is %q, not %q", facts.change.Lifecycle.State, LifecycleMergeReady))
		// A duplicate workflow run can find the change already merged. Report
		// the stored operation so the workflow converges on its receipt instead
		// of addressing an empty operation id.
		output.OperationID = MergeOperationID(facts.change.ChangeID, facts.triage.Head)
		output.Revision = facts.triage.Head
		if facts.change.Lifecycle.Merge != nil {
			output.OperationID = facts.change.Lifecycle.Merge.OperationID
			output.Revision = facts.change.Lifecycle.Merge.Revision
		}
		return output, nil
	}
	adapter := a.mergeAdapter()
	if adapter == nil {
		output.Outcome = MergeGateNoAdapter
		output.State = LifecycleMergeReady
		output.Reason = "the configured forge adapter cannot verify a merge candidate, so the merge gate cannot be satisfied"
		return a.recordMergeGate(ctx, &facts, output, nil, in.DryRun)
	}
	if a.delivery.Outbox == nil && !in.DryRun {
		output.Outcome = MergeGateNoAdapter
		output.State = LifecycleMergeReady
		output.Reason = "the durable status outbox is not configured, so the required merge-gate status cannot be maintained"
		return a.recordMergeGate(ctx, &facts, output, nil, in.DryRun)
	}
	candidate, readErr := adapter.ReadMergeCandidate(ctx, forge.MergeCandidateQuery{
		Repository:        facts.publication.Repository,
		PullRequestNumber: facts.publication.PullRequestNumber,
		ApprovedHead:      facts.triage.Head,
	})
	if readErr != nil {
		if ctx.Err() != nil {
			return output, ctx.Err()
		}
		output.Outcome = MergeGateCandidateUnavailable
		output.State = LifecycleMergeReady
		output.Reason = a.redactReason("the merge candidate state could not be read: " + readErr.Error())
		return a.recordMergeGate(ctx, &facts, output, nil, in.DryRun)
	}
	problem, err := a.checkMergeGate(ctx, &facts, candidate)
	if err != nil {
		return output, err
	}
	if problem.Outcome != "" {
		output.Outcome = problem.Outcome
		output.State = problem.State
		output.Reason = a.redactReason(problem.Reason)
		output.RequiredApprovals = problem.RequiredApprovals
		output.RecordedApprovals = problem.RecordedApprovals
		output.ApprovalIDs = problem.ApprovalIDs
		recorded, err := a.recordMergeGate(ctx, &facts, output, &candidate, in.DryRun)
		if err != nil {
			return recorded, err
		}
		if problem.ExternalMerge {
			// The gate found a merge the lifecycle did not dispatch. Record the
			// same durable external-merge evidence the dispatch path records,
			// so deploy is blocked and the revert requirement survives even
			// though the change never entered MERGING.
			if _, err := a.recordExternalMerge(ctx, facts, candidate, LifecycleMergeDispatchOutput{}, !in.DryRun); err != nil {
				return recorded, err
			}
		}
		return recorded, nil
	}
	output.Satisfied = true
	output.Outcome = MergeGateSatisfied
	output.State = LifecycleMerging
	output.OperationID = MergeOperationID(facts.change.ChangeID, facts.triage.Head)
	output.Revision = facts.triage.Head
	output.ArtifactDigest = facts.triage.ArtifactDigest
	output.PolicyDigest = facts.triage.PolicyDigest
	output.BaseSHA = strings.TrimSpace(candidate.BaseSHA)
	output.DryRun = in.DryRun
	output.Tier = enforcedTier(facts.triage)
	output.RequiredApprovals = requiredApprovals(facts.triage)
	output.RecordedApprovals = len(currentApprovalIDs(facts.triage))
	output.ApprovalIDs = currentApprovalIDs(facts.triage)
	output.Reason = a.redactReason(fmt.Sprintf(
		"merge gate satisfied for revision %s: policy %q permits the merge and every required approval is current",
		facts.triage.Head, facts.triage.PolicyName))
	return a.recordMergeGate(ctx, &facts, output, &candidate, in.DryRun)
}

// enforcedTier returns the enforceable tier of a triage record, if any.
func enforcedTier(triage RiskTriageRecord) RiskTier {
	if triage.Enforced == nil {
		return ""
	}
	return triage.Enforced.Tier
}

// requiredApprovals returns how many current approvals the tier needs.
func requiredApprovals(triage RiskTriageRecord) int {
	if triage.Enforced == nil {
		return 0
	}
	return triage.Enforced.RequiredApprovals
}

// currentApprovalIDs lists the accepted approving records still counted for the
// change. The caller revalidates them first.
func currentApprovalIDs(triage RiskTriageRecord) []string {
	var ids []string
	for _, accepted := range triage.AcceptedApprovals {
		if accepted.Decision == ApprovalDecisionApprove {
			ids = append(ids, accepted.ApprovalID)
		}
	}
	return ids
}

// checkMergeGate evaluates every gate condition except the container state. It
// returns a zero problem when the gate holds.
func (a *ChangeLifecycleActivities) checkMergeGate(ctx context.Context, facts *mergeGateFacts, candidate forge.MergeCandidate) (mergeGateProblem, error) {
	enforced := facts.triage.Enforced
	if enforced == nil {
		return mergeGateProblem{Outcome: MergeGateNoPolicy, State: LifecycleNeedsHuman,
			Reason: "the enforceable risk tier has not been computed; a merge cannot be authorized"}, nil
	}
	problem := mergeGateProblem{RequiredApprovals: enforced.RequiredApprovals}
	if strings.TrimSpace(facts.triage.PolicyName) == "" || strings.TrimSpace(facts.triage.PolicyDigest) == "" {
		return mergeGateProblem{Outcome: MergeGateNoPolicy, State: LifecycleNeedsHuman,
			Reason: "no resolved risk policy is recorded for the change; failing closed"}, nil
	}
	if strings.TrimSpace(facts.triage.ArtifactDigest) == "" || strings.TrimSpace(facts.triage.Head) == "" ||
		strings.TrimSpace(facts.triage.PolicyDigest) == "" {
		return mergeGateProblem{Outcome: MergeGateNoPolicy, State: LifecycleNeedsHuman,
			Reason: "the captured artifact, approved head or policy digest is missing; a merge cannot be bound"}, nil
	}
	if strings.TrimSpace(facts.change.Lifecycle.SupersededBy) != "" {
		return mergeGateProblem{Outcome: MergeGatePolicyRefused, State: LifecycleSuperseded,
			Reason: "the change is superseded"}, nil
	}

	// A policy edited and reloaded after triage invalidates every approval
	// granted under the old rules, and the merge is not permitted under a
	// policy the change was not triaged under.
	if problem := policyChangeProblem(a.artifacts.Root(), facts.triage); problem != "" {
		return mergeGateProblem{Outcome: MergeGateStaleApproval, State: LifecycleNeedsHuman,
			Reason:            a.redactReason(problem),
			RequiredApprovals: enforced.RequiredApprovals}, nil
	}

	approvals, err := NewApprovalStore(a.artifacts.Root())
	if err != nil {
		return mergeGateProblem{}, err
	}
	triageStore, err := NewRiskTriageStore(a.artifacts.Root())
	if err != nil {
		return mergeGateProblem{}, err
	}
	before := len(facts.triage.AcceptedApprovals)
	if err := a.revalidateAcceptedApprovals(approvals, triageStore, &facts.triage, facts.change, facts.now); err != nil {
		return mergeGateProblem{}, err
	}
	dropped := before - len(facts.triage.AcceptedApprovals)
	if dropped > 0 {
		return mergeGateProblem{Outcome: MergeGateStaleApproval, State: LifecycleNeedsHuman,
			Reason:            fmt.Sprintf("%d accepted approval(s) are no longer current for the captured artifact, head, spec or policy", dropped),
			RequiredApprovals: enforced.RequiredApprovals, RecordedApprovals: len(currentApprovalIDs(facts.triage))}, nil
	}
	approvalIDs := currentApprovalIDs(facts.triage)
	problem.ApprovalIDs = approvalIDs
	problem.RecordedApprovals = len(approvalIDs)
	if enforced.RequiredApprovals > 0 {
		// For a human tier the operator policy's approval requirement is the
		// explicit permission to merge: the tier is not expected to be listed
		// in auto_merge, but every required approval must be current and
		// digest-bound. A zero-approval tier has no human decision to rely on,
		// so it needs the policy's own unattended path instead.
		if len(approvalIDs) < enforced.RequiredApprovals {
			return mergeGateProblem{Outcome: MergeGateNoApproval, State: LifecycleMergeReady,
				Reason:            fmt.Sprintf("%d of %d required provider-verified human approvals are current", len(approvalIDs), enforced.RequiredApprovals),
				RequiredApprovals: enforced.RequiredApprovals, RecordedApprovals: len(approvalIDs), ApprovalIDs: approvalIDs}, nil
		}
	} else {
		// A zero-approval tier may merge only through the policy's own
		// unattended path, which the lifecycle recorded before MERGE_READY.
		if !enforced.AutoApprove || !facts.triage.AutoApproved {
			return mergeGateProblem{Outcome: MergeGatePolicyRefused, State: LifecycleNeedsHuman,
				Reason:            "the risk policy does not record an unattended approval for this tier; a human decision is required",
				RequiredApprovals: enforced.RequiredApprovals}, nil
		}
		problem.AutoApproved = true
	}

	if facts.publication.PullRequestNumber <= 0 {
		return mergeGateProblem{Outcome: MergeGatePublicationMismatch, State: LifecycleNeedsHuman,
			Reason: "the published review surface records no pull request"}, nil
	}

	// A current rejection is authority against the merge even when enough
	// approvals also exist: a reviewer who asked for changes has not accepted
	// the artifact. Check the durable approval records first, then re-read the
	// provider so a rejection that arrived after the last poll is not missed.
	views, err := ReadApprovalViews(a.artifacts.Root(), facts.change.ChangeID)
	if err != nil {
		return mergeGateProblem{}, err
	}
	for _, view := range views {
		if containsAcceptedApproval(facts.triage.AcceptedApprovals, view.Record.ApprovalID) &&
			(facts.approvalExpiry.IsZero() || view.Record.ExpiresAt.Before(facts.approvalExpiry)) {
			facts.approvalExpiry = view.Record.ExpiresAt
		}
		if view.State != ApprovalStateCurrent || view.Record.Decision != ApprovalDecisionReject {
			continue
		}
		if view.Record.ChangeID != facts.change.ChangeID {
			continue
		}
		if digest := strings.TrimSpace(view.Record.ArtifactDigest); digest != "" && digest != facts.triage.ArtifactDigest {
			continue
		}
		return mergeGateProblem{Outcome: MergeGatePolicyRefused, State: LifecycleNeedsHuman,
			Reason: fmt.Sprintf("approval %q requested changes on the current artifact; a merge is blocked", view.Record.ApprovalID)}, nil
	}
	if provider := strings.TrimSpace(facts.publication.Provider); provider != "" && a.delivery.Forge != nil && provider != a.delivery.Forge.Name() {
		return mergeGateProblem{Outcome: MergeGatePublicationMismatch, State: LifecycleNeedsHuman,
			Reason: fmt.Sprintf("the change is published through provider %q, not the configured %q", provider, a.delivery.Forge.Name())}, nil
	}
	if facts.publication.HeadSHA != facts.triage.Head {
		return mergeGateProblem{Outcome: MergeGateHeadMoved, State: LifecycleMergeReady,
			Reason: fmt.Sprintf("the published head %s is not the approved review head %s", facts.publication.HeadSHA, facts.triage.Head)}, nil
	}
	if facts.triage.PublishedRevision != "" && facts.triage.PublishedRevision != facts.publication.Revision {
		return mergeGateProblem{Outcome: MergeGatePublicationMismatch, State: LifecycleNeedsHuman,
			Reason: "the published review revision no longer matches the selected revision"}, nil
	}
	if facts.publication.ArtifactDigest != "" && facts.publication.ArtifactDigest != facts.triage.ArtifactDigest {
		return mergeGateProblem{Outcome: MergeGatePublicationMismatch, State: LifecycleNeedsHuman,
			Reason: "the published review target is a different artifact than the captured patch"}, nil
	}
	if facts.publication.Draft || !facts.publication.Promoted {
		return mergeGateProblem{Outcome: MergeGateNotPromoted, State: LifecycleMergeReady,
			Reason: "the pull request has not been promoted to ready-for-review"}, nil
	}
	if problem, err := a.checkProviderApprovals(ctx, facts); err != nil || problem.Outcome != "" {
		return problem, err
	}
	if err := a.checkRequiredCI(facts.publication, facts.triage.Head); err != nil {
		return mergeGateProblem{Outcome: MergeGatePolicyRefused, State: LifecycleNeedsHuman, Reason: a.redactReason(err.Error())}, nil
	}
	// The provider and CI reads can span expiry or a local invalidation.
	facts.now = time.Now().UTC()
	if err := a.revalidateAcceptedApprovals(approvals, triageStore, &facts.triage, facts.change, facts.now); err != nil {
		return mergeGateProblem{}, err
	}
	if len(facts.triage.AcceptedApprovals) != before {
		return mergeGateProblem{Outcome: MergeGateStaleApproval, State: LifecycleNeedsHuman,
			Reason:            "an accepted approval expired or was invalidated while verifying the merge",
			RequiredApprovals: enforced.RequiredApprovals, RecordedApprovals: len(currentApprovalIDs(facts.triage))}, nil
	}
	return gateCandidateProblem(facts, candidate), nil
}

// checkProviderApprovals runs both when the gate is published and immediately
// before dispatch. A Teams card has no forge review, but its linked login must
// still hold the same required permission as a forge reviewer.
func (a *ChangeLifecycleActivities) checkProviderApprovals(ctx context.Context, facts *mergeGateFacts) (mergeGateProblem, error) {
	provider := a.delivery.Forge
	publication := facts.publication
	required := requiredApprovals(facts.triage)
	unavailable := func(reason string) (mergeGateProblem, error) {
		if ctx.Err() != nil {
			return mergeGateProblem{}, ctx.Err()
		}
		return mergeGateProblem{Outcome: MergeGateCandidateUnavailable, State: LifecycleMergeReady,
			RequiredApprovals: required, Reason: a.redactReason(reason)}, nil
	}
	if provider == nil || !provider.Capabilities().ReadReviews {
		return unavailable("the provider cannot verify current pull request reviews")
	}
	reviews, err := provider.ReadReviews(ctx, forge.ReviewQuery{
		Repository:        publication.Repository,
		PullRequestNumber: publication.PullRequestNumber,
		ExpectedHead:      publication.HeadSHA,
		MinimumPermission: a.requiredPermission(),
	})
	if err != nil {
		return unavailable("the current provider reviews could not be read: " + err.Error())
	}
	minimum := a.requiredPermission()
	policy := firstNonEmptyTrimmed(facts.triage.Policy.RequiredPermission, DefaultRiskPolicyPermission)
	if repositoryPermissionRank(policy) > repositoryPermissionRank(minimum) {
		minimum = policy
	}
	active := make(map[string]string)
	for _, review := range reviews {
		if !review.Verified || review.Superseded {
			continue
		}
		if review.Decision == forge.ReviewReject {
			return mergeGateProblem{Outcome: MergeGatePolicyRefused, State: LifecycleNeedsHuman,
				Reason: fmt.Sprintf("the provider review by %q requests changes on the published head; a merge is blocked", review.Actor)}, nil
		}
		if review.Decision != forge.ReviewApprove || review.ReviewID == "" || review.Provider != provider.Name() ||
			review.Repository != publication.Repository || review.PullRequestNumber != publication.PullRequestNumber ||
			review.HeadSHA != publication.HeadSHA || review.AccountType != ApprovalAccountUser ||
			!review.PermissionVerified || !forge.MeetsRepositoryPermission(review.Permission, minimum) {
			continue
		}
		id := lifecycleApprovalID(LifecycleApprovalChannelForge, facts.change.ChangeID, review.Actor, review.ReviewID, string(ApprovalDecisionApprove))
		active[id] = review.Actor
	}
	for _, approval := range facts.triage.AcceptedApprovals {
		if approval.Decision != ApprovalDecisionApprove {
			continue
		}
		if approval.Channel != LifecycleApprovalChannelTeams &&
			(approval.Channel != LifecycleApprovalChannelForge || active[approval.ApprovalID] != approval.Actor) {
			return mergeGateProblem{Outcome: MergeGateStaleApproval, State: LifecycleNeedsHuman, RequiredApprovals: required,
				Reason: fmt.Sprintf("the approved review by %q is no longer verified and active on the published head", approval.Actor)}, nil
		}
		if !provider.Capabilities().ReadPermission {
			return unavailable("the provider cannot verify current repository permissions")
		}
		fact, err := provider.ReadPermission(ctx, forge.PermissionQuery{
			Repository: publication.Repository, Actor: approval.Actor, MinimumPermission: minimum,
		})
		if err != nil {
			return unavailable("the current repository permission could not be read: " + err.Error())
		}
		if !fact.Verified || !fact.MeetsRequirement || fact.AccountType != ApprovalAccountUser ||
			fact.Provider != provider.Name() || fact.Repository != publication.Repository || fact.Actor != approval.Actor ||
			!forge.MeetsRepositoryPermission(fact.Permission, minimum) {
			return mergeGateProblem{Outcome: MergeGateStaleApproval, State: LifecycleNeedsHuman, RequiredApprovals: required,
				Reason: fmt.Sprintf("the provider could not verify current %q permission for approver %q", minimum, approval.Actor)}, nil
		}
	}
	return mergeGateProblem{}, nil
}

// gateCandidateProblem classifies the provider's pre-merge state. Provider
// facts are never guessed into a decision: an unknown state keeps the gate
// closed.
func gateCandidateProblem(facts *mergeGateFacts, candidate forge.MergeCandidate) mergeGateProblem {
	if !candidate.Verified {
		return mergeGateProblem{Outcome: MergeGateCandidateUnavailable, State: LifecycleMergeReady,
			Reason: "the provider did not verify the merge candidate state"}
	}
	if candidate.Provider != "" && facts.publication.Provider != "" && candidate.Provider != facts.publication.Provider {
		return mergeGateProblem{Outcome: MergeGatePublicationMismatch, State: LifecycleNeedsHuman,
			Reason: fmt.Sprintf("the merge candidate is reported by provider %q, not the published %q", candidate.Provider, facts.publication.Provider)}
	}
	if candidate.Repository != "" && candidate.Repository != facts.publication.Repository {
		return mergeGateProblem{Outcome: MergeGatePublicationMismatch, State: LifecycleNeedsHuman,
			Reason: fmt.Sprintf("the merge candidate is repository %q, not the published %q", candidate.Repository, facts.publication.Repository)}
	}
	if candidate.Number != 0 && candidate.Number != facts.publication.PullRequestNumber {
		return mergeGateProblem{Outcome: MergeGatePublicationMismatch, State: LifecycleNeedsHuman,
			Reason: fmt.Sprintf("the merge candidate is pull request %d, not the published %d", candidate.Number, facts.publication.PullRequestNumber)}
	}
	if candidate.Merged {
		// The provider shows a merge. Whether it was this lifecycle's operation
		// is decided by the caller's durable dispatch record, which does not
		// exist at gate-evaluation time.
		reason := "the pull request is already merged without a lifecycle merge operation; deploy is blocked and a revert is required"
		if mergedBy := strings.TrimSpace(candidate.MergedBy); mergedBy != "" {
			reason += " (merged by " + mergedBy + ")"
		}
		return mergeGateProblem{Outcome: MergeGateExternalMerge, State: LifecycleBlocked, Reason: reason,
			ExternalMerge: true, MergeCommit: candidate.MergeCommit, MergedBy: candidate.MergedBy}
	}
	state := strings.ToLower(strings.TrimSpace(candidate.State))
	switch state {
	case "open":
	case "closed":
		return mergeGateProblem{Outcome: MergeGateClosed, State: LifecycleReview,
			Reason: fmt.Sprintf("the pull request was closed without a merge (mergeability %q)", candidate.MergeableState)}
	default:
		return mergeGateProblem{Outcome: MergeGateCandidateUnavailable, State: LifecycleMergeReady,
			Reason: fmt.Sprintf("the provider reported an unexpected pull-request state %q", candidate.State)}
	}
	if candidate.Draft {
		return mergeGateProblem{Outcome: MergeGateDraft, State: LifecycleMergeReady,
			Reason: "the pull request is still a draft"}
	}
	if candidate.HeadSHA != facts.triage.Head {
		return mergeGateProblem{Outcome: MergeGateHeadMoved, State: LifecycleMergeReady,
			Reason: fmt.Sprintf("the pull-request head %s is not the approved review head %s", candidate.HeadSHA, facts.triage.Head)}
	}
	if base := strings.TrimSpace(candidate.BaseBranch); base != "" && base != facts.publication.BaseBranch {
		return mergeGateProblem{Outcome: MergeGateBaseMoved, State: LifecycleMergeReady,
			Reason: fmt.Sprintf("the pull request targets %q, not the published base %q", base, facts.publication.BaseBranch)}
	}
	if strings.TrimSpace(candidate.BaseSHA) == "" {
		// Without the base revision the gate cannot prove the merge acts on the
		// base it verified. A missing base is a failed verification, not a
		// reason to guess.
		return mergeGateProblem{Outcome: MergeGateCandidateUnavailable, State: LifecycleMergeReady,
			Reason: "the provider did not report the base revision the merge would act on; the candidate cannot be bound to a verified base"}
	}
	mergeability := strings.ToLower(strings.TrimSpace(candidate.MergeableState))
	switch {
	case mergeCandidateConflictStates[mergeability] || !candidate.Mergeable && mergeability == "":
		return mergeGateProblem{Outcome: MergeGateConflict, State: LifecycleReview,
			Reason: fmt.Sprintf("the merge candidate conflicts with the current base (mergeability %q); rework is required", candidate.MergeableState)}
	case mergeCandidateBlockedStates[mergeability]:
		return mergeGateProblem{Outcome: MergeGateBranchProtection, State: LifecycleBlocked,
			Reason: "the provider reports the branch protection rules block the merge; they are never bypassed"}
	case mergeCandidatePendingStates[mergeability]:
		return mergeGateProblem{Outcome: MergeGateCandidateUnavailable, State: LifecycleMergeReady,
			Reason: "the provider has not computed a usable mergeability answer yet"}
	case !mergeCandidateCleanStates[mergeability]:
		return mergeGateProblem{Outcome: MergeGateCandidateUnavailable, State: LifecycleMergeReady,
			Reason: fmt.Sprintf("the provider reported an unrecognized mergeability state %q; failing closed", candidate.MergeableState)}
	case !candidate.Mergeable:
		return mergeGateProblem{Outcome: MergeGateCandidateUnavailable, State: LifecycleMergeReady,
			Reason: "the provider does not report the pull request as mergeable"}
	}
	return mergeGateProblem{}
}

// recordMergeGate persists one gate decision and maintains the required status.
// A status delivery failure is recorded but does not change the gate decision:
// the writeback is retried from the durable outbox.
func (a *ChangeLifecycleActivities) recordMergeGate(ctx context.Context, facts *mergeGateFacts, output LifecycleMergeGateOutput, candidate *forge.MergeCandidate, dryRun bool) (LifecycleMergeGateOutput, error) {
	record := MergeGateRecord{
		ChangeID:          facts.change.ChangeID,
		Stage:             MergeStage,
		OperationID:       MergeOperationID(facts.change.ChangeID, facts.triage.Head),
		Satisfied:         output.Satisfied,
		Outcome:           output.Outcome,
		Reason:            a.redactReason(output.Reason),
		Repository:        facts.publication.Repository,
		Revision:          facts.triage.Head,
		ArtifactDigest:    facts.triage.ArtifactDigest,
		PolicyDigest:      facts.triage.PolicyDigest,
		SpecDigest:        facts.triage.SpecDigest,
		Tier:              enforcedTier(facts.triage),
		PolicyName:        facts.triage.PolicyName,
		RequiredApprovals: output.RequiredApprovals,
		RecordedApprovals: output.RecordedApprovals,
		ApprovalIDs:       append([]string(nil), output.ApprovalIDs...),
		AutoApproved:      output.Satisfied && facts.triage.AutoApproved && requiredApprovals(facts.triage) == 0,
		Candidate:         candidate,
		BaseSHA:           strings.TrimSpace(output.BaseSHA),
		DryRun:            dryRun,
		EvaluatedAt:       facts.now,
		UpdatedAt:         facts.now,
	}
	if candidate != nil {
		copied := *candidate
		record.Candidate = &copied
		if record.BaseSHA == "" {
			record.BaseSHA = strings.TrimSpace(copied.BaseSHA)
		}
	}
	// The required status turns green only when every gate condition holds, and
	// it does so before the merge dispatch: a branch protection rule that
	// requires this context can then permit the merge it was meant to permit.
	// A refused gate keeps it pending.
	statusState := forge.StatusPending
	description := "ESF merge gate: " + output.Outcome
	if output.Satisfied {
		statusState = forge.StatusSuccess
		description = "ESF merge gate satisfied for " + facts.triage.Head
	}
	if output.Reason != "" {
		description += " - " + output.Reason
	}
	// Serialize only the local decision and enqueue. The provider reads above
	// and delivery below must leave cancellation free to record a withdrawal.
	unlock, err := a.changes.lockChange(record.ChangeID)
	if err != nil {
		return output, err
	}
	previous, err := ReadMergeGate(a.artifacts.Root(), record.ChangeID)
	if err != nil && !errors.Is(err, ErrMergeGateNotFound) {
		unlock()
		return output, err
	}
	if previous.OperationID == record.OperationID && (previous.Cancelled || previous.Outcome == MergeOutcomeCancelled) {
		unlock()
		return LifecycleMergeGateOutput{OperationID: record.OperationID, Revision: record.Revision,
			Outcome: MergeGateRefused, State: LifecycleCancelled, Reason: previous.Reason}, nil
	}
	if dryRun || a.delivery.Outbox == nil || a.delivery.Forge == nil {
		record.StatusTransition = previous.StatusTransition
		err = writeMergeGate(a.artifacts.Root(), record)
	} else {
		err = a.queueMergeGateStatus(&record, previous, statusState, description)
	}
	unlock()
	if err != nil {
		return output, err
	}
	if record.StatusEntryID != "" {
		output.StatusContext = record.StatusContext
		output.StatusState = record.StatusState
		output.StatusEntryID = record.StatusEntryID
		_, _ = a.delivery.Outbox.DeliverDue(ctx, a.delivery.Forge)
	}
	if !output.Satisfied {
		detail := map[string]any{"outcome": output.Outcome, "state": string(output.State)}
		if dryRun {
			detail["dry_run"] = true
		}
		if record.Candidate != nil {
			detail["mergeability"] = record.Candidate.MergeableState
			detail["candidate_head"] = record.Candidate.HeadSHA
		}
		if err := a.appendMergeAudit(facts.change.ChangeID, record.OperationID, AuditOutcomeRefused, detail, output.Reason); err != nil {
			return output, err
		}
	}
	return output, nil
}

// queueMergeGateStatus runs under the change lock. Persist the transition
// before enqueue so a crash on either side of the enqueue reuses the same ID.
func (a *ChangeLifecycleActivities) queueMergeGateStatus(record *MergeGateRecord, previous MergeGateRecord, state forge.StatusState, description string) error {
	record.StatusContext = a.statusContext()
	record.StatusTransition = previous.StatusTransition
	if record.OperationID == previous.OperationID {
		record.StatusContext = firstNonEmptyTrimmed(previous.StatusContext, record.StatusContext)
	}
	// Legacy gates did not track dispatch refusals. Their last success may
	// already have been withdrawn, so start a fresh transition on upgrade.
	if previous.StatusTransition == 0 || record.OperationID != previous.OperationID || previous.StatusState != string(state) {
		record.StatusTransition++
	}
	record.StatusState = string(state)
	record.StatusEntryID = ""
	record.UpdatedAt = time.Now().UTC()
	if err := writeMergeGate(a.artifacts.Root(), *record); err != nil {
		return err
	}
	transition := fmt.Sprintf("%s:%d", record.OperationID, record.StatusTransition)
	entry, _, err := a.delivery.Outbox.EnqueueTransition(forge.StatusPublication{
		Repository:  gateRepository(*record),
		CommitSHA:   record.Revision,
		Context:     record.StatusContext,
		State:       state,
		Description: mergeStatusDescription(a.redactReason(description)),
	}, transition)
	if err != nil {
		return err
	}
	record.StatusEntryID = entry.ID
	return writeMergeGate(a.artifacts.Root(), *record)
}

// publishMergeStatus keeps a dispatch result on the original gate context,
// even if an operator has changed the worker configuration since evaluation.
func (a *ChangeLifecycleActivities) publishMergeStatus(ctx context.Context, record MergeOperationRecord, state forge.StatusState, description string) string {
	if a == nil || a.delivery.Outbox == nil || a.delivery.Forge == nil ||
		strings.TrimSpace(record.Repository) == "" || strings.TrimSpace(record.Revision) == "" {
		return ""
	}
	unlock, err := a.changes.lockChange(record.ChangeID)
	if err != nil {
		return ""
	}
	gate, err := ReadMergeGate(a.artifacts.Root(), record.ChangeID)
	var id string
	switch {
	case err == nil && gate.OperationID == record.OperationID:
		if !gate.DryRun && (!gate.Cancelled || state != forge.StatusSuccess || record.VerifiedMerge()) {
			if err = a.queueMergeGateStatus(&gate, gate, state, description); err == nil {
				id = gate.StatusEntryID
			}
		}
	case errors.Is(err, ErrMergeGateNotFound) || err == nil:
		// An external merge or an older operation may have no corresponding gate.
		entry, _, enqueueErr := a.delivery.Outbox.Enqueue(forge.StatusPublication{
			Repository: record.Repository, CommitSHA: record.Revision, Context: a.statusContext(),
			State: state, Description: mergeStatusDescription(a.redactReason(description)),
		})
		if enqueueErr == nil {
			id = entry.ID
		}
	}
	unlock()
	if id != "" {
		_, _ = a.delivery.Outbox.DeliverDue(ctx, a.delivery.Forge)
	}
	return id
}

// publishMergeAlert writes a failing required status for a merge the lifecycle
// did not dispatch. It is the provider-visible alert that deploy is blocked and
// a revert is required.
func (a *ChangeLifecycleActivities) publishMergeAlert(ctx context.Context, record MergeOperationRecord) {
	a.publishMergeStatus(ctx, record, forge.StatusFailure,
		"ESF lifecycle: a merge was observed without a lifecycle operation; deploy blocked and a revert is required")
}

// demoteMergeGateStatus returns the required merge-gate status to pending or
// failure after a definitive dispatch refusal. The gate published success
// before dispatch; leaving it green after a refused merge would let branch
// protection permit a merge the lifecycle could not perform.
func (a *ChangeLifecycleActivities) demoteMergeGateStatus(ctx context.Context, gate MergeGateRecord, state forge.StatusState, reason string) {
	if gate.DryRun || state == "" {
		return
	}
	a.publishMergeStatus(ctx, MergeOperationRecord{
		ChangeID: gate.ChangeID, OperationID: gate.OperationID, Repository: gateRepository(gate), Revision: gate.Revision,
	}, state, "ESF merge gate: "+reason)
}

// mergeOutcomeStatusState maps a classified merge outcome onto the required
// status it should leave behind. An ambiguous answer changes nothing: the
// operation may have merged, so the status is settled by reconciliation.
func mergeOutcomeStatusState(outcome string, _ ChangeState) forge.StatusState {
	switch outcome {
	case MergeOutcomeAmbiguous, MergeOutcomeExternalMerge:
		return ""
	case MergeOutcomeMerged:
		return forge.StatusSuccess
	default:
		// A definitive refusal turns the required context red.
		return forge.StatusFailure
	}
}

// appendMergeAudit records one merge decision or effect on the change audit
// trail. The audit entry is the alert seam: an external merge that requires a
// revert must be visible even when no operator is reading the change document.
func (a *ChangeLifecycleActivities) appendMergeAudit(changeID, operationID, outcome string, detail map[string]any, reason string) error {
	merged := map[string]any{"operation_id": operationID, "stage": MergeStage}
	for key, value := range detail {
		merged[key] = value
	}
	entry := AuditEntry{
		Action:      AuditMerge,
		ActorID:     LifecycleSystemActor,
		ActorSource: identity.SourceSystem,
		Verified:    true,
		Channel:     "lifecycle",
		ActionID:    operationID,
		Outcome:     outcome,
		Detail:      merged,
		Error:       a.redactReason(reason),
	}
	return AppendChangeAudit(a.artifacts.Root(), changeID, entry, a.redactor)
}

// mergeStatusDescription bounds a required-status description to the provider
// contract's byte limit. The status write must never be dropped because a
// diagnostic made the description too long: an over-limit write would silently
// leave branch protection unable to see the gate decision.
func mergeStatusDescription(text string) string {
	text = strings.Join(strings.Fields(strings.TrimSpace(text)), " ")
	if len(text) <= mergeStatusDescriptionBytes {
		return text
	}
	return strings.TrimSpace(text[:mergeStatusDescriptionBytes-3]) + "..."
}

// ── Dispatch ────────────────────────────────────────────────────────────────

// LifecycleMergeDispatchInput asks the activity to dispatch one merge operation.
type LifecycleMergeDispatchInput struct {
	ChangeID    string `json:"change_id"`
	OperationID string `json:"operation_id"`
	// DryRun refuses the dispatch even if a caller mistakenly reaches it. A
	// dry-run lifecycle records the intended operation instead.
	DryRun bool `json:"dry_run,omitempty"`
}

// LifecycleMergeDispatchOutput reports the classified outcome of one merge
// dispatch. The workflow maps the outcome onto the durable lifecycle state; the
// activity never invents a transition.
type LifecycleMergeDispatchOutput struct {
	Outcome string      `json:"outcome"`
	State   ChangeState `json:"state,omitempty"`
	Reason  string      `json:"reason,omitempty"`

	OperationID    string `json:"operation_id,omitempty"`
	MergeCommit    string `json:"merge_commit,omitempty"`
	ObservedHead   string `json:"observed_head,omitempty"`
	MergedBy       string `json:"merged_by,omitempty"`
	Mergeability   string `json:"mergeability,omitempty"`
	Attempts       int    `json:"attempts,omitempty"`
	RevertRequired bool   `json:"revert_required,omitempty"`
	DeployBlocked  bool   `json:"deploy_blocked,omitempty"`
}

// LifecycleMergeReconcileOutput reports the result of reconciling one operation.
type LifecycleMergeReconcileOutput = LifecycleMergeDispatchOutput

// MergeApprovedChange dispatches the approved head through the configured merge
// adapter under the durable per-repository lock. It writes the operation receipt
// before the provider call, refuses a moved head instead of merging it, and
// classifies the provider's answer instead of guessing.
func (a *ChangeLifecycleActivities) MergeApprovedChange(ctx context.Context, in LifecycleMergeDispatchInput) (LifecycleMergeDispatchOutput, error) {
	output := LifecycleMergeDispatchOutput{OperationID: in.OperationID}
	if !mergeOperationIDPattern.MatchString(strings.TrimSpace(in.OperationID)) {
		return output, fmt.Errorf("merge dispatch: invalid operation id %q", in.OperationID)
	}
	change, err := a.loadChange(in.ChangeID)
	if err != nil {
		return output, err
	}
	if change.Lifecycle.State != LifecycleMerging {
		output.Outcome = MergeOutcomeRefused
		output.State = change.Lifecycle.State
		output.Reason = a.redactReason(fmt.Sprintf("the change is %q, not %q", change.Lifecycle.State, LifecycleMerging))
		return output, nil
	}
	gate, err := ReadMergeGate(a.artifacts.Root(), in.ChangeID)
	if err != nil {
		if errors.Is(err, ErrMergeGateNotFound) {
			output.Outcome = MergeOutcomeGateUnavailable
			output.State = LifecycleMergeReady
			output.Reason = "no merge-gate evaluation is recorded for the change; refusing to merge"
			return output, nil
		}
		return output, err
	}
	if !gate.Satisfied || gate.OperationID != in.OperationID {
		output.Outcome = MergeOutcomeGateUnavailable
		output.State = LifecycleMergeReady
		output.Reason = "the recorded merge gate is not satisfied for this operation; refusing to merge"
		return output, nil
	}
	if in.DryRun || gate.DryRun {
		// A dry-run gate is evidence of intent, never authority to merge. This
		// is defense in depth: the workflow records the dry-run operation
		// instead of calling this activity.
		output.Outcome = MergeOutcomeRefused
		output.State = LifecycleMerging
		output.Reason = "dry_run is enabled: the merge operation is recorded as intended but is never dispatched"
		return output, nil
	}
	adapter := a.mergeAdapter()
	if adapter == nil || a.delivery.Outbox == nil {
		output.Outcome = MergeOutcomeGateUnavailable
		output.State = LifecycleMergeReady
		output.Reason = "no merge adapter is configured; refusing to merge"
		a.demoteMergeGateStatus(ctx, gate, forge.StatusFailure, "no merge adapter is configured; the merge was not dispatched")
		return output, nil
	}

	// Serialize provider merges per repository. The gate is re-verified under
	// the lock so two changes in one repository cannot merge on a stale view.
	unlock, err := acquireMergeRepoLock(ctx, a.artifacts.Root(), gateRepository(gate))
	if err != nil {
		if ctx.Err() != nil {
			return output, ctx.Err()
		}
		return output, err
	}
	defer unlock()

	facts, err := a.loadMergeGateFacts(in.ChangeID)
	if err != nil {
		return output, err
	}
	if facts.triage.Head != gate.Revision || MergeOperationID(in.ChangeID, facts.triage.Head) != in.OperationID {
		output.Outcome = MergeOutcomeGateUnavailable
		output.State = LifecycleMergeReady
		output.Reason = a.redactReason("the captured revision moved after the merge gate was evaluated; the gate must be re-evaluated")
		a.demoteMergeGateStatus(ctx, gate, forge.StatusFailure, "the captured revision moved after the gate was evaluated; the merge was not dispatched")
		return output, nil
	}
	var previous *MergeOperationRecord
	if existing, loadErr := ReadMergeOperation(a.artifacts.Root(), in.ChangeID, in.OperationID); loadErr == nil {
		previous = &existing
		switch existing.State {
		case MergeOperationMerged:
			return mergeRecordedOutput(existing), nil
		case MergeOperationAmbiguous, MergeOperationDispatched:
			// A prior invocation wrote the receipt but never recorded a
			// classified answer. Reconcile before any retry.
			return mergeAmbiguousOutput(existing), nil
		case MergeOperationExternal:
			return mergeExternalOutput(existing), nil
		case MergeOperationFailed:
			if existing.FailureClass != MergeFailureProviderError {
				// A definitive refusal is recorded, not blindly retried.
				return mergeFailureOutput(existing), nil
			}
		}
	} else if !errors.Is(loadErr, ErrMergeOperationNotFound) {
		return output, loadErr
	}

	candidate, readErr := adapter.ReadMergeCandidate(ctx, forge.MergeCandidateQuery{
		Repository:        gateRepository(gate),
		PullRequestNumber: facts.publication.PullRequestNumber,
		ApprovedHead:      facts.triage.Head,
	})
	if readErr != nil {
		if ctx.Err() != nil {
			return output, ctx.Err()
		}
		output.Outcome = MergeOutcomeGateUnavailable
		output.State = LifecycleMergeReady
		output.Reason = a.redactReason("the merge candidate state could not be re-read before dispatch: " + readErr.Error())
		a.demoteMergeGateStatus(ctx, gate, forge.StatusFailure, "the merge candidate could not be re-read; the merge was not dispatched")
		return output, nil
	}
	if candidate.Merged {
		if previous != nil && previous.Attempts > 0 && candidate.HeadSHA == previous.Revision {
			// This lifecycle dispatched the operation and the provider now
			// reports the merge: reconcile it by operation id. The reconciling
			// read decides whether the provider can bind the merge to this
			// operation; a pre-existing merge is never recorded as ours.
			return mergeAmbiguousOutput(*previous), nil
		}
		return a.recordExternalMerge(ctx, facts, candidate, output, true)
	}
	if strings.TrimSpace(gate.BaseSHA) == "" {
		// A gate record written before base binding existed cannot authorize a
		// merge on a base the lifecycle did not verify.
		output.Outcome = MergeOutcomeGateUnavailable
		output.State = LifecycleMergeReady
		output.Reason = "the recorded merge gate did not bind the base revision; the gate must be re-evaluated"
		a.demoteMergeGateStatus(ctx, gate, forge.StatusFailure, "the gate did not bind the base revision; the merge was not dispatched")
		return output, nil
	}
	if candidateBase := strings.TrimSpace(candidate.BaseSHA); candidateBase != strings.TrimSpace(gate.BaseSHA) {
		output.Outcome = MergeOutcomeBaseMoved
		output.State = LifecycleMergeReady
		output.Reason = a.redactReason(fmt.Sprintf("the base revision moved from %s to %s after the gate was evaluated; the gate must be re-evaluated",
			gate.BaseSHA, firstNonEmptyTrimmed(candidateBase, "<unknown>")))
		output.Mergeability = candidate.MergeableState
		a.demoteMergeGateStatus(ctx, gate, forge.StatusFailure, "the base revision moved after the gate was evaluated; the merge was not dispatched")
		return output, nil
	}
	problem, err := a.checkMergeGate(ctx, &facts, candidate)
	if err != nil {
		return output, err
	}
	if problem.Outcome != "" {
		output.Outcome = problem.Outcome
		output.State = problem.State
		output.Reason = a.redactReason(problem.Reason)
		output.Mergeability = candidate.MergeableState
		a.demoteMergeGateStatus(ctx, gate, mergeOutcomeStatusState(problem.Outcome, problem.State), problem.Reason)
		return output, nil
	}

	// The receipt is durable before the external effect. A crash after this
	// write and before the answer is reconciled, never replayed blindly.
	now := time.Now().UTC()
	record := MergeOperationRecord{
		ChangeID:          in.ChangeID,
		Stage:             MergeStage,
		OperationID:       in.OperationID,
		State:             MergeOperationDispatched,
		Attempts:          1,
		Provider:          facts.publication.Provider,
		Repository:        gateRepository(gate),
		PullRequestNumber: facts.publication.PullRequestNumber,
		Revision:          facts.triage.Head,
		ArtifactDigest:    facts.triage.ArtifactDigest,
		PolicyDigest:      facts.triage.PolicyDigest,
		Tier:              enforcedTier(facts.triage),
		DispatchedAt:      timePointer(now),
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if existing, loadErr := ReadMergeOperation(a.artifacts.Root(), in.ChangeID, in.OperationID); loadErr == nil {
		record = existing
		record.Attempts++
		record.State = MergeOperationDispatched
		record.DispatchedAt = timePointer(now)
		record.FinishedAt = nil
		record.FailureClass = ""
		record.Detail = ""
		record.UpdatedAt = now
	}
	if ok, err := a.recordMergeDispatch(gate, record); err != nil || !ok {
		output.Outcome, output.State = MergeOutcomeRefused, LifecycleMergeReady
		output.Reason = "the merge gate changed during verification"
		return output, err
	}
	if err := a.appendMergeAudit(in.ChangeID, in.OperationID, AuditOutcomeAttempted, map[string]any{
		"revision":            record.Revision,
		"artifact_digest":     record.ArtifactDigest,
		"policy_digest":       record.PolicyDigest,
		"pull_request_number": record.PullRequestNumber,
		"attempt":             record.Attempts,
	}, "dispatching the approved head"); err != nil {
		return output, err
	}

	return a.dispatchApprovedMerge(ctx, adapter, record, gate, facts, output)
}

// mergeDispatchNonce derives a deterministic nonce for one dispatch attempt.
func mergeDispatchNonce(operationID string, attempt int) string {
	sum := sha256.Sum256([]byte("esf-lifecycle-merge-nonce\x00" + operationID + "\x00" + fmt.Sprintf("%d", attempt)))
	return hex.EncodeToString(sum[:16])
}

// gateRepository is the repository a gate record describes.
func gateRepository(gate MergeGateRecord) string {
	if repository := strings.TrimSpace(gate.Repository); repository != "" {
		return repository
	}
	if gate.Candidate != nil {
		return strings.TrimSpace(gate.Candidate.Repository)
	}
	return ""
}

// recordMergeSuccess records the provider-verified receipt and appends the
// success audit entry. A receipt that reports the pull request was already
// merged is not this lifecycle's merge: it is recorded as an external merge,
// deploy is blocked and a revert is required.
func (a *ChangeLifecycleActivities) recordMergeSuccess(ctx context.Context, record MergeOperationRecord, receipt forge.MergeReceipt) (LifecycleMergeDispatchOutput, error) {
	if receipt.PreExisting {
		return a.recordPreExistingMerge(ctx, record, receipt)
	}
	now := time.Now().UTC()
	record.State = MergeOperationMerged
	record.MergeCommit = receipt.MergeCommit
	record.ObservedHead = receipt.ObservedHead
	record.MergedAt = receipt.MergedAt.UTC()
	record.MergedBy = receipt.MergedBy
	record.PreExisting = receipt.PreExisting
	record.Verification = receipt.Verification
	record.FailureClass = ""
	record.Detail = ""
	record.FinishedAt = timePointer(now)
	record.UpdatedAt = now
	copied := receipt
	record.Receipt = &copied
	if err := writeMergeOperation(a.artifacts.Root(), record); err != nil {
		return LifecycleMergeDispatchOutput{}, err
	}
	if err := a.appendMergeAudit(record.ChangeID, record.OperationID, "SUCCESS", map[string]any{
		"merge_commit":        receipt.MergeCommit,
		"observed_head":       receipt.ObservedHead,
		"verification":        receipt.Verification,
		"pre_existing":        receipt.PreExisting,
		"merged_by":           receipt.MergedBy,
		"pull_request_number": record.PullRequestNumber,
		"artifact_digest":     record.ArtifactDigest,
		"policy_digest":       record.PolicyDigest,
	}, "merged the approved head"); err != nil {
		return LifecycleMergeDispatchOutput{}, err
	}
	// Re-publish the required success status on every verified merge. The gate
	// publishes it before dispatch; this repairs a success write that was lost
	// or failed to deliver, so a merged pull request is never left showing a
	// pending or failed merge gate.
	a.publishMergeStatus(ctx, record, forge.StatusSuccess,
		"ESF lifecycle: merge verified for change "+record.ChangeID+", commit "+record.MergeCommit)
	return mergeSuccessOutput(record.OperationID, receipt, record.Attempts), nil
}

// recordPreExistingMerge records a provider-verified merge that this lifecycle
// did not dispatch (or cannot prove it dispatched). It is not success: the
// operation is external, deploy is blocked, and a revert is required.
func (a *ChangeLifecycleActivities) recordPreExistingMerge(ctx context.Context, record MergeOperationRecord, receipt forge.MergeReceipt) (LifecycleMergeDispatchOutput, error) {
	now := time.Now().UTC()
	record.State = MergeOperationExternal
	record.MergeCommit = receipt.MergeCommit
	record.ObservedHead = receipt.ObservedHead
	record.MergedAt = receipt.MergedAt.UTC()
	record.MergedBy = receipt.MergedBy
	record.PreExisting = true
	record.Verification = receipt.Verification
	record.FailureClass = MergeFailureExternalMerge
	record.Detail = a.redactReason("the provider verified that the pull request was already merged; the lifecycle cannot bind that merge to its own operation")
	record.RevertRequired = true
	record.DeployBlocked = true
	record.FinishedAt = timePointer(now)
	record.UpdatedAt = now
	copied := receipt
	record.Receipt = &copied
	if err := writeMergeOperation(a.artifacts.Root(), record); err != nil {
		return LifecycleMergeDispatchOutput{}, err
	}
	a.publishMergeAlert(ctx, record)
	if err := a.appendMergeAudit(record.ChangeID, record.OperationID, "FAILED", map[string]any{
		"external_merge":  true,
		"pre_existing":    true,
		"merge_commit":    receipt.MergeCommit,
		"merged_by":       receipt.MergedBy,
		"revert_required": true,
		"deploy_blocked":  true,
	}, record.Detail); err != nil {
		return LifecycleMergeDispatchOutput{}, err
	}
	return mergeExternalOutput(record), nil
}

// recordExternalMerge records a merge the lifecycle did not dispatch. Deploy is
// blocked and a revert is required before the change can complete. alert
// controls the provider-visible failing status; a dry run records the fact
// without mutating provider state.
func (a *ChangeLifecycleActivities) recordExternalMerge(ctx context.Context, facts mergeGateFacts, candidate forge.MergeCandidate, output LifecycleMergeDispatchOutput, alert bool) (LifecycleMergeDispatchOutput, error) {
	operationID := MergeOperationID(facts.change.ChangeID, facts.triage.Head)
	now := time.Now().UTC()
	record := MergeOperationRecord{
		ChangeID:          facts.change.ChangeID,
		Stage:             MergeStage,
		OperationID:       operationID,
		State:             MergeOperationExternal,
		Attempts:          0,
		Provider:          candidate.Provider,
		Repository:        candidate.Repository,
		PullRequestNumber: candidate.Number,
		Revision:          facts.triage.Head,
		ArtifactDigest:    facts.triage.ArtifactDigest,
		PolicyDigest:      facts.triage.PolicyDigest,
		Tier:              enforcedTier(facts.triage),
		MergeCommit:       candidate.MergeCommit,
		ObservedHead:      candidate.HeadSHA,
		MergedAt:          candidate.ObservedAt,
		MergedBy:          candidate.MergedBy,
		Mergeability:      candidate.MergeableState,
		FailureClass:      MergeFailureExternalMerge,
		Detail:            a.redactReason("the provider shows a merge the lifecycle did not dispatch"),
		RevertRequired:    true,
		DeployBlocked:     true,
		FinishedAt:        timePointer(now),
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if err := writeMergeOperation(a.artifacts.Root(), record); err != nil {
		return output, err
	}
	if alert {
		a.publishMergeAlert(context.Background(), record)
	}
	if err := a.appendMergeAudit(record.ChangeID, record.OperationID, "FAILED", map[string]any{
		"external_merge":  true,
		"merge_commit":    candidate.MergeCommit,
		"merged_by":       candidate.MergedBy,
		"revert_required": true,
		"deploy_blocked":  true,
	}, "a merge was observed that the lifecycle did not dispatch; deploy is blocked and a revert is required"); err != nil {
		return output, err
	}
	return mergeExternalOutput(record), nil
}

// classifyMergeFailure classifies one provider failure and records it. It never
// retries a dispatched merge itself: the workflow enters RECONCILING and the
// reconciling activity decides.
func (a *ChangeLifecycleActivities) classifyMergeFailure(ctx context.Context, record MergeOperationRecord, dispatchErr error, output LifecycleMergeDispatchOutput) (LifecycleMergeDispatchOutput, error) {
	class, outcome, state := classifyMergeDispatchError(dispatchErr)
	// A provider refusal of an ambiguous kind is re-read before it is
	// classified: the merge may have happened and only the answer was lost.
	if outcome == MergeOutcomeAmbiguous || outcome == MergeOutcomeConflict || outcome == MergeOutcomeClosed {
		if adapter := a.mergeAdapter(); adapter != nil {
			if candidate, err := adapter.ReadMergeCandidate(ctx, forge.MergeCandidateQuery{
				Repository:        record.Repository,
				PullRequestNumber: record.PullRequestNumber,
				ApprovedHead:      record.Revision,
			}); err == nil {
				switch {
				case candidate.Merged && candidate.HeadSHA == record.Revision:
					// The provider merged the approved head: reconcile, do not
					// classify the lost answer as a failure.
					class, outcome, state = MergeFailureAmbiguous, MergeOutcomeAmbiguous, LifecycleReconciling
				case candidate.Merged:
					class, outcome, state = MergeFailureExternalMerge, MergeOutcomeExternalMerge, LifecycleBlocked
					record.MergeCommit = candidate.MergeCommit
					record.ObservedHead = candidate.HeadSHA
					record.MergedBy = candidate.MergedBy
					record.Mergeability = candidate.MergeableState
				case strings.EqualFold(strings.TrimSpace(candidate.State), "closed"):
					class, outcome, state = MergeFailureClosed, MergeOutcomeClosed, LifecycleReview
					record.CloseReason = "the pull request was closed without a merge"
					record.Mergeability = candidate.MergeableState
				case mergeCandidateConflictStates[strings.ToLower(strings.TrimSpace(candidate.MergeableState))]:
					class, outcome, state = MergeFailureConflict, MergeOutcomeConflict, LifecycleReview
					record.Mergeability = candidate.MergeableState
				case mergeCandidateBlockedStates[strings.ToLower(strings.TrimSpace(candidate.MergeableState))]:
					class, outcome, state = MergeFailureBranchProtection, MergeOutcomeBranchProtection, LifecycleBlocked
					record.Mergeability = candidate.MergeableState
				}
			}
		}
	}
	now := time.Now().UTC()
	record.FailureClass = class
	record.Detail = a.redactReason(truncateForError(mergeFailureDetail(dispatchErr), mergeErrorTextBytes))
	if outcome == MergeOutcomeAmbiguous {
		record.State = MergeOperationAmbiguous
		record.FinishedAt = nil
	} else {
		record.State = MergeOperationFailed
		record.FinishedAt = timePointer(now)
	}
	if outcome == MergeOutcomeExternalMerge {
		record.State = MergeOperationExternal
		record.RevertRequired = true
		record.DeployBlocked = true
	}
	record.UpdatedAt = now
	if err := writeMergeOperation(a.artifacts.Root(), record); err != nil {
		return output, err
	}
	if err := a.appendMergeAudit(record.ChangeID, record.OperationID, "FAILED", map[string]any{
		"failure_class":       class,
		"mergeability":        record.Mergeability,
		"pull_request_number": record.PullRequestNumber,
		"attempt":             record.Attempts,
	}, record.Detail); err != nil {
		return output, err
	}
	// A definitive refusal returns the required status from the success the
	// gate published to pending or failure with the recorded reason. An
	// ambiguous answer leaves it alone: reconciliation decides.
	if statusState := mergeOutcomeStatusState(outcome, state); statusState != "" {
		a.publishMergeStatus(ctx, record, statusState, mergeOutcomeReason(outcome, record.Detail))
	}
	output.Outcome = outcome
	output.State = state
	output.Reason = mergeOutcomeReason(outcome, record.Detail)
	output.OperationID = record.OperationID
	output.Attempts = record.Attempts
	output.Mergeability = record.Mergeability
	output.RevertRequired = record.RevertRequired
	output.DeployBlocked = record.DeployBlocked
	if outcome == MergeOutcomeExternalMerge {
		output.MergeCommit = record.MergeCommit
		output.MergedBy = record.MergedBy
	}
	return output, nil
}

// classifyMergeDispatchError maps one provider error onto a failure class, the
// dispatch outcome and the state the workflow should stop in. It defaults to
// "ambiguous" for anything unrecognized: an unknown transport result may hide a
// completed merge, so it must be reconciled rather than retried.
func classifyMergeDispatchError(err error) (class, outcome string, state ChangeState) {
	switch {
	case errors.Is(err, forge.ErrHeadMoved):
		return MergeFailureHeadMoved, MergeOutcomeHeadMoved, LifecycleMergeReady
	case errors.Is(err, forge.ErrPullRequestClosed):
		return MergeFailureClosed, MergeOutcomeClosed, LifecycleReview
	case errors.Is(err, forge.ErrPullRequestDraft):
		return MergeFailureDraft, MergeOutcomeRefused, LifecycleMergeReady
	case errors.Is(err, forge.ErrMergeReceiptUnverified), errors.Is(err, forge.ErrMergeReceiptMismatch):
		return MergeFailureAmbiguous, MergeOutcomeAmbiguous, LifecycleReconciling
	case errors.Is(err, forge.ErrMergeNotConfirmed):
		return MergeFailureConflict, MergeOutcomeConflict, LifecycleReview
	case errors.Is(err, forge.ErrCapabilityUnavailable):
		return MergeFailureGate, MergeOutcomeGateUnavailable, LifecycleMergeReady
	}
	var statusErr *forge.HTTPStatusError
	if errors.As(err, &statusErr) {
		switch {
		case statusErr.StatusCode == http.StatusConflict:
			return MergeFailureConflict, MergeOutcomeConflict, LifecycleReview
		case statusErr.StatusCode == http.StatusMethodNotAllowed || statusErr.StatusCode == http.StatusUnprocessableEntity:
			// A 405/422 "not mergeable" or "already merged" answer is not a
			// definitive provider error: it is exactly the answer a merge whose
			// response was lost produces. Only a refusal the provider actually
			// names is classified here; everything else reconciles.
			switch forge.ClassifyMergeStatusError(statusErr) {
			case forge.MergeRefusalBranchProtection:
				return MergeFailureBranchProtection, MergeOutcomeBranchProtection, LifecycleBlocked
			case forge.MergeRefusalConflict:
				return MergeFailureConflict, MergeOutcomeConflict, LifecycleReview
			default:
				return MergeFailureAmbiguous, MergeOutcomeAmbiguous, LifecycleReconciling
			}
		case statusErr.StatusCode == http.StatusTooManyRequests || statusErr.StatusCode >= 500:
			return MergeFailureAmbiguous, MergeOutcomeAmbiguous, LifecycleReconciling
		default:
			return MergeFailureProviderError, MergeOutcomeProviderError, LifecycleMergeReady
		}
	}
	return MergeFailureAmbiguous, MergeOutcomeAmbiguous, LifecycleReconciling
}

// mergeOutcomeReason names the classified merge failure before the bounded
// provider diagnostic, so the change history says what happened even when the
// provider text is terse.
func mergeOutcomeReason(outcome, detail string) string {
	reason := detail
	switch outcome {
	case MergeOutcomeBranchProtection:
		reason = "the provider refused the merge under its branch protection rules; they are never bypassed"
	case MergeOutcomeConflict:
		reason = "the merge candidate conflicts with the current base; rework is required"
	case MergeOutcomeClosed:
		reason = "the pull request was closed without a merge"
	case MergeOutcomeHeadMoved:
		reason = "the pull request head moved after the gate check; the changed revision was not merged"
	case MergeOutcomeExternalMerge:
		reason = "a merge was observed that the lifecycle did not dispatch; deploy is blocked and a revert is required"
	case MergeOutcomeAmbiguous:
		reason = "the provider answer to the merge dispatch was lost or ambiguous; reconciling by operation id"
	case MergeOutcomeProviderError:
		reason = "the provider refused the merge operation; the change is still merge-ready"
	case MergeOutcomeGateUnavailable:
		reason = "the merge gate could not be verified; no merge was dispatched"
	}
	if strings.TrimSpace(detail) != "" && reason != detail {
		reason += " (" + detail + ")"
	}
	return reason
}

// mergeFailureDetail renders a bounded failure diagnostic.
func mergeFailureDetail(err error) string {
	if err == nil {
		return ""
	}
	return "merge failed: " + err.Error()
}

// mergeSuccessOutput renders a merged dispatch output from a receipt.
func mergeSuccessOutput(operationID string, receipt forge.MergeReceipt, attempts int) LifecycleMergeDispatchOutput {
	return LifecycleMergeDispatchOutput{
		Outcome:      MergeOutcomeMerged,
		State:        LifecycleMerged,
		Reason:       fmt.Sprintf("merge commit %s observed for the approved head %s", receipt.MergeCommit, receipt.ObservedHead),
		OperationID:  operationID,
		MergeCommit:  receipt.MergeCommit,
		ObservedHead: receipt.ObservedHead,
		MergedBy:     receipt.MergedBy,
		Attempts:     attempts,
	}
}

// mergeRecordedOutput renders the stored receipt of an already-merged operation.
func mergeRecordedOutput(record MergeOperationRecord) LifecycleMergeDispatchOutput {
	if !record.VerifiedMerge() {
		return LifecycleMergeDispatchOutput{Outcome: MergeOutcomeRefused, State: LifecycleReconciling,
			OperationID: record.OperationID, Reason: "the stored merge receipt does not verify the dispatched operation"}
	}
	output := LifecycleMergeDispatchOutput{
		Outcome:      MergeOutcomeMerged,
		State:        LifecycleMerged,
		Reason:       "the merge operation was already recorded",
		OperationID:  record.OperationID,
		MergeCommit:  record.MergeCommit,
		ObservedHead: record.ObservedHead,
		MergedBy:     record.MergedBy,
		Attempts:     record.Attempts,
	}
	return output
}

// mergeAmbiguousOutput renders an unresolved operation for the workflow.
func mergeAmbiguousOutput(record MergeOperationRecord) LifecycleMergeDispatchOutput {
	return LifecycleMergeDispatchOutput{
		Outcome:      MergeOutcomeAmbiguous,
		State:        LifecycleReconciling,
		Reason:       "the provider answer to the merge dispatch was lost or ambiguous; the operation must be reconciled by its operation id",
		OperationID:  record.OperationID,
		Attempts:     record.Attempts,
		Mergeability: record.Mergeability,
	}
}

// mergeExternalOutput renders an observed external merge.
func mergeExternalOutput(record MergeOperationRecord) LifecycleMergeDispatchOutput {
	return LifecycleMergeDispatchOutput{
		Outcome:        MergeOutcomeExternalMerge,
		State:          LifecycleBlocked,
		Reason:         "a merge was observed that the lifecycle did not dispatch; deploy is blocked and a revert is required",
		OperationID:    record.OperationID,
		MergeCommit:    record.MergeCommit,
		ObservedHead:   record.ObservedHead,
		MergedBy:       record.MergedBy,
		Mergeability:   record.Mergeability,
		RevertRequired: record.RevertRequired,
		DeployBlocked:  record.DeployBlocked,
		Attempts:       record.Attempts,
	}
}

// mergeFailureOutput renders a recorded definitive refusal.
func mergeFailureOutput(record MergeOperationRecord) LifecycleMergeDispatchOutput {
	state := LifecycleMergeReady
	outcome := MergeOutcomeProviderError
	switch record.FailureClass {
	case MergeFailureBranchProtection:
		state, outcome = LifecycleBlocked, MergeOutcomeBranchProtection
	case MergeFailureClosed:
		state, outcome = LifecycleReview, MergeOutcomeClosed
	case MergeFailureConflict:
		state, outcome = LifecycleReview, MergeOutcomeConflict
	case MergeFailureHeadMoved:
		state, outcome = LifecycleMergeReady, MergeOutcomeHeadMoved
	case MergeFailureDraft:
		state, outcome = LifecycleMergeReady, MergeOutcomeRefused
	case MergeFailureGate:
		state, outcome = LifecycleMergeReady, MergeOutcomeGateUnavailable
	}
	return LifecycleMergeDispatchOutput{
		Outcome:      outcome,
		State:        state,
		Reason:       firstNonEmptyTrimmed(record.Detail, "the recorded merge operation did not merge"),
		OperationID:  record.OperationID,
		Attempts:     record.Attempts,
		Mergeability: record.Mergeability,
	}
}

// ── Reconciliation ──────────────────────────────────────────────────────────

// LifecycleMergeReconcileInput asks the activity to reconcile one operation by
// its durable operation id.
type LifecycleMergeReconcileInput struct {
	ChangeID    string `json:"change_id"`
	OperationID string `json:"operation_id"`
}

// ReconcileMergeOperation resolves an ambiguous dispatch by its operation id
// before any retry. It first reads the provider's or executor's own answer; only
// when the provider reports that nothing merged does it dispatch the same
// operation id again.
func (a *ChangeLifecycleActivities) ReconcileMergeOperation(ctx context.Context, in LifecycleMergeReconcileInput) (LifecycleMergeReconcileOutput, error) {
	output := LifecycleMergeReconcileOutput{OperationID: in.OperationID}
	if !mergeOperationIDPattern.MatchString(strings.TrimSpace(in.OperationID)) {
		return output, fmt.Errorf("merge reconcile: invalid operation id %q", in.OperationID)
	}
	change, err := a.loadChange(in.ChangeID)
	if err != nil {
		return output, err
	}
	switch change.Lifecycle.State {
	case LifecycleMerged:
		// The workflow may replay this activity after it already recorded the
		// verified merge.
		record, loadErr := ReadMergeOperation(a.artifacts.Root(), in.ChangeID, in.OperationID)
		if loadErr == nil && record.State == MergeOperationMerged {
			return mergeRecordedOutput(record), nil
		}
		output.Outcome = MergeOutcomeRefused
		output.State = LifecycleMerged
		output.Reason = "the change is already merged and no matching merge receipt is stored"
		return output, nil
	case LifecycleReconciling, LifecycleMerging:
	default:
		output.Outcome = MergeOutcomeRefused
		output.State = change.Lifecycle.State
		output.Reason = a.redactReason(fmt.Sprintf("the change is %q, not reconciling", change.Lifecycle.State))
		return output, nil
	}
	adapter := a.mergeAdapter()
	if adapter == nil || a.delivery.Outbox == nil {
		output.Outcome = MergeOutcomeAmbiguous
		output.State = LifecycleReconciling
		output.Reason = "no merge adapter is configured; the operation stays reconciling"
		return output, nil
	}
	facts, err := a.loadMergeGateFacts(in.ChangeID)
	if err != nil {
		return output, err
	}
	record, loadErr := ReadMergeOperation(a.artifacts.Root(), in.ChangeID, in.OperationID)
	if loadErr != nil {
		if errors.Is(loadErr, ErrMergeOperationNotFound) {
			output.Outcome = MergeOutcomeAmbiguous
			output.State = LifecycleReconciling
			output.Reason = "no operation receipt exists for the ambiguous merge; an operator must reconcile it"
			return output, nil
		}
		return output, loadErr
	}
	if record.State == MergeOperationMerged {
		return mergeRecordedOutput(record), nil
	}
	if record.State == MergeOperationExternal {
		return mergeExternalOutput(record), nil
	}

	unlock, err := acquireMergeRepoLock(ctx, a.artifacts.Root(), record.Repository)
	if err != nil {
		if ctx.Err() != nil {
			return output, ctx.Err()
		}
		return output, err
	}
	defer unlock()

	// Read the executor's own receipt first when the adapter supports it. The
	// answer is authoritative for the operation id and does not require a
	// second dispatch.
	if reader, ok := adapter.(mergeReceiptReader); ok {
		query := mergeReceiptQueryFor(record, facts)
		receipt, readErr := reader.ReadMergeReceipt(ctx, query)
		switch {
		case readErr == nil:
			// The receipt read by operation id is not authority by itself: it
			// must bind the change, artifact, policy, pull request, head and
			// operation the lifecycle dispatched, exactly like a dispatch
			// answer. The original dispatch time is the binding timestamp.
			if err := forge.ValidateMergeReceipt(mergeRequestForRecord(record, facts, record.CreatedAt), receipt); err != nil {
				output.Outcome = MergeOutcomeAmbiguous
				output.State = LifecycleReconciling
				output.Reason = a.redactReason("the executor receipt does not bind to the dispatched merge operation: " + err.Error())
				return output, nil
			}
			reconciled, err := a.recordMergeSuccess(ctx, record, receipt)
			if err != nil {
				return output, err
			}
			return reconciled, nil
		case !errors.Is(readErr, forge.ErrMergeReceiptNotFound):
			if ctx.Err() != nil {
				return output, ctx.Err()
			}
			output.Outcome = MergeOutcomeAmbiguous
			output.State = LifecycleReconciling
			output.Reason = a.redactReason("the merge receipt could not be read: " + readErr.Error())
			return output, nil
		}
	}

	candidate, readErr := adapter.ReadMergeCandidate(ctx, forge.MergeCandidateQuery{
		Repository:        record.Repository,
		PullRequestNumber: record.PullRequestNumber,
		ApprovedHead:      record.Revision,
	})
	if readErr != nil {
		if ctx.Err() != nil {
			return output, ctx.Err()
		}
		output.Outcome = MergeOutcomeAmbiguous
		output.State = LifecycleReconciling
		output.Reason = a.redactReason("the merge candidate state could not be read while reconciling: " + readErr.Error())
		return output, nil
	}
	if candidate.Merged {
		if candidate.HeadSHA != "" && candidate.HeadSHA != record.Revision {
			return a.recordReconciledExternalMerge(ctx, record, candidate, output)
		}
		// The provider merged the dispatched operation. A re-dispatch of the
		// same operation id converges on the provider's existing merge and
		// returns the receipt; the provider never merges twice.
		request := mergeRequestForRecord(record, facts, time.Now().UTC())
		receipt, dispatchErr := adapter.Merge(ctx, request)
		if err := forge.ValidateMergeReceipt(request, receipt); err != nil {
			if dispatchErr == nil {
				dispatchErr = err
			}
			output.Outcome = MergeOutcomeAmbiguous
			output.State = LifecycleReconciling
			output.Reason = a.redactReason("the reconciled merge could not be confirmed: " + dispatchErr.Error())
			return output, nil
		}
		record.Attempts++
		reconciled, err := a.recordMergeSuccess(ctx, record, receipt)
		if err != nil {
			return output, err
		}
		return reconciled, nil
	}
	if strings.EqualFold(strings.TrimSpace(candidate.State), "closed") {
		record.State = MergeOperationFailed
		record.FailureClass = MergeFailureClosed
		record.Detail = a.redactReason("the pull request was closed without a merge")
		record.Mergeability = candidate.MergeableState
		record.CloseReason = record.Detail
		record.FinishedAt = timePointer(time.Now().UTC())
		record.UpdatedAt = *record.FinishedAt
		if err := writeMergeOperation(a.artifacts.Root(), record); err != nil {
			return output, err
		}
		return mergeFailureOutput(record), nil
	}

	// A retry can still cause the first external effect. Recheck the original
	// gate and all current permissions under the same lock as the dispatch.
	gate, err := ReadMergeGate(a.artifacts.Root(), in.ChangeID)
	if err != nil {
		return output, err
	}
	facts, err = a.loadMergeGateFacts(in.ChangeID)
	if err != nil {
		return output, err
	}
	if gate.DryRun || !gate.Satisfied || gate.OperationID != record.OperationID ||
		gate.Revision != record.Revision || gate.ArtifactDigest != record.ArtifactDigest ||
		gate.PolicyDigest != record.PolicyDigest || gateRepository(gate) != record.Repository ||
		facts.publication.PullRequestNumber != record.PullRequestNumber || facts.publication.Repository != record.Repository ||
		facts.triage.Head != record.Revision || facts.triage.ArtifactDigest != record.ArtifactDigest ||
		facts.triage.PolicyDigest != record.PolicyDigest || gate.SpecDigest != facts.triage.SpecDigest ||
		(facts.change.Lifecycle.State != LifecycleReconciling && facts.change.Lifecycle.State != LifecycleMerging) ||
		strings.TrimSpace(gate.BaseSHA) == "" || strings.TrimSpace(gate.BaseSHA) != strings.TrimSpace(candidate.BaseSHA) {
		output.Reason = "the recorded gate, base or selected publication changed before merge retry"
	} else if problem, err := a.checkMergeGate(ctx, &facts, candidate); err != nil {
		return output, err
	} else if problem.Outcome != "" {
		output.Reason = a.redactReason(problem.Reason)
	}
	if output.Reason != "" {
		output.Outcome = MergeOutcomeRefused
		output.State = LifecycleReconciling
		a.demoteMergeGateStatus(ctx, gate, forge.StatusFailure, output.Reason)
		return output, nil
	}
	// A prior reconciliation may have withdrawn success during a temporary
	// outage. Restore it only after the current checks, before a protected
	// retry. Dispatch checks this transition again after provider delivery.
	if gate.StatusState == string(forge.StatusFailure) {
		ok, err := a.withCurrentMergeGate(gate, func(current MergeGateRecord) error {
			gate = current
			return a.queueMergeGateStatus(&gate, current, forge.StatusSuccess, "ESF merge gate satisfied for "+gate.Revision)
		})
		if err != nil || !ok {
			output.Outcome, output.State = MergeOutcomeRefused, LifecycleReconciling
			output.Reason = "the merge gate could not be restored for retry"
			return output, err
		}
		_, _ = a.delivery.Outbox.DeliverDue(ctx, a.delivery.Forge)
	}
	now := time.Now().UTC()
	record.Attempts++
	record.State = MergeOperationDispatched
	record.DispatchedAt = timePointer(now)
	record.UpdatedAt = now
	if ok, err := a.recordMergeDispatch(gate, record); err != nil || !ok {
		output.Outcome, output.State = MergeOutcomeRefused, LifecycleReconciling
		output.Reason = "the merge gate changed during verification"
		return output, err
	}
	return a.dispatchApprovedMerge(ctx, adapter, record, gate, facts, output)
}

// A disconnected cancellation can withdraw the gate during the permission
// read. Claim the dispatch under the same change lock as the withdrawal.
func (a *ChangeLifecycleActivities) recordMergeDispatch(gate MergeGateRecord, record MergeOperationRecord) (bool, error) {
	return a.withCurrentMergeGate(gate, func(MergeGateRecord) error {
		return writeMergeOperation(a.artifacts.Root(), record)
	})
}

func (a *ChangeLifecycleActivities) withCurrentMergeGate(gate MergeGateRecord, update func(MergeGateRecord) error) (bool, error) {
	unlock, err := a.changes.lockChange(gate.ChangeID)
	if err != nil {
		return false, err
	}
	defer unlock()
	current, err := ReadMergeGate(a.artifacts.Root(), gate.ChangeID)
	if err != nil {
		return false, err
	}
	if current.Cancelled || current.DryRun || !current.Satisfied || current.OperationID != gate.OperationID ||
		current.StatusTransition != gate.StatusTransition {
		return false, nil
	}
	return true, update(current)
}

// Both the initial dispatch and a retry can cause the first external effect.
// Bound the provider call by the approvals even if the durable writes above
// used up the time left after the last permission read.
func (a *ChangeLifecycleActivities) dispatchApprovedMerge(ctx context.Context, adapter LifecycleMergeAdapter, record MergeOperationRecord, gate MergeGateRecord, facts mergeGateFacts, output LifecycleMergeDispatchOutput) (LifecycleMergeDispatchOutput, error) {
	dispatchCtx := ctx
	if !facts.approvalExpiry.IsZero() {
		var cancel context.CancelFunc
		dispatchCtx, cancel = context.WithDeadline(ctx, facts.approvalExpiry)
		defer cancel()
		if !time.Now().Before(facts.approvalExpiry) {
			output.Outcome = MergeGateStaleApproval
			output.State = LifecycleNeedsHuman
			output.Reason = "an accepted approval expired before merge dispatch"
			record.State = MergeOperationFailed
			record.FailureClass = MergeFailureGate
			record.Detail = output.Reason
			record.UpdatedAt = time.Now().UTC()
			record.FinishedAt = timePointer(record.UpdatedAt)
			if err := writeMergeOperation(a.artifacts.Root(), record); err != nil {
				return output, err
			}
			a.demoteMergeGateStatus(ctx, gate, forge.StatusFailure, output.Reason)
			return output, nil
		}
	}
	request := mergeRequestForRecord(record, facts, *record.DispatchedAt)
	request.BaseSHA = strings.TrimSpace(gate.BaseSHA)
	receipt, dispatchErr := adapter.Merge(dispatchCtx, request)
	if dispatchErr == nil {
		if err := forge.ValidateMergeReceipt(request, receipt); err != nil {
			dispatchErr = err
		} else {
			return a.recordMergeSuccess(ctx, record, receipt)
		}
	}
	if ctx.Err() != nil && errors.Is(ctx.Err(), context.Canceled) {
		return output, ctx.Err()
	}
	return a.classifyMergeFailure(ctx, record, dispatchErr, output)
}

// mergeReceiptQueryFor addresses the executor's receipt by operation id.
func mergeReceiptQueryFor(record MergeOperationRecord, facts mergeGateFacts) forge.MergeReceiptQuery {
	return forge.MergeReceiptQuery{
		OperationID: record.OperationID,
		PullRequest: forge.PullRequestIdentity{
			Provider:   strings.TrimSpace(record.Provider),
			Repository: record.Repository,
			Number:     record.PullRequestNumber,
			Branch:     strings.TrimSpace(facts.publication.Branch),
			BaseBranch: strings.TrimSpace(facts.publication.BaseBranch),
			HeadSHA:    record.Revision,
		},
	}
}

// mergeRequestForRecord rebuilds the dispatch request a stored operation
// record describes. The reconciling read uses the original dispatch time as its
// binding timestamp so a receipt remains verifiable after the merge.
func mergeRequestForRecord(record MergeOperationRecord, facts mergeGateFacts, issuedAt time.Time) forge.MergeRequest {
	return forge.MergeRequest{
		ChangeID:       record.ChangeID,
		ArtifactDigest: record.ArtifactDigest,
		ApprovedHead:   record.Revision,
		PolicyDigest:   record.PolicyDigest,
		OperationID:    record.OperationID,
		PullRequest: forge.PullRequestIdentity{
			Provider:   strings.TrimSpace(record.Provider),
			Repository: record.Repository,
			Number:     record.PullRequestNumber,
			Branch:     strings.TrimSpace(facts.publication.Branch),
			BaseBranch: strings.TrimSpace(facts.publication.BaseBranch),
			HeadSHA:    record.Revision,
		},
		Nonce:    mergeDispatchNonce(record.OperationID, record.Attempts),
		IssuedAt: issuedAt,
	}
}

// ── Dry run and cancellation ────────────────────────────────────────────────

// LifecycleMergeDryRunInput asks the activity to record the merge operation a
// dry-run lifecycle would have dispatched.
type LifecycleMergeDryRunInput struct {
	ChangeID    string `json:"change_id"`
	OperationID string `json:"operation_id"`
}

// LifecycleMergeDryRunOutput reports the recorded dry-run intent.
type LifecycleMergeDryRunOutput struct {
	State       ChangeState `json:"state"`
	OperationID string      `json:"operation_id"`
	Reason      string      `json:"reason,omitempty"`
}

// mergeAuditOutcomeDryRun is the audit outcome of an operation that was
// recorded but deliberately not dispatched.
const mergeAuditOutcomeDryRun = "DRY-RUN"

// RecordDryRunMerge records the operation and receipt a dry-run lifecycle
// intended to dispatch. It writes the same dispatch binding a real operation
// would carry, then stops: no provider call, no required-status write and no
// alert is made, and the change stays at MERGE_READY.
func (a *ChangeLifecycleActivities) RecordDryRunMerge(_ context.Context, in LifecycleMergeDryRunInput) (LifecycleMergeDryRunOutput, error) {
	output := LifecycleMergeDryRunOutput{OperationID: in.OperationID}
	if !mergeOperationIDPattern.MatchString(strings.TrimSpace(in.OperationID)) {
		return output, fmt.Errorf("merge dry run: invalid operation id %q", in.OperationID)
	}
	gate, err := ReadMergeGate(a.artifacts.Root(), in.ChangeID)
	if err != nil {
		return output, err
	}
	if !gate.Satisfied || gate.OperationID != in.OperationID || !gate.DryRun {
		return output, fmt.Errorf("merge dry run: the recorded gate does not authorize a dry-run operation %s", in.OperationID)
	}
	facts, err := a.loadMergeGateFacts(in.ChangeID)
	if err != nil {
		return output, err
	}
	if facts.change.Lifecycle.State != LifecycleMergeReady {
		return output, fmt.Errorf("merge dry run: the change is %q, not %q", facts.change.Lifecycle.State, LifecycleMergeReady)
	}
	if facts.triage.Head != gate.Revision || MergeOperationID(in.ChangeID, facts.triage.Head) != in.OperationID {
		return output, fmt.Errorf("merge dry run: the captured revision no longer matches the gate binding")
	}
	if existing, loadErr := ReadMergeOperation(a.artifacts.Root(), in.ChangeID, in.OperationID); loadErr == nil {
		if existing.State == MergeOperationDryRun {
			output.State = facts.change.Lifecycle.State
			output.Reason = "the dry-run merge operation was already recorded"
			return output, nil
		}
		return output, fmt.Errorf("merge dry run: operation %s is %q, not a dry-run record", in.OperationID, existing.State)
	} else if !errors.Is(loadErr, ErrMergeOperationNotFound) {
		return output, loadErr
	}
	now := time.Now().UTC()
	record := MergeOperationRecord{
		ChangeID:    in.ChangeID,
		Stage:       MergeStage,
		OperationID: in.OperationID,
		State:       MergeOperationDryRun,
		Attempts:    0,

		Provider:          facts.publication.Provider,
		Repository:        facts.publication.Repository,
		PullRequestNumber: facts.publication.PullRequestNumber,
		Revision:          facts.triage.Head,
		ArtifactDigest:    facts.triage.ArtifactDigest,
		PolicyDigest:      facts.triage.PolicyDigest,
		Tier:              enforcedTier(facts.triage),
		Verification:      "dry-run",
		Detail:            "dry_run is enabled: the merge operation was recorded and was never dispatched",
		DeployBlocked:     true,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if err := writeMergeOperation(a.artifacts.Root(), record); err != nil {
		return output, err
	}
	if err := a.appendMergeAudit(in.ChangeID, in.OperationID, mergeAuditOutcomeDryRun, map[string]any{
		"dry_run":             true,
		"revision":            record.Revision,
		"artifact_digest":     record.ArtifactDigest,
		"policy_digest":       record.PolicyDigest,
		"base_sha":            gate.BaseSHA,
		"pull_request_number": record.PullRequestNumber,
		"deploy_blocked":      true,
	}, "dry_run is enabled; the merge operation was recorded and not dispatched"); err != nil {
		return output, err
	}
	output.State = facts.change.Lifecycle.State
	output.Reason = "dry_run is enabled: the merge operation was recorded as intended and no external merge was dispatched"
	return output, nil
}

// LifecycleMergeCancelInput asks the activity to reconcile the merge phase
// after the workflow was cancelled.
type LifecycleMergeCancelInput struct {
	ChangeID    string `json:"change_id"`
	OperationID string `json:"operation_id"`
}

// LifecycleMergeCancelOutput reports what the cancellation reconciliation
// observed. The workflow applies the reported state with a disconnected
// context; the activity itself re-dispatches nothing.
type LifecycleMergeCancelOutput struct {
	Outcome     string      `json:"outcome"`
	State       ChangeState `json:"state,omitempty"`
	Reason      string      `json:"reason,omitempty"`
	OperationID string      `json:"operation_id,omitempty"`
	MergeCommit string      `json:"merge_commit,omitempty"`
}

// ReconcileMergeCancellation resolves a merge phase cancelled while an
// operation may have been in flight. It only reads: it never re-dispatches a
// merge for a cancelled workflow. The outcome records what actually happened:
// a verified merge, an observed external merge, an unresolved operation that
// must stay RECONCILING, or a cancellation with no external effect.
func (a *ChangeLifecycleActivities) ReconcileMergeCancellation(ctx context.Context, in LifecycleMergeCancelInput) (LifecycleMergeCancelOutput, error) {
	out, err := a.resolveCancelledMerge(ctx, in)
	if err != nil || out.Outcome == MergeOutcomeMerged {
		return out, err
	}
	unlock, err := a.changes.lockChange(in.ChangeID)
	if err != nil {
		return out, err
	}
	gate, err := ReadMergeGate(a.artifacts.Root(), in.ChangeID)
	if errors.Is(err, ErrMergeGateNotFound) {
		// The evaluation may still be reading provider facts. Leave a durable
		// refusal bound to the revision even before it has written a gate.
		facts, loadErr := a.loadMergeGateFacts(in.ChangeID)
		if loadErr != nil {
			unlock()
			return out, loadErr
		}
		gate = MergeGateRecord{
			ChangeID: in.ChangeID, Stage: MergeStage, Revision: facts.triage.Head,
			OperationID: MergeOperationID(in.ChangeID, facts.triage.Head),
			Repository:  facts.publication.Repository, EvaluatedAt: facts.now,
		}
	} else if err != nil {
		unlock()
		return out, err
	}
	if gate.DryRun || (out.OperationID != "" && gate.OperationID != out.OperationID) {
		unlock()
		return out, nil
	}
	// A dispatcher may have claimed this operation since the initial read.
	// Under the same lock as the claim, absence is now authoritative. A new
	// claim may still be reaching the provider, so never report no effect.
	if out.Outcome == MergeOutcomeCancelled {
		record, readErr := ReadMergeOperation(a.artifacts.Root(), in.ChangeID, gate.OperationID)
		if readErr != nil && !errors.Is(readErr, ErrMergeOperationNotFound) {
			unlock()
			return out, readErr
		}
		switch record.State {
		case MergeOperationMerged:
			if record.VerifiedMerge() {
				unlock()
				return mergeRecordedOutput(record).toCancelOutput(out), nil
			}
			out = mergeAmbiguousOutput(record).toCancelOutput(out)
		case MergeOperationExternal:
			out = mergeExternalOutput(record).toCancelOutput(out)
		case MergeOperationDispatched, MergeOperationAmbiguous:
			out = mergeAmbiguousOutput(record).toCancelOutput(out)
		}
	}
	previous := gate
	gate.Satisfied = false
	gate.Cancelled = true
	gate.Outcome, gate.Reason = out.Outcome, a.redactReason(out.Reason)
	gate.UpdatedAt = time.Now().UTC()
	if a.delivery.Outbox == nil || a.delivery.Forge == nil {
		err = writeMergeGate(a.artifacts.Root(), gate)
		if err == nil && previous.StatusState == string(forge.StatusSuccess) {
			err = errors.New("the durable status outbox is not configured")
		}
	} else {
		err = a.queueMergeGateStatus(&gate, previous, forge.StatusFailure, "ESF merge gate: cancellation requested")
	}
	unlock()
	if err != nil {
		return out, fmt.Errorf("withdraw cancelled merge status: %w", err)
	}
	if a.delivery.Outbox != nil && a.delivery.Forge != nil {
		_, _ = a.delivery.Outbox.DeliverDue(ctx, a.delivery.Forge)
	}
	return out, nil
}

func (a *ChangeLifecycleActivities) resolveCancelledMerge(ctx context.Context, in LifecycleMergeCancelInput) (LifecycleMergeCancelOutput, error) {
	output := LifecycleMergeCancelOutput{OperationID: in.OperationID}
	change, err := a.loadChange(in.ChangeID)
	if err != nil {
		return output, err
	}
	if change.Lifecycle.State == LifecycleMerged {
		merged := change.Lifecycle.Merge
		if merged == nil || in.OperationID != "" && merged.OperationID != in.OperationID {
			return output, errors.New("merge cancellation: no matching verified operation is recorded on the change")
		}
		record, err := ReadMergeOperation(a.artifacts.Root(), in.ChangeID, merged.OperationID)
		if err != nil {
			return output, err
		}
		if !record.VerifiedMerge() || merged.Commit != record.MergeCommit || merged.Revision != record.Revision {
			return output, errors.New("merge cancellation: the stored receipt does not verify the recorded merge")
		}
		return mergeRecordedOutput(record).toCancelOutput(output), nil
	}
	operationID := strings.TrimSpace(in.OperationID)
	if operationID == "" {
		// Cancellation may arrive before the gate reported an operation id.
		// At most one operation can exist for the change; otherwise the state
		// is unresolved.
		records, readErr := ReadMergeOperations(a.artifacts.Root(), in.ChangeID)
		if readErr != nil {
			return output, readErr
		}
		if len(records) == 1 {
			operationID = records[0].OperationID
		}
	}
	if operationID == "" {
		output.Outcome = MergeOutcomeCancelled
		output.State = LifecycleCancelled
		output.Reason = "the merge phase was cancelled before any merge operation was recorded; no external effect exists"
		return output, nil
	}
	if !mergeOperationIDPattern.MatchString(operationID) {
		return output, fmt.Errorf("merge cancellation: invalid operation id %q", operationID)
	}
	output.OperationID = operationID
	record, loadErr := ReadMergeOperation(a.artifacts.Root(), in.ChangeID, operationID)
	if loadErr != nil {
		if errors.Is(loadErr, ErrMergeOperationNotFound) {
			// The receipt is written before the provider call. No receipt means
			// no dispatch could have reached the provider.
			output.Outcome = MergeOutcomeCancelled
			output.State = LifecycleCancelled
			output.Reason = "the merge phase was cancelled before the operation receipt was written; no external effect exists"
			return output, nil
		}
		return output, loadErr
	}
	switch record.State {
	case MergeOperationMerged:
		if record.PreExisting {
			return mergeExternalOutput(record).toCancelOutput(output), nil
		}
		if !record.VerifiedMerge() {
			return mergeAmbiguousOutput(record).toCancelOutput(output), nil
		}
		return mergeRecordedOutput(record).toCancelOutput(output), nil
	case MergeOperationExternal:
		return mergeExternalOutput(record).toCancelOutput(output), nil
	case MergeOperationDryRun:
		output.Outcome = MergeOutcomeCancelled
		output.State = LifecycleCancelled
		output.Reason = "the cancelled change only recorded a dry-run merge intent; no external effect exists"
		return output, nil
	case MergeOperationFailed:
		// A definitive refusal recorded before cancellation means no merge
		// happened under this operation.
		output.Outcome = MergeOutcomeCancelled
		output.State = LifecycleCancelled
		output.Reason = firstNonEmptyTrimmed(record.Detail, "the recorded merge operation did not merge before cancellation")
		return output, nil
	}
	// The operation is dispatched or ambiguous. Read the provider without
	// re-dispatching: the cancelled workflow must not start a new external
	// mutation.
	adapter := a.mergeAdapter()
	if adapter == nil {
		output.Outcome = MergeOutcomeAmbiguous
		output.State = LifecycleReconciling
		output.Reason = "a merge operation was in flight when the change was cancelled and no adapter can read its state; operator reconciliation is required"
		return output, nil
	}
	facts, err := a.loadMergeGateFacts(in.ChangeID)
	if err != nil {
		return output, err
	}
	if reader, ok := adapter.(mergeReceiptReader); ok {
		receipt, readErr := reader.ReadMergeReceipt(ctx, mergeReceiptQueryFor(record, facts))
		switch {
		case readErr == nil:
			if err := forge.ValidateMergeReceipt(mergeRequestForRecord(record, facts, record.CreatedAt), receipt); err != nil {
				output.Outcome = MergeOutcomeAmbiguous
				output.State = LifecycleReconciling
				output.Reason = a.redactReason("the executor receipt does not bind to the cancelled merge operation: " + err.Error())
				return output, nil
			}
			reconciled, err := a.recordMergeSuccess(ctx, record, receipt)
			if err != nil {
				return output, err
			}
			return reconciled.toCancelOutput(output), nil
		case !errors.Is(readErr, forge.ErrMergeReceiptNotFound):
			output.Outcome = MergeOutcomeAmbiguous
			output.State = LifecycleReconciling
			output.Reason = a.redactReason("the merge receipt could not be read after cancellation: " + readErr.Error())
			return output, nil
		}
	}
	candidate, readErr := adapter.ReadMergeCandidate(ctx, forge.MergeCandidateQuery{
		Repository:        record.Repository,
		PullRequestNumber: record.PullRequestNumber,
		ApprovedHead:      record.Revision,
	})
	if readErr != nil {
		output.Outcome = MergeOutcomeAmbiguous
		output.State = LifecycleReconciling
		output.Reason = a.redactReason("the merge candidate state could not be read after cancellation: " + readErr.Error())
		return output, nil
	}
	if candidate.Merged {
		if candidate.HeadSHA != "" && candidate.HeadSHA != record.Revision {
			external, err := a.recordReconciledExternalMerge(ctx, record, candidate, LifecycleMergeDispatchOutput{})
			if err != nil {
				return output, err
			}
			return external.toCancelOutput(output), nil
		}
		// The provider merged the dispatched head, but no receipt binds the
		// operation. Record the unresolved effect instead of claiming either a
		// verified merge or a plain cancellation.
		output.Outcome = MergeOutcomeAmbiguous
		output.State = LifecycleReconciling
		output.MergeCommit = candidate.MergeCommit
		output.Reason = "the provider reports the approved head merged but no provider receipt binds the operation; operator reconciliation is required"
		return output, nil
	}
	// The provider reports no merge. Record the observed cancellation on the
	// operation receipt as evidence, then report the cancellation.
	if strings.EqualFold(strings.TrimSpace(candidate.State), "closed") {
		record.FailureClass = MergeFailureClosed
		record.Detail = a.redactReason("the pull request was closed without a merge while the change was being cancelled")
		record.CloseReason = record.Detail
	} else {
		record.FailureClass = MergeFailureCancelled
		record.Detail = a.redactReason("the change was cancelled while the merge operation was in flight; the provider reported no merge")
	}
	record.State = MergeOperationFailed
	record.Mergeability = candidate.MergeableState
	record.FinishedAt = timePointer(time.Now().UTC())
	record.UpdatedAt = *record.FinishedAt
	if err := writeMergeOperation(a.artifacts.Root(), record); err != nil {
		return output, err
	}
	if err := a.appendMergeAudit(record.ChangeID, record.OperationID, "CANCELLED", map[string]any{
		"failure_class":       record.FailureClass,
		"mergeability":        record.Mergeability,
		"pull_request_number": record.PullRequestNumber,
	}, record.Detail); err != nil {
		return output, err
	}
	output.Outcome = MergeOutcomeCancelled
	output.State = LifecycleCancelled
	output.Reason = "the change was cancelled; the provider reported no merge for the in-flight operation"
	return output, nil
}

// toCancelOutput maps one dispatch output onto the cancellation report.
func (o LifecycleMergeDispatchOutput) toCancelOutput(output LifecycleMergeCancelOutput) LifecycleMergeCancelOutput {
	output.Outcome = o.Outcome
	output.State = o.State
	output.Reason = o.Reason
	output.OperationID = firstNonEmptyTrimmed(o.OperationID, output.OperationID)
	output.MergeCommit = o.MergeCommit
	return output
}

// recordReconciledExternalMerge records a merge the lifecycle observed at a head
// it did not dispatch.
func (a *ChangeLifecycleActivities) recordReconciledExternalMerge(ctx context.Context, record MergeOperationRecord, candidate forge.MergeCandidate, output LifecycleMergeReconcileOutput) (LifecycleMergeReconcileOutput, error) {
	record.State = MergeOperationExternal
	record.FailureClass = MergeFailureExternalMerge
	record.MergeCommit = candidate.MergeCommit
	record.ObservedHead = candidate.HeadSHA
	record.MergedBy = candidate.MergedBy
	record.Mergeability = candidate.MergeableState
	record.Detail = a.redactReason("the provider shows a merge at another head than the dispatched approved head")
	record.RevertRequired = true
	record.DeployBlocked = true
	record.FinishedAt = timePointer(time.Now().UTC())
	record.UpdatedAt = *record.FinishedAt
	if err := writeMergeOperation(a.artifacts.Root(), record); err != nil {
		return output, err
	}
	a.publishMergeAlert(context.Background(), record)
	if err := a.appendMergeAudit(record.ChangeID, record.OperationID, "FAILED", map[string]any{
		"external_merge":  true,
		"merge_commit":    candidate.MergeCommit,
		"merged_by":       candidate.MergedBy,
		"observed_head":   candidate.HeadSHA,
		"revert_required": true,
		"deploy_blocked":  true,
	}, record.Detail); err != nil {
		return output, err
	}
	return mergeExternalOutput(record), nil
}

// ── Verified merge completion ──────────────────────────────────────────────

// LifecycleMergeRecordInput asks the activity to record one verified merge on
// the change and clear the required merge-gate status.
type LifecycleMergeRecordInput struct {
	ChangeID    string `json:"change_id"`
	OperationID string `json:"operation_id"`
}

// LifecycleMergeRecordOutput reports the durable merge completion.
type LifecycleMergeRecordOutput struct {
	State         ChangeState `json:"state"`
	OperationID   string      `json:"operation_id"`
	MergeCommit   string      `json:"merge_commit"`
	Revision      string      `json:"revision"`
	StatusCleared bool        `json:"status_cleared"`
	StatusPending int         `json:"status_pending,omitempty"`
}

// RecordVerifiedMerge records the verified merge commit on the lifecycle record
// and advances the change to MERGED. It is idempotent by operation id, and only
// a durable provider-verified receipt can clear the required merge-gate status.
func (a *ChangeLifecycleActivities) RecordVerifiedMerge(ctx context.Context, in LifecycleMergeRecordInput) (LifecycleMergeRecordOutput, error) {
	output := LifecycleMergeRecordOutput{OperationID: in.OperationID}
	record, err := ReadMergeOperation(a.artifacts.Root(), in.ChangeID, in.OperationID)
	if err != nil {
		return output, err
	}
	if !record.VerifiedMerge() {
		return output, fmt.Errorf("merge completion: operation %s is %q, not a verified merge", in.OperationID, record.State)
	}
	change, err := a.loadChange(in.ChangeID)
	if err != nil {
		return output, err
	}
	if change.Lifecycle.Merge != nil && change.Lifecycle.Merge.OperationID != in.OperationID {
		return output, fmt.Errorf("merge completion: change %s already records merge operation %s", in.ChangeID, change.Lifecycle.Merge.OperationID)
	}
	// The receipt must still bind to the change and the captured artifact.
	triageStore, err := NewRiskTriageStore(a.artifacts.Root())
	if err != nil {
		return output, err
	}
	triage, err := triageStore.Load(in.ChangeID)
	if err != nil {
		return output, err
	}
	if record.Revision != triage.Head || record.ArtifactDigest != triage.ArtifactDigest || record.PolicyDigest != triage.PolicyDigest {
		return output, errors.New("merge completion: the recorded merge no longer binds to the captured artifact, head and policy")
	}
	updated, err := a.changes.RecordVerifiedMerge(in.ChangeID, in.OperationID, record.MergeCommit, record.Revision, time.Now().UTC())
	if err != nil {
		return output, err
	}
	output.State = updated.Lifecycle.State
	output.MergeCommit = record.MergeCommit
	output.Revision = record.Revision

	// Clear the required merge-gate status through the durable outbox, after the
	// verified merge. Delivery is retried by the outbox; a failed writeback is
	// reported, never turned into a merge claim.
	if a.delivery.Outbox != nil && a.delivery.Forge != nil {
		repository := record.Repository
		if repository == "" {
			repository = strings.TrimSpace(updated.Repository)
		}
		record.Repository = repository
		id := a.publishMergeStatus(ctx, record, forge.StatusSuccess,
			"ESF lifecycle: merge verified for change "+in.ChangeID+", commit "+record.MergeCommit)
		if stored, getErr := a.delivery.Outbox.Get(id); getErr == nil && stored.Delivered {
			output.StatusCleared = true
		}
		if pending, pendingErr := a.delivery.Outbox.Pending(); pendingErr == nil {
			output.StatusPending = len(pending)
		}
	}
	if err := a.appendMergeAudit(in.ChangeID, in.OperationID, "SUCCESS", map[string]any{
		"merge_commit": record.MergeCommit,
		"revision":     record.Revision,
		"state":        string(updated.Lifecycle.State),
	}, "recorded the verified merge"); err != nil {
		return output, err
	}
	return output, nil
}

// RecordVerifiedMerge records one verified merge operation on the lifecycle
// record and advances MERGING or RECONCILING to MERGED. The write is a single
// locked read/modify/write, so the merge facts and the transition can never
// disagree, and a retried activity converges on the recorded operation.
func (s *ChangeStore) RecordVerifiedMerge(changeID, operationID, commit, revision string, now time.Time) (Change, error) {
	if !mergeOperationIDPattern.MatchString(strings.TrimSpace(operationID)) {
		return Change{}, fmt.Errorf("change store: invalid merge operation id %q", operationID)
	}
	if strings.TrimSpace(commit) == "" {
		return Change{}, errors.New("change store: merge commit is required")
	}
	if strings.TrimSpace(revision) == "" {
		return Change{}, errors.New("change store: merged revision is required")
	}
	return s.updateLifecycle(changeID, now, func(lifecycle *ChangeLifecycle) error {
		if lifecycle.Merge == nil {
			at := now.UTC()
			lifecycle.Merge = &ChangeMerge{
				OperationID: operationID,
				Commit:      commit,
				Revision:    revision,
				At:          &at,
			}
		} else if lifecycle.Merge.OperationID != operationID || lifecycle.Merge.Commit != commit {
			return fmt.Errorf("change store: change %s already records merge operation %s", changeID, lifecycle.Merge.OperationID)
		}
		switch lifecycle.State {
		case LifecycleMerged:
			return nil
		case LifecycleMerging, LifecycleReconciling:
			return lifecycle.Advance(LifecycleMerged, LifecycleSystemActor,
				"verified merge commit "+commit+" recorded by the lifecycle merge operation", now)
		default:
			return fmt.Errorf("change store: change %s is %q, not merging or reconciling", changeID, lifecycle.State)
		}
	})
}
