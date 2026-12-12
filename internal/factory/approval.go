package factory

// A lifecycle approval is the authority to move a human-required tier toward
// merge. It is not a message, a comment, a label, a CLI flag or a review of the
// run: it is a durable, single-use record that binds a provider-verified human
// actor with a verified repository permission to the exact artifact digest,
// approved head, spec hash, policy digest, tier, channel, deployment target and
// nonce it judged.
//
// The record is written under the artifact root beside the change, and the
// workflow consumes it only after re-checking every binding against the durable
// triage record. A later commit, spec change, policy change, expiry,
// withdrawal, supersession or permission loss invalidates it. A decision
// recorded before its artifact exists is held as early and is never applied to
// a different artifact. CLI, service and system actors can never create or
// satisfy a human-required approval.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/identity"
)

// ApprovalDecision is the decision a verified human made.
type ApprovalDecision string

const (
	// ApprovalDecisionApprove accepts the reviewed artifact.
	ApprovalDecisionApprove ApprovalDecision = "approve"
	// ApprovalDecisionReject rejects it; the rejection routes to REJECTED.
	ApprovalDecisionReject ApprovalDecision = "reject"
)

// Valid reports whether the decision is one this binary understands.
func (d ApprovalDecision) Valid() bool {
	return d == ApprovalDecisionApprove || d == ApprovalDecisionReject
}

// Provider account types. Only a provider-verified human account can satisfy a
// human-required tier; a bot account is refused even when the provider
// verified it.
const (
	ApprovalAccountUser = "User"
	ApprovalAccountBot  = "Bot"
)

// Approval states a reader can display. Current is the only state that can
// authorize a transition.
const (
	ApprovalStateCurrent        = "current"
	ApprovalStateEarly          = "early"
	ApprovalStateConsumed       = "consumed"
	ApprovalStateExpired        = "expired"
	ApprovalStateWithdrawn      = "withdrawn"
	ApprovalStateSuperseded     = "superseded"
	ApprovalStateStale          = "stale"
	ApprovalStateRefused        = "refused"
	ApprovalStatePermissionLost = "permission-lost"
)

// Change-audit outcomes for lifecycle decisions that did not apply. They are
// recorded on the change's audit trail, because an approval that was refused,
// expired or only counted toward a multi-approval total is part of the history.
const (
	AuditOutcomeRefused = "REFUSED"
	AuditOutcomeExpired = "EXPIRED"
	AuditOutcomePending = "PENDING"
	// AuditOutcomeDeadMan marks a wait that ended without any decision. Silence
	// must be visible in the trail rather than inferred from a missing entry.
	AuditOutcomeDeadMan = "DEAD-MAN"

	// AuditDeadMan records an approval wait that timed out. It is declared here
	// rather than in audit.go because it belongs to the lifecycle approval
	// trail, not to the run-scoped operator actions.
	AuditDeadMan AuditAction = "dead-man"
)

// ErrApprovalNotFound reports that no durable approval record exists.
var ErrApprovalNotFound = errors.New("lifecycle approval: record not found")

// ErrApprovalConsumed reports that the record already authorized one decision.
var ErrApprovalConsumed = errors.New("lifecycle approval: record already consumed")

// ApprovalRecord is the durable, digest-bound authorization for one human
// decision on one change.
type ApprovalRecord struct {
	ApprovalID string           `json:"approval_id"`
	ChangeID   string           `json:"change_id"`
	Decision   ApprovalDecision `json:"decision"`
	Actor      identity.Actor   `json:"actor"`
	// AccountType is the provider's account-type claim, verified by the
	// provider. Only User can satisfy a human-required tier.
	AccountType string `json:"account_type"`
	// Permission is the repository permission the provider verified for the
	// actor, and PermissionVerified records that the provider verified it.
	Permission         string `json:"permission"`
	PermissionVerified bool   `json:"permission_verified"`
	// Channel is the surface that delivered the decision, such as "forge" or
	// "teams". It is evidence, never authority.
	Channel string `json:"channel,omitempty"`
	// ArtifactDigest, ApprovedHead, SpecHash and PolicyDigest bind the decision
	// to the exact review target. They are empty on an early record.
	ArtifactDigest string `json:"artifact_digest,omitempty"`
	ApprovedHead   string `json:"approved_head,omitempty"`
	SpecHash       string `json:"spec_hash,omitempty"`
	PolicyDigest   string `json:"policy_digest,omitempty"`
	// Tier is the enforceable tier the approver saw.
	Tier RiskTier `json:"tier"`
	// DeploymentTarget is the deployment the approval covers, when the change
	// has one.
	DeploymentTarget string `json:"deployment_target,omitempty"`
	// Nonce binds the provider response to the approval request.
	Nonce  string `json:"nonce"`
	Reason string `json:"reason,omitempty"`
	Early  bool   `json:"early,omitempty"`
	// CreatedAt is when the approval core accepted the record; ApprovedAt is
	// the provider's decision time. ExpiresAt bounds how long it is current.
	CreatedAt  time.Time `json:"created_at"`
	ApprovedAt time.Time `json:"approved_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// Validate rejects a record that cannot be authoritative evidence.
//
// Actor authority is deliberately not validated here: an unusable record is
// stored so an operator can inspect why it was refused, and the apply path
// refuses it explicitly. The creation path refuses a non-human actor before it
// writes anything.
func (r ApprovalRecord) Validate() error {
	if err := validateLifecyclePathSegment("approval id", r.ApprovalID); err != nil {
		return err
	}
	if err := validateLifecyclePathSegment("change id", r.ChangeID); err != nil {
		return err
	}
	if !r.Decision.Valid() {
		return fmt.Errorf("lifecycle approval: unknown decision %q", r.Decision)
	}
	if err := r.Actor.Validate(); err != nil {
		return fmt.Errorf("lifecycle approval: %w", err)
	}
	if strings.TrimSpace(r.AccountType) == "" {
		return errors.New("lifecycle approval: provider account type is required")
	}
	if _, err := ParseRepositoryPermission(r.Permission); err != nil {
		return fmt.Errorf("lifecycle approval: %w", err)
	}
	if strings.TrimSpace(r.Channel) == "" {
		return errors.New("lifecycle approval: channel is required")
	}
	if !r.Tier.Valid() {
		return fmt.Errorf("lifecycle approval: unknown risk tier %q", r.Tier)
	}
	if strings.TrimSpace(r.Nonce) == "" {
		return errors.New("lifecycle approval: nonce is required")
	}
	if r.CreatedAt.IsZero() {
		return errors.New("lifecycle approval: created_at is required")
	}
	if r.ApprovedAt.IsZero() {
		return errors.New("lifecycle approval: approved_at is required")
	}
	if r.ExpiresAt.IsZero() {
		return errors.New("lifecycle approval: expires_at is required")
	}
	if !r.Early {
		if strings.TrimSpace(r.ArtifactDigest) == "" || strings.TrimSpace(r.ApprovedHead) == "" {
			return errors.New("lifecycle approval: artifact digest and approved head are required unless the decision is early")
		}
		if strings.TrimSpace(r.PolicyDigest) == "" {
			return errors.New("lifecycle approval: policy digest is required")
		}
	}
	return nil
}

// ApprovalStore persists approval records under
// <artifact-root>/changes/approvals/<change-id>/.
//
// The consumed and invalidated markers live beside the record, so the
// authorization history is never deleted. Every file is owner-only.
type ApprovalStore struct {
	root string
}

// NewApprovalStore returns an approval store rooted at an artifact root.
func NewApprovalStore(artifactRoot string) (*ApprovalStore, error) {
	root, err := approvalStoreRoot(artifactRoot)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("lifecycle approval store: create %s: %w", root, err)
	}
	return &ApprovalStore{root: root}, nil
}

// approvalStoreRoot resolves the approval directory without creating it, so a
// read-only surface never writes to the artifact root.
func approvalStoreRoot(artifactRoot string) (string, error) {
	if strings.TrimSpace(artifactRoot) == "" {
		return "", errors.New("lifecycle approval store: artifact root is required")
	}
	abs, err := filepath.Abs(artifactRoot)
	if err != nil {
		return "", fmt.Errorf("lifecycle approval store: resolve root %q: %w", artifactRoot, err)
	}
	return filepath.Join(abs, ChangeDirName, riskApprovalsDirName), nil
}

// newApprovalReader returns a read-only approval store that creates nothing.
func newApprovalReader(artifactRoot string) (*ApprovalStore, error) {
	root, err := approvalStoreRoot(artifactRoot)
	if err != nil {
		return nil, err
	}
	return &ApprovalStore{root: root}, nil
}

func (s *ApprovalStore) changeDir(changeID string) (string, error) {
	if err := validateLifecyclePathSegment("change id", changeID); err != nil {
		return "", err
	}
	return filepath.Join(s.root, changeID), nil
}

// artifactRoot returns the artifact root this store was created under, so the
// approval core can read the same durable triage and policy records the
// decision activity reads. The layout is fixed by approvalStoreRoot:
// <root>/changes/approvals.
func (s *ApprovalStore) artifactRoot() string {
	if s == nil {
		return ""
	}
	return filepath.Dir(filepath.Dir(s.root))
}

func (s *ApprovalStore) recordPath(changeID, approvalID string) (string, error) {
	dir, err := s.changeDir(changeID)
	if err != nil {
		return "", err
	}
	if err := validateLifecyclePathSegment("approval id", approvalID); err != nil {
		return "", err
	}
	return filepath.Join(dir, approvalID+".json"), nil
}

// Append writes one durable approval record atomically. The record is written
// to an owner-only temporary file, synced, and only then hard-linked into place:
// a reader never sees a partial record, and an approval id that is already
// recorded is refused (the link fails with EEXIST) so a retry cannot silently
// rewrite the authorization.
func (s *ApprovalStore) Append(record ApprovalRecord) error {
	if s == nil {
		return errors.New("lifecycle approval store: store is required")
	}
	if err := record.Validate(); err != nil {
		return err
	}
	dir, err := s.changeDir(record.ChangeID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("lifecycle approval store: create %s: %w", dir, err)
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return fmt.Errorf("lifecycle approval store: encode %s: %w", record.ApprovalID, err)
	}
	path, err := s.recordPath(record.ChangeID, record.ApprovalID)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".tmp-approval-*")
	if err != nil {
		return fmt.Errorf("lifecycle approval store: create temporary record for %s: %w", record.ApprovalID, err)
	}
	tmpName := file.Name()
	defer os.Remove(tmpName)
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return fmt.Errorf("lifecycle approval store: protect %s: %w", record.ApprovalID, err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return fmt.Errorf("lifecycle approval store: write %s: %w", record.ApprovalID, err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("lifecycle approval store: sync %s: %w", record.ApprovalID, err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("lifecycle approval store: close %s: %w", record.ApprovalID, err)
	}
	// Link publishes the complete file under its final name and fails if the
	// name already exists, which is both an atomic publish and the exclusive
	// creation the single-use approval requires.
	if err := os.Link(tmpName, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("lifecycle approval store: approval %q is already recorded for change %q", record.ApprovalID, record.ChangeID)
		}
		return fmt.Errorf("lifecycle approval store: publish %s: %w", record.ApprovalID, err)
	}
	dirHandle, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("lifecycle approval store: open %s: %w", dir, err)
	}
	defer dirHandle.Close()
	if err := dirHandle.Sync(); err != nil {
		return fmt.Errorf("lifecycle approval store: sync %s: %w", dir, err)
	}
	return nil
}

// Load reads one durable approval record.
func (s *ApprovalStore) Load(changeID, approvalID string) (ApprovalRecord, error) {
	if s == nil {
		return ApprovalRecord{}, errors.New("lifecycle approval store: store is required")
	}
	path, err := s.recordPath(changeID, approvalID)
	if err != nil {
		return ApprovalRecord{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ApprovalRecord{}, ErrApprovalNotFound
		}
		return ApprovalRecord{}, fmt.Errorf("lifecycle approval store: read %s: %w", approvalID, err)
	}
	var record ApprovalRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return ApprovalRecord{}, fmt.Errorf("lifecycle approval store: decode %s: %w", approvalID, err)
	}
	if err := record.Validate(); err != nil {
		return ApprovalRecord{}, fmt.Errorf("lifecycle approval store: stored approval %s is not authoritative: %w", approvalID, err)
	}
	return record, nil
}

// List returns every approval recorded for a change, oldest first.
func (s *ApprovalStore) List(changeID string) ([]ApprovalRecord, error) {
	if s == nil {
		return nil, errors.New("lifecycle approval store: store is required")
	}
	dir, err := s.changeDir(changeID)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("lifecycle approval store: list %s: %w", changeID, err)
	}
	var records []ApprovalRecord
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		approvalID := strings.TrimSuffix(entry.Name(), ".json")
		record, err := s.Load(changeID, approvalID)
		if err != nil {
			continue
		}
		records = append(records, record)
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].CreatedAt.Equal(records[j].CreatedAt) {
			return records[i].ApprovalID < records[j].ApprovalID
		}
		return records[i].CreatedAt.Before(records[j].CreatedAt)
	})
	return records, nil
}

// Consumed reports whether the record already authorized a decision.
func (s *ApprovalStore) Consumed(changeID, approvalID string) (bool, error) {
	path, err := s.markerPath(changeID, approvalID, ".consumed")
	if err != nil {
		return false, err
	}
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("lifecycle approval store: check consumption of %s: %w", approvalID, err)
	}
	return true, nil
}

// Consume marks the record consumed. The marker is created with O_EXCL, so two
// concurrent consumers cannot both apply the same authorization.
func (s *ApprovalStore) Consume(changeID, approvalID string) error {
	if _, err := s.Load(changeID, approvalID); err != nil {
		return err
	}
	marker, err := s.markerPath(changeID, approvalID, ".consumed")
	if err != nil {
		return err
	}
	file, err := os.OpenFile(marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return ErrApprovalConsumed
	}
	if err != nil {
		return fmt.Errorf("lifecycle approval store: consume %s: %w", approvalID, err)
	}
	if _, err := fmt.Fprintf(file, "%s\n", time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		_ = file.Close()
		_ = os.Remove(marker)
		return fmt.Errorf("lifecycle approval store: write consumption of %s: %w", approvalID, err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(marker)
		return fmt.Errorf("lifecycle approval store: sync consumption of %s: %w", approvalID, err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(marker)
		return fmt.Errorf("lifecycle approval store: close consumption of %s: %w", approvalID, err)
	}
	return nil
}

// ApprovalInvalidation is the recorded reason a recorded approval no longer
// authorizes anything.
type ApprovalInvalidation struct {
	Kind   string    `json:"kind"`
	Reason string    `json:"reason,omitempty"`
	At     time.Time `json:"at"`
}

// Invalidate withdraws a recorded approval. The record itself is retained.
func (s *ApprovalStore) Invalidate(changeID, approvalID, kind, reason string, now time.Time) error {
	kind = strings.TrimSpace(kind)
	switch kind {
	case ApprovalStateExpired, ApprovalStateWithdrawn, ApprovalStateSuperseded,
		ApprovalStateStale, ApprovalStateRefused, ApprovalStatePermissionLost:
	default:
		return fmt.Errorf("lifecycle approval store: unknown invalidation kind %q", kind)
	}
	if _, err := s.Load(changeID, approvalID); err != nil {
		return err
	}
	marker, err := s.markerPath(changeID, approvalID, ".invalidated")
	if err != nil {
		return err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	data, err := json.Marshal(ApprovalInvalidation{Kind: kind, Reason: strings.TrimSpace(reason), At: now.UTC()})
	if err != nil {
		return fmt.Errorf("lifecycle approval store: encode invalidation of %s: %w", approvalID, err)
	}
	file, err := os.OpenFile(marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("lifecycle approval store: invalidate %s: %w", approvalID, err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(marker)
		return fmt.Errorf("lifecycle approval store: write invalidation of %s: %w", approvalID, err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(marker)
		return fmt.Errorf("lifecycle approval store: close invalidation of %s: %w", approvalID, err)
	}
	return nil
}

// Invalidation reads the recorded invalidation, if any.
func (s *ApprovalStore) Invalidation(changeID, approvalID string) (ApprovalInvalidation, bool, error) {
	path, err := s.markerPath(changeID, approvalID, ".invalidated")
	if err != nil {
		return ApprovalInvalidation{}, false, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ApprovalInvalidation{}, false, nil
		}
		return ApprovalInvalidation{}, false, fmt.Errorf("lifecycle approval store: read invalidation of %s: %w", approvalID, err)
	}
	var invalidation ApprovalInvalidation
	if err := json.Unmarshal(data, &invalidation); err != nil {
		return ApprovalInvalidation{Kind: ApprovalStateRefused, Reason: "invalidated marker is unreadable"}, true, nil
	}
	return invalidation, true, nil
}

// State reports the current authority of a recorded approval and a
// human-readable detail.
func (s *ApprovalStore) State(changeID, approvalID string, now time.Time) (string, string, error) {
	invalidation, invalidated, err := s.Invalidation(changeID, approvalID)
	if err != nil {
		return "", "", err
	}
	if invalidated {
		kind := invalidation.Kind
		if kind == "" {
			kind = ApprovalStateRefused
		}
		return kind, invalidation.Reason, nil
	}
	record, err := s.Load(changeID, approvalID)
	if err != nil {
		return "", "", err
	}
	if record.Early {
		return ApprovalStateEarly, "the approval was recorded early, before its artifact existed, and is never applied to a different artifact", nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !record.ExpiresAt.IsZero() && !now.Before(record.ExpiresAt) {
		return ApprovalStateExpired, "the approval expired at " + record.ExpiresAt.UTC().Format(time.RFC3339), nil
	}
	// A consumed marker can precede acceptance. Recovery must never mask
	// withdrawal, supersession or expiry behind that marker.
	consumed, err := s.Consumed(changeID, approvalID)
	if err != nil {
		return "", "", err
	}
	if consumed {
		return ApprovalStateConsumed, "the approval already authorized a decision and is single use", nil
	}
	return ApprovalStateCurrent, "", nil
}

func (s *ApprovalStore) markerPath(changeID, approvalID, suffix string) (string, error) {
	path, err := s.recordPath(changeID, approvalID)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(path, ".json") + suffix, nil
}

// ApprovalView pairs a record with its derived state for read-only surfaces.
type ApprovalView struct {
	Record ApprovalRecord `json:"record"`
	State  string         `json:"state"`
	Detail string         `json:"detail,omitempty"`
}

// ReadApprovalViews returns every approval recorded for a change with its
// derived state. It is the read-only surface the CLI uses.
func ReadApprovalViews(artifactRoot, changeID string) ([]ApprovalView, error) {
	store, err := newApprovalReader(artifactRoot)
	if err != nil {
		return nil, err
	}
	records, err := store.List(changeID)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	views := make([]ApprovalView, 0, len(records))
	for _, record := range records {
		state, detail, err := store.State(changeID, record.ApprovalID, now)
		if err != nil {
			state, detail = ApprovalStateRefused, err.Error()
		}
		views = append(views, ApprovalView{Record: record, State: state, Detail: detail})
	}
	return views, nil
}

// SubmitLifecycleApproval is the approval core: it validates the authority of
// the actor, writes the durable record first and only then signals the
// lifecycle workflow with the record id.
//
// It refuses every actor that cannot satisfy a human-required tier: a CLI
// actor, a service token, a system actor, an unverified actor, a bot account,
// or a record whose repository permission the provider did not verify.
func SubmitLifecycleApproval(ctx context.Context, approvals *ApprovalStore, signaler LifecycleSignaler, record ApprovalRecord) (ApprovalRecord, error) {
	if approvals == nil {
		return record, errors.New("lifecycle approval: store is required")
	}
	if signaler == nil {
		return record, errors.New("lifecycle approval: signaler is required")
	}
	if !record.Actor.HumanApprovalEligible() {
		return record, errors.New("lifecycle approval: a human-required decision needs a provider-verified human actor; CLI, service and system actors cannot satisfy it")
	}
	if !strings.EqualFold(strings.TrimSpace(record.AccountType), ApprovalAccountUser) {
		return record, fmt.Errorf("lifecycle approval: provider account type %q cannot satisfy a human-required decision", record.AccountType)
	}
	if !record.PermissionVerified {
		return record, errors.New("lifecycle approval: the provider did not verify the actor's repository permission")
	}
	if _, err := ParseRepositoryPermission(record.Permission); err != nil {
		return record, fmt.Errorf("lifecycle approval: %w", err)
	}
	if strings.TrimSpace(record.Channel) == "" {
		return record, errors.New("lifecycle approval: channel is required")
	}
	if !record.Decision.Valid() {
		return record, fmt.Errorf("lifecycle approval: unknown decision %q", record.Decision)
	}
	if !record.Tier.Valid() {
		return record, fmt.Errorf("lifecycle approval: unknown risk tier %q", record.Tier)
	}
	now := time.Now().UTC()
	if record.ApprovalID == "" {
		approvalID, err := newApprovalID()
		if err != nil {
			return record, err
		}
		record.ApprovalID = approvalID
	}
	if strings.TrimSpace(record.Nonce) == "" {
		nonce, err := newApprovalNonce()
		if err != nil {
			return record, err
		}
		record.Nonce = nonce
	}
	if record.CreatedAt.IsZero() {
		record.CreatedAt = now
	}
	if record.ApprovedAt.IsZero() {
		record.ApprovedAt = record.CreatedAt
	}
	// The policy's approval_lifetime is authoritative: an approval either
	// derives its expiry from it or is capped to it. A provider-supplied expiry
	// can shorten the window but never extend it past policy.
	lifetime, err := approvalLifetimeFor(approvals, record.ChangeID)
	if err != nil {
		return record, err
	}
	if record.ApprovedAt.After(record.CreatedAt) {
		return record, errors.New("lifecycle approval: approved_at must not be after created_at")
	}
	maxExpiry := record.ApprovedAt.Add(lifetime)
	if record.ExpiresAt.IsZero() {
		record.ExpiresAt = maxExpiry
	} else if record.ExpiresAt.After(maxExpiry) {
		record.ExpiresAt = maxExpiry
	}
	record.ExpiresAt = record.ExpiresAt.UTC()
	if !record.ExpiresAt.After(record.CreatedAt) {
		return record, fmt.Errorf("lifecycle approval: the approval expiry must be after it was recorded (policy approval_lifetime %s)", lifetime)
	}
	if strings.TrimSpace(record.ArtifactDigest) == "" || strings.TrimSpace(record.ApprovedHead) == "" {
		record.Early = true
	}
	if err := approvals.Append(record); err != nil {
		return record, err
	}
	if err := signaler.SignalWorkflow(
		ctx,
		LifecycleWorkflowIDForChange(record.ChangeID),
		"",
		LifecycleSignalName,
		LifecycleActionSignal{ActionID: record.ApprovalID},
	); err != nil {
		return record, fmt.Errorf("lifecycle approval %q was recorded but not delivered: %w", record.ApprovalID, err)
	}
	return record, nil
}

// approvalLifetimeFor resolves the policy lifetime an approval is capped to.
// A change without a durable triage record falls back to the built-in default;
// a triage record that cannot be read is an error, because capping to the wrong
// lifetime would widen the authorization.
func approvalLifetimeFor(approvals *ApprovalStore, changeID string) (time.Duration, error) {
	root := approvals.artifactRoot()
	store, err := newRiskTriageReader(root)
	if err != nil {
		return 0, err
	}
	triage, err := store.Load(changeID)
	switch {
	case err == nil:
		if lifetime := triage.Policy.ApprovalLifetime.Std(); lifetime > 0 {
			return lifetime, nil
		}
		return DefaultRiskApprovalLifetime, nil
	case errors.Is(err, ErrRiskTriageNotFound):
		return DefaultRiskApprovalLifetime, nil
	default:
		return 0, fmt.Errorf("lifecycle approval: read risk triage: %w", err)
	}
}

func newApprovalID() (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("lifecycle approval: generate approval id: %w", err)
	}
	return "approval-" + hex.EncodeToString(raw[:]), nil
}

func newApprovalNonce() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("lifecycle approval: generate nonce: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

// ── Lifecycle decision activity ─────────────────────────────────────────────

// LifecycleDecisionInput asks the activity to resolve one durable decision id.
//
// The signal carries only the id. The activity re-resolves it against the
// durable approval store and the durable triage record, so a forged transport
// payload cannot authorize a transition.
type LifecycleDecisionInput struct {
	ChangeID      string      `json:"change_id"`
	ActionID      string      `json:"action_id"`
	ExpectedState ChangeState `json:"expected_state"`
}

// LifecycleDecisionResult reports what one durable decision did.
type LifecycleDecisionResult struct {
	ActionID       string              `json:"action_id"`
	Action         LifecycleActionName `json:"action,omitempty"`
	Applied        bool                `json:"applied"`
	AlreadyApplied bool                `json:"already_applied,omitempty"`
	Pending        bool                `json:"pending,omitempty"`
	Unknown        bool                `json:"unknown,omitempty"`
	Consumed       bool                `json:"consumed,omitempty"`
	Refused        bool                `json:"refused,omitempty"`
	Expired        bool                `json:"expired,omitempty"`
	Recorded       int                 `json:"recorded,omitempty"`
	Required       int                 `json:"required,omitempty"`
	State          ChangeState         `json:"state,omitempty"`
	Actor          string              `json:"actor,omitempty"`
	Reason         string              `json:"reason,omitempty"`
}

// ApplyLifecycleDecision resolves a signal id to a durable approval record or a
// durable lifecycle action record and applies it only when every binding holds.
//
// An approval record is the only authority for a review decision. A bare
// lifecycle action record can still cancel a change, but it can never approve
// or reject one.
func (a *ChangeLifecycleActivities) ApplyLifecycleDecision(ctx context.Context, in LifecycleDecisionInput) (LifecycleDecisionResult, error) {
	result := LifecycleDecisionResult{ActionID: in.ActionID}
	if strings.TrimSpace(in.ActionID) == "" {
		// A signal with no action id authorizes nothing. It is an unknown
		// action, not a workflow failure: the lifecycle must keep waiting for a
		// usable durable decision instead of terminating.
		result.Unknown = true
		result.Reason = "the lifecycle signal carried no action id; the signal is ignored"
		return result, nil
	}
	approvals, err := NewApprovalStore(a.artifacts.Root())
	if err != nil {
		return result, err
	}
	record, err := approvals.Load(in.ChangeID, in.ActionID)
	if err == nil {
		return a.applyApproval(ctx, approvals, record, in)
	}
	if !errors.Is(err, ErrApprovalNotFound) {
		return result, err
	}
	change, err := a.loadChange(in.ChangeID)
	if err != nil {
		return result, err
	}
	result.State = change.Lifecycle.State
	action, err := a.actions.Load(in.ChangeID, in.ActionID)
	if errors.Is(err, ErrLifecycleActionNotFound) {
		result.Unknown = true
		result.Reason = "no durable approval or lifecycle action record exists for this signal"
		return result, nil
	}
	if err != nil {
		return result, err
	}
	if action.Action != LifecycleActionCancel {
		result.Refused = true
		result.Reason = fmt.Sprintf("action %q cannot authorize a review decision; only a durable approval record bound to the artifact, spec and policy can", action.Action)
		return result, nil
	}
	applied, err := a.ApplyAction(ctx, LifecycleActionInput{
		ChangeID:      in.ChangeID,
		ActionID:      in.ActionID,
		ExpectedState: in.ExpectedState,
	})
	if err != nil {
		return result, err
	}
	result.Action = applied.Action
	result.Applied = applied.Applied
	result.AlreadyApplied = applied.AlreadyApplied
	result.Consumed = applied.Consumed
	result.Unknown = applied.Unknown
	result.State = applied.State
	result.Actor = applied.Actor
	result.Reason = applied.Reason
	return result, nil
}

func (a *ChangeLifecycleActivities) applyApproval(ctx context.Context, approvals *ApprovalStore, record ApprovalRecord, in LifecycleDecisionInput) (LifecycleDecisionResult, error) {
	result := LifecycleDecisionResult{
		ActionID: record.ApprovalID,
		Actor:    record.Actor.ID,
	}
	// Serialize the whole decision, including the read of previous approvals.
	// Locking only the change write lets competing workers overwrite triage.
	unlock, err := a.changes.lockChange(in.ChangeID)
	if err != nil {
		return result, err
	}
	defer unlock()
	if err := ctx.Err(); err != nil {
		return result, err
	}
	change, err := a.loadChange(in.ChangeID)
	if err != nil {
		return result, err
	}
	result.State = change.Lifecycle.State
	now := time.Now().UTC()
	triageStore, err := NewRiskTriageStore(a.artifacts.Root())
	if err != nil {
		return result, err
	}
	triage, err := triageStore.Load(in.ChangeID)
	if errors.Is(err, ErrRiskTriageNotFound) {
		result.Refused = true
		result.Reason = "the risk triage record is missing; a human decision cannot bind to an artifact, spec or policy"
		if auditErr := a.appendRecordAudit(record, AuditOutcomeRefused, result.Reason, nil); auditErr != nil {
			return result, auditErr
		}
		return result, nil
	}
	if err != nil {
		return result, err
	}
	required := 1
	if triage.Enforced != nil && triage.Enforced.RequiredApprovals > 0 {
		required = triage.Enforced.RequiredApprovals
	}
	result.Required = required

	// An accepted approval counts only while it is still authoritative. Drop
	// entries that expired, were invalidated or lost the required permission
	// before the required total is evaluated.
	if err := a.revalidateAcceptedApprovals(approvals, triageStore, &triage, change, now); err != nil {
		return result, err
	}

	// The policy that is in force now must still be the policy the change was
	// triaged under. A policy edited and reloaded after intake invalidates every
	// approval that was granted under the old rules.
	if problem := policyChangeProblem(a.artifacts.Root(), triage); problem != "" {
		if err := approvals.Invalidate(in.ChangeID, record.ApprovalID, ApprovalStateStale, problem, now); err != nil {
			return result, err
		}
		detail := map[string]any{
			"policy_change":        true,
			"policy_name":          triage.PolicyName,
			"triage_policy_digest": triage.PolicyDigest,
		}
		if err := a.appendRecordAudit(record, AuditOutcomeRefused, problem, detail); err != nil {
			return result, err
		}
		result.Refused = true
		result.Reason = a.redactReason(problem)
		return result, nil
	}

	state, detail, err := approvals.State(in.ChangeID, record.ApprovalID, now)
	if err != nil {
		return result, err
	}
	switch state {
	case ApprovalStateCurrent, ApprovalStateConsumed:
	case ApprovalStateExpired:
		if err := approvals.Invalidate(in.ChangeID, record.ApprovalID, ApprovalStateExpired, nonEmptyDetail(detail, "the approval is expired"), now); err != nil {
			return result, err
		}
		result.Refused = true
		result.Expired = true
		result.Reason = nonEmptyDetail(detail, "the approval is expired")
		if err := a.appendRecordAudit(record, AuditOutcomeExpired, result.Reason, nil); err != nil {
			return result, err
		}
		return result, nil
	default:
		result.Refused = true
		result.Reason = nonEmptyDetail(detail, "the approval is "+state)
		if err := a.appendRecordAudit(record, AuditOutcomeRefused, result.Reason, map[string]any{"state": state}); err != nil {
			return result, err
		}
		return result, nil
	}

	target, _ := lifecycleDecisionTarget(record.Decision)
	accepted := containsAcceptedApproval(triage.AcceptedApprovals, record.ApprovalID)
	// Once the last required decision is durable, only that action may
	// complete this review. A competing signal must not overtake a rejection
	// or add a third approval to an already complete pair.
	var finishingID string
	if change.Lifecycle.State == LifecycleReview && len(triage.AcceptedApprovals) > 0 {
		last := triage.AcceptedApprovals[len(triage.AcceptedApprovals)-1]
		if !last.At.Before(change.Lifecycle.UpdatedAt) &&
			(last.Decision == ApprovalDecisionReject || countApprovals(triage.AcceptedApprovals, ApprovalDecisionApprove) >= required) {
			finishingID = last.ApprovalID
		}
	}
	if accepted && finishingID != record.ApprovalID {
		return applyAcceptedApprovalResult(result, change, record, triage, required)
	}
	if !accepted && finishingID != "" {
		result.Refused = true
		result.Reason = "a final decision was already accepted for this review"
		return result, a.appendRecordAudit(record, AuditOutcomeRefused, result.Reason, nil)
	}
	attempted := false
	if !accepted && state == ApprovalStateConsumed {
		attempted, err = a.reviewAttempted(record)
		if err != nil {
			return result, err
		}
	}
	var appliedAt time.Time
	if attempted && change.Lifecycle.State == target && in.ExpectedState == LifecycleReview {
		appliedAt = appliedReviewTime(change, record)
	}
	if change.Lifecycle.State != in.ExpectedState && appliedAt.IsZero() {
		result.Refused = true
		result.Reason = fmt.Sprintf("change is in %q, not the expected %q", change.Lifecycle.State, in.ExpectedState)
		if err := a.appendRecordAudit(record, AuditOutcomeRefused, result.Reason, map[string]any{"state": change.Lifecycle.State}); err != nil {
			return result, err
		}
		return result, nil
	}
	if triage.Enforced == nil {
		result.Refused = true
		result.Reason = "the enforceable tier has not been computed; a human decision cannot be applied yet"
		if err := a.appendRecordAudit(record, AuditOutcomeRefused, result.Reason, nil); err != nil {
			return result, err
		}
		return result, nil
	}
	if problem, invalidState := approvalBindingProblem(record, change, triage, now); problem != "" {
		if invalidState != "" {
			if err := approvals.Invalidate(in.ChangeID, record.ApprovalID, invalidState, problem, now); err != nil {
				return result, err
			}
		}
		result.Refused = true
		result.Expired = invalidState == ApprovalStateExpired
		result.Reason = problem
		outcome := AuditOutcomeRefused
		if invalidState == ApprovalStateExpired {
			outcome = AuditOutcomeExpired
		}
		if err := a.appendRecordAudit(record, outcome, problem, map[string]any{"invalidated_as": invalidState}); err != nil {
			return result, err
		}
		return result, nil
	}
	if !accepted && record.Decision == ApprovalDecisionApprove && acceptedActors(triage.AcceptedApprovals, ApprovalDecisionApprove)[normalizeApprovalSubject(record.Actor.ID)] {
		result.Refused = true
		result.Reason = "a second required approval must come from a different provider-verified human"
		if err := a.appendRecordAudit(record, AuditOutcomeRefused, result.Reason, nil); err != nil {
			return result, err
		}
		return result, nil
	}
	if !accepted {
		if state != ApprovalStateConsumed {
			if err := approvals.Consume(in.ChangeID, record.ApprovalID); err != nil {
				return result, err
			}
		}
		at := now
		if !appliedAt.IsZero() {
			at = appliedAt
		}
		triage.AcceptedApprovals = append(triage.AcceptedApprovals, AcceptedApproval{
			ApprovalID:     record.ApprovalID,
			Actor:          record.Actor.ID,
			Decision:       record.Decision,
			Channel:        record.Channel,
			ArtifactDigest: record.ArtifactDigest,
			ApprovedHead:   record.ApprovedHead,
			PolicyDigest:   record.PolicyDigest,
			SpecHash:       record.SpecHash,
			Nonce:          record.Nonce,
			At:             at,
		})
		triage.UpdatedAt = now
	}
	if record.Decision == ApprovalDecisionApprove && countApprovals(triage.AcceptedApprovals, ApprovalDecisionApprove) < required {
		if err := triageStore.Save(triage); err != nil {
			return result, err
		}
		result.Pending = true
		result.Recorded = countApprovals(triage.AcceptedApprovals, ApprovalDecisionApprove)
		result.Reason = fmt.Sprintf("%d of %d required provider-verified human approvals recorded", result.Recorded, required)
		if err := a.appendRecordAudit(record, AuditOutcomePending, result.Reason, map[string]any{
			"recorded": result.Recorded,
			"required": required,
		}); err != nil {
			return result, err
		}
		return result, nil
	}

	summaries := changeApprovalsForAccepted(triage.AcceptedApprovals, record.Decision)
	reason := fmt.Sprintf("decision %q recorded by %s via %s for the %s tier; artifact %s, policy %s",
		record.Decision, record.Actor.ID, record.Channel, record.Tier, record.ArtifactDigest, record.PolicyDigest)
	if record.Decision == ApprovalDecisionApprove && len(summaries) > 1 {
		reason = fmt.Sprintf("%d provider-verified human approvals recorded for the %s tier; artifact %s, policy %s",
			len(summaries), record.Tier, record.ArtifactDigest, record.PolicyDigest)
	}
	if !accepted {
		if !attempted {
			if err := a.appendDecisionAudit(record, record.Decision, target); err != nil {
				return result, err
			}
		}
		// Persist the authority before exposing MERGE_READY or REJECTED. A
		// retry can complete the transition without counting this actor twice.
		if err := triageStore.Save(triage); err != nil {
			return result, err
		}
	}
	if !appliedAt.IsZero() {
		return applyAcceptedApprovalResult(result, change, record, triage, required)
	}
	if err := a.changes.applyReviewDecisionLocked(change, summaries, target, record.Actor.ID, a.redactReason(reason), now); err != nil {
		return result, err
	}
	result.Applied = true
	result.State = target
	result.Recorded = countApprovals(triage.AcceptedApprovals, record.Decision)
	result.Reason = a.redactReason(reason)
	return result, nil
}

// Older workers saved the transition before triage. Only recover its time
// after matching the exact action in the audit trail.
func appliedReviewTime(change Change, record ApprovalRecord) time.Time {
	lifecycle := change.Lifecycle
	if len(lifecycle.History) == 0 || len(lifecycle.Approvals) == 0 {
		return time.Time{}
	}
	edge := lifecycle.History[len(lifecycle.History)-1]
	summary := lifecycle.Approvals[len(lifecycle.Approvals)-1]
	if edge.From != LifecycleReview || edge.To != lifecycle.State || edge.Actor != record.Actor.ID ||
		summary.ApprovedAt == nil || !summary.ApprovedAt.Equal(edge.At) || summary.InvalidatedAt != nil ||
		summary.Actor != record.Actor.ID || summary.Decision != string(record.Decision) || summary.Channel != record.Channel ||
		summary.ArtifactDigest != record.ArtifactDigest || summary.ApprovedHead != record.ApprovedHead || summary.PolicyDigest != record.PolicyDigest {
		return time.Time{}
	}
	return edge.At
}

// reviewAttempted distinguishes a retried audit write from a different
// decision by the same actor, whose change summary can be identical.
func (a *ChangeLifecycleActivities) reviewAttempted(record ApprovalRecord) (bool, error) {
	entries, err := ReadChangeAudit(a.artifacts.Root(), record.ChangeID)
	if err != nil {
		return false, err
	}
	for i := len(entries) - 1; i >= 0; i-- {
		entry := entries[i]
		if entry.Outcome != AuditOutcomeAttempted || (entry.Action != AuditApprove && entry.Action != AuditReject) {
			continue
		}
		return entry.ActionID == record.ApprovalID && entry.ActorID == record.Actor.ID && entry.Verified, nil
	}
	return false, nil
}

// revalidateAcceptedApprovals re-checks every approval already counted toward
// the required total against the durable record and the current enforced
// decision. An entry is dropped when its record no longer exists, it was
// invalidated, it expired, the approver lost the required permission, or it
// binds a different artifact, head, spec, tier or policy. Drops are audited and
// persisted on the triage record before any total is evaluated.
func (a *ChangeLifecycleActivities) revalidateAcceptedApprovals(approvals *ApprovalStore, triageStore *RiskTriageStore, triage *RiskTriageRecord, change Change, now time.Time) error {
	if len(triage.AcceptedApprovals) == 0 {
		return nil
	}
	kept := make([]AcceptedApproval, 0, len(triage.AcceptedApprovals))
	for _, accepted := range triage.AcceptedApprovals {
		reason := ""
		record, err := approvals.Load(triage.ChangeID, accepted.ApprovalID)
		switch {
		case err == nil:
		case errors.Is(err, ErrApprovalNotFound):
			reason = "the accepted approval record no longer exists"
		default:
			return err
		}
		if reason == "" {
			invalidation, invalidated, err := approvals.Invalidation(triage.ChangeID, accepted.ApprovalID)
			if err != nil {
				return err
			}
			if invalidated {
				reason = "the accepted approval was invalidated as " + invalidation.Kind
				if detail := strings.TrimSpace(invalidation.Reason); detail != "" {
					reason += ": " + detail
				}
			}
		}
		if reason == "" {
			if problem, _ := approvalBindingProblem(record, change, *triage, now); problem != "" {
				reason = problem
			}
		}
		if reason != "" {
			if err := a.appendAcceptedApprovalAudit(triage.ChangeID, accepted, AuditOutcomeRefused, reason); err != nil {
				return err
			}
			continue
		}
		kept = append(kept, accepted)
	}
	if len(kept) == len(triage.AcceptedApprovals) {
		return nil
	}
	triage.AcceptedApprovals = kept
	triage.UpdatedAt = now
	return triageStore.Save(*triage)
}

// appendRecordAudit records a decision outcome that did not apply. The applied
// path has its own entry; this covers refused, expired and pending outcomes so
// the change audit trail matches what the documentation promises.
func (a *ChangeLifecycleActivities) appendRecordAudit(record ApprovalRecord, outcome, reason string, detail map[string]any) error {
	action := AuditApprove
	if record.Decision == ApprovalDecisionReject {
		action = AuditReject
	}
	merged := map[string]any{
		"decision":          string(record.Decision),
		"tier":              string(record.Tier),
		"approved_head":     record.ApprovedHead,
		"spec_hash":         record.SpecHash,
		"deployment_target": record.DeploymentTarget,
		"nonce":             record.Nonce,
	}
	for key, value := range detail {
		merged[key] = value
	}
	return a.appendApprovalAudit(
		record.ChangeID, action, record.Actor.ID, record.Actor.Source, record.Actor.Verified,
		record.Channel, record.ArtifactDigest, record.PolicyDigest, record.ApprovalID,
		outcome, reason, merged,
	)
}

// appendAcceptedApprovalAudit records an accepted approval dropped during
// revalidation. The accepted entry is historical evidence, so it is attributed
// to the actor the provider verified when it was accepted.
func (a *ChangeLifecycleActivities) appendAcceptedApprovalAudit(changeID string, accepted AcceptedApproval, outcome, reason string) error {
	action := AuditApprove
	if accepted.Decision == ApprovalDecisionReject {
		action = AuditReject
	}
	return a.appendApprovalAudit(
		changeID, action, accepted.Actor, identity.SourceForge, true,
		accepted.Channel, accepted.ArtifactDigest, accepted.PolicyDigest, accepted.ApprovalID,
		outcome, reason, map[string]any{"accepted_approval_id": accepted.ApprovalID},
	)
}

// appendApprovalAudit is the single change-audit writer for approval outcomes.
func (a *ChangeLifecycleActivities) appendApprovalAudit(changeID string, action AuditAction, actorID string, actorSource identity.Source, verified bool, channel, artifactDigest, policyDigest, actionID, outcome, reason string, detail map[string]any) error {
	entry := AuditEntry{
		Action:         action,
		ActorID:        actorID,
		ActorSource:    actorSource,
		Verified:       verified,
		Channel:        channel,
		ArtifactDigest: artifactDigest,
		PolicyDigest:   policyDigest,
		ActionID:       actionID,
		Outcome:        outcome,
		Detail:         detail,
		Error:          a.redactReason(reason),
	}
	return AppendChangeAudit(a.artifacts.Root(), changeID, entry, a.redactor)
}

// applyAcceptedApprovalResult reports the state of an approval that was already
// accepted, so a retried activity is idempotent.
func applyAcceptedApprovalResult(result LifecycleDecisionResult, change Change, record ApprovalRecord, triage RiskTriageRecord, required int) (LifecycleDecisionResult, error) {
	target, ok := lifecycleDecisionTarget(record.Decision)
	if ok && change.Lifecycle.State == target {
		result.Applied = true
		result.AlreadyApplied = true
		result.Reason = "the approval was already applied"
		return result, nil
	}
	recorded := countApprovals(triage.AcceptedApprovals, ApprovalDecisionApprove)
	result.Pending = record.Decision == ApprovalDecisionApprove
	result.Recorded = recorded
	result.Required = required
	result.Reason = fmt.Sprintf("%d of %d required provider-verified human approvals recorded", recorded, required)
	return result, nil
}

// approvalBindingProblem re-checks a current approval against the durable
// change and triage record. It returns the refusal reason and, when the record
// must be invalidated, the invalidation state.
func approvalBindingProblem(record ApprovalRecord, change Change, triage RiskTriageRecord, now time.Time) (string, string) {
	enforced := triage.Enforced
	if enforced == nil {
		return "the enforceable tier has not been computed", ""
	}
	if record.ChangeID != change.ChangeID {
		return "the approval names a different change", ApprovalStateRefused
	}
	if record.Early {
		return "the approval was recorded early, before its artifact existed, and is never applied to a different artifact", ApprovalStateEarly
	}
	if !record.Actor.HumanApprovalEligible() {
		return "the approval actor is not a provider-verified human; CLI, service and system actors cannot satisfy a human-required tier", ApprovalStateRefused
	}
	if !strings.EqualFold(strings.TrimSpace(record.AccountType), ApprovalAccountUser) {
		return "a bot account cannot satisfy a human-required approval", ApprovalStateRefused
	}
	if !record.PermissionVerified {
		return "the provider did not verify the approver's repository permission", ApprovalStateRefused
	}
	requiredPermission := firstNonEmptyTrimmed(triage.Policy.RequiredPermission, DefaultRiskPolicyPermission)
	requiredRank := repositoryPermissionRank(requiredPermission)
	actualRank := repositoryPermissionRank(strings.TrimSpace(record.Permission))
	if actualRank < 0 || actualRank < requiredRank {
		return fmt.Sprintf("approval permission %q is below the required %q", record.Permission, requiredPermission), ApprovalStatePermissionLost
	}
	actor := normalizeApprovalSubject(record.Actor.ID)
	if requester := normalizeApprovalSubject(requesterOf(change)); requester != "" && actor == requester {
		return "the requester cannot approve their own change", ApprovalStateRefused
	}
	if rawSponsor := strings.TrimSpace(change.Lifecycle.Sponsor); rawSponsor != "" {
		// The sponsor is compared with a provider-verified login, so it must be
		// a provider account identifier. A free-form owner label (an email
		// address or display name) cannot be compared safely, and silently
		// comparing it would let a recorded sponsor approve their own change.
		if !isProviderAccountIdentifier(rawSponsor) {
			return "the recorded sponsor is not a provider account identifier, so self-approval cannot be excluded", ApprovalStateRefused
		}
		if normalizeApprovalSubject(rawSponsor) == actor {
			return "the sponsor cannot approve their own change", ApprovalStateRefused
		}
	}
	if strings.TrimSpace(change.Lifecycle.SupersededBy) != "" {
		return "the change is superseded", ApprovalStateSuperseded
	}
	if !now.Before(record.ExpiresAt) {
		return "the approval expired at " + record.ExpiresAt.UTC().Format(time.RFC3339), ApprovalStateExpired
	}
	if record.Tier != enforced.Tier {
		return fmt.Sprintf("the approval is bound to tier %q but the enforceable tier is %q", record.Tier, enforced.Tier), ApprovalStateStale
	}
	if strings.TrimSpace(triage.ArtifactDigest) == "" || record.ArtifactDigest != triage.ArtifactDigest {
		return "the approval is bound to a different artifact digest than the captured patch", ApprovalStateStale
	}
	if strings.TrimSpace(triage.Head) == "" || record.ApprovedHead != triage.Head {
		return "the approval is bound to a different approved head than the captured run", ApprovalStateStale
	}
	if strings.TrimSpace(triage.PolicyDigest) == "" || record.PolicyDigest != triage.PolicyDigest {
		return "the approval is bound to a different policy digest", ApprovalStateStale
	}
	if enforced.RequiresSpec && strings.TrimSpace(record.SpecHash) == "" {
		return "the enforced tier requires an approval bound to the spec hash", ApprovalStateRefused
	}
	if record.SpecHash != triage.SpecDigest {
		return "the approval is bound to a different spec hash", ApprovalStateStale
	}
	if strings.TrimSpace(record.DeploymentTarget) != strings.TrimSpace(triage.DeploymentTarget) {
		return "the approval is bound to a different deployment target", ApprovalStateStale
	}
	return "", ""
}

// ── Auto-approval activity ──────────────────────────────────────────────────

// LifecyclePolicyApprovalInput asks for the policy's own auto-approval of a
// change whose enforceable tier permits the unattended path.
type LifecyclePolicyApprovalInput struct {
	ChangeID string `json:"change_id"`
}

// RecordPolicyApproval records the policy's system-attributed approval.
//
// It is never a human approval: the actor is a system marker, a ChangeApproval
// summary records the policy digest, and the change history names the policy.
func (a *ChangeLifecycleActivities) RecordPolicyApproval(_ context.Context, in LifecyclePolicyApprovalInput) (LifecycleDecisionResult, error) {
	result := LifecycleDecisionResult{Action: LifecycleActionApprove}
	unlock, err := a.changes.lockChange(in.ChangeID)
	if err != nil {
		return result, err
	}
	defer unlock()
	change, err := a.loadChange(in.ChangeID)
	if err != nil {
		return result, err
	}
	result.State = change.Lifecycle.State
	triageStore, err := NewRiskTriageStore(a.artifacts.Root())
	if err != nil {
		return result, err
	}
	triage, err := triageStore.Load(in.ChangeID)
	if err != nil {
		result.Refused = true
		result.Reason = "the risk triage record is not available for auto-approval"
		if auditErr := a.appendPolicyApprovalAudit(in.ChangeID, AuditOutcomeRefused, result.Reason, nil); auditErr != nil {
			return result, auditErr
		}
		return result, nil
	}
	// A retried activity after the transition already applied is idempotent: the
	// change is at MERGE_READY and the enforceable decision permits the policy
	// path. If the crash happened between the transition and the triage write,
	// close that gap instead of refusing an already-applied approval.
	if change.Lifecycle.State == LifecycleMergeReady && triage.Enforced != nil && triage.Enforced.AutoApprove {
		if !triage.AutoApproved {
			triage.AutoApproved = true
			triage.UpdatedAt = time.Now().UTC()
			if err := triageStore.Save(triage); err != nil {
				return result, err
			}
		}
		result.Applied = true
		result.AlreadyApplied = true
		result.State = change.Lifecycle.State
		result.Actor = LifecyclePolicyActor
		result.Reason = "the policy auto-approval was already applied"
		return result, nil
	}
	// Re-resolve the operator policy: an auto-approval granted under a policy
	// that has since changed is not an approval at all.
	if problem := policyChangeProblem(a.artifacts.Root(), triage); problem != "" {
		result.Refused = true
		result.Reason = a.redactReason(problem)
		if err := a.appendPolicyApprovalAudit(in.ChangeID, AuditOutcomeRefused, problem, map[string]any{"policy_change": true}); err != nil {
			return result, err
		}
		return result, nil
	}
	if triage.Enforced == nil || !triage.Enforced.AutoApprove {
		result.Refused = true
		result.Reason = "the enforceable tier does not permit the unattended path"
		if err := a.appendPolicyApprovalAudit(in.ChangeID, AuditOutcomeRefused, result.Reason, nil); err != nil {
			return result, err
		}
		return result, nil
	}
	if change.Lifecycle.State != LifecycleReview {
		result.Refused = true
		result.Reason = fmt.Sprintf("change is in %q, not the expected %q", change.Lifecycle.State, LifecycleReview)
		if err := a.appendPolicyApprovalAudit(in.ChangeID, AuditOutcomeRefused, result.Reason, map[string]any{"state": change.Lifecycle.State}); err != nil {
			return result, err
		}
		return result, nil
	}
	now := time.Now().UTC()
	reason := fmt.Sprintf("auto-approved by risk policy %q (%s): enforced tier %s over %d captured path(s) permits the unattended path",
		triage.PolicyName, triage.PolicyDigest, triage.Enforced.Tier, len(triage.ChangedPaths))
	summary := ChangeApproval{
		Actor:          LifecyclePolicyActor,
		Decision:       "auto-approve",
		Channel:        "policy",
		ArtifactDigest: triage.ArtifactDigest,
		ApprovedHead:   triage.Head,
		PolicyDigest:   triage.PolicyDigest,
		ApprovedAt:     timePointer(now),
	}
	entry := AuditEntry{
		Action:         AuditApprove,
		ActorID:        LifecyclePolicyActor,
		ActorSource:    identity.SourceSystem,
		Verified:       true,
		Channel:        "policy",
		ArtifactDigest: triage.ArtifactDigest,
		PolicyDigest:   triage.PolicyDigest,
		Outcome:        AuditOutcomeAttempted,
		Detail: map[string]any{
			"decision":  "auto-approve",
			"tier":      string(triage.Enforced.Tier),
			"policy":    triage.PolicyName,
			"spec_hash": triage.SpecDigest,
		},
	}
	if err := AppendChangeAudit(a.artifacts.Root(), in.ChangeID, entry, a.redactor); err != nil {
		return result, err
	}
	if err := a.changes.applyReviewDecisionLocked(change, []ChangeApproval{summary}, LifecycleMergeReady, LifecyclePolicyActor, a.redactReason(reason), now); err != nil {
		return result, err
	}
	triage.AutoApproved = true
	triage.UpdatedAt = now
	if err := triageStore.Save(triage); err != nil {
		return result, err
	}
	result.Applied = true
	result.State = LifecycleMergeReady
	result.Actor = LifecyclePolicyActor
	result.Reason = a.redactReason(reason)
	return result, nil
}

// appendPolicyApprovalAudit records an auto-approval that did not apply, so a
// policy refusal is as visible as the policy's own approval.
func (a *ChangeLifecycleActivities) appendPolicyApprovalAudit(changeID, outcome, reason string, detail map[string]any) error {
	merged := map[string]any{"decision": "auto-approve"}
	for key, value := range detail {
		merged[key] = value
	}
	return a.appendApprovalAudit(
		changeID, AuditApprove, LifecyclePolicyActor, identity.SourceSystem, true,
		"policy", "", "", "", outcome, reason, merged,
	)
}

// ── Approval timeout dead-man evidence ──────────────────────────────────────

// LifecycleDeadManInput asks the activity to record that an approval wait ended
// without any decision.
type LifecycleDeadManInput struct {
	ChangeID string `json:"change_id"`
	// Timeout is the configured approval timeout that elapsed.
	Timeout string `json:"timeout,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// RecordLifecycleDeadMan appends a dead-man entry to the change audit trail
// when the approval timer expires. An approval timeout records NEEDS_HUMAN; the
// dead-man entry makes the missing decision visible to an operator instead of
// leaving silence in the trail. Delivery to an external paging channel is part
// of the U6 source-writeback unit and is not claimed here.
func (a *ChangeLifecycleActivities) RecordLifecycleDeadMan(_ context.Context, in LifecycleDeadManInput) error {
	changeID := strings.TrimSpace(in.ChangeID)
	if changeID == "" {
		return errors.New("lifecycle dead-man: change id is required")
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		reason = "the approval wait ended without a decision"
	}
	entry := AuditEntry{
		Action:      AuditDeadMan,
		ActorID:     LifecycleSystemActor,
		ActorSource: identity.SourceSystem,
		Verified:    true,
		Channel:     "lifecycle",
		Outcome:     AuditOutcomeDeadMan,
		Detail: map[string]any{
			"approval_timeout": strings.TrimSpace(in.Timeout),
		},
		Error: a.redactReason(reason),
	}
	return AppendChangeAudit(a.artifacts.Root(), changeID, entry, a.redactor)
}

func lifecycleDecisionTarget(decision ApprovalDecision) (ChangeState, bool) {
	switch decision {
	case ApprovalDecisionApprove:
		return LifecycleMergeReady, true
	case ApprovalDecisionReject:
		return LifecycleRejected, true
	default:
		return "", false
	}
}

// applyReviewDecisionLocked records the edge and its approval summaries in
// one write. The caller holds the change lock across triage and this write.
func (s *ChangeStore) applyReviewDecisionLocked(change Change, summaries []ChangeApproval, target ChangeState, actor, reason string, now time.Time) error {
	if target != LifecycleMergeReady && target != LifecycleRejected {
		return fmt.Errorf("change store: %q is not a review outcome", target)
	}
	if err := change.Lifecycle.Advance(target, actor, reason, now); err != nil {
		return err
	}
	change.Lifecycle.Approvals = append(change.Lifecycle.Approvals, summaries...)
	change.UpdatedAt = now.UTC()
	return s.save(change)
}

func (a *ChangeLifecycleActivities) appendDecisionAudit(record ApprovalRecord, decision ApprovalDecision, target ChangeState) error {
	action := AuditApprove
	if decision == ApprovalDecisionReject {
		action = AuditReject
	}
	entry := AuditEntry{
		Action:         action,
		ActorID:        record.Actor.ID,
		ActorSource:    record.Actor.Source,
		Verified:       record.Actor.Verified,
		Channel:        record.Channel,
		ArtifactDigest: record.ArtifactDigest,
		PolicyDigest:   record.PolicyDigest,
		ActionID:       record.ApprovalID,
		Outcome:        AuditOutcomeAttempted,
		Detail: map[string]any{
			"decision":          string(decision),
			"tier":              string(record.Tier),
			"approved_head":     record.ApprovedHead,
			"spec_hash":         record.SpecHash,
			"deployment_target": record.DeploymentTarget,
			"nonce":             record.Nonce,
			"target":            string(target),
		},
	}
	return AppendChangeAudit(a.artifacts.Root(), record.ChangeID, entry, a.redactor)
}

func changeApprovalsForAccepted(accepted []AcceptedApproval, decision ApprovalDecision) []ChangeApproval {
	summaries := make([]ChangeApproval, 0, len(accepted))
	for _, entry := range accepted {
		if entry.Decision != decision {
			continue
		}
		at := entry.At
		summaries = append(summaries, ChangeApproval{
			Actor:          entry.Actor,
			Decision:       string(entry.Decision),
			Channel:        entry.Channel,
			ArtifactDigest: entry.ArtifactDigest,
			ApprovedHead:   entry.ApprovedHead,
			PolicyDigest:   entry.PolicyDigest,
			ApprovedAt:     &at,
		})
	}
	return summaries
}

func containsAcceptedApproval(accepted []AcceptedApproval, approvalID string) bool {
	for _, entry := range accepted {
		if entry.ApprovalID == approvalID {
			return true
		}
	}
	return false
}

func countApprovals(accepted []AcceptedApproval, decision ApprovalDecision) int {
	count := 0
	for _, entry := range accepted {
		if entry.Decision == decision {
			count++
		}
	}
	return count
}

// acceptedActors returns the actors that already approved, so a second
// required approval must come from a different human.
func acceptedActors(accepted []AcceptedApproval, decision ApprovalDecision) map[string]bool {
	actors := make(map[string]bool, len(accepted))
	for _, entry := range accepted {
		if entry.Decision == decision {
			actors[normalizeApprovalSubject(entry.Actor)] = true
		}
	}
	return actors
}

func requesterOf(change Change) string {
	if change.Lifecycle == nil || change.Lifecycle.Source == nil {
		return ""
	}
	return change.Lifecycle.Source.Requester
}

func normalizeApprovalSubject(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func nonEmptyDetail(detail, fallback string) string {
	if strings.TrimSpace(detail) != "" {
		return detail
	}
	return fallback
}

func timePointer(value time.Time) *time.Time {
	utc := value.UTC()
	return &utc
}
