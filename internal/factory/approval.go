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

// Append writes one durable approval record. An approval id already recorded is
// refused, so a retry cannot silently rewrite the authorization.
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
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("lifecycle approval store: approval %q is already recorded for change %q", record.ApprovalID, record.ChangeID)
	}
	if err != nil {
		return fmt.Errorf("lifecycle approval store: record %s: %w", record.ApprovalID, err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("lifecycle approval store: write %s: %w", record.ApprovalID, err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("lifecycle approval store: sync %s: %w", record.ApprovalID, err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("lifecycle approval store: close %s: %w", record.ApprovalID, err)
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
	consumed, err := s.Consumed(changeID, approvalID)
	if err != nil {
		return "", "", err
	}
	if consumed {
		return ApprovalStateConsumed, "the approval already authorized a decision and is single use", nil
	}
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
	if record.ExpiresAt.IsZero() {
		return record, errors.New("lifecycle approval: an expiry is required")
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
		return result, errors.New("lifecycle decision: action id is required")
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

func (a *ChangeLifecycleActivities) applyApproval(_ context.Context, approvals *ApprovalStore, record ApprovalRecord, in LifecycleDecisionInput) (LifecycleDecisionResult, error) {
	result := LifecycleDecisionResult{
		ActionID: record.ApprovalID,
		Actor:    record.Actor.ID,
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

	if containsAcceptedApproval(triage.AcceptedApprovals, record.ApprovalID) {
		return applyAcceptedApprovalResult(result, change, record, triage, required)
	}

	state, detail, err := approvals.State(in.ChangeID, record.ApprovalID, now)
	if err != nil {
		return result, err
	}
	switch state {
	case ApprovalStateCurrent:
	case ApprovalStateExpired:
		if err := approvals.Invalidate(in.ChangeID, record.ApprovalID, ApprovalStateExpired, nonEmptyDetail(detail, "the approval is expired"), now); err != nil {
			return result, err
		}
		result.Refused = true
		result.Expired = true
		result.Reason = nonEmptyDetail(detail, "the approval is expired")
		return result, nil
	case ApprovalStateConsumed:
		result.Consumed = true
		result.Reason = nonEmptyDetail(detail, "the approval was already consumed")
		if triage.Enforced != nil {
			target, ok := lifecycleDecisionTarget(record.Decision)
			if ok && change.Lifecycle.State == target {
				result.Applied = true
				result.AlreadyApplied = true
			}
		}
		return result, nil
	default:
		result.Refused = true
		result.Reason = nonEmptyDetail(detail, "the approval is "+state)
		return result, nil
	}

	if change.Lifecycle.State != in.ExpectedState {
		result.Refused = true
		result.Reason = fmt.Sprintf("change is in %q, not the expected %q", change.Lifecycle.State, in.ExpectedState)
		return result, nil
	}
	if triage.Enforced == nil {
		result.Refused = true
		result.Reason = "the enforceable tier has not been computed; a human decision cannot be applied yet"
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
		return result, nil
	}
	if record.Decision == ApprovalDecisionApprove && acceptedActors(triage.AcceptedApprovals, ApprovalDecisionApprove)[normalizeApprovalSubject(record.Actor.ID)] {
		result.Refused = true
		result.Reason = "a second required approval must come from a different provider-verified human"
		return result, nil
	}
	if err := approvals.Consume(in.ChangeID, record.ApprovalID); err != nil {
		if errors.Is(err, ErrApprovalConsumed) {
			result.Consumed = true
			result.Reason = "the approval was already consumed"
			return result, nil
		}
		return result, err
	}

	accepted := AcceptedApproval{
		ApprovalID:     record.ApprovalID,
		Actor:          record.Actor.ID,
		Decision:       record.Decision,
		Channel:        record.Channel,
		ArtifactDigest: record.ArtifactDigest,
		ApprovedHead:   record.ApprovedHead,
		PolicyDigest:   record.PolicyDigest,
		SpecHash:       record.SpecHash,
		Nonce:          record.Nonce,
		At:             now,
	}
	triage.AcceptedApprovals = append(triage.AcceptedApprovals, accepted)
	triage.UpdatedAt = now
	if record.Decision == ApprovalDecisionApprove && countApprovals(triage.AcceptedApprovals, ApprovalDecisionApprove) < required {
		if err := triageStore.Save(triage); err != nil {
			return result, err
		}
		result.Pending = true
		result.Recorded = countApprovals(triage.AcceptedApprovals, ApprovalDecisionApprove)
		result.Reason = fmt.Sprintf("%d of %d required provider-verified human approvals recorded", result.Recorded, required)
		return result, nil
	}

	target, _ := lifecycleDecisionTarget(record.Decision)
	summaries := changeApprovalsForAccepted(triage.AcceptedApprovals, record.Decision)
	if record.Decision == ApprovalDecisionReject {
		summaries = []ChangeApproval{{
			Actor:          record.Actor.ID,
			Decision:       string(ApprovalDecisionReject),
			Channel:        record.Channel,
			ArtifactDigest: record.ArtifactDigest,
			ApprovedHead:   record.ApprovedHead,
			PolicyDigest:   record.PolicyDigest,
			ApprovedAt:     timePointer(now),
		}}
	}
	reason := fmt.Sprintf("decision %q recorded by %s via %s for the %s tier; artifact %s, policy %s",
		record.Decision, record.Actor.ID, record.Channel, record.Tier, record.ArtifactDigest, record.PolicyDigest)
	if record.Decision == ApprovalDecisionApprove && len(summaries) > 1 {
		reason = fmt.Sprintf("%d provider-verified human approvals recorded for the %s tier; artifact %s, policy %s",
			len(summaries), record.Tier, record.ArtifactDigest, record.PolicyDigest)
	}
	if err := a.appendDecisionAudit(record, record.Decision, target); err != nil {
		return result, err
	}
	updated, err := a.changes.ApplyReviewDecision(in.ChangeID, summaries, target, record.Actor.ID, a.redactReason(reason), now)
	if err != nil {
		return result, err
	}
	if err := triageStore.Save(triage); err != nil {
		return result, err
	}
	result.Applied = true
	result.State = updated.Lifecycle.State
	result.Recorded = countApprovals(triage.AcceptedApprovals, record.Decision)
	result.Reason = a.redactReason(reason)
	return result, nil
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
	if sponsor := normalizeApprovalSubject(change.Lifecycle.Sponsor); sponsor != "" && actor == sponsor {
		return "the sponsor cannot approve their own change", ApprovalStateRefused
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
	if enforced.RequiresSpec {
		if strings.TrimSpace(record.SpecHash) == "" {
			return "the enforced tier requires an approval bound to the spec hash", ApprovalStateRefused
		}
		if record.SpecHash != triage.SpecDigest {
			return "the approval is bound to a different spec hash", ApprovalStateStale
		}
	} else if record.SpecHash != "" && record.SpecHash != triage.SpecDigest {
		return "the approval is bound to a different spec hash", ApprovalStateStale
	}
	if target := strings.TrimSpace(triage.DeploymentTarget); target != "" && strings.TrimSpace(record.DeploymentTarget) != target {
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
		return result, nil
	}
	if triage.Enforced == nil || !triage.Enforced.AutoApprove {
		result.Refused = true
		result.Reason = "the enforceable tier does not permit the unattended path"
		return result, nil
	}
	if change.Lifecycle.State != LifecycleReview {
		result.Refused = true
		result.Reason = fmt.Sprintf("change is in %q, not the expected %q", change.Lifecycle.State, LifecycleReview)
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
	updated, err := a.changes.ApplyReviewDecision(in.ChangeID, []ChangeApproval{summary}, LifecycleMergeReady, LifecyclePolicyActor, a.redactReason(reason), now)
	if err != nil {
		return result, err
	}
	triage.AutoApproved = true
	triage.UpdatedAt = now
	if err := triageStore.Save(triage); err != nil {
		return result, err
	}
	result.Applied = true
	result.State = updated.Lifecycle.State
	result.Actor = LifecyclePolicyActor
	result.Reason = a.redactReason(reason)
	return result, nil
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

// ApplyReviewDecision records one review outcome on the lifecycle record: an
// audited edge and the approval summaries that authorized it, in one locked
// read/modify/write.
func (s *ChangeStore) ApplyReviewDecision(changeID string, summaries []ChangeApproval, target ChangeState, actor, reason string, now time.Time) (Change, error) {
	if target != LifecycleMergeReady && target != LifecycleRejected {
		return Change{}, fmt.Errorf("change store: %q is not a review outcome", target)
	}
	return s.updateLifecycle(changeID, now, func(lifecycle *ChangeLifecycle) error {
		if err := lifecycle.Advance(target, actor, reason, now); err != nil {
			return err
		}
		lifecycle.Approvals = append(lifecycle.Approvals, summaries...)
		return nil
	})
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
