package factory

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/identity"
)

// A lifecycle signal is transport only. Before a workflow can apply an action,
// the action core must have written a durable record naming who acted, in what
// role, on which artifact and revision, from what stage, and when. The signal
// carries only the record's identity, so a caller that bypasses the action core
// cannot reach a transition.
//
// The record is written to the durable artifact root beside the change, and
// consuming it creates an exclusive marker: a record authorizes one transition,
// not a stream of them.

// LifecycleActionName is the kind of lifecycle action a record authorizes.
type LifecycleActionName string

const (
	// LifecycleActionApprove accepts a reviewed change and moves it to the
	// merge-ready stage.
	LifecycleActionApprove LifecycleActionName = "approve"
	// LifecycleActionReject rejects a reviewed change.
	LifecycleActionReject LifecycleActionName = "reject"
	// LifecycleActionCancel cancels in-flight lifecycle work.
	LifecycleActionCancel LifecycleActionName = "cancel"
)

// Valid reports whether the action is one this binary understands.
func (a LifecycleActionName) Valid() bool {
	switch a {
	case LifecycleActionApprove, LifecycleActionReject, LifecycleActionCancel:
		return true
	default:
		return false
	}
}

// LifecycleActionRecord is the durable authorization for one lifecycle action.
//
// Actor.Source and Actor.Verified are part of the authority: an approval for a
// human-required tier needs a provider-verified human actor, and no service
// token can produce one. ArtifactDigest, PolicyDigest and ExpectedRevision bind
// the action to the exact artifact and policy it judged; later units re-check
// those bindings when the shipping path consumes them.
type LifecycleActionRecord struct {
	ActionID string              `json:"action_id"`
	ChangeID string              `json:"change_id"`
	Action   LifecycleActionName `json:"action"`
	Actor    identity.Actor      `json:"actor"`
	Role     identity.Role       `json:"role"`
	// Channel is the surface that delivered the action, such as "forge",
	// "teams" or "cli". It is evidence, not authority.
	Channel string `json:"channel,omitempty"`
	// ArtifactDigest binds the action to the artifact it reviewed.
	ArtifactDigest string `json:"artifact_digest,omitempty"`
	// PolicyDigest binds the action to the policy in force.
	PolicyDigest string `json:"policy_digest,omitempty"`
	// ExpectedState is the lifecycle state the caller observed. The workflow
	// applies the action only while the change is still in that state.
	ExpectedState ChangeState `json:"expected_state"`
	// ExpectedRevision is the implementation revision the action reviewed.
	ExpectedRevision string `json:"expected_revision,omitempty"`
	// Reason is the actor's note. A rejection carries its rework instruction.
	Reason string `json:"reason,omitempty"`
	// CreatedAt is when the action core accepted the action.
	CreatedAt time.Time `json:"created_at"`
}

// Validate rejects an action record that cannot authorize a transition.
func (r LifecycleActionRecord) Validate() error {
	if err := validateLifecyclePathSegment("action id", r.ActionID); err != nil {
		return err
	}
	if err := validateLifecyclePathSegment("change id", r.ChangeID); err != nil {
		return err
	}
	if !r.Action.Valid() {
		return fmt.Errorf("lifecycle action: unknown action %q", r.Action)
	}
	if err := r.Actor.Validate(); err != nil {
		return fmt.Errorf("lifecycle action: %w", err)
	}
	if !r.Role.Valid() {
		return fmt.Errorf("lifecycle action: unknown role %q", r.Role)
	}
	if r.ExpectedState == "" {
		return errors.New("lifecycle action: expected_state is required")
	}
	switch r.ExpectedState.Stage() {
	case StageLegacy, StageUnknown:
		return fmt.Errorf("lifecycle action: expected_state %q is not a lifecycle state", r.ExpectedState)
	}
	if r.CreatedAt.IsZero() {
		return errors.New("lifecycle action: created_at is required")
	}
	switch r.Action {
	case LifecycleActionApprove, LifecycleActionReject:
		// A human-required decision needs a provider-verified human account.
		// A service token, a local OS user or a system actor never qualifies.
		if !r.Actor.HumanApprovalEligible() {
			return fmt.Errorf("lifecycle action: %s requires a provider-verified human actor", r.Action)
		}
		if r.Role != identity.RoleOperator {
			return fmt.Errorf("lifecycle action: %s requires the operator role, not %q", r.Action, r.Role)
		}
	case LifecycleActionCancel:
		if !identity.Allowed(r.Role, identity.ActionCancel) {
			return fmt.Errorf("lifecycle action: role %q may not cancel a lifecycle change", r.Role)
		}
	}
	return nil
}

// Errors returned by the durable action store.
var (
	// ErrLifecycleActionNotFound reports that no durable record exists for the
	// action id. A signal for it is ignored; it never authorizes a transition.
	ErrLifecycleActionNotFound = errors.New("lifecycle action: record not found")
	// ErrLifecycleActionConsumed reports that the record already authorized one
	// transition and cannot authorize another.
	ErrLifecycleActionConsumed = errors.New("lifecycle action: record already consumed")
)

// LifecycleActionStore persists durable action records under
// <artifact-root>/changes/actions/<change-id>/.
//
// The store is separate from the change document on purpose: the record is the
// authorization for one transition and must survive a workflow task failure
// between the signal and the transition. It lives under the same backup root as
// the change and its evidence.
type LifecycleActionStore struct {
	root string
}

// NewLifecycleActionStore returns a store rooted at an artifact root.
func NewLifecycleActionStore(artifactRoot string) (*LifecycleActionStore, error) {
	if strings.TrimSpace(artifactRoot) == "" {
		return nil, errors.New("lifecycle action store: artifact root is required")
	}
	abs, err := filepath.Abs(artifactRoot)
	if err != nil {
		return nil, fmt.Errorf("lifecycle action store: resolve root %q: %w", artifactRoot, err)
	}
	root := filepath.Join(abs, ChangeDirName, "actions")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("lifecycle action store: create %s: %w", root, err)
	}
	return &LifecycleActionStore{root: root}, nil
}

// Append writes one durable action record. An action id already recorded for the
// change is refused, so a retry cannot silently rewrite the authorization.
func (s *LifecycleActionStore) Append(record LifecycleActionRecord) error {
	if s == nil {
		return errors.New("lifecycle action store: store is required")
	}
	if err := record.Validate(); err != nil {
		return err
	}
	dir, err := s.changeDir(record.ChangeID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("lifecycle action store: create %s: %w", dir, err)
	}
	data, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("lifecycle action store: encode action %s: %w", record.ActionID, err)
	}
	path := filepath.Join(dir, record.ActionID+".json")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("lifecycle action store: action %q is already recorded for change %q", record.ActionID, record.ChangeID)
	}
	if err != nil {
		return fmt.Errorf("lifecycle action store: record action %s: %w", record.ActionID, err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("lifecycle action store: write action %s: %w", record.ActionID, err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("lifecycle action store: sync action %s: %w", record.ActionID, err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("lifecycle action store: close action %s: %w", record.ActionID, err)
	}
	return nil
}

// Load reads one durable action record.
func (s *LifecycleActionStore) Load(changeID, actionID string) (LifecycleActionRecord, error) {
	if s == nil {
		return LifecycleActionRecord{}, errors.New("lifecycle action store: store is required")
	}
	dir, err := s.changeDir(changeID)
	if err != nil {
		return LifecycleActionRecord{}, err
	}
	if err := validateLifecyclePathSegment("action id", actionID); err != nil {
		return LifecycleActionRecord{}, err
	}
	data, err := os.ReadFile(filepath.Join(dir, actionID+".json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return LifecycleActionRecord{}, ErrLifecycleActionNotFound
		}
		return LifecycleActionRecord{}, fmt.Errorf("lifecycle action store: read action %s: %w", actionID, err)
	}
	var record LifecycleActionRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return LifecycleActionRecord{}, fmt.Errorf("lifecycle action store: decode action %s: %w", actionID, err)
	}
	if err := record.Validate(); err != nil {
		return LifecycleActionRecord{}, fmt.Errorf("lifecycle action store: stored action %s is not authoritative: %w", actionID, err)
	}
	return record, nil
}

// Consumed reports whether the record already authorized a transition.
func (s *LifecycleActionStore) Consumed(changeID, actionID string) (bool, error) {
	if s == nil {
		return false, errors.New("lifecycle action store: store is required")
	}
	path, err := s.consumedPath(changeID, actionID)
	if err != nil {
		return false, err
	}
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("lifecycle action store: check consumption of %s: %w", actionID, err)
	}
	return true, nil
}

// Consume marks the record consumed and returns it.
//
// The marker is created with O_EXCL, so concurrent consumers cannot both win:
// exactly one transition is authorized per record. The durable record itself is
// never deleted, so the authorization remains auditable after use.
func (s *LifecycleActionStore) Consume(changeID, actionID string) (LifecycleActionRecord, error) {
	record, err := s.Load(changeID, actionID)
	if err != nil {
		return record, err
	}
	marker, err := s.consumedPath(changeID, actionID)
	if err != nil {
		return record, err
	}
	file, err := os.OpenFile(marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return record, ErrLifecycleActionConsumed
	}
	if err != nil {
		return record, fmt.Errorf("lifecycle action store: consume action %s: %w", actionID, err)
	}
	if _, err := fmt.Fprintf(file, "%s\n", time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		_ = file.Close()
		_ = os.Remove(marker)
		return record, fmt.Errorf("lifecycle action store: write consumption of %s: %w", actionID, err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(marker)
		return record, fmt.Errorf("lifecycle action store: sync consumption of %s: %w", actionID, err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(marker)
		return record, fmt.Errorf("lifecycle action store: close consumption of %s: %w", actionID, err)
	}
	return record, nil
}

func (s *LifecycleActionStore) changeDir(changeID string) (string, error) {
	if err := validateLifecyclePathSegment("change id", changeID); err != nil {
		return "", err
	}
	return filepath.Join(s.root, changeID), nil
}

func (s *LifecycleActionStore) consumedPath(changeID, actionID string) (string, error) {
	dir, err := s.changeDir(changeID)
	if err != nil {
		return "", err
	}
	if err := validateLifecyclePathSegment("action id", actionID); err != nil {
		return "", err
	}
	return filepath.Join(dir, actionID+".consumed"), nil
}

// LifecycleSignaler is the transport used after a durable action record exists.
// It is deliberately narrower than a Temporal client so the action core cannot
// start workflows or use any other Temporal surface.
type LifecycleSignaler interface {
	SignalWorkflow(ctx context.Context, workflowID string, runID string, signalName string, arg interface{}) error
}

// SubmitLifecycleAction is the single action core: it writes the durable record
// first and only then signals the lifecycle workflow with the record's id.
//
// A transport failure leaves the record durable so the caller can retry the
// signal without minting a second authorization. A signal that never had a
// record is ignored by the workflow.
func SubmitLifecycleAction(ctx context.Context, actions *LifecycleActionStore, signaler LifecycleSignaler, record LifecycleActionRecord) (LifecycleActionRecord, error) {
	if actions == nil {
		return record, errors.New("lifecycle action: store is required")
	}
	if signaler == nil {
		return record, errors.New("lifecycle action: signaler is required")
	}
	if record.ActionID == "" {
		actionID, err := newLifecycleActionID()
		if err != nil {
			return record, err
		}
		record.ActionID = actionID
	}
	if record.CreatedAt.IsZero() {
		record.CreatedAt = time.Now().UTC()
	}
	if err := actions.Append(record); err != nil {
		return record, err
	}
	if err := signaler.SignalWorkflow(
		ctx,
		LifecycleWorkflowIDForChange(record.ChangeID),
		"",
		LifecycleSignalName,
		LifecycleActionSignal{ActionID: record.ActionID},
	); err != nil {
		return record, fmt.Errorf("lifecycle action %q was recorded but not delivered: %w", record.ActionID, err)
	}
	return record, nil
}

// newLifecycleActionID returns an unpredictable action id. It runs in the
// action core, never in workflow code.
func newLifecycleActionID() (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("lifecycle action: generate action id: %w", err)
	}
	return "action-" + hex.EncodeToString(raw[:]), nil
}

// validateLifecyclePathSegment refuses an identifier that could escape the
// store or collide with a dot entry.
func validateLifecyclePathSegment(field, value string) error {
	if value == "" {
		return fmt.Errorf("lifecycle action: %s is required", field)
	}
	if strings.ContainsAny(value, `/\`) || value == "." || value == ".." {
		return fmt.Errorf("lifecycle action: invalid %s %q", field, value)
	}
	return nil
}
