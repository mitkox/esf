package factory

// The forge/CI/Teams half of the change lifecycle.
//
// These activities are the only place the lifecycle touches an external
// surface. Workflow code decides which activity runs next and never performs
// I/O itself. Every provider fact is mapped to factory authority here, and
// every mapping fails closed: a forge comment, label, reaction or unverified
// review is evidence, never a decision; a Teams tenant verification is not a
// repository permission; a CI result for another commit is stale.
//
// Nothing in this unit merges or deploys. The required merge-gate status stays
// pending until U7's merge gate clears it, and the bundle-digest writeback seam
// is exposed for U9's signed evidence bundle.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/chat"
	artifacts "github.com/mitkox/esf/internal/factoryartifacts"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/identity"
)

// LifecycleCIReader is the read side of the authenticated CI ingester. The
// concrete *forge.CIIngester satisfies it; a test may supply a fake without a
// signing key. Reading is separate from ingestion because the lifecycle only
// ever reads a result it has already accepted.
type LifecycleCIReader interface {
	Name() string
	Lookup(key forge.CIResultKey) (forge.CIResultRecord, error)
	ListRecords() ([]forge.CIResultRecord, error)
}

// LifecycleDeliveryOptions wires the optional external surfaces the lifecycle
// activities use. Every surface is optional: a lifecycle with no configured
// adapter behaves exactly as before U6c, and a lifecycle-disabled process never
// builds one.
type LifecycleDeliveryOptions struct {
	// Forge publishes the branch, draft pull request, status, comment and
	// evidence writeback, and reads provider review and permission facts.
	Forge forge.Forge
	// CommitPublisher publishes the run's captured change as a commit the
	// provider can see. It is required with a forge adapter: the sandbox head
	// exists only inside the disposable clone.
	CommitPublisher LifecycleCommitPublisher
	// Repositories resolves the mapped clone URL to the provider repository
	// slug every forge contract call uses. The clone URL stays the
	// repository-preparation input.
	Repositories forge.RepositoryResolver
	// Chat publishes approval cards into the configured chat surface.
	Chat chat.ChatApproval
	// CI is the authenticated CI result ingester (the ingestion seam).
	CI forge.CI
	// CIReader reads accepted CI results back. It defaults to CI when CI also
	// implements the reader interface.
	CIReader LifecycleCIReader
	// Outbox is the durable status-writeback queue. Status writes are enqueued
	// before they are sent; a failed delivery never changes factory truth.
	Outbox *forge.Outbox
	// StatusContext is the required provider status/check context the
	// lifecycle owns. Empty defaults to esf/change-lifecycle.
	StatusContext string
	// RequiredPermission is the minimum provider repository permission an
	// approval actor must hold. Empty defaults to write.
	RequiredPermission string
	// CheckContext is the CI check context that must report on the exact head.
	CheckContext string
	// TeamsConversationID is the operator-configured chat destination.
	TeamsConversationID string
}

// lifecyclePollOnlySignaler is the signaler used when the runtime has no
// Temporal client to signal through (tests and read-only activity sets). The
// durable approval record is written before this call, and the workflow polls
// for it, so skipping the transport signal cannot lose the decision.
type lifecyclePollOnlySignaler struct{}

func (lifecyclePollOnlySignaler) SignalWorkflow(context.Context, string, string, string, interface{}) error {
	return nil
}

const (
	// LifecycleDefaultStatusContext is the required status/check context the
	// lifecycle publishes and never clears in this unit.
	LifecycleDefaultStatusContext = "esf/change-lifecycle"
	// LifecycleApprovalChannelForge and LifecycleApprovalChannelTeams are the
	// channel names recorded on mapped approvals.
	LifecycleApprovalChannelForge = "forge"
	LifecycleApprovalChannelTeams = chat.ChannelTeams
)

// lifecycleDigestPattern is the digest shape a signed evidence bundle records.
var lifecycleDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// CI readback states reported to the workflow. A pending or unavailable bound
// ends the wait in NEEDS_HUMAN/BLOCKED; it is never a success.
const (
	LifecycleCIStateUnconfigured   = "unconfigured"
	LifecycleCIStatePending        = "pending"
	LifecycleCIStateSuccess        = "success"
	LifecycleCIStateFailure        = "failure"
	LifecycleCIStateStale          = "stale"
	LifecycleCIStateUnsigned       = "unsigned"
	LifecycleCIStateUnattributable = "unattributable"
	LifecycleCIStateMismatch       = "mismatch"
	LifecycleCIStateUnavailable    = "unavailable"
)

// ErrLifecyclePublicationNotFound reports that no review surface has been
// published for the change yet.
var ErrLifecyclePublicationNotFound = errors.New("lifecycle publication: record not found")

// LifecyclePublicationInput asks the activity to publish (or converge on) the
// change's review surface.
type LifecyclePublicationInput struct {
	ChangeID string `json:"change_id"`
	RunID    string `json:"run_id"`
	// Revision is the operator-mapped revision the review is published for.
	// Together with the change id it keys the durable publication record, so a
	// later revision can publish without moving an existing review target.
	Revision string `json:"revision,omitempty"`
	// BaseBranch is the operator-mapped base branch. It is required when a
	// forge adapter is configured.
	BaseBranch string `json:"base_branch,omitempty"`
	Title      string `json:"title,omitempty"`
}

// LifecyclePublicationOutput reports what the published review surface looks
// like after the activity. A retried activity returns the same pull request.
type LifecyclePublicationOutput struct {
	Configured     bool   `json:"configured"`
	Provider       string `json:"provider,omitempty"`
	Repository     string `json:"repository,omitempty"`
	RepositoryHost string `json:"repository_host,omitempty"`
	CloneURL       string `json:"clone_url,omitempty"`
	Branch         string `json:"branch,omitempty"`
	// HeadSHA is the host-side commit that was pushed to the provider. Every
	// later stage binds to it.
	HeadSHA string `json:"head_sha,omitempty"`
	// CapturedHead is the sandbox head the run manifest recorded, kept as
	// evidence. It is never a review target on its own.
	CapturedHead string `json:"captured_head,omitempty"`
	// Revision is the operator-mapped revision this publication is keyed by.
	Revision string `json:"revision,omitempty"`

	PullRequestNumber int    `json:"pull_request_number,omitempty"`
	PullRequestURL    string `json:"pull_request_url,omitempty"`
	Draft             bool   `json:"draft,omitempty"`

	StatusContext      string `json:"status_context,omitempty"`
	StatusState        string `json:"status_state,omitempty"`
	StatusEntryID      string `json:"status_entry_id,omitempty"`
	WritebackDelivered bool   `json:"writeback_delivered,omitempty"`
	WritebackPending   int    `json:"writeback_pending,omitempty"`

	CommentID string `json:"comment_id,omitempty"`

	TeamsRequested bool   `json:"teams_requested,omitempty"`
	TeamsError     string `json:"teams_error,omitempty"`
}

// LifecyclePublicationRecord is the durable review-surface binding of one
// change. It is metadata only: approval authority stays in the approval store.
type LifecyclePublicationRecord struct {
	ChangeID string `json:"change_id"`
	// Revision keys the record together with the change id. A new operator
	// revision is a new review target rather than a moved one.
	Revision       string `json:"revision,omitempty"`
	Provider       string `json:"provider"`
	Repository     string `json:"repository"`
	RepositoryHost string `json:"repository_host,omitempty"`
	// CloneURL is the intake clone URL kept for repository preparation. It is
	// never sent to a forge contract call.
	CloneURL   string `json:"clone_url,omitempty"`
	BaseBranch string `json:"base_branch,omitempty"`
	Branch     string `json:"branch,omitempty"`

	HeadSHA           string `json:"head_sha"`
	CapturedHead      string `json:"captured_head,omitempty"`
	ArtifactDigest    string `json:"artifact_digest"`
	RunEvidenceDigest string `json:"run_evidence_digest"`
	// RefusalReason is the redacted reason automatic publication last refused
	// this review target. It is durable evidence for the eventual NEEDS_HUMAN
	// outcome; a later successful publication clears it.
	RefusalReason string    `json:"refusal_reason,omitempty"`
	RefusedAt     time.Time `json:"refused_at,omitempty"`

	PullRequestNumber int       `json:"pull_request_number"`
	PullRequestURL    string    `json:"pull_request_url,omitempty"`
	Draft             bool      `json:"draft"`
	Promoted          bool      `json:"promoted,omitempty"`
	PromotedAt        time.Time `json:"promoted_at,omitempty"`

	StatusContext string `json:"status_context,omitempty"`
	StatusState   string `json:"status_state,omitempty"`
	StatusEntryID string `json:"status_entry_id,omitempty"`

	CommentID string `json:"comment_id,omitempty"`

	TeamsNonce     string    `json:"teams_nonce,omitempty"`
	TeamsMessageID string    `json:"teams_message_id,omitempty"`
	TeamsRequested bool      `json:"teams_requested,omitempty"`
	TeamsExpiresAt time.Time `json:"teams_expires_at,omitempty"`

	BundleDigest    string    `json:"bundle_digest,omitempty"`
	BundleWritten   bool      `json:"bundle_written,omitempty"`
	BundleWrittenAt time.Time `json:"bundle_written_at,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// lifecyclePublicationDir resolves the review-surface store under the artifact
// root without creating it.
func lifecyclePublicationDir(artifactRoot string) (string, error) {
	if strings.TrimSpace(artifactRoot) == "" {
		return "", errors.New("lifecycle publication: artifact root is required")
	}
	abs, err := filepath.Abs(artifactRoot)
	if err != nil {
		return "", fmt.Errorf("lifecycle publication: resolve root %q: %w", artifactRoot, err)
	}
	return filepath.Join(abs, ChangeDirName, forge.ForgeDirName, "reviews"), nil
}

// lifecyclePublicationRevisionKey derives the store filename component for one
// operator revision. The revision itself can be a branch name or commit sha, so
// it is hashed rather than used as a path segment.
func lifecyclePublicationRevisionKey(revision string) string {
	sum := sha256.Sum256([]byte("esf-lifecycle-publication\x00" + strings.TrimSpace(revision)))
	return hex.EncodeToString(sum[:8])
}

// lifecyclePublicationPathForRevision resolves one change+revision record.
func lifecyclePublicationPathForRevision(artifactRoot, changeID, revision string) (string, error) {
	if err := validateLifecyclePathSegment("change id", changeID); err != nil {
		return "", err
	}
	dir, err := lifecyclePublicationDir(artifactRoot)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, changeID+"-"+lifecyclePublicationRevisionKey(revision)+".json"), nil
}

// readLifecyclePublicationRevision reads one durable review-surface record for
// an exact change and revision. A missing record reports
// ErrLifecyclePublicationNotFound.
func readLifecyclePublicationRevision(artifactRoot, changeID, revision string) (LifecyclePublicationRecord, error) {
	path, err := lifecyclePublicationPathForRevision(artifactRoot, changeID, revision)
	if err != nil {
		return LifecyclePublicationRecord{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return LifecyclePublicationRecord{}, ErrLifecyclePublicationNotFound
		}
		return LifecyclePublicationRecord{}, fmt.Errorf("lifecycle publication: read %s: %w", changeID, err)
	}
	var record LifecyclePublicationRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return LifecyclePublicationRecord{}, fmt.Errorf("lifecycle publication: decode %s: %w", changeID, err)
	}
	return record, nil
}

// readLifecyclePublication reads the change's most recently updated
// review-surface record. It keeps change-level reads (polling, promotion and
// the merge gate) working while a later revision publishes a new record.
func readLifecyclePublication(artifactRoot, changeID string) (LifecyclePublicationRecord, error) {
	if err := validateLifecyclePathSegment("change id", changeID); err != nil {
		return LifecyclePublicationRecord{}, err
	}
	dir, err := lifecyclePublicationDir(artifactRoot)
	if err != nil {
		return LifecyclePublicationRecord{}, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return LifecyclePublicationRecord{}, ErrLifecyclePublicationNotFound
		}
		return LifecyclePublicationRecord{}, fmt.Errorf("lifecycle publication: list %s: %w", changeID, err)
	}
	var latest LifecyclePublicationRecord
	found := false
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), changeID+"-") || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		data, readErr := os.ReadFile(filepath.Join(dir, entry.Name()))
		if readErr != nil {
			return LifecyclePublicationRecord{}, fmt.Errorf("lifecycle publication: read %s: %w", changeID, readErr)
		}
		var record LifecyclePublicationRecord
		if decodeErr := json.Unmarshal(data, &record); decodeErr != nil {
			return LifecyclePublicationRecord{}, fmt.Errorf("lifecycle publication: decode %s: %w", changeID, decodeErr)
		}
		if record.ChangeID != changeID {
			continue
		}
		if !found || lifecyclePublicationNewer(record, latest) {
			latest, found = record, true
		}
	}
	if !found {
		// A record written before records were keyed by revision lives at
		// <change-id>.json. Reading it keeps change-level operations working
		// across the upgrade; the next publication writes the keyed form.
		legacy, legacyErr := os.ReadFile(filepath.Join(dir, changeID+".json"))
		if legacyErr != nil {
			if errors.Is(legacyErr, os.ErrNotExist) {
				return LifecyclePublicationRecord{}, ErrLifecyclePublicationNotFound
			}
			return LifecyclePublicationRecord{}, fmt.Errorf("lifecycle publication: read %s: %w", changeID, legacyErr)
		}
		var record LifecyclePublicationRecord
		if decodeErr := json.Unmarshal(legacy, &record); decodeErr != nil {
			return LifecyclePublicationRecord{}, fmt.Errorf("lifecycle publication: decode %s: %w", changeID, decodeErr)
		}
		if record.ChangeID != changeID {
			return LifecyclePublicationRecord{}, ErrLifecyclePublicationNotFound
		}
		return record, nil
	}
	return latest, nil
}

// lifecyclePublicationNewer orders two records deterministically: the most
// recently created review target wins, then the most recently updated record,
// then the revision string. Creation time is preferred over update time so a
// retry of an older revision can never make it the change-level record again.
func lifecyclePublicationNewer(candidate, current LifecyclePublicationRecord) bool {
	switch {
	case !candidate.CreatedAt.Equal(current.CreatedAt):
		return candidate.CreatedAt.After(current.CreatedAt)
	case !candidate.UpdatedAt.Equal(current.UpdatedAt):
		return candidate.UpdatedAt.After(current.UpdatedAt)
	default:
		return candidate.Revision > current.Revision
	}
}

func writeLifecyclePublication(artifactRoot string, record LifecyclePublicationRecord) error {
	path, err := lifecyclePublicationPathForRevision(artifactRoot, record.ChangeID, record.Revision)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return fmt.Errorf("lifecycle publication: encode %s: %w", record.ChangeID, err)
	}
	return writeOwnerOnlyAtomic(path, data)
}

// verifyPublicationPatchIntegrity proves that the stored patch is the capture
// the deterministic gates verified. The stored artifact is written through the
// redactor, so a diff line matching a credential-shape rule is altered before
// publication; pushing that tree would publish code the gates never saw while
// approvals bind the altered digest. Such a capture fails closed here instead.
// A manifest without capture-time facts is left to the commit publisher, which
// refuses a capture it cannot prove.
func verifyPublicationPatchIntegrity(manifest RunManifest, patch []byte) error {
	if bytes.Contains(patch, []byte(RedactionMask)) {
		return fmt.Errorf("%w: the stored patch contains a redaction marker", ErrPublicationIntegrity)
	}
	if manifest.PatchRedacted {
		return fmt.Errorf("%w: storage redaction altered the captured patch after the deterministic gates ran", ErrPublicationIntegrity)
	}
	if digest := strings.TrimSpace(manifest.PatchDigest); digest != "" {
		if got := digestOfBytes(patch); got != digest {
			return fmt.Errorf("%w: the stored patch is %s, not the captured %s", ErrPublicationIntegrity, got, digest)
		}
	}
	return nil
}

// recordPublicationRefusal writes the redacted reason automatic publication
// refused into the durable review-target record. It is overwritten by the next
// successful publication of the same revision and by a later attempt that
// refuses for another reason, so the record always states the current truth.
func (a *ChangeLifecycleActivities) recordPublicationRefusal(record LifecyclePublicationRecord, reason string) error {
	record.RefusalReason = a.redactReason(strings.TrimSpace(reason))
	record.RefusedAt = time.Now().UTC()
	record.UpdatedAt = record.RefusedAt
	if record.CreatedAt.IsZero() {
		record.CreatedAt = record.RefusedAt
	}
	if strings.TrimSpace(record.Revision) == "" {
		return errors.New("lifecycle publication: record refusal: revision is required")
	}
	if err := writeLifecyclePublication(a.artifacts.Root(), record); err != nil {
		return fmt.Errorf("lifecycle publication: record publication refusal: %w", err)
	}
	return nil
}

// ciReader returns the configured CI read surface, if any.
func (a *ChangeLifecycleActivities) ciReader() LifecycleCIReader {
	if a == nil {
		return nil
	}
	if a.delivery.CIReader != nil {
		return a.delivery.CIReader
	}
	if reader, ok := a.delivery.CI.(LifecycleCIReader); ok {
		return reader
	}
	return nil
}

func (a *ChangeLifecycleActivities) statusContext() string {
	if a != nil && strings.TrimSpace(a.delivery.StatusContext) != "" {
		return strings.TrimSpace(a.delivery.StatusContext)
	}
	return LifecycleDefaultStatusContext
}

func (a *ChangeLifecycleActivities) requiredPermission() string {
	if a != nil && strings.TrimSpace(a.delivery.RequiredPermission) != "" {
		return strings.TrimSpace(a.delivery.RequiredPermission)
	}
	return PermissionWrite
}

func (a *ChangeLifecycleActivities) ciCheckContext() string {
	if a != nil && strings.TrimSpace(a.delivery.CheckContext) != "" {
		return strings.TrimSpace(a.delivery.CheckContext)
	}
	return a.statusContext()
}

// requireForgeOperation refuses an operation whose capability the configured
// adapter does not declare. It fails closed instead of silently skipping the
// publication the lifecycle promised.
func (a *ChangeLifecycleActivities) requireForgeOperation(operation string, available bool) error {
	if a.delivery.Forge == nil {
		return fmt.Errorf("%w: no forge adapter is configured", forge.ErrCapabilityUnavailable)
	}
	if !available {
		return fmt.Errorf("%w: forge adapter %q does not implement %s", forge.ErrCapabilityUnavailable, a.delivery.Forge.Name(), operation)
	}
	return nil
}

// lifecycleRunEvidenceDigest is the content digest of the run evidence
// available at publication: the durable run manifest and, when present, the
// verification result. It is deterministic and never derived from the agent's
// claims.
func lifecycleRunEvidenceDigest(factory artifacts.Factory, runID string) (string, error) {
	manifest, err := ReadArtifact(factory, runID, ArtifactRun)
	if err != nil {
		return "", fmt.Errorf("lifecycle publication: read run manifest for %s: %w", runID, err)
	}
	digest := sha256.New()
	digest.Write([]byte("esf-run-evidence-v1\x00"))
	writeLengthPrefixed(digest, manifest)
	if verification, err := ReadArtifact(factory, runID, ArtifactVerificationResult); err == nil {
		digest.Write([]byte{1})
		writeLengthPrefixed(digest, verification)
	} else {
		digest.Write([]byte{0})
	}
	return "sha256:" + hex.EncodeToString(digest.Sum(nil)), nil
}

func writeLengthPrefixed(digest hash.Hash, data []byte) {
	var length [8]byte
	value := uint64(len(data))
	for index := 0; index < 8; index++ {
		length[7-index] = byte(value >> (8 * index))
	}
	digest.Write(length[:])
	digest.Write(data)
}

// lifecycleEvidenceSummary renders the human-readable evidence block. It names
// the exact review target; it is display evidence, never authority.
func lifecycleEvidenceSummary(triage RiskTriageRecord, head, artifactDigest, runEvidenceDigest string) string {
	var builder strings.Builder
	builder.WriteString("ESF lifecycle evidence\n")
	builder.WriteString("change: " + triage.ChangeID + "\n")
	builder.WriteString("approved head: " + head + "\n")
	builder.WriteString("artifact digest: " + artifactDigest + "\n")
	builder.WriteString("run evidence digest: " + runEvidenceDigest + "\n")
	if triage.Enforced != nil {
		builder.WriteString("risk tier: " + string(triage.Enforced.Tier) + "\n")
	}
	builder.WriteString("risk policy: " + triage.PolicyName + " (" + triage.PolicyDigest + ")\n")
	if strings.TrimSpace(triage.SpecDigest) != "" {
		builder.WriteString("spec digest: " + triage.SpecDigest + "\n")
	}
	builder.WriteString("\nReview requested: submit an approving or rejecting review on this pull request.\n")
	builder.WriteString("\nThis comment records the review target. A comment, label or reaction is not an approval; the lifecycle consumes only a durable, digest-bound provider-verified decision.")
	return builder.String()
}

// PublishReviewSurface publishes the draft branch, draft pull request, pending
// required status and evidence comment before the review wait, idempotently per
// change and revision.
func (a *ChangeLifecycleActivities) PublishReviewSurface(ctx context.Context, in LifecyclePublicationInput) (LifecyclePublicationOutput, error) {
	output := LifecyclePublicationOutput{}
	if a.delivery.Forge == nil {
		// No provider surface is configured: the durable approval/CLI review
		// path keeps working exactly as before U6c.
		return output, nil
	}
	if strings.TrimSpace(in.ChangeID) == "" {
		return output, errors.New("lifecycle publication: change id is required")
	}
	caps := a.delivery.Forge.Capabilities()
	for operation, available := range map[string]bool{
		"branch publication":       caps.PublishBranch,
		"pull request publication": caps.PublishPullRequest,
		"status publication":       caps.PublishStatus,
		"comment publication":      caps.PublishComment,
		"review reads":             caps.ReadReviews,
		"permission reads":         caps.ReadPermission,
	} {
		if err := a.requireForgeOperation(operation, available); err != nil {
			return output, err
		}
	}
	if a.delivery.Outbox == nil {
		return output, errors.New("lifecycle publication: the durable status-writeback outbox is required")
	}
	if a.delivery.CommitPublisher == nil {
		return output, errors.New("lifecycle publication: the host-side commit publisher is required; a sandbox head does not exist on the provider")
	}
	if a.delivery.Repositories == nil {
		return output, errors.New("lifecycle publication: a repository identity resolver is required")
	}
	change, err := a.loadChange(in.ChangeID)
	if err != nil {
		return output, err
	}
	triageStore, err := NewRiskTriageStore(a.artifacts.Root())
	if err != nil {
		return output, err
	}
	triage, err := triageStore.Load(in.ChangeID)
	if err != nil {
		return output, fmt.Errorf("lifecycle publication: load risk triage: %w", err)
	}
	if triage.Enforced == nil {
		return output, errors.New("lifecycle publication: the enforceable risk tier has not been computed")
	}
	manifest, err := ReadManifest(a.artifacts, in.RunID)
	if err != nil {
		return output, fmt.Errorf("lifecycle publication: read run manifest: %w", err)
	}
	// The sandbox head is evidence only: it names a commit inside the
	// disposable clone. The published head is the host-side commit created
	// below, and every provider call and later decision binds to it.
	capturedHead := firstNonEmptyTrimmed(manifest.ResultingSHA, triage.CapturedHead, triage.Head)
	if capturedHead == "" {
		return output, errors.New("lifecycle publication: the captured run does not record the approved head")
	}
	artifactDigest := strings.TrimSpace(triage.ArtifactDigest)
	if artifactDigest == "" {
		return output, errors.New("lifecycle publication: the captured artifact digest is missing")
	}
	baseBranch := strings.TrimSpace(in.BaseBranch)
	if baseBranch == "" {
		return output, errors.New("lifecycle publication: base branch is required")
	}
	// The publication record is keyed by change and operator revision, so a
	// later revision publishes a new review target instead of being refused as
	// a moved head.
	revision := firstNonEmptyTrimmed(in.Revision, change.RequestedRevision, capturedHead)
	identity, err := a.delivery.Repositories.ResolveRepository(change.Repository)
	if err != nil {
		return output, fmt.Errorf("lifecycle publication: %s", a.redactReason(err.Error()))
	}
	patchArtifact := firstNonEmptyTrimmed(manifest.Patch, ArtifactPatch)
	patch, err := ReadArtifact(a.artifacts, in.RunID, patchArtifact)
	if err != nil {
		return output, fmt.Errorf("lifecycle publication: read the captured patch artifact: %w", err)
	}
	runEvidenceDigest, err := lifecycleRunEvidenceDigest(a.artifacts, in.RunID)
	if err != nil {
		return output, err
	}

	record, recordErr := readLifecyclePublicationRevision(a.artifacts.Root(), in.ChangeID, revision)
	switch {
	case recordErr == nil:
		if record.ArtifactDigest != "" && record.ArtifactDigest != artifactDigest {
			return output, errors.New("lifecycle publication: the captured artifact digest changed; refusing to reuse the published review target")
		}
		if record.CapturedHead != "" && record.CapturedHead != capturedHead {
			return output, fmt.Errorf("lifecycle publication: the captured head moved from %s to %s; a new revision needs a new review", record.CapturedHead, capturedHead)
		}
		if record.Provider != "" && record.Provider != a.delivery.Forge.Name() {
			return output, fmt.Errorf("lifecycle publication: change is published through %q, not %q", record.Provider, a.delivery.Forge.Name())
		}
	case errors.Is(recordErr, ErrLifecyclePublicationNotFound):
		record = LifecyclePublicationRecord{
			ChangeID:       in.ChangeID,
			Revision:       revision,
			Provider:       a.delivery.Forge.Name(),
			Repository:     identity.Repository,
			RepositoryHost: identity.Host,
			CloneURL:       identity.CloneURL,
			BaseBranch:     baseBranch,
			CapturedHead:   capturedHead,
			ArtifactDigest: artifactDigest,
			CreatedAt:      time.Now().UTC(),
		}
	default:
		return output, recordErr
	}
	// Refuse a capture that cannot be proven identical to what the gates
	// verified. The stored patch has been through the redactor, so it may be a
	// different tree than the one approvals and CI would be judging.
	if err := verifyPublicationPatchIntegrity(manifest, patch); err != nil {
		reason := a.redactReason(err.Error())
		if recordErr := a.recordPublicationRefusal(record, reason); recordErr != nil {
			return output, errors.Join(fmt.Errorf("lifecycle publication: %s", reason), recordErr)
		}
		return output, fmt.Errorf("lifecycle publication: %s", reason)
	}

	// Publish the captured change as a commit the provider can see before any
	// provider surface names it. The publisher applies the captured patch to
	// the captured baseline and verifies the resulting tree object id matches
	// the capture; a mismatch fails closed.
	commit, err := a.delivery.CommitPublisher.PublishChangeCommit(ctx, PublicationCommitRequest{
		ChangeID:            in.ChangeID,
		RunID:               in.RunID,
		CloneURL:            identity.CloneURL,
		BaseRevision:        firstNonEmptyTrimmed(manifest.BaselineSHA, manifest.RequestedRevision, revision),
		Revision:            revision,
		BaseBranch:          baseBranch,
		CapturedHead:        capturedHead,
		ArtifactDigest:      artifactDigest,
		PatchArtifact:       patchArtifact,
		Patch:               patch,
		ExpectedPatchDigest: manifest.PatchDigest,
		ExpectedTree:        manifest.PatchTree,
		PatchRedacted:       manifest.PatchRedacted,
	})
	if err != nil {
		reason := a.redactReason(err.Error())
		if errors.Is(err, ErrPublicationIntegrity) {
			if recordErr := a.recordPublicationRefusal(record, reason); recordErr != nil {
				return output, errors.Join(fmt.Errorf("lifecycle publication: %s", reason), recordErr)
			}
		}
		return output, fmt.Errorf("lifecycle publication: %s", reason)
	}
	if err := commit.Validate(); err != nil {
		return output, fmt.Errorf("lifecycle publication: %w", err)
	}
	publishedHead := commit.HeadSHA
	expectedBranch, err := forge.ReviewBranchName(in.ChangeID, publishedHead)
	if err != nil {
		return output, fmt.Errorf("lifecycle publication: derive review branch: %w", err)
	}
	if commit.Branch != expectedBranch {
		return output, fmt.Errorf("lifecycle publication: the publisher created branch %q, not the deterministic %q", commit.Branch, expectedBranch)
	}
	if record.HeadSHA != "" && record.HeadSHA != publishedHead {
		return output, fmt.Errorf("lifecycle publication: the review target moved from %s to %s; a new revision needs a new review", record.HeadSHA, publishedHead)
	}
	// Persist the published head before any provider fact is recorded so an
	// approval, CI result or merge can never bind to the sandbox-only commit.
	triage, err = triageStore.RecordPublishedHead(in.ChangeID, revision, capturedHead, publishedHead, artifactDigest, time.Now().UTC())
	if err != nil {
		return output, fmt.Errorf("lifecycle publication: persist the published head: %w", err)
	}
	head := publishedHead

	branch, err := a.delivery.Forge.PublishBranch(ctx, forge.BranchPublication{
		Repository: identity.Repository,
		ChangeID:   in.ChangeID,
		// The exact review head is the revision identity: a retry converges on
		// the same branch, and a moved head can never overwrite it.
		Revision:   head,
		BaseBranch: baseBranch,
		HeadSHA:    head,
	})
	if err != nil {
		return output, fmt.Errorf("lifecycle publication: publish review branch: %s", a.redactReason(err.Error()))
	}
	if branch.Name != expectedBranch {
		return output, fmt.Errorf("lifecycle publication: provider created branch %q, not the deterministic %q", branch.Name, expectedBranch)
	}
	if branch.HeadSHA != "" && branch.HeadSHA != head {
		return output, fmt.Errorf("lifecycle publication: provider branch head %s is not the published head %s", branch.HeadSHA, head)
	}

	evidence := lifecycleEvidenceSummary(triage, head, artifactDigest, runEvidenceDigest)
	pull, err := a.delivery.Forge.PublishPullRequest(ctx, forge.PullRequestPublication{
		Repository:        identity.Repository,
		ChangeID:          in.ChangeID,
		Revision:          head,
		BaseBranch:        baseBranch,
		HeadSHA:           head,
		Title:             strings.TrimSpace(in.Title),
		ArtifactDigest:    artifactDigest,
		RunEvidenceDigest: runEvidenceDigest,
		EvidenceSummary:   evidence,
		Draft:             true,
	})
	if err != nil {
		return output, fmt.Errorf("lifecycle publication: publish draft pull request: %s", a.redactReason(err.Error()))
	}
	if pull.HeadSHA != "" && pull.HeadSHA != head {
		return output, fmt.Errorf("lifecycle publication: provider published head %s, not the approved head %s", pull.HeadSHA, head)
	}
	if pull.Number <= 0 {
		return output, errors.New("lifecycle publication: provider returned no pull request number")
	}

	record.Branch = branch.Name
	record.HeadSHA = head
	record.CapturedHead = capturedHead
	record.Repository = identity.Repository
	record.RepositoryHost = identity.Host
	record.CloneURL = identity.CloneURL
	record.ArtifactDigest = artifactDigest
	record.RunEvidenceDigest = runEvidenceDigest
	record.PullRequestNumber = pull.Number
	record.PullRequestURL = pull.URL
	record.Draft = pull.Draft
	record.UpdatedAt = time.Now().UTC()
	// A publication that succeeds clears an earlier refusal on the same
	// review-target record.
	record.RefusalReason = ""
	record.RefusedAt = time.Time{}

	// A required merge-gate status stays pending until U7's merge gate clears
	// it. The write is durable: it is enqueued before it is sent, and a failed
	// delivery is retried by the outbox without changing factory truth.
	statusContext := a.statusContext()
	entry, _, err := a.delivery.Outbox.Enqueue(forge.StatusPublication{
		Repository:  identity.Repository,
		CommitSHA:   head,
		Context:     statusContext,
		State:       forge.StatusPending,
		Description: "ESF lifecycle: review pending for change " + in.ChangeID,
	})
	if err != nil {
		return output, fmt.Errorf("lifecycle publication: enqueue required status: %w", err)
	}
	record.StatusContext = statusContext
	record.StatusState = string(forge.StatusPending)
	record.StatusEntryID = entry.ID

	delivered, deliverErr := a.delivery.Outbox.DeliverDue(ctx, a.delivery.Forge)
	output.WritebackDelivered = delivered > 0
	output.WritebackPending = 0
	if pending, pendingErr := a.delivery.Outbox.Pending(); pendingErr == nil {
		output.WritebackPending = len(pending)
	}
	if deliverErr != nil {
		// Deliberately soft: the status write is not factory truth, and it
		// remains queued for retry. The publication itself already succeeded.
	}

	comment, err := a.delivery.Forge.PublishComment(ctx, forge.CommentPublication{
		Repository:        identity.Repository,
		PullRequestNumber: pull.Number,
		Body:              evidence,
		OperationID:       "publish-" + in.ChangeID,
	})
	if err != nil {
		return output, fmt.Errorf("lifecycle publication: publish evidence comment: %s", a.redactReason(err.Error()))
	}
	record.CommentID = comment.ID

	// A Teams approval card is an additional review surface, never a
	// replacement for the forge binding. A failed send is recorded and does not
	// roll back the published pull request.
	if a.delivery.Chat != nil && a.delivery.Chat.Capabilities().SendApprovalRequest && !record.TeamsRequested &&
		(triage.Enforced == nil || !triage.Enforced.AutoApprove) {
		teamsOutput, teamsErr := a.sendTeamsApproval(ctx, triage, head, artifactDigest, record)
		if teamsErr != nil {
			output.TeamsError = a.redactReason(teamsErr.Error())
		}
		record.TeamsNonce = teamsOutput.Nonce
		record.TeamsMessageID = teamsOutput.MessageID
		record.TeamsExpiresAt = teamsOutput.ExpiresAt
		record.TeamsRequested = teamsErr == nil
		output.TeamsRequested = record.TeamsRequested
	}

	if err := writeLifecyclePublication(a.artifacts.Root(), record); err != nil {
		return output, err
	}

	output.Configured = true
	output.Provider = record.Provider
	output.Repository = identity.Repository
	output.RepositoryHost = identity.Host
	output.CloneURL = identity.CloneURL
	output.Branch = record.Branch
	output.HeadSHA = head
	output.CapturedHead = capturedHead
	output.Revision = revision
	output.PullRequestNumber = record.PullRequestNumber
	output.PullRequestURL = record.PullRequestURL
	output.Draft = record.Draft
	output.StatusContext = record.StatusContext
	output.StatusState = record.StatusState
	output.StatusEntryID = record.StatusEntryID
	output.CommentID = record.CommentID
	return output, nil
}

// sendTeamsApproval publishes one signed approval card bound to the exact
// artifact, head, spec, policy and deployment target.
func (a *ChangeLifecycleActivities) sendTeamsApproval(ctx context.Context, triage RiskTriageRecord, head, artifactDigest string, record LifecyclePublicationRecord) (chat.SentRequest, error) {
	conversationID := strings.TrimSpace(a.delivery.TeamsConversationID)
	if conversationID == "" {
		return chat.SentRequest{}, errors.New("teams approval request: conversation id is not configured")
	}
	nonce := record.TeamsNonce
	if nonce == "" {
		// Deterministic nonce: a retried publication reuses the same request
		// identity instead of minting a second approval surface.
		sum := sha256.Sum256([]byte("esf-teams-approval\x00" + triage.ChangeID + "\x00" + head + "\x00" + artifactDigest))
		nonce = hex.EncodeToString(sum[:16])
	}
	expiresAt := record.TeamsExpiresAt
	// A zero expiry asks the adapter to apply its configured card_expiry.
	// Hard-coding one hour here would silently exceed a shorter configured
	// lifetime and the adapter would refuse to send the card at all.
	return a.delivery.Chat.SendApprovalRequest(ctx, chat.ApprovalRequest{
		Binding: chat.Binding{
			ChangeID:         triage.ChangeID,
			ArtifactDigest:   artifactDigest,
			ApprovedHead:     head,
			SpecHash:         triage.SpecDigest,
			PolicyDigest:     triage.PolicyDigest,
			DeploymentTarget: triage.DeploymentTarget,
		},
		ConversationID: conversationID,
		Summary:        "ESF change " + triage.ChangeID + " is ready for a risk-tiered decision",
		Nonce:          nonce,
		ExpiresAt:      expiresAt,
	})
}

// LifecyclePromoteInput asks the activity to promote the published draft pull
// request to ready-for-review before a future merge.
type LifecyclePromoteInput struct {
	ChangeID string `json:"change_id"`
}

// LifecyclePromoteOutput reports the promotion.
type LifecyclePromoteOutput struct {
	Configured        bool `json:"configured"`
	Promoted          bool `json:"promoted"`
	PullRequestNumber int  `json:"pull_request_number,omitempty"`
}

// PromoteReviewPullRequest promotes a published draft pull request to
// ready-for-review. It is idempotent and records the promotion.
func (a *ChangeLifecycleActivities) PromoteReviewPullRequest(ctx context.Context, in LifecyclePromoteInput) (LifecyclePromoteOutput, error) {
	output := LifecyclePromoteOutput{}
	if a.delivery.Forge == nil {
		return output, nil
	}
	if err := a.requireForgeOperation("ready for review", a.delivery.Forge.Capabilities().ReadyForReview); err != nil {
		return output, err
	}
	record, err := readLifecyclePublication(a.artifacts.Root(), in.ChangeID)
	if err != nil {
		return output, err
	}
	output.Configured = true
	output.PullRequestNumber = record.PullRequestNumber
	if record.Promoted {
		output.Promoted = true
		return output, nil
	}
	pull, err := a.delivery.Forge.ReadyForReview(ctx, forge.ReadyForReviewRequest{
		Repository:        record.Repository,
		PullRequestNumber: record.PullRequestNumber,
	})
	if err != nil {
		return output, fmt.Errorf("lifecycle promotion: %s", a.redactReason(err.Error()))
	}
	if pull.Draft {
		return output, errors.New("lifecycle promotion: provider still reports the pull request as a draft")
	}
	if pull.HeadSHA != "" && pull.HeadSHA != record.HeadSHA {
		return output, fmt.Errorf("lifecycle promotion: provider head %s is not the published head %s", pull.HeadSHA, record.HeadSHA)
	}
	record.Promoted = true
	record.PromotedAt = time.Now().UTC()
	record.Draft = false
	record.UpdatedAt = record.PromotedAt
	if pull.URL != "" {
		record.PullRequestURL = pull.URL
	}
	if err := writeLifecyclePublication(a.artifacts.Root(), record); err != nil {
		return output, err
	}
	output.Promoted = true
	return output, nil
}

// LifecycleCIReadInput asks for the CI state of the change's current head.
type LifecycleCIReadInput struct {
	ChangeID string `json:"change_id"`
}

// LifecycleCIReadOutput reports the authenticated CI state for the exact head.
type LifecycleCIReadOutput struct {
	Configured   bool   `json:"configured"`
	State        string `json:"state"`
	CheckContext string `json:"check_context,omitempty"`
	Commit       string `json:"commit,omitempty"`
	Conclusion   string `json:"conclusion,omitempty"`
	Detail       string `json:"detail,omitempty"`
}

// ReadCIResult reads the accepted CI results for the required check on the
// current head. A result for another commit is stale; a missing result is
// pending; a check that is not configured is unavailable.
func (a *ChangeLifecycleActivities) ReadCIResult(_ context.Context, in LifecycleCIReadInput) (LifecycleCIReadOutput, error) {
	output := LifecycleCIReadOutput{State: LifecycleCIStateUnconfigured}
	reader := a.ciReader()
	if reader == nil {
		return output, nil
	}
	triageStore, err := NewRiskTriageStore(a.artifacts.Root())
	if err != nil {
		return output, err
	}
	triage, err := triageStore.Load(in.ChangeID)
	if err != nil {
		return output, fmt.Errorf("lifecycle ci: load risk triage: %w", err)
	}
	head := strings.TrimSpace(triage.Head)
	if head == "" {
		return output, errors.New("lifecycle ci: the captured run does not record a head")
	}
	checkContext := a.ciCheckContext()
	output.Configured = true
	output.CheckContext = checkContext
	output.Commit = head

	records, err := reader.ListRecords()
	if err != nil {
		return output, fmt.Errorf("lifecycle ci: list results: %w", err)
	}
	var current *forge.CIResultRecord
	var staleCommit string
	for index := range records {
		record := records[index]
		if record.Result.Provider != reader.Name() {
			continue
		}
		if strings.TrimSpace(checkContext) != "" && record.Result.CheckContext != checkContext {
			continue
		}
		if record.Result.Commit != head {
			if staleCommit == "" || record.Result.Commit > staleCommit {
				staleCommit = record.Result.Commit
			}
			continue
		}
		if current == nil || record.Result.ObservedAt.After(current.Result.ObservedAt) {
			copy := record
			current = &copy
		}
	}
	if current == nil {
		if staleCommit != "" {
			output.State = LifecycleCIStateStale
			output.Detail = fmt.Sprintf("the recorded CI result is for commit %s, not the current head %s", staleCommit, head)
			return output, nil
		}
		output.State = LifecycleCIStatePending
		output.Detail = "no authenticated CI result has been ingested for the current head"
		return output, nil
	}
	output.Conclusion = string(current.Result.Conclusion)
	switch current.Result.Conclusion {
	case forge.CIConclusionSuccess:
		output.State = LifecycleCIStateSuccess
	case forge.CIConclusionFailure, forge.CIConclusionCancelled, forge.CIConclusionTimedOut, forge.CIConclusionActionRequired:
		output.State = LifecycleCIStateFailure
	default:
		// A neutral or skipped required check is not a success; it stays
		// pending so the gate is never cleared by an inconclusive result.
		output.State = LifecycleCIStatePending
		output.Detail = fmt.Sprintf("the required check concluded %q, which does not clear the gate", current.Result.Conclusion)
	}
	return output, nil
}

// LifecycleCIIngestInput is the ingestion seam the operator/CI surface calls
// with one authenticated provider result. No public command is added in this
// unit; the activity is the only entry.
type LifecycleCIIngestInput struct {
	ChangeID string               `json:"change_id"`
	Result   forge.SignedCIResult `json:"result"`
}

// LifecycleCIIngestOutput reports whether the result became evidence.
type LifecycleCIIngestOutput struct {
	Configured bool   `json:"configured"`
	Accepted   bool   `json:"accepted"`
	State      string `json:"state"`
	Detail     string `json:"detail,omitempty"`
}

// IngestCIResult authenticates one CI result against the current head and
// stores it. An unsigned, unattributable or stale result is refused without
// being stored.
func (a *ChangeLifecycleActivities) IngestCIResult(ctx context.Context, in LifecycleCIIngestInput) (LifecycleCIIngestOutput, error) {
	output := LifecycleCIIngestOutput{State: LifecycleCIStateUnconfigured}
	if a.delivery.CI == nil {
		return output, nil
	}
	triageStore, err := NewRiskTriageStore(a.artifacts.Root())
	if err != nil {
		return output, err
	}
	triage, err := triageStore.Load(in.ChangeID)
	if err != nil {
		return output, fmt.Errorf("lifecycle ci: load risk triage: %w", err)
	}
	head := strings.TrimSpace(triage.Head)
	if head == "" {
		return output, errors.New("lifecycle ci: the captured run does not record a head")
	}
	publication, err := readLifecyclePublication(a.artifacts.Root(), in.ChangeID)
	if err != nil {
		if errors.Is(err, ErrLifecyclePublicationNotFound) {
			return output, errors.New("lifecycle ci: the change has no published review surface to bind the result to")
		}
		return output, err
	}
	if strings.TrimSpace(publication.HeadSHA) != "" && publication.HeadSHA != head {
		return output, errors.New("lifecycle ci: the published review head is not the current head; the CI result cannot be attributed")
	}
	output.Configured = true
	record, err := a.delivery.CI.Ingest(ctx, forge.CIExpectation{
		// The provider repository slug, not the intake clone URL, is the
		// identity a CI result is keyed by.
		Repository:   publication.Repository,
		Commit:       head,
		CheckContext: a.ciCheckContext(),
	}, in.Result)
	if err != nil {
		switch {
		case errors.Is(err, forge.ErrCIUnsigned), errors.Is(err, forge.ErrCIInvalidSignature):
			output.State = LifecycleCIStateUnsigned
		case errors.Is(err, forge.ErrCIStale):
			output.State = LifecycleCIStateStale
		case errors.Is(err, forge.ErrCIUnattributable), errors.Is(err, forge.ErrCIInvalidResult):
			output.State = LifecycleCIStateUnattributable
		case errors.Is(err, forge.ErrCICheckContextMismatch),
			errors.Is(err, forge.ErrCIWrongProvider),
			errors.Is(err, forge.ErrCIWrongRepository):
			output.State = LifecycleCIStateMismatch
		default:
			return output, fmt.Errorf("lifecycle ci: ingest result: %s", a.redactReason(err.Error()))
		}
		output.Detail = a.redactReason(err.Error())
		return output, nil
	}
	output.Accepted = true
	output.State = string(record.Result.Conclusion)
	output.Detail = "authenticated result stored for " + record.Result.Commit
	return output, nil
}

// LifecycleDecisionPollInput asks the activity to read provider decisions for
// the published review target.
type LifecycleDecisionPollInput struct {
	ChangeID string `json:"change_id"`
}

// LifecycleDecisionPollOutput lists durable approval records the workflow may
// now apply. Refusals are evidence of why a provider fact did not become
// authority.
type LifecycleDecisionPollOutput struct {
	Configured  bool     `json:"configured"`
	ApprovalIDs []string `json:"approval_ids,omitempty"`
	Refusals    []string `json:"refusals,omitempty"`
}

// PollReviewDecisions reads provider reviews for the published pull request and
// maps only a provider-verified human decision with a forge-resolved repository
// permission onto a durable, digest-bound ApprovalRecord.
func (a *ChangeLifecycleActivities) PollReviewDecisions(ctx context.Context, in LifecycleDecisionPollInput) (LifecycleDecisionPollOutput, error) {
	output := LifecycleDecisionPollOutput{}
	if a.delivery.Forge == nil {
		return output, nil
	}
	output.Configured = true
	caps := a.delivery.Forge.Capabilities()
	if err := a.requireForgeOperation("review reads", caps.ReadReviews); err != nil {
		return output, err
	}
	if err := a.requireForgeOperation("permission reads", caps.ReadPermission); err != nil {
		return output, err
	}
	change, err := a.loadChange(in.ChangeID)
	if err != nil {
		return output, err
	}
	if change.Lifecycle.State != LifecycleReview {
		// Decisions are only read while the change waits at REVIEW; outside it
		// the poll is an idempotent no-op.
		return output, nil
	}
	triageStore, err := NewRiskTriageStore(a.artifacts.Root())
	if err != nil {
		return output, err
	}
	triage, err := triageStore.Load(in.ChangeID)
	if err != nil {
		return output, fmt.Errorf("lifecycle decisions: load risk triage: %w", err)
	}
	if triage.Enforced == nil {
		return output, errors.New("lifecycle decisions: the enforceable risk tier has not been computed")
	}
	publication, err := readLifecyclePublication(a.artifacts.Root(), in.ChangeID)
	if err != nil {
		return output, err
	}
	if publication.PullRequestNumber <= 0 {
		return output, errors.New("lifecycle decisions: the change has no published pull request")
	}
	if strings.TrimSpace(publication.HeadSHA) != strings.TrimSpace(triage.Head) {
		output.Refusals = append(output.Refusals,
			fmt.Sprintf("the review-surface head %q is not the published head %q; no provider decision is read", publication.HeadSHA, triage.Head))
		return output, nil
	}
	requiredPermission := a.requiredPermission()
	reviews, err := a.delivery.Forge.ReadReviews(ctx, forge.ReviewQuery{
		Repository:        publication.Repository,
		PullRequestNumber: publication.PullRequestNumber,
		ExpectedHead:      publication.HeadSHA,
		MinimumPermission: requiredPermission,
	})
	if err != nil {
		return output, fmt.Errorf("lifecycle decisions: read provider reviews: %s", a.redactReason(err.Error()))
	}
	approvals, err := NewApprovalStore(a.artifacts.Root())
	if err != nil {
		return output, err
	}
	now := time.Now().UTC()
	for _, review := range reviews {
		if !review.Decision.Decides() || review.Superseded {
			continue
		}
		refusal, permissionFact := a.forgeReviewRefusal(ctx, review, triage, publication, requiredPermission, now)
		if refusal != "" {
			output.Refusals = append(output.Refusals, refusal)
			// A refusal is durable evidence of why a provider fact did not
			// become authority; an activity result alone would be gone after
			// the poll returned.
			if err := a.recordProviderReviewRefusal(triage, publication, review, refusal); err != nil {
				return output, err
			}
			continue
		}
		record := lifecycleForgeApproval(review, triage, permissionFact.Permission, now)
		if existing, err := approvals.Load(record.ChangeID, record.ApprovalID); err == nil {
			// A decision the workflow already applied, or one the store has
			// invalidated, must not be re-emitted on every poll: re-applying a
			// refused approval would append a duplicate REFUSED audit entry on
			// each pass.
			if containsAcceptedApproval(triage.AcceptedApprovals, existing.ApprovalID) {
				continue
			}
			state, _, stateErr := approvals.State(existing.ChangeID, existing.ApprovalID, now)
			if stateErr != nil {
				return output, stateErr
			}
			if state != ApprovalStateCurrent {
				continue
			}
			output.ApprovalIDs = append(output.ApprovalIDs, existing.ApprovalID)
			continue
		} else if !errors.Is(err, ErrApprovalNotFound) {
			return output, err
		}
		submitted, err := SubmitLifecycleApproval(ctx, approvals, a.signaler, record)
		if err != nil {
			// A duplicate record written by a concurrent poll is idempotent: it
			// already exists with identical content, so use it.
			if _, loadErr := approvals.Load(record.ChangeID, record.ApprovalID); loadErr == nil {
				output.ApprovalIDs = append(output.ApprovalIDs, record.ApprovalID)
				continue
			}
			return output, err
		}
		output.ApprovalIDs = append(output.ApprovalIDs, submitted.ApprovalID)
	}
	return output, nil
}

// forgeReviewRefusal returns why one provider review cannot become approval
// authority, or an empty string when it can. Every check re-reads the durable
// binding and the provider permission fact; a review's own Verified flag is
// necessary but never sufficient.
func (a *ChangeLifecycleActivities) forgeReviewRefusal(ctx context.Context, review forge.Review, triage RiskTriageRecord, publication LifecyclePublicationRecord, requiredPermission string, now time.Time) (string, forge.PermissionFact) {
	if review.Provider != "" && review.Provider != a.delivery.Forge.Name() {
		return fmt.Sprintf("review %s is from provider %q, not the configured %q", review.ReviewID, review.Provider, a.delivery.Forge.Name()), forge.PermissionFact{}
	}
	if review.Repository != "" && review.Repository != publication.Repository {
		return fmt.Sprintf("review %s is for repository %q, not the published %q", review.ReviewID, review.Repository, publication.Repository), forge.PermissionFact{}
	}
	if review.PullRequestNumber != 0 && review.PullRequestNumber != publication.PullRequestNumber {
		return fmt.Sprintf("review %s is for pull request %d, not the published %d", review.ReviewID, review.PullRequestNumber, publication.PullRequestNumber), forge.PermissionFact{}
	}
	if !strings.EqualFold(strings.TrimSpace(review.AccountType), ApprovalAccountUser) {
		return fmt.Sprintf("review %s by %q is not a provider-verified human account", review.ReviewID, review.Actor), forge.PermissionFact{}
	}
	if !review.Verified {
		reason := strings.TrimSpace(review.UnverifiedReason)
		if reason == "" {
			reason = "the provider did not verify the review"
		}
		return fmt.Sprintf("review %s by %q is not verified: %s", review.ReviewID, review.Actor, reason), forge.PermissionFact{}
	}
	if review.HeadSHA != triage.Head {
		return fmt.Sprintf("review %s by %q is for head %q, not the published head %q", review.ReviewID, review.Actor, review.HeadSHA, triage.Head), forge.PermissionFact{}
	}
	if strings.TrimSpace(review.Actor) == "" {
		return fmt.Sprintf("review %s has no attributable actor", review.ReviewID), forge.PermissionFact{}
	}
	fact, err := a.delivery.Forge.ReadPermission(ctx, forge.PermissionQuery{
		Repository:        publication.Repository,
		Actor:             review.Actor,
		MinimumPermission: requiredPermission,
	})
	if err != nil {
		return fmt.Sprintf("review %s by %q: provider permission read failed: %s", review.ReviewID, review.Actor, a.redactReason(err.Error())), forge.PermissionFact{}
	}
	if !fact.Verified {
		return fmt.Sprintf("review %s by %q: the provider did not verify repository permission", review.ReviewID, review.Actor), forge.PermissionFact{}
	}
	if !strings.EqualFold(strings.TrimSpace(fact.AccountType), ApprovalAccountUser) {
		return fmt.Sprintf("review %s by %q: repository actor is not a human account", review.ReviewID, review.Actor), forge.PermissionFact{}
	}
	if !fact.MeetsRequirement || !forge.MeetsRepositoryPermission(fact.Permission, requiredPermission) {
		return fmt.Sprintf("review %s by %q: repository permission %q is below the required %q", review.ReviewID, review.Actor, fact.Permission, requiredPermission), forge.PermissionFact{}
	}
	if !now.Before(review.SubmittedAt) {
		return "", fact
	}
	return fmt.Sprintf("review %s by %q is future dated", review.ReviewID, review.Actor), forge.PermissionFact{}
}

// lifecycleForgeApproval maps one verified provider review onto a durable
// approval record. The approval id is deterministic from the provider review,
// so a retried poll converges on one record.
func lifecycleForgeApproval(review forge.Review, triage RiskTriageRecord, permission string, now time.Time) ApprovalRecord {
	approvedAt := review.SubmittedAt.UTC()
	if approvedAt.IsZero() || approvedAt.After(now) {
		approvedAt = now
	}
	decision := ApprovalDecisionApprove
	if review.Decision == forge.ReviewReject {
		decision = ApprovalDecisionReject
	}
	sum := sha256.Sum256([]byte("esf-forge-review\x00" + review.Provider + "\x00" + review.Repository + "\x00" + review.ReviewID))
	nonce := hex.EncodeToString(sum[:16])
	return ApprovalRecord{
		ApprovalID:         lifecycleApprovalID(LifecycleApprovalChannelForge, triage.ChangeID, review.Actor, review.ReviewID, string(decision)),
		ChangeID:           triage.ChangeID,
		Decision:           decision,
		Actor:              identityActorForProvider(review.Actor),
		AccountType:        ApprovalAccountUser,
		Permission:         firstNonEmptyTrimmed(permission, PermissionWrite),
		PermissionVerified: true,
		Channel:            LifecycleApprovalChannelForge,
		ArtifactDigest:     triage.ArtifactDigest,
		ApprovedHead:       triage.Head,
		SpecHash:           triage.SpecDigest,
		PolicyDigest:       triage.PolicyDigest,
		Tier:               triage.Enforced.Tier,
		DeploymentTarget:   triage.DeploymentTarget,
		Nonce:              nonce,
		Reason:             "provider-verified review " + review.ReviewID,
		CreatedAt:          now,
		ApprovedAt:         approvedAt,
	}
}

// recordProviderReviewRefusal writes one provider-review refusal into the
// change's durable audit trail. The write is idempotent per review and reason,
// so a poll that keeps seeing the same refused review does not duplicate the
// evidence.
func (a *ChangeLifecycleActivities) recordProviderReviewRefusal(triage RiskTriageRecord, publication LifecyclePublicationRecord, review forge.Review, reason string) error {
	actionID := "forge-review:" + firstNonEmptyTrimmed(review.ReviewID, review.Actor+"-"+string(review.Decision))
	reason = a.redactReason(reason)
	if strings.TrimSpace(actionID) == "forge-review:" {
		actionID = "forge-review:unidentified"
	}
	entries, err := ReadChangeAudit(a.artifacts.Root(), triage.ChangeID)
	if err != nil {
		return fmt.Errorf("lifecycle decisions: read change audit: %w", err)
	}
	for _, entry := range entries {
		if entry.ActionID == actionID && entry.Outcome == AuditOutcomeRefused && entry.Error == reason {
			return nil
		}
	}
	entry := AuditEntry{
		Action:         AuditApprove,
		ActorID:        review.Actor,
		ActorSource:    identity.SourceForge,
		Verified:       review.Verified,
		Channel:        LifecycleApprovalChannelForge,
		ArtifactDigest: triage.ArtifactDigest,
		PolicyDigest:   triage.PolicyDigest,
		ActionID:       actionID,
		Outcome:        AuditOutcomeRefused,
		Error:          reason,
		Detail: map[string]any{
			"provider_review_refusal": true,
			"review_id":               review.ReviewID,
			"review_decision":         string(review.Decision),
			"repository":              publication.Repository,
			"pull_request":            publication.PullRequestNumber,
			"published_head":          publication.HeadSHA,
		},
	}
	if err := AppendChangeAudit(a.artifacts.Root(), triage.ChangeID, entry, a.redactor); err != nil {
		return fmt.Errorf("lifecycle decisions: record provider review refusal: %w", err)
	}
	return nil
}

// identityActorForProvider marks the provider-verified actor. The permission
// fact, not this marker, is what the approval core re-checks.
func identityActorForProvider(actor string) identity.Actor {
	return identity.Actor{ID: actor, Source: identity.SourceForge, Verified: true}
}

// lifecycleApprovalID derives the deterministic approval identity for one
// provider fact.
func lifecycleApprovalID(channel, changeID, actor, factID, decision string) string {
	sum := sha256.Sum256([]byte("esf-lifecycle-approval\x00" + channel + "\x00" + changeID + "\x00" + actor + "\x00" + factID + "\x00" + decision))
	return "approval-" + hex.EncodeToString(sum[:12])
}

// LifecycleChatDecisionInput is the Teams decision seam. The inbound HTTP
// surface verifies the card and tenant with chat.Teams.VerifyAction and passes
// the verified decision here; this activity resolves repository permission
// through the forge adapter before any approval record exists.
type LifecycleChatDecisionInput struct {
	ChangeID string                `json:"change_id"`
	Decision chat.VerifiedDecision `json:"decision"`
}

// LifecycleChatDecisionOutput reports whether the decision became authority.
type LifecycleChatDecisionOutput struct {
	Configured bool   `json:"configured"`
	Recorded   bool   `json:"recorded"`
	Refused    bool   `json:"refused,omitempty"`
	ApprovalID string `json:"approval_id,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// RecordChatDecision maps a verified Teams decision onto a durable approval
// bound to the same artifact, head, spec and policy as a forge approval. The
// Teams adapter's RepositoryPermissionVerified is never trusted: the forge
// adapter must resolve the linked login's permission.
func (a *ChangeLifecycleActivities) RecordChatDecision(ctx context.Context, in LifecycleChatDecisionInput) (LifecycleChatDecisionOutput, error) {
	output := LifecycleChatDecisionOutput{}
	if a.delivery.Chat == nil {
		return output, nil
	}
	output.Configured = true
	decision := in.Decision
	refuse := func(reason string) (LifecycleChatDecisionOutput, error) {
		output.Refused = true
		output.Reason = a.redactReason(reason)
		return output, nil
	}
	if decision.Channel != chat.ChannelTeams {
		return refuse("the decision did not arrive through the Teams channel")
	}
	if !decision.Decision.Valid() {
		return refuse("the Teams decision is not approve or reject")
	}
	if !decision.Actor.HumanApprovalEligible() {
		return refuse("the Teams decision actor is not a provider-verified human")
	}
	if !strings.EqualFold(strings.TrimSpace(decision.AccountType), chat.AccountTypeUser) {
		return refuse("the Teams decision actor is not a human account")
	}
	now := time.Now().UTC()
	if !decision.ExpiresAt.IsZero() && !now.Before(decision.ExpiresAt) {
		return refuse("the Teams card has expired")
	}
	approvals, err := NewApprovalStore(a.artifacts.Root())
	if err != nil {
		return output, err
	}
	approvalID := lifecycleApprovalID(LifecycleApprovalChannelTeams, in.ChangeID, decision.Actor.ID, decision.Nonce, string(decision.Decision))
	// A retried ingress call after the record was written and even after it was
	// applied converges on the existing authorization. The decision is still
	// re-signaled: the durable record is written before the transport signal,
	// so a first attempt whose signal failed must not leave the workflow
	// waiting for a decision the store already holds.
	if _, err := approvals.Load(in.ChangeID, approvalID); err == nil {
		output.Recorded = true
		output.ApprovalID = approvalID
		// A decision the workflow already consumed has left REVIEW. Re-signaling
		// a closed execution is not needed and its transport error must not turn
		// a successful decision into a failure.
		change, err := a.loadChange(in.ChangeID)
		if err != nil {
			return output, err
		}
		if change.Lifecycle.State != LifecycleReview {
			return output, nil
		}
		if err := a.signaler.SignalWorkflow(
			ctx,
			LifecycleWorkflowIDForChange(in.ChangeID),
			"",
			LifecycleSignalName,
			LifecycleActionSignal{ActionID: approvalID},
		); err != nil {
			return output, fmt.Errorf("lifecycle approval %q is recorded but was not delivered: %w", approvalID, err)
		}
		return output, nil
	} else if !errors.Is(err, ErrApprovalNotFound) {
		return output, err
	}
	change, err := a.loadChange(in.ChangeID)
	if err != nil {
		return output, err
	}
	if change.Lifecycle.State != LifecycleReview {
		return refuse(fmt.Sprintf("the change is in %q, not the review state", change.Lifecycle.State))
	}
	triageStore, err := NewRiskTriageStore(a.artifacts.Root())
	if err != nil {
		return output, err
	}
	triage, err := triageStore.Load(in.ChangeID)
	if err != nil {
		return output, fmt.Errorf("lifecycle chat decision: load risk triage: %w", err)
	}
	if triage.Enforced == nil {
		return refuse("the enforceable risk tier has not been computed")
	}
	if mismatch := chatBindingProblem(decision.Binding, triage); mismatch != "" {
		return refuse(mismatch)
	}
	if a.delivery.Forge == nil {
		return refuse("no forge adapter is configured to resolve the linked login's repository permission")
	}
	publication, err := readLifecyclePublication(a.artifacts.Root(), in.ChangeID)
	if err != nil {
		if errors.Is(err, ErrLifecyclePublicationNotFound) {
			return refuse("the change has no published review target to resolve the linked login's permission against")
		}
		return refuse("the published review target could not be read: " + a.redactReason(err.Error()))
	}
	if strings.TrimSpace(publication.HeadSHA) != strings.TrimSpace(triage.Head) {
		return refuse("the published review head is not the current review target")
	}
	requiredPermission := a.requiredPermission()
	fact, err := a.delivery.Forge.ReadPermission(ctx, forge.PermissionQuery{
		// The provider repository slug, not the intake clone URL, is the
		// identity a permission read is keyed by.
		Repository:        publication.Repository,
		Actor:             decision.Actor.ID,
		MinimumPermission: requiredPermission,
	})
	if err != nil {
		return refuse("provider permission read failed: " + a.redactReason(err.Error()))
	}
	if !fact.Verified || !fact.MeetsRequirement || !strings.EqualFold(strings.TrimSpace(fact.AccountType), ApprovalAccountUser) ||
		!forge.MeetsRepositoryPermission(fact.Permission, requiredPermission) {
		return refuse(fmt.Sprintf("the linked login %q does not hold the required repository permission %q", decision.Actor.ID, requiredPermission))
	}
	approvedAt := decision.VerifiedAt.UTC()
	if approvedAt.IsZero() || approvedAt.After(now) {
		approvedAt = now
	}
	record := ApprovalRecord{
		ApprovalID:         approvalID,
		ChangeID:           in.ChangeID,
		Decision:           mapChatDecision(decision.Decision),
		Actor:              decision.Actor,
		AccountType:        ApprovalAccountUser,
		Permission:         fact.Permission,
		PermissionVerified: true,
		Channel:            LifecycleApprovalChannelTeams,
		ArtifactDigest:     triage.ArtifactDigest,
		ApprovedHead:       triage.Head,
		SpecHash:           triage.SpecDigest,
		PolicyDigest:       triage.PolicyDigest,
		Tier:               triage.Enforced.Tier,
		DeploymentTarget:   triage.DeploymentTarget,
		Nonce:              decision.Nonce,
		Reason:             "verified Microsoft Teams decision by linked login " + decision.Actor.ID,
		CreatedAt:          now,
		ApprovedAt:         approvedAt,
		ExpiresAt:          decision.ExpiresAt.UTC(),
	}
	submitted, err := SubmitLifecycleApproval(ctx, approvals, a.signaler, record)
	if err != nil {
		return output, err
	}
	output.Recorded = true
	output.ApprovalID = submitted.ApprovalID
	return output, nil
}

// chatBindingProblem compares a verified Teams card binding with the durable
// triage record.
func chatBindingProblem(binding chat.Binding, triage RiskTriageRecord) string {
	if binding.ChangeID != triage.ChangeID {
		return "the Teams card names a different change"
	}
	if binding.ArtifactDigest != triage.ArtifactDigest {
		return "the Teams card is bound to a different artifact digest"
	}
	if binding.ApprovedHead != triage.Head {
		return "the Teams card is bound to a different approved head"
	}
	if binding.PolicyDigest != triage.PolicyDigest {
		return "the Teams card is bound to a different policy digest"
	}
	if triage.Enforced != nil && triage.Enforced.RequiresSpec && binding.SpecHash != triage.SpecDigest {
		return "the Teams card is bound to a different spec hash"
	}
	if binding.SpecHash != "" && binding.SpecHash != triage.SpecDigest {
		return "the Teams card is bound to a different spec hash"
	}
	if target := strings.TrimSpace(triage.DeploymentTarget); target != "" && binding.DeploymentTarget != target {
		return "the Teams card is bound to a different deployment target"
	}
	return ""
}

func mapChatDecision(decision chat.Decision) ApprovalDecision {
	if decision == chat.DecisionReject {
		return ApprovalDecisionReject
	}
	return ApprovalDecisionApprove
}

// LifecycleBundleWritebackInput is the U9 seam: the signed-bundle digest is
// written into the published pull-request evidence block after completion.
type LifecycleBundleWritebackInput struct {
	ChangeID     string `json:"change_id"`
	BundleDigest string `json:"bundle_digest"`
}

// LifecycleBundleWritebackOutput reports the writeback.
type LifecycleBundleWritebackOutput struct {
	Configured        bool   `json:"configured"`
	Written           bool   `json:"written"`
	Recorded          bool   `json:"recorded,omitempty"`
	PullRequestNumber int    `json:"pull_request_number,omitempty"`
	BundleDigest      string `json:"bundle_digest,omitempty"`
}

// WritebackBundleDigest writes the final signed-bundle digest back into the
// published evidence block. The bundle writer lands in U9; this activity is the
// seam it calls and is a metadata-only no-op when no forge surface exists.
func (a *ChangeLifecycleActivities) WritebackBundleDigest(ctx context.Context, in LifecycleBundleWritebackInput) (LifecycleBundleWritebackOutput, error) {
	output := LifecycleBundleWritebackOutput{}
	if strings.TrimSpace(in.BundleDigest) == "" {
		return output, errors.New("lifecycle bundle writeback: bundle digest is required")
	}
	if !lifecycleDigestPattern.MatchString(strings.TrimSpace(in.BundleDigest)) {
		return output, errors.New("lifecycle bundle writeback: bundle digest must be a sha256:<hex> digest")
	}
	record, err := readLifecyclePublication(a.artifacts.Root(), in.ChangeID)
	if err != nil {
		if errors.Is(err, ErrLifecyclePublicationNotFound) && a.delivery.Forge == nil {
			// No review surface was published: there is nothing to write back.
			return output, nil
		}
		return output, err
	}
	output.PullRequestNumber = record.PullRequestNumber
	if record.BundleDigest == in.BundleDigest && record.BundleWritten {
		output.Recorded = true
		output.Written = true
		output.BundleDigest = in.BundleDigest
		return output, nil
	}
	if a.delivery.Forge != nil {
		if err := a.requireForgeOperation("evidence writeback", a.delivery.Forge.Capabilities().WritebackEvidence); err != nil {
			return output, err
		}
		output.Configured = true
		if _, err := a.delivery.Forge.WritebackEvidence(ctx, forge.EvidenceWriteback{
			Repository:        record.Repository,
			PullRequestNumber: record.PullRequestNumber,
			ChangeID:          in.ChangeID,
			BundleDigest:      in.BundleDigest,
		}); err != nil {
			return output, fmt.Errorf("lifecycle bundle writeback: %s", a.redactReason(err.Error()))
		}
		output.Written = true
	}
	record.BundleDigest = in.BundleDigest
	record.BundleWritten = output.Written
	record.BundleWrittenAt = time.Now().UTC()
	record.UpdatedAt = record.BundleWrittenAt
	if err := writeLifecyclePublication(a.artifacts.Root(), record); err != nil {
		return output, err
	}
	output.Recorded = true
	output.BundleDigest = in.BundleDigest
	return output, nil
}
