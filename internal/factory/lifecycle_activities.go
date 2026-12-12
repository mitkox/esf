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
// Merge and deploy are receipted here too: the merge gate and the deploy path
// write a durable operation receipt before an external effect, reconcile an
// ambiguous answer by operation id, and never treat an adapter acceptance as
// proof. The bundle-digest writeback seam is exposed for U9's signed evidence
// bundle.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/deploy"
	"github.com/mitkox/esf/internal/evidence"
	artifacts "github.com/mitkox/esf/internal/factoryartifacts"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/identity"
	"github.com/mitkox/esf/internal/repository"
	"github.com/mitkox/esf/internal/verification"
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
	// Deploy is the optional deploy/rollback surface. Nil means no deploy
	// target is configured: a verified merge keeps the pre-U8 behavior and
	// stops at MERGED without dispatching anything.
	Deploy *LifecycleDeployOptions
	// Evidence is the optional signed change evidence surface. Nil writes no
	// bundle and keeps the pre-U9 completion behavior; a configured surface
	// fails closed when its key or a projection is unusable.
	Evidence *LifecycleEvidenceOptions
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
	// A required check stays bound to this review across worker restarts.
	// Older publications have neither field and use the configured check.
	CIProvider     string `json:"ci_provider,omitempty"`
	CICheckContext string `json:"ci_check_context,omitempty"`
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

// publicationCI refuses a worker configuration that would drop or replace
// the authenticated check required when the review was published.
func (a *ChangeLifecycleActivities) publicationCI(publication LifecyclePublicationRecord) (LifecycleCIReader, error) {
	reader := a.ciReader()
	if publication.CIProvider != "" || publication.CICheckContext != "" {
		if reader == nil || publication.CIProvider != reader.Name() || publication.CICheckContext != a.ciCheckContext() {
			return nil, fmt.Errorf("required CI check %q from %q is no longer configured", publication.CICheckContext, publication.CIProvider)
		}
	}
	if reader == nil && a.delivery.CI != nil {
		return nil, errors.New("the configured CI provider has no result reader")
	}
	return reader, nil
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
	reader, err := a.publicationCI(record)
	if err != nil {
		return output, fmt.Errorf("lifecycle publication: %w", err)
	}
	if reader != nil {
		record.CIProvider = reader.Name()
		record.CICheckContext = a.ciCheckContext()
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
	if len(a.cfg.Orders.Repositories) != 0 {
		if _, err := a.loadChange(in.ChangeID); err != nil {
			return output, err
		}
	}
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
// current published head. A missing required check cannot become optional
// when a different worker takes over.
func (a *ChangeLifecycleActivities) ReadCIResult(_ context.Context, in LifecycleCIReadInput) (LifecycleCIReadOutput, error) {
	var output LifecycleCIReadOutput
	triageStore, err := NewRiskTriageStore(a.artifacts.Root())
	if err != nil {
		return output, err
	}
	triage, err := triageStore.Load(in.ChangeID)
	if err != nil {
		return output, fmt.Errorf("lifecycle ci: load risk triage: %w", err)
	}
	publication, err := readLifecyclePublication(a.artifacts.Root(), in.ChangeID)
	if err != nil {
		return output, fmt.Errorf("lifecycle ci: load published review: %w", err)
	}
	if triage.PublishedRevision != "" && publication.Revision != triage.PublishedRevision {
		return output, errors.New("lifecycle ci: the published review revision is not current")
	}
	return a.readPublishedCI(publication, strings.TrimSpace(triage.Head))
}

// checkRequiredCI re-reads the same evidence during gate evaluation and
// dispatch. The workflow's earlier success can be superseded during review.
func (a *ChangeLifecycleActivities) checkRequiredCI(publication LifecyclePublicationRecord, head string) error {
	read, err := a.readPublishedCI(publication, head)
	if err != nil {
		return err
	}
	switch read.State {
	case LifecycleCIStateSuccess, LifecycleCIStateUnconfigured:
		return nil
	default:
		return fmt.Errorf("required CI check %q did not clear the merge gate: %s", read.CheckContext, firstNonEmptyTrimmed(read.Detail, read.Conclusion, read.State))
	}
}

func (a *ChangeLifecycleActivities) readPublishedCI(publication LifecyclePublicationRecord, head string) (LifecycleCIReadOutput, error) {
	output := LifecycleCIReadOutput{Commit: head, CheckContext: publication.CICheckContext}
	reader, err := a.publicationCI(publication)
	if err != nil {
		output.State = LifecycleCIStateUnavailable
		output.Detail = err.Error()
		return output, nil
	}
	if reader == nil {
		return LifecycleCIReadOutput{State: LifecycleCIStateUnconfigured}, nil
	}
	output.Configured = true
	output.CheckContext = a.ciCheckContext()
	if head == "" || publication.Repository == "" || publication.HeadSHA != head {
		output.State = LifecycleCIStateStale
		output.Detail = "the published review does not identify the current repository and head"
		return output, nil
	}

	records, err := reader.ListRecords()
	if err != nil {
		return output, fmt.Errorf("lifecycle ci: list results: %w", err)
	}
	match := selectCIResult(records, reader.Name(), forge.CIExpectation{
		Repository: publication.Repository, Commit: head, CheckContext: output.CheckContext,
	})
	current := match.current
	if current == nil {
		if match.staleCommit != "" {
			output.State = LifecycleCIStateStale
			output.Detail = fmt.Sprintf("the recorded CI result is for commit %s, not the current head %s", match.staleCommit, head)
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

type ciResultMatch struct {
	current           *forge.CIResultRecord
	staleCommit       string
	foreignRepository string
}

// Review, merge and signed evidence must select the same authenticated check.
// The provider timestamp orders runs. Tied observations cannot prove success
// when any of them reports a non-passing conclusion.
func selectCIResult(records []forge.CIResultRecord, provider string, expected forge.CIExpectation) ciResultMatch {
	var match ciResultMatch
	for index := range records {
		r := records[index].Result
		if r.Provider != provider || r.CheckContext != expected.CheckContext {
			continue
		}
		if r.Repository != expected.Repository {
			if r.Commit == expected.Commit {
				match.foreignRepository = r.Repository
			}
			continue
		}
		if r.Commit != expected.Commit {
			match.staleCommit = max(match.staleCommit, r.Commit)
			continue
		}
		current := match.current
		if current == nil || r.ObservedAt.After(current.Result.ObservedAt) ||
			(r.ObservedAt.Equal(current.Result.ObservedAt) && current.Result.Conclusion == forge.CIConclusionSuccess && r.Conclusion != forge.CIConclusionSuccess) {
			match.current = &records[index]
		}
	}
	return match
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

// PollReviewDecisions recovers unsignaled Teams decisions and reads provider
// reviews for the published pull request.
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
	approvals, err := NewApprovalStore(a.artifacts.Root())
	if err != nil {
		return output, err
	}
	now := time.Now().UTC()
	// A Teams decision already has a verified permission and a durable
	// binding. Deliver its ID even if the optional Temporal signal was lost
	// or the forge cannot currently list reviews. ApplyLifecycleDecision
	// rechecks the binding under the change lock before accepting it.
	if publication.TeamsNonce != "" {
		record, err := findTeamsApproval(approvals, in.ChangeID, publication.TeamsNonce)
		if err != nil && !errors.Is(err, ErrApprovalNotFound) {
			return output, err
		}
		if err == nil && !containsAcceptedApproval(triage.AcceptedApprovals, record.ApprovalID) {
			state, _, err := approvals.State(in.ChangeID, record.ApprovalID, now)
			if err != nil {
				return output, err
			}
			if state == ApprovalStateCurrent || state == ApprovalStateConsumed {
				output.ApprovalIDs = append(output.ApprovalIDs, record.ApprovalID)
			}
		}
	}
	requiredPermission := a.requiredPermission()
	reviews, err := a.delivery.Forge.ReadReviews(ctx, forge.ReviewQuery{
		Repository:        publication.Repository,
		PullRequestNumber: publication.PullRequestNumber,
		ExpectedHead:      publication.HeadSHA,
		MinimumPermission: requiredPermission,
	})
	if err != nil {
		if len(output.ApprovalIDs) > 0 {
			output.Refusals = append(output.Refusals, "provider reviews unavailable: "+a.redactReason(err.Error()))
			return output, nil
		}
		return output, fmt.Errorf("lifecycle decisions: read provider reviews: %s", a.redactReason(err.Error()))
	}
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
	// Both buttons and all recipients share one Teams card nonce. Using only
	// that fact lets ApprovalStore.Append atomically claim the card across
	// workers, including when the adapter's nonce cache is process-local.
	if channel == LifecycleApprovalChannelTeams {
		actor, decision = "", ""
	}
	sum := sha256.Sum256([]byte("esf-lifecycle-approval\x00" + channel + "\x00" + changeID + "\x00" + actor + "\x00" + factID + "\x00" + decision))
	return "approval-" + hex.EncodeToString(sum[:12])
}

// Earlier approval IDs also included the actor and decision. Those records
// still consume the original card, even when expired or already applied.
func findTeamsApproval(store *ApprovalStore, changeID, nonce string) (ApprovalRecord, error) {
	record, err := store.Load(changeID, lifecycleApprovalID(LifecycleApprovalChannelTeams, changeID, "", nonce, ""))
	if !errors.Is(err, ErrApprovalNotFound) {
		return record, err
	}
	records, err := store.List(changeID)
	if err != nil {
		return ApprovalRecord{}, err
	}
	for _, prior := range records {
		if prior.Channel == LifecycleApprovalChannelTeams && prior.Nonce == nonce {
			if record.ApprovalID != "" {
				return ApprovalRecord{}, errors.New("lifecycle chat decision: multiple approvals exist for the same Teams card")
			}
			record = prior
		}
	}
	if record.ApprovalID != "" {
		return record, nil
	}
	return ApprovalRecord{}, ErrApprovalNotFound
}

// LifecycleChatDecisionInput is the Teams decision seam. The inbound HTTP
// surface passes the verified card to this activity in the VerifyAndRecordAction
// callback. Repository permission is resolved before recording the decision.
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
	if strings.TrimSpace(decision.Nonce) == "" {
		return refuse("the Teams decision does not identify a card")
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
	if existing, err := findTeamsApproval(approvals, in.ChangeID, decision.Nonce); err == nil {
		if existing.Actor.ID != decision.Actor.ID || existing.Decision != mapChatDecision(decision.Decision) ||
			existing.Channel != decision.Channel || existing.Nonce != decision.Nonce ||
			existing.ChangeID != decision.Binding.ChangeID || existing.ArtifactDigest != decision.Binding.ArtifactDigest ||
			existing.ApprovedHead != decision.Binding.ApprovedHead || existing.PolicyDigest != decision.Binding.PolicyDigest ||
			existing.SpecHash != decision.Binding.SpecHash || existing.DeploymentTarget != decision.Binding.DeploymentTarget {
			return refuse("the Teams card was already used for a different decision")
		}
		approvalID = existing.ApprovalID
		output.Recorded = true
		output.ApprovalID = approvalID
		// A multi-approval review can still be open after consuming this
		// decision. Only wake the workflow for an unconsumed, current record.
		change, err := a.loadChange(in.ChangeID)
		if err != nil {
			return output, err
		}
		if change.Lifecycle.State != LifecycleReview {
			return output, nil
		}
		state, _, err := approvals.State(in.ChangeID, approvalID, now)
		if err != nil || state != ApprovalStateCurrent {
			return output, err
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
	if publication.TeamsNonce != decision.Nonce {
		return refuse("the Teams decision does not match the published card")
	}
	requiredPermission := a.requiredPermission()
	policyPermission := firstNonEmptyTrimmed(triage.Policy.RequiredPermission, DefaultRiskPolicyPermission)
	if repositoryPermissionRank(policyPermission) > repositoryPermissionRank(requiredPermission) {
		requiredPermission = policyPermission
	}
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
	if fact.Provider != a.delivery.Forge.Name() || fact.Repository != publication.Repository || fact.Actor != decision.Actor.ID ||
		!fact.Verified || !fact.MeetsRequirement || !strings.EqualFold(strings.TrimSpace(fact.AccountType), ApprovalAccountUser) ||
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
	// Appending claims the card for every recipient. Reject an ineligible
	// actor before that claim, then recheck on apply under the change lock.
	if problem, _ := approvalBindingProblem(record, change, triage, time.Now().UTC()); problem != "" {
		return refuse(problem)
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
	if len(a.cfg.Orders.Repositories) != 0 {
		if _, err := a.loadChange(in.ChangeID); err != nil {
			return output, err
		}
	}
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

// ── Deploy, rollback and the deployment receipt (U8) ────────────────────────
//
// A deploy is an external mutation with the same discipline as a merge: a
// deterministic operation id is the idempotency key, a durable receipt is
// written before dispatch, an ambiguous answer is reconciled by operation id
// before any retry, and completion requires the factory's own independent
// observation of the deployed revision, an advanced generation and a healthy
// target. A 2xx, an adapter claim or a lost response is never completion.
//
// The records live beside the change documents under <artifact root>/changes/
// deploy. They are the authoritative deploy evidence; a receipt is only written
// as verified after the factory observed the target itself.

// DeployStage is the durable stage label on every deploy and rollback record.
const DeployStage = "deploy"

// Deploy outcome names. The activity classifies an outcome; the workflow maps it
// onto one lifecycle state.
const (
	// DeployOutcomeDisabled reports that no deploy surface is configured. A
	// verified merge keeps the pre-U8 behavior and stops at MERGED.
	DeployOutcomeDisabled = "deploy-disabled"
	// DeployOutcomeAlreadyComplete reports a change that already reached a
	// terminal or rework state; nothing is dispatched again.
	DeployOutcomeAlreadyComplete = "already-complete"
	// DeployOutcomeMergedNoDeploy is the explicit completion of a target with
	// no deploy step (R37).
	DeployOutcomeMergedNoDeploy = "merged-no-deploy"
	// DeployOutcomeRefused reports a pre-dispatch refusal. The durable block
	// record carries the typed reason and the change ends BLOCKED.
	DeployOutcomeRefused = "refused"
	// DeployOutcomeDryRun reports the intended operation and receipt recorded
	// without any HTTP call.
	DeployOutcomeDryRun = "dry-run"
	// DeployOutcomeDeploy asks the workflow to dispatch the deploy.
	DeployOutcomeDeploy = "deploy"
	// DeployOutcomeVerify asks the workflow to verify an already-dispatched
	// operation.
	DeployOutcomeVerify = "verify"
	// DeployOutcomeReconcile asks the workflow to reconcile an ambiguous
	// operation by id.
	DeployOutcomeReconcile = "reconcile"
	// DeployOutcomeRollback asks the workflow to run the rollback path for a
	// recorded failure.
	DeployOutcomeRollback = "rollback"
	// DeployOutcomeRework reports a verified rollback that awaits a linked
	// revert or durable deploy block.
	DeployOutcomeRework = "rework"
	// DeployOutcomeAutoDeployRequired reports that the enforceable risk tier is
	// not permitted by the policy's auto_deploy list. The change stays MERGED
	// and an operator must run the audited deploy action.
	DeployOutcomeAutoDeployRequired = "auto-deploy-required"

	// DeployOutcomeDeployed reports a factory-verified deployment.
	DeployOutcomeDeployed = "deployed"
	// DeployOutcomePending reports a bounded pending target. It is not success
	// and not a verification failure (R40).
	DeployOutcomePending = "pending"
	// DeployOutcomeUnverified reports that the independent observation could
	// not be made. It is a bounded blocked state.
	DeployOutcomeUnverified = "unverified"
	// DeployOutcomeAmbiguous reports a lost or ambiguous mutation answer.
	DeployOutcomeAmbiguous = "ambiguous"
	// DeployOutcomeNotApplied reports that reconciliation proved the target
	// never applied the operation.
	DeployOutcomeNotApplied = "not-applied"
	DeployOutcomeFailed     = "failed"
	DeployOutcomeMismatch   = "mismatch"
	DeployOutcomeUnhealthy  = "unhealthy"
	DeployOutcomeSuperseded = "superseded"
)

// Rollback outcome names.
const (
	RollbackOutcomeRolledBack = "rolled-back"
	RollbackOutcomeFailed     = "rollback-failed"
	RollbackOutcomeNotSafe    = "rollback-not-safe"
	RollbackOutcomeSuperseded = "rollback-superseded"
	RollbackOutcomePending    = "rollback-pending"
	RollbackOutcomeUnverified = "rollback-unverified"
	RollbackOutcomeAmbiguous  = "rollback-ambiguous"
	RollbackOutcomeRefused    = "rollback-refused"
	// RollbackOutcomeAbsent reports that no rollback operation was recorded, so
	// a cancellation arrived before the rollback was prepared. It never claims
	// that no external effect happened.
	RollbackOutcomeAbsent = "rollback-absent"
)

// Typed pre-dispatch refusal classes recorded on the durable block record.
const (
	DeployBlockNoPriorBaseline       = "no-prior-baseline"
	DeployBlockNoMergeEvidence       = "no-merge-evidence"
	DeployBlockTargetNotConfigured   = "target-not-configured"
	DeployBlockCapabilityUnavailable = "capability-unavailable"
	DeployBlockEnvironmentMismatch   = "environment-mismatch"
	DeployBlockInvalidRequest        = "invalid-request"
	DeployBlockSuperseded            = "superseded"
	DeployBlockTargetUnavailable     = "target-unavailable"
	DeployBlockNoDeployAdapter       = "no-deploy-adapter"
	DeployBlockTargetNotMerged       = "target-not-merged"
)

// Deployment operation record states.
const (
	DeployOperationPrepared   = "prepared"
	DeployOperationDispatched = "dispatched"
	DeployOperationVerified   = "verified"
	DeployOperationFailed     = "failed"
	DeployOperationPending    = "pending"
	DeployOperationUnverified = "unverified"
	DeployOperationAmbiguous  = "ambiguous"
	DeployOperationNotApplied = "not-applied"
	DeployOperationDryRun     = "dry-run"
)

// Rollback operation record states.
const (
	RollbackOperationPrepared   = "prepared"
	RollbackOperationVerified   = "verified"
	RollbackOperationFailed     = "failed"
	RollbackOperationPending    = "pending"
	RollbackOperationUnverified = "unverified"
	RollbackOperationAmbiguous  = "ambiguous"
	RollbackOperationRefused    = "refused"
)

// maxDeployDetailBytes bounds a redacted diagnostic stored on a deploy
// receipt.
const maxDeployDetailBytes = 512

// maxDeployDispatchAttempts bounds a re-dispatch after reconciliation proved the
// target never applied the operation. A second ambiguous answer is left for
// operator reconciliation; the lifecycle never blinds-retries.
const maxDeployDispatchAttempts = 2

var (
	deployOperationIDPattern    = regexp.MustCompile(`^deploy-[0-9a-f]{16}$`)
	rollbackOperationIDPattern  = regexp.MustCompile(`^rollback-[0-9a-f]{16}$`)
	deploymentClassPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	deploymentIdentifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$`)
	// ErrDeploymentRecordNotFound reports that no durable deploy receipt exists.
	ErrDeploymentRecordNotFound = errors.New("deploy: operation receipt not found")
	// ErrDeploymentRevertNotFound reports that no linked revert or deploy block
	// has been recorded for a change.
	ErrDeploymentRevertNotFound = errors.New("deploy: no linked revert or deploy block is recorded")
	// errDeployNoMergeEvidence reports that a deploy cannot be authorized: the
	// change has no verified merge receipt binding the captured artifact.
	errDeployNoMergeEvidence = errors.New("deploy: no verified merge evidence")
)

// LifecycleDeployTarget is one operator-configured target the activity set can
// dispatch to. It is built only from validated configuration.
type LifecycleDeployTarget struct {
	// Target is the deploy contract's target: name, environment and classes.
	Target deploy.Target
	// Baseline is the operator-recorded prior deployment. The stored verified
	// receipt for the target, when one exists, takes precedence.
	Baseline deploy.DeploymentBaseline
	// Deployer is the adapter. It is nil for a target with no deploy step,
	// which is never dispatched to.
	Deployer deploy.Deployer
}

// LifecycleDeployOptions is the deploy surface of the lifecycle activities.
type LifecycleDeployOptions struct {
	// Targets maps the operator target name to its runtime binding.
	Targets map[string]LifecycleDeployTarget
	// Store is the durable deployment receipt store.
	Store *DeploymentReceiptStore
	// Timeout bounds the workflow's post-dispatch observation window.
	Timeout time.Duration
}

// DeploymentOperationRecord is the durable receipt of one deploy operation. It
// is written before dispatch, updated with every observed fact, and read by the
// verifying and reconciling paths. Exactly one record exists per operation id.
type DeploymentOperationRecord struct {
	ChangeID    string `json:"change_id"`
	Stage       string `json:"stage"`
	OperationID string `json:"operation_id"`
	State       string `json:"state"`
	// Attempts counts dispatch attempts, including a bounded re-dispatch after
	// reconciliation proved the target never applied the operation.
	Attempts int  `json:"attempts"`
	DryRun   bool `json:"dry_run,omitempty"`

	Provider         string                    `json:"provider,omitempty"`
	Repository       string                    `json:"repository,omitempty"`
	Target           deploy.Target             `json:"target"`
	Environment      string                    `json:"environment"`
	Revision         string                    `json:"revision"`
	ArtifactDigest   string                    `json:"artifact_digest"`
	EvidenceDigest   string                    `json:"evidence_digest"`
	Approver         string                    `json:"approver,omitempty"`
	PolicyDigest     string                    `json:"policy_digest"`
	PriorRevision    string                    `json:"prior_revision"`
	PriorGeneration  int64                     `json:"prior_generation"`
	RollbackClass    deploy.RollbackClass      `json:"rollback_class"`
	ExternalDeployID string                    `json:"external_deploy_id,omitempty"`
	FailureClass     string                    `json:"failure_class,omitempty"`
	Detail           string                    `json:"detail,omitempty"`
	Receipt          *deploy.DeploymentReceipt `json:"receipt,omitempty"`

	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	DispatchedAt *time.Time `json:"dispatched_at,omitempty"`
	ObservedAt   *time.Time `json:"observed_at,omitempty"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
}

// Validate rejects an operation record that cannot be authoritative evidence.
func (r DeploymentOperationRecord) Validate() error {
	if err := validateLifecyclePathSegment("change id", r.ChangeID); err != nil {
		return err
	}
	if r.Stage != DeployStage {
		return fmt.Errorf("deploy operation: stage %q is not %q", r.Stage, DeployStage)
	}
	if !deployOperationIDPattern.MatchString(strings.TrimSpace(r.OperationID)) {
		return fmt.Errorf("deploy operation: operation id %q is not a generated deploy operation id", r.OperationID)
	}
	switch r.State {
	case DeployOperationPrepared, DeployOperationDispatched, DeployOperationVerified,
		DeployOperationFailed, DeployOperationPending, DeployOperationUnverified,
		DeployOperationAmbiguous, DeployOperationNotApplied, DeployOperationDryRun:
	default:
		return fmt.Errorf("deploy operation: unknown state %q", r.State)
	}
	if r.CreatedAt.IsZero() {
		return errors.New("deploy operation: created_at is required")
	}
	if err := r.Target.Validate(); err != nil {
		return fmt.Errorf("deploy operation: %w", err)
	}
	if r.State == DeployOperationVerified {
		if r.Receipt == nil {
			return errors.New("deploy operation: a verified operation requires a receipt")
		}
		if err := r.Receipt.Validate(); err != nil {
			return fmt.Errorf("deploy operation: verified receipt: %w", err)
		}
		if r.Receipt.Status != deploy.StatusDeployed {
			return fmt.Errorf("deploy operation: verified receipt status is %q, not deployed", r.Receipt.Status)
		}
		if r.Receipt.OperationID != r.OperationID || r.Receipt.Provider != r.Provider ||
			r.Receipt.Target != r.Target || r.Receipt.Environment != r.Environment ||
			r.Receipt.Revision != r.Revision || r.Receipt.PriorRevision != r.PriorRevision ||
			r.Receipt.PriorGeneration != r.PriorGeneration || r.Receipt.RollbackClass != r.RollbackClass ||
			r.Receipt.ArtifactDigest != r.ArtifactDigest || r.Receipt.EvidenceDigest != r.EvidenceDigest ||
			r.Receipt.PolicyDigest != r.PolicyDigest || r.Receipt.Approver != r.Approver ||
			r.Receipt.ExternalDeployID != r.ExternalDeployID {
			return errors.New("deploy operation: verified receipt does not match the recorded operation")
		}
	}
	if r.State == DeployOperationDryRun && !r.DryRun {
		return errors.New("deploy operation: a dry-run record must be marked dry_run")
	}
	return nil
}

// RollbackOperationRecord is the durable receipt of one rollback operation.
type RollbackOperationRecord struct {
	ChangeID    string `json:"change_id"`
	Stage       string `json:"stage"`
	OperationID string `json:"operation_id"`
	State       string `json:"state"`
	Attempts    int    `json:"attempts"`

	FailedOperationID string               `json:"failed_operation_id"`
	Repository        string               `json:"repository,omitempty"`
	Target            deploy.Target        `json:"target"`
	Environment       string               `json:"environment"`
	FailedRevision    string               `json:"failed_revision"`
	FailedGeneration  int64                `json:"failed_generation"`
	Revision          string               `json:"revision"`
	ArtifactDigest    string               `json:"artifact_digest"`
	EvidenceDigest    string               `json:"evidence_digest"`
	PolicyDigest      string               `json:"policy_digest"`
	PriorRevision     string               `json:"prior_revision"`
	PriorGeneration   int64                `json:"prior_generation"`
	RollbackClass     deploy.RollbackClass `json:"rollback_class"`
	// MigrationOutcome records what happened to the migration when an
	// automatic rollback was refused (forward-only or unsafe).
	MigrationOutcome string                  `json:"migration_outcome,omitempty"`
	FailureClass     string                  `json:"failure_class,omitempty"`
	Detail           string                  `json:"detail,omitempty"`
	Receipt          *deploy.RollbackReceipt `json:"receipt,omitempty"`

	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	DispatchedAt *time.Time `json:"dispatched_at,omitempty"`
	ObservedAt   *time.Time `json:"observed_at,omitempty"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
}

// Validate rejects a rollback record that cannot be authoritative evidence.
func (r RollbackOperationRecord) Validate() error {
	if err := validateLifecyclePathSegment("change id", r.ChangeID); err != nil {
		return err
	}
	if r.Stage != DeployStage {
		return fmt.Errorf("rollback operation: stage %q is not %q", r.Stage, DeployStage)
	}
	if !rollbackOperationIDPattern.MatchString(strings.TrimSpace(r.OperationID)) {
		return fmt.Errorf("rollback operation: operation id %q is not a generated rollback operation id", r.OperationID)
	}
	switch r.State {
	case RollbackOperationPrepared, RollbackOperationVerified, RollbackOperationFailed,
		RollbackOperationPending, RollbackOperationUnverified,
		RollbackOperationAmbiguous, RollbackOperationRefused:
	default:
		return fmt.Errorf("rollback operation: unknown state %q", r.State)
	}
	if r.CreatedAt.IsZero() {
		return errors.New("rollback operation: created_at is required")
	}
	if r.State == RollbackOperationVerified {
		if r.Receipt == nil {
			return errors.New("rollback operation: a verified operation requires a receipt")
		}
		if err := r.Receipt.Validate(); err != nil {
			return fmt.Errorf("rollback operation: verified receipt: %w", err)
		}
		if r.Receipt.Status != deploy.StatusRolledBack {
			return fmt.Errorf("rollback operation: verified receipt status is %q, not rolled-back", r.Receipt.Status)
		}
		if r.Receipt.OperationID != r.OperationID || r.Receipt.FailedOperationID != r.FailedOperationID ||
			r.Receipt.FailedRevision != r.FailedRevision || r.Receipt.FailedGeneration != r.FailedGeneration ||
			r.Receipt.Target != r.Target || r.Receipt.Environment != r.Environment ||
			r.Receipt.ObservedRevision != r.Revision || r.Receipt.PriorRevision != r.PriorRevision ||
			r.Receipt.PriorGeneration != r.PriorGeneration || r.Receipt.RollbackClass != r.RollbackClass ||
			r.Receipt.ArtifactDigest != r.ArtifactDigest || r.Receipt.EvidenceDigest != r.EvidenceDigest ||
			r.Receipt.PolicyDigest != r.PolicyDigest {
			return errors.New("rollback operation: verified receipt does not match the recorded operation")
		}
	}
	return nil
}

// DeploymentRevertRecord is the linked revert or durable deploy block a rolled
// back change needs before it can complete (R16/AE20).
type DeploymentRevertRecord struct {
	ChangeID string `json:"change_id"`
	Target   string `json:"target,omitempty"`
	// Revision and PriorRevision are the rolled-back deployment facts.
	Revision            string `json:"revision,omitempty"`
	PriorRevision       string `json:"prior_revision,omitempty"`
	RollbackOperationID string `json:"rollback_operation_id,omitempty"`
	// RevertRevision is the commit that reverses the change on the base branch.
	RevertRevision string `json:"revert_revision,omitempty"`
	// DeployBlockID identifies the durable deploy block that forbids completing
	// the change as deployed.
	DeployBlockID string    `json:"deploy_block_id,omitempty"`
	Reason        string    `json:"reason,omitempty"`
	Actor         string    `json:"actor,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	// Attestation labels how the linked completion was established. The
	// factory validates its shape only: it cannot verify that the revert commit
	// exists on the base branch or that the deploy block id names a durable
	// provider block. DeploymentRevertAttestationOperator records that the
	// operator attested the link; it is never a factory-verified observation.
	Attestation string `json:"attestation,omitempty"`
}

// DeploymentRevertAttestationOperator labels a linked revert or deploy block
// the operator declared. The value is deliberately not "verified".
const DeploymentRevertAttestationOperator = "operator-attested"

// MatchesRollback compares the change and operation bindings of two validated records.
func (r DeploymentRevertRecord) MatchesRollback(rollback RollbackOperationRecord) bool {
	return r.ChangeID == rollback.ChangeID && r.RollbackOperationID == rollback.OperationID &&
		r.Target == rollback.Target.Name && r.Revision == rollback.Revision && r.PriorRevision == rollback.PriorRevision
}

// Validate rejects a revert record that does not link one durable completion
// condition.
func (r DeploymentRevertRecord) Validate() error {
	if err := validateLifecyclePathSegment("change id", r.ChangeID); err != nil {
		return err
	}
	if strings.TrimSpace(r.RevertRevision) == "" && strings.TrimSpace(r.DeployBlockID) == "" {
		return errors.New("deploy revert: a linked revert revision or a durable deploy block is required")
	}
	if revision := strings.TrimSpace(r.RevertRevision); revision != "" {
		if !regexp.MustCompile(`^[0-9a-f]{40,64}$`).MatchString(revision) {
			return fmt.Errorf("deploy revert: revert revision %q must be a lowercase commit sha", revision)
		}
	}
	if block := strings.TrimSpace(r.DeployBlockID); block != "" && !deploymentIdentifierPattern.MatchString(block) {
		return fmt.Errorf("deploy revert: deploy block id %q must be a bounded identifier", block)
	}
	if attestation := strings.TrimSpace(r.Attestation); attestation != "" && attestation != DeploymentRevertAttestationOperator {
		return fmt.Errorf("deploy revert: attestation %q must be %q", attestation, DeploymentRevertAttestationOperator)
	}
	if r.CreatedAt.IsZero() {
		return errors.New("deploy revert: created_at is required")
	}
	return nil
}

// DeploymentBlockRecord is the durable record of one pre-dispatch deploy
// refusal, including the typed reason the change ended BLOCKED.
type DeploymentBlockRecord struct {
	ChangeID     string    `json:"change_id"`
	Stage        string    `json:"stage"`
	Target       string    `json:"target,omitempty"`
	Environment  string    `json:"environment,omitempty"`
	Revision     string    `json:"revision,omitempty"`
	OperationID  string    `json:"operation_id,omitempty"`
	FailureClass string    `json:"failure_class"`
	Detail       string    `json:"detail,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

// Validate rejects a block record that cannot be evidence of the refusal.
func (r DeploymentBlockRecord) Validate() error {
	if err := validateLifecyclePathSegment("change id", r.ChangeID); err != nil {
		return err
	}
	if r.Stage != DeployStage {
		return fmt.Errorf("deploy block: stage %q is not %q", r.Stage, DeployStage)
	}
	if !deploymentClassPattern.MatchString(strings.TrimSpace(r.FailureClass)) {
		return fmt.Errorf("deploy block: failure class %q must be a bounded identifier", r.FailureClass)
	}
	if r.CreatedAt.IsZero() {
		return errors.New("deploy block: created_at is required")
	}
	return nil
}

// DeploymentClassificationRecord is the explicit completion classification of a
// target with no deploy step (R37).
type DeploymentClassificationRecord struct {
	ChangeID        string                 `json:"change_id"`
	Stage           string                 `json:"stage"`
	Target          string                 `json:"target,omitempty"`
	Environment     string                 `json:"environment,omitempty"`
	Revision        string                 `json:"revision,omitempty"`
	CompletionClass deploy.CompletionClass `json:"completion_class"`
	Reason          string                 `json:"reason,omitempty"`
	CreatedAt       time.Time              `json:"created_at"`
}

// Validate rejects a classification record that is not an explicit completion
// class.
func (r DeploymentClassificationRecord) Validate() error {
	if err := validateLifecyclePathSegment("change id", r.ChangeID); err != nil {
		return err
	}
	if r.Stage != DeployStage {
		return fmt.Errorf("deploy classification: stage %q is not %q", r.Stage, DeployStage)
	}
	if !r.CompletionClass.Valid() {
		return fmt.Errorf("deploy classification: completion class %q is unknown", r.CompletionClass)
	}
	if r.CreatedAt.IsZero() {
		return errors.New("deploy classification: created_at is required")
	}
	return nil
}

// DeploymentReceiptStore persists deploy, rollback, revert and classification
// records under <artifact root>/changes/deploy. Every write is atomic and
// owner-only, and every read is keyed by change and operation id.
type DeploymentReceiptStore struct {
	root string
}

// NewDeploymentReceiptStore returns a store rooted at an artifact root.
func NewDeploymentReceiptStore(artifactRoot string) (*DeploymentReceiptStore, error) {
	dir, err := deploymentStoreDir(artifactRoot, true)
	if err != nil {
		return nil, err
	}
	return &DeploymentReceiptStore{root: dir}, nil
}

// Root returns the directory holding deploy records.
func (s *DeploymentReceiptStore) Root() string { return s.root }

// deploymentStoreDir resolves one deploy store directory.
func deploymentStoreDir(artifactRoot string, create bool, parts ...string) (string, error) {
	if strings.TrimSpace(artifactRoot) == "" {
		return "", errors.New("deploy store: artifact root is required")
	}
	abs, err := filepath.Abs(artifactRoot)
	if err != nil {
		return "", fmt.Errorf("deploy store: resolve root %q: %w", artifactRoot, err)
	}
	path := filepath.Join(append([]string{abs, ChangeDirName, "deploy"}, parts...)...)
	if create {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return "", fmt.Errorf("deploy store: create %s: %w", path, err)
		}
	}
	return path, nil
}

func (s *DeploymentReceiptStore) subdir(create bool, parts ...string) (string, error) {
	if s == nil || strings.TrimSpace(s.root) == "" {
		return "", errors.New("deploy store: store is required")
	}
	path := filepath.Join(append([]string{s.root}, parts...)...)
	if create {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return "", fmt.Errorf("deploy store: create %s: %w", path, err)
		}
	}
	return path, nil
}

// deploymentRecordPath resolves one per-change record file.
func (s *DeploymentReceiptStore) deploymentRecordPath(kind, changeID, operationID string) (string, error) {
	if err := validateLifecyclePathSegment("change id", changeID); err != nil {
		return "", err
	}
	if !deployOperationIDPattern.MatchString(strings.TrimSpace(operationID)) {
		return "", fmt.Errorf("deploy store: invalid deploy operation id %q", operationID)
	}
	dir, err := s.subdir(false, kind, changeID)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, strings.TrimSpace(operationID)+".json"), nil
}

// rollbackRecordPath resolves one rollback record file.
func (s *DeploymentReceiptStore) rollbackRecordPath(changeID, operationID string) (string, error) {
	if err := validateLifecyclePathSegment("change id", changeID); err != nil {
		return "", err
	}
	if !rollbackOperationIDPattern.MatchString(strings.TrimSpace(operationID)) {
		return "", fmt.Errorf("deploy store: invalid rollback operation id %q", operationID)
	}
	dir, err := s.subdir(false, "rollbacks", changeID)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, strings.TrimSpace(operationID)+".json"), nil
}

// changeRecordPath resolves one per-change record such as a revert or block.
func (s *DeploymentReceiptStore) changeRecordPath(kind, changeID string) (string, error) {
	if err := validateLifecyclePathSegment("change id", changeID); err != nil {
		return "", err
	}
	dir, err := s.subdir(true, kind)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, changeID+".json"), nil
}

// writeDeployRecord validates and atomically writes one record.
func writeDeployRecord(path string, record interface{ Validate() error }, encode func() ([]byte, error)) error {
	if err := record.Validate(); err != nil {
		return err
	}
	data, err := encode()
	if err != nil {
		return err
	}
	return writeOwnerOnlyAtomic(path, data)
}

func encodeDeployRecord(value interface{}) ([]byte, error) {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("deploy store: encode: %w", err)
	}
	return data, nil
}

// SaveDeployment writes one deploy operation record. The write is refused
// unless the record is valid evidence for its state.
func (s *DeploymentReceiptStore) SaveDeployment(record DeploymentOperationRecord) error {
	path, err := s.deploymentRecordPath("receipts", record.ChangeID, record.OperationID)
	if err != nil {
		return err
	}
	return writeDeployRecord(path, record, func() ([]byte, error) { return encodeDeployRecord(record) })
}

// ReadDeployment reads one deploy operation record.
func (s *DeploymentReceiptStore) ReadDeployment(changeID, operationID string) (DeploymentOperationRecord, error) {
	path, err := s.deploymentRecordPath("receipts", changeID, operationID)
	if err != nil {
		return DeploymentOperationRecord{}, err
	}
	var record DeploymentOperationRecord
	if err := readDeployRecord(path, &record); err != nil {
		return DeploymentOperationRecord{}, err
	}
	if record.State == DeployOperationVerified {
		if record.ChangeID != changeID || record.OperationID != operationID {
			return DeploymentOperationRecord{}, errors.New("deploy store: verified deployment does not match the requested change and operation")
		}
		if err := record.Validate(); err != nil {
			return DeploymentOperationRecord{}, err
		}
	}
	return record, nil
}

// A deployment receipt remains verified as a historical observation after
// rollback starts. It can no longer authorize a retry or certify live state.
func (s *DeploymentReceiptStore) readActiveDeployment(changeID, operationID string) (DeploymentOperationRecord, error) {
	rollback, err := s.ReadRollback(changeID, deploy.RollbackOperationID(operationID))
	if err == nil {
		return DeploymentOperationRecord{}, fmt.Errorf("deployment %s has a recorded rollback %s (%s); reconcile the rollback instead",
			operationID, rollback.OperationID, rollback.State)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return DeploymentOperationRecord{}, fmt.Errorf("check deployment rollback: %w", err)
	}
	return s.ReadDeployment(changeID, operationID)
}

// ListDeployments reads every deploy operation record for one change, oldest
// first.
func (s *DeploymentReceiptStore) ListDeployments(changeID string) ([]DeploymentOperationRecord, error) {
	dir, err := s.subdir(false, "receipts", changeID)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("deploy store: list %s: %w", changeID, err)
	}
	records := make([]DeploymentOperationRecord, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		record, err := s.ReadDeployment(changeID, strings.TrimSuffix(entry.Name(), ".json"))
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	sort.Slice(records, func(i, j int) bool {
		if !records[i].CreatedAt.Equal(records[j].CreatedAt) {
			return records[i].CreatedAt.Before(records[j].CreatedAt)
		}
		return records[i].OperationID < records[j].OperationID
	})
	return records, nil
}

// LatestDeployment returns the newest deploy operation record for a change.
func (s *DeploymentReceiptStore) LatestDeployment(changeID string) (DeploymentOperationRecord, error) {
	records, err := s.ListDeployments(changeID)
	if err != nil {
		return DeploymentOperationRecord{}, err
	}
	if len(records) == 0 {
		return DeploymentOperationRecord{}, ErrDeploymentRecordNotFound
	}
	return records[len(records)-1], nil
}

// SaveRollback writes one rollback operation record.
func (s *DeploymentReceiptStore) SaveRollback(record RollbackOperationRecord) error {
	path, err := s.rollbackRecordPath(record.ChangeID, record.OperationID)
	if err != nil {
		return err
	}
	return writeDeployRecord(path, record, func() ([]byte, error) { return encodeDeployRecord(record) })
}

// ReadRollback reads one rollback operation record.
func (s *DeploymentReceiptStore) ReadRollback(changeID, operationID string) (RollbackOperationRecord, error) {
	path, err := s.rollbackRecordPath(changeID, operationID)
	if err != nil {
		return RollbackOperationRecord{}, err
	}
	var record RollbackOperationRecord
	if err := readDeployRecord(path, &record); err != nil {
		return RollbackOperationRecord{}, err
	}
	if record.State == RollbackOperationVerified {
		if record.ChangeID != changeID || record.OperationID != operationID {
			return RollbackOperationRecord{}, errors.New("deploy store: verified rollback does not match the requested change and operation")
		}
		if err := record.Validate(); err != nil {
			return RollbackOperationRecord{}, err
		}
	}
	return record, nil
}

// ListRollbacks reads every rollback record for one change, oldest first.
func (s *DeploymentReceiptStore) ListRollbacks(changeID string) ([]RollbackOperationRecord, error) {
	dir, err := s.subdir(false, "rollbacks", changeID)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("deploy store: list rollbacks %s: %w", changeID, err)
	}
	records := make([]RollbackOperationRecord, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		record, err := s.ReadRollback(changeID, strings.TrimSuffix(entry.Name(), ".json"))
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	sort.Slice(records, func(i, j int) bool {
		if !records[i].CreatedAt.Equal(records[j].CreatedAt) {
			return records[i].CreatedAt.Before(records[j].CreatedAt)
		}
		return records[i].OperationID < records[j].OperationID
	})
	return records, nil
}

// LatestRollback returns the newest rollback record for a change.
func (s *DeploymentReceiptStore) LatestRollback(changeID string) (RollbackOperationRecord, error) {
	records, err := s.ListRollbacks(changeID)
	if err != nil {
		return RollbackOperationRecord{}, err
	}
	if len(records) == 0 {
		return RollbackOperationRecord{}, ErrDeploymentRecordNotFound
	}
	return records[len(records)-1], nil
}

// SaveRevert records the linked revert or durable deploy block of a change.
func (s *DeploymentReceiptStore) SaveRevert(record DeploymentRevertRecord) error {
	path, err := s.changeRecordPath("reverts", record.ChangeID)
	if err != nil {
		return err
	}
	return writeDeployRecord(path, record, func() ([]byte, error) { return encodeDeployRecord(record) })
}

// LoadRevert reads the linked revert or deploy block of a change.
func (s *DeploymentReceiptStore) LoadRevert(changeID string) (DeploymentRevertRecord, error) {
	path, err := s.changeRecordPath("reverts", changeID)
	if err != nil {
		return DeploymentRevertRecord{}, err
	}
	var record DeploymentRevertRecord
	if err := readDeployRecord(path, &record); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DeploymentRevertRecord{}, ErrDeploymentRevertNotFound
		}
		return DeploymentRevertRecord{}, err
	}
	if err := record.Validate(); err != nil {
		return DeploymentRevertRecord{}, fmt.Errorf("deploy store: invalid revert: %w", err)
	}
	if record.ChangeID != changeID {
		return DeploymentRevertRecord{}, errors.New("deploy store: revert belongs to another change")
	}
	return record, nil
}

// SaveBlock records one pre-dispatch deploy refusal.
func (s *DeploymentReceiptStore) SaveBlock(record DeploymentBlockRecord) error {
	path, err := s.changeRecordPath("blocks", record.ChangeID)
	if err != nil {
		return err
	}
	return writeDeployRecord(path, record, func() ([]byte, error) { return encodeDeployRecord(record) })
}

// LoadBlock reads the pre-dispatch refusal of a change.
func (s *DeploymentReceiptStore) LoadBlock(changeID string) (DeploymentBlockRecord, error) {
	path, err := s.changeRecordPath("blocks", changeID)
	if err != nil {
		return DeploymentBlockRecord{}, err
	}
	var record DeploymentBlockRecord
	if err := readDeployRecord(path, &record); err != nil {
		return DeploymentBlockRecord{}, err
	}
	return record, nil
}

// SaveClassification records the explicit completion class of a target with no
// deploy step.
func (s *DeploymentReceiptStore) SaveClassification(record DeploymentClassificationRecord) error {
	path, err := s.changeRecordPath("classifications", record.ChangeID)
	if err != nil {
		return err
	}
	return writeDeployRecord(path, record, func() ([]byte, error) { return encodeDeployRecord(record) })
}

// LoadClassification reads the completion classification of a change.
func (s *DeploymentReceiptStore) LoadClassification(changeID string) (DeploymentClassificationRecord, error) {
	path, err := s.changeRecordPath("classifications", changeID)
	if err != nil {
		return DeploymentClassificationRecord{}, err
	}
	var record DeploymentClassificationRecord
	if err := readDeployRecord(path, &record); err != nil {
		return DeploymentClassificationRecord{}, err
	}
	return record, nil
}

// readDeployRecord reads and decodes one record file.
func readDeployRecord(path string, out interface{}) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("deploy store: decode %s: %w", filepath.Base(path), err)
	}
	return nil
}

// CurrentDeployment uses the newest verified observation for this target and
// environment. A rollback can restore an old revision at a new generation.
func (s *DeploymentReceiptStore) CurrentDeployment(binding LifecycleDeployTarget, excludeChangeID string) (deploy.DeploymentBaseline, error) {
	baseline := binding.Baseline
	var latest time.Time
	consider := func(target deploy.Target, finished time.Time, revision string, generation int64) {
		if target.Name == binding.Target.Name && target.Environment == binding.Target.Environment && finished.After(latest) {
			latest = finished
			baseline = deploy.DeploymentBaseline{Revision: revision, Generation: generation}
		}
	}
	for _, kind := range []string{"receipts", "rollbacks"} {
		dir, err := s.subdir(false, kind)
		if err != nil {
			return deploy.DeploymentBaseline{}, err
		}
		entries, err := os.ReadDir(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return deploy.DeploymentBaseline{}, fmt.Errorf("deploy store: list %s: %w", kind, err)
		}
		for _, entry := range entries {
			if !entry.IsDir() || entry.Name() == excludeChangeID {
				continue
			}
			if kind == "receipts" {
				records, err := s.ListDeployments(entry.Name())
				if err != nil {
					return deploy.DeploymentBaseline{}, err
				}
				for _, record := range records {
					if r := record.Receipt; record.State == DeployOperationVerified {
						consider(r.Target, r.FinishedAt, r.ObservedRevision, r.ObservedGeneration)
					}
				}
				continue
			}
			records, err := s.ListRollbacks(entry.Name())
			if err != nil {
				return deploy.DeploymentBaseline{}, err
			}
			for _, record := range records {
				if r := record.Receipt; record.State == RollbackOperationVerified {
					consider(r.Target, r.FinishedAt, r.ObservedRevision, r.ObservedGeneration)
				}
			}
		}
	}
	return baseline, nil
}

// acquireDeployTargetLock takes the durable per-target deploy lock. The lock is
// an advisory whole-file lock on an owner-only file under the artifact root, so
// it serializes separate worker processes as well as goroutines and leaves no
// in-memory state behind. The wait is bounded by ctx. A deploy holds it through
// dispatch and the independent observation that follows (R42).
func acquireDeployTargetLock(ctx context.Context, artifactRoot, target string) (func(), error) {
	if strings.TrimSpace(target) == "" {
		return nil, errors.New("deploy lock: target is required")
	}
	dir, err := deploymentStoreDir(artifactRoot, true, "locks")
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte("esf-deploy-target\x00" + strings.TrimSpace(target)))
	path := filepath.Join(dir, "target-"+hex.EncodeToString(sum[:12])+".lock")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("deploy lock: open %s: %w", path, err)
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
			return nil, fmt.Errorf("deploy lock: lock %s: %w", path, err)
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

// deployStoreFor returns the configured store, or an error when the deploy
// surface is missing.
func (a *ChangeLifecycleActivities) deployStore() (*DeploymentReceiptStore, error) {
	if a == nil || a.delivery.Deploy == nil || a.delivery.Deploy.Store == nil {
		return nil, errors.New("deploy: the deployment receipt store is not configured")
	}
	return a.delivery.Deploy.Store, nil
}

// deployTargetBinding looks up one configured target.
func (a *ChangeLifecycleActivities) deployTargetBinding(name string) (LifecycleDeployTarget, bool) {
	if a == nil || a.delivery.Deploy == nil {
		return LifecycleDeployTarget{}, false
	}
	binding, ok := a.delivery.Deploy.Targets[strings.TrimSpace(name)]
	return binding, ok
}

// ── Deploy activity inputs and outputs ──────────────────────────────────────

// LifecycleDeployPrepareInput asks the activity to classify what the deploy
// phase must do for a merged change. The activity is read-only; it decides
// nothing about factory truth.
type LifecycleDeployPrepareInput struct {
	ChangeID string `json:"change_id"`
	// DryRun asks the lifecycle to record the intended operation and receipt
	// without any external mutation.
	DryRun bool `json:"dry_run,omitempty"`
	// Operator marks an audited operator deploy action. The policy
	// auto_deploy gate applies only to the automatic post-merge deploy phase:
	// an operator deploy is the explicit action the gate asks a human to take.
	Operator bool `json:"operator,omitempty"`
}

// LifecycleDeployPrepareOutput reports the deploy phase's next step and every
// binding the workflow needs without re-reading configuration.
type LifecycleDeployPrepareOutput struct {
	ChangeID string      `json:"change_id"`
	Outcome  string      `json:"outcome"`
	State    ChangeState `json:"state,omitempty"`
	Reason   string      `json:"reason,omitempty"`
	// FailureClass is the typed pre-dispatch refusal class.
	FailureClass string `json:"failure_class,omitempty"`

	Target          string                 `json:"target,omitempty"`
	Environment     string                 `json:"environment,omitempty"`
	CompletionClass deploy.CompletionClass `json:"completion_class,omitempty"`
	RollbackClass   deploy.RollbackClass   `json:"rollback_class,omitempty"`
	OperationID     string                 `json:"operation_id,omitempty"`
	Revision        string                 `json:"revision,omitempty"`
	PriorRevision   string                 `json:"prior_revision,omitempty"`
	PriorGeneration int64                  `json:"prior_generation,omitempty"`
	Attempts        int                    `json:"attempts,omitempty"`
}

// LifecycleDeployInput asks the activity to dispatch one deploy operation. The
// activity re-reads every durable binding; the input never supplies one.
type LifecycleDeployInput struct {
	ChangeID    string `json:"change_id"`
	OperationID string `json:"operation_id"`
	DryRun      bool   `json:"dry_run,omitempty"`
	// Operator is set only by an explicitly confirmed CLI deployment.
	Operator bool `json:"operator,omitempty"`
	// PriorRevision and PriorGeneration are the prepared prior deployment the
	// operation must replace. The dispatch activity re-reads them under the
	// per-target lock and refuses a superseded baseline.
	PriorRevision   string `json:"prior_revision,omitempty"`
	PriorGeneration int64  `json:"prior_generation,omitempty"`
}

// LifecycleDeployOutput is the classified result of one deploy, verification or
// reconciliation step. The workflow maps it onto the lifecycle state; the
// activity never invents a transition.
type LifecycleDeployOutput struct {
	ChangeID string      `json:"change_id"`
	Outcome  string      `json:"outcome"`
	State    ChangeState `json:"state,omitempty"`
	Reason   string      `json:"reason,omitempty"`

	Target             string                 `json:"target,omitempty"`
	Environment        string                 `json:"environment,omitempty"`
	CompletionClass    deploy.CompletionClass `json:"completion_class,omitempty"`
	RollbackClass      deploy.RollbackClass   `json:"rollback_class,omitempty"`
	OperationID        string                 `json:"operation_id,omitempty"`
	Revision           string                 `json:"revision,omitempty"`
	ObservedRevision   string                 `json:"observed_revision,omitempty"`
	PriorRevision      string                 `json:"prior_revision,omitempty"`
	PriorGeneration    int64                  `json:"prior_generation,omitempty"`
	ObservedGeneration int64                  `json:"observed_generation,omitempty"`
	ExternalDeployID   string                 `json:"external_deploy_id,omitempty"`
	FailureClass       string                 `json:"failure_class,omitempty"`
	Detail             string                 `json:"detail,omitempty"`
	Attempts           int                    `json:"attempts,omitempty"`
	DryRun             bool                   `json:"dry_run,omitempty"`
}

// LifecycleDeployVerifyInput asks the activity to verify one dispatched
// operation against the factory's own independent observation.
type LifecycleDeployVerifyInput struct {
	ChangeID    string `json:"change_id"`
	OperationID string `json:"operation_id"`
}

// LifecycleDeployVerifyOutput reports the verified result.
type LifecycleDeployVerifyOutput = LifecycleDeployOutput

// LifecycleDeployReconcileInput asks the activity to reconcile an ambiguous
// deploy operation by its operation id before any retry.
type LifecycleDeployReconcileInput struct {
	ChangeID    string `json:"change_id"`
	OperationID string `json:"operation_id"`
}

// LifecycleDeployReconcileOutput reports the reconciled result.
type LifecycleDeployReconcileOutput = LifecycleDeployOutput

// LifecycleDeployCompletionInput asks the activity to record a verified
// deployment on the change.
type LifecycleDeployCompletionInput struct {
	ChangeID    string `json:"change_id"`
	OperationID string `json:"operation_id"`
}

// LifecycleDeployCompletionOutput reports the durable completion.
type LifecycleDeployCompletionOutput struct {
	ChangeID    string      `json:"change_id"`
	State       ChangeState `json:"state"`
	OperationID string      `json:"operation_id,omitempty"`
	Target      string      `json:"target,omitempty"`
	Revision    string      `json:"revision,omitempty"`
	Reason      string      `json:"reason,omitempty"`
}

// LifecycleMergedNoDeployInput asks the activity to record the explicit
// merged-with-no-deploy completion.
type LifecycleMergedNoDeployInput struct {
	ChangeID string `json:"change_id"`
}

// LifecycleDryRunDeploymentInput asks the activity to record the intended
// deploy operation and receipt without any external call.
type LifecycleDryRunDeploymentInput struct {
	ChangeID    string `json:"change_id"`
	OperationID string `json:"operation_id"`
}

// LifecycleDeploymentBlockInput asks the activity to record one pre-dispatch
// deploy refusal or a bounded blocked state.
type LifecycleDeploymentBlockInput struct {
	ChangeID     string `json:"change_id"`
	Target       string `json:"target,omitempty"`
	Environment  string `json:"environment,omitempty"`
	Revision     string `json:"revision,omitempty"`
	OperationID  string `json:"operation_id,omitempty"`
	FailureClass string `json:"failure_class"`
	Reason       string `json:"reason,omitempty"`
}

// LifecycleDeploymentBlockOutput reports the recorded block.
type LifecycleDeploymentBlockOutput struct {
	ChangeID string      `json:"change_id"`
	State    ChangeState `json:"state,omitempty"`
	Recorded bool        `json:"recorded"`
	Reason   string      `json:"reason,omitempty"`
}

// LifecycleRollbackInput asks the activity to roll a failed deployment back to
// the recorded prior revision when the migration class permits it.
type LifecycleRollbackInput struct {
	ChangeID    string `json:"change_id"`
	OperationID string `json:"operation_id,omitempty"`
	Force       bool   `json:"force,omitempty"`
	// FailureClass and Reason preserve why the deploy failed.
	FailureClass string `json:"failure_class,omitempty"`
	Reason       string `json:"reason,omitempty"`
}

// LifecycleRollbackReconcileInput names one recorded rollback operation to
// reconcile by its own durable operation id. A cancellation can interrupt the
// in-flight rollback activity before it returns its classified answer, so the
// workflow resolves the rollback record itself instead of reconciling only the
// deploy operation.
type LifecycleRollbackReconcileInput struct {
	ChangeID string `json:"change_id"`
	// OperationID is the rollback operation id. When empty it is derived from
	// FailedOperationID, and when that is empty the latest rollback record is
	// used.
	OperationID       string `json:"operation_id,omitempty"`
	FailedOperationID string `json:"failed_operation_id,omitempty"`
}

// LifecycleRollbackOutput reports the classified rollback result.
type LifecycleRollbackOutput struct {
	ChangeID string      `json:"change_id"`
	Outcome  string      `json:"outcome"`
	State    ChangeState `json:"state,omitempty"`
	Reason   string      `json:"reason,omitempty"`

	Target            string               `json:"target,omitempty"`
	Environment       string               `json:"environment,omitempty"`
	OperationID       string               `json:"operation_id,omitempty"`
	FailedOperationID string               `json:"failed_operation_id,omitempty"`
	Revision          string               `json:"revision,omitempty"`
	PriorRevision     string               `json:"prior_revision,omitempty"`
	PriorGeneration   int64                `json:"prior_generation,omitempty"`
	RollbackClass     deploy.RollbackClass `json:"rollback_class,omitempty"`
	MigrationOutcome  string               `json:"migration_outcome,omitempty"`
	FailureClass      string               `json:"failure_class,omitempty"`
	Detail            string               `json:"detail,omitempty"`
}

// LifecycleRollbackCompletionInput asks the activity whether a rolled-back
// change may complete.
type LifecycleRollbackCompletionInput struct {
	ChangeID string `json:"change_id"`
}

// LifecycleRollbackCompletionOutput reports whether the linked revert or
// durable deploy block is recorded.
type LifecycleRollbackCompletionOutput struct {
	ChangeID       string      `json:"change_id"`
	Completed      bool        `json:"completed"`
	State          ChangeState `json:"state,omitempty"`
	OperationID    string      `json:"operation_id,omitempty"`
	RevertRevision string      `json:"revert_revision,omitempty"`
	DeployBlockID  string      `json:"deploy_block_id,omitempty"`
	Reason         string      `json:"reason,omitempty"`
}

// LifecycleDeploymentRevertInput records the linked revert commit or durable
// deploy block a rolled-back change needs before completion (R16/AE20). It is
// also the U10 recovery seam.
type LifecycleDeploymentRevertInput struct {
	ChangeID       string `json:"change_id"`
	RevertRevision string `json:"revert_revision,omitempty"`
	DeployBlockID  string `json:"deploy_block_id,omitempty"`
	Actor          string `json:"actor,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

// LifecycleDeploymentRevertOutput reports what the record completed.
type LifecycleDeploymentRevertOutput struct {
	ChangeID       string      `json:"change_id"`
	Recorded       bool        `json:"recorded"`
	Completed      bool        `json:"completed"`
	State          ChangeState `json:"state,omitempty"`
	RevertRevision string      `json:"revert_revision,omitempty"`
	DeployBlockID  string      `json:"deploy_block_id,omitempty"`
	Reason         string      `json:"reason,omitempty"`
}

// deployFacts are the durable merge/artifact bindings one deploy is authorized
// by.
type deployFacts struct {
	change      Change
	triage      RiskTriageRecord
	publication LifecyclePublicationRecord
	merge       MergeOperationRecord
}

// loadDeployFacts reads and cross-checks the durable records a deploy is
// authorized by. A deploy without a verified merge receipt binding the captured
// artifact, head and policy is refused before dispatch.
func (a *ChangeLifecycleActivities) loadDeployFacts(changeID string) (deployFacts, error) {
	change, err := a.loadChange(changeID)
	if err != nil {
		return deployFacts{}, err
	}
	if change.Lifecycle.Merge == nil || strings.TrimSpace(change.Lifecycle.Merge.OperationID) == "" {
		return deployFacts{}, fmt.Errorf("%w: the change records no merge operation", errDeployNoMergeEvidence)
	}
	mergeRecord, err := ReadMergeOperation(a.artifacts.Root(), changeID, change.Lifecycle.Merge.OperationID)
	if err != nil {
		return deployFacts{}, fmt.Errorf("%w: merge receipt unavailable", errDeployNoMergeEvidence)
	}
	if !mergeRecord.VerifiedMerge() {
		return deployFacts{}, fmt.Errorf("%w: merge operation %s is %q, not a verified merge",
			errDeployNoMergeEvidence, mergeRecord.OperationID, mergeRecord.State)
	}
	triageStore, err := newRiskTriageReader(a.artifacts.Root())
	if err != nil {
		return deployFacts{}, err
	}
	triage, err := triageStore.Load(changeID)
	if err != nil {
		return deployFacts{}, fmt.Errorf("%w: risk triage unavailable", errDeployNoMergeEvidence)
	}
	publication, err := readLifecyclePublication(a.artifacts.Root(), changeID)
	if err != nil {
		return deployFacts{}, fmt.Errorf("%w: review publication unavailable", errDeployNoMergeEvidence)
	}
	if strings.TrimSpace(triage.Head) == "" || mergeRecord.Revision != triage.Head {
		return deployFacts{}, fmt.Errorf("%w: the merge revision is not the captured head", errDeployNoMergeEvidence)
	}
	mergeCommit := strings.TrimSpace(mergeRecord.MergeCommit)
	if !lifecycleCommitPattern.MatchString(mergeCommit) {
		return deployFacts{}, fmt.Errorf("%w: the merge receipt records no usable merge commit", errDeployNoMergeEvidence)
	}
	if recorded := strings.TrimSpace(change.Lifecycle.Merge.Commit); recorded != "" && recorded != mergeCommit {
		return deployFacts{}, fmt.Errorf("%w: the change merge record and the merge receipt disagree on the merge commit", errDeployNoMergeEvidence)
	}
	if mergeRecord.ArtifactDigest != triage.ArtifactDigest || mergeRecord.PolicyDigest != triage.PolicyDigest {
		return deployFacts{}, fmt.Errorf("%w: the merge no longer binds the captured artifact and policy", errDeployNoMergeEvidence)
	}
	if publication.ArtifactDigest != "" && publication.ArtifactDigest != triage.ArtifactDigest {
		return deployFacts{}, fmt.Errorf("%w: the publication binds another artifact", errDeployNoMergeEvidence)
	}
	if strings.TrimSpace(publication.RunEvidenceDigest) == "" {
		return deployFacts{}, fmt.Errorf("%w: the run-evidence digest is unavailable", errDeployNoMergeEvidence)
	}
	return deployFacts{change: change, triage: triage, publication: publication, merge: mergeRecord}, nil
}

// deployRevision is the revision the deploy phase dispatches: the merge commit
// the merge gate observed. A squash or rebase merge creates a new commit, so
// the reviewed head is not the merged revision; the signed evidence bundle
// requires the deploy receipt to name the merge commit. The reviewed head stays
// the merge and approval binding (ChangeMerge.Revision and triage.Head).
func (f deployFacts) deployRevision() string {
	if f.change.Lifecycle != nil && f.change.Lifecycle.Merge != nil {
		if commit := strings.TrimSpace(f.change.Lifecycle.Merge.Commit); commit != "" {
			return commit
		}
	}
	return strings.TrimSpace(f.merge.MergeCommit)
}

// deployApprover returns the provider-verified approver recorded on the triage
// snapshot, if any. It is receipt attribution, never authorization.
func deployApprover(triage RiskTriageRecord) string {
	for index := len(triage.AcceptedApprovals) - 1; index >= 0; index-- {
		if actor := strings.TrimSpace(triage.AcceptedApprovals[index].Actor); actor != "" {
			return actor
		}
	}
	return ""
}

// deploymentReceiptForRequest builds the pre-dispatch receipt. It binds the
// exact target, revision, artifact, evidence, policy, approver, operation id and
// rollback baseline, and never claims an observation.
func deploymentReceiptForRequest(request deploy.DeployRequest, now time.Time) deploy.DeploymentReceipt {
	return deploy.DeploymentReceipt{
		Provider:        deploy.ProviderHTTP,
		Target:          request.Target,
		Environment:     request.Target.Environment,
		Revision:        request.Revision,
		ArtifactDigest:  request.ArtifactDigest,
		EvidenceDigest:  request.EvidenceDigest,
		Approver:        request.Approver,
		PolicyDigest:    request.PolicyDigest,
		OperationID:     request.OperationID,
		PriorRevision:   request.Prior.Revision,
		PriorGeneration: request.Prior.Generation,
		RollbackClass:   request.RollbackClass,
		Status:          deploy.StatusPending,
		CreatedAt:       now,
	}
}

// deployRequestForRecord rebuilds the dispatch binding from durable truth.
func deployRequestForRecord(record DeploymentOperationRecord, now time.Time) deploy.DeployRequest {
	request := deploy.DeployRequest{
		Target:         record.Target,
		Revision:       record.Revision,
		ArtifactDigest: record.ArtifactDigest,
		EvidenceDigest: record.EvidenceDigest,
		Approver:       record.Approver,
		PolicyDigest:   record.PolicyDigest,
		OperationID:    record.OperationID,
		Prior:          deploy.DeploymentBaseline{Revision: record.PriorRevision, Generation: record.PriorGeneration},
		RollbackClass:  record.RollbackClass,
		RequestedAt:    now,
	}
	return request
}

// deploymentOperationState maps an adapter status onto the durable operation
// state.
func deploymentOperationState(status deploy.Status) string {
	switch status {
	case deploy.StatusPending:
		return DeployOperationPending
	case deploy.StatusUnverified:
		return DeployOperationUnverified
	case deploy.StatusAmbiguous:
		return DeployOperationAmbiguous
	default:
		return DeployOperationFailed
	}
}

// deploymentFailureClassFor names a bounded failure class from an adapter
// result.
func deploymentFailureClassFor(status deploy.Status, failureClass string, err error) string {
	if class := strings.TrimSpace(failureClass); class != "" && deploymentClassPattern.MatchString(class) {
		return class
	}
	switch status {
	case deploy.StatusMismatch:
		return deploy.FailureObservedMismatch
	case deploy.StatusUnhealthy:
		return deploy.FailurePostDeployUnhealthy
	case deploy.StatusPending:
		return deploy.FailureStatusPending
	case deploy.StatusUnverified:
		return deploy.FailureVerificationUnavailable
	case deploy.StatusAmbiguous:
		return deploy.FailureAmbiguous
	}
	switch {
	case errors.Is(err, deploy.ErrUnauthorized):
		return deploy.FailureUnauthorized
	case errors.Is(err, deploy.ErrRefused):
		return deploy.FailureRefused
	case errors.Is(err, deploy.ErrTimeout):
		return deploy.FailureTimeout
	case errors.Is(err, deploy.ErrSuperseded):
		return deploy.FailureSuperseded
	case errors.Is(err, deploy.ErrStatusPending):
		return deploy.FailureStatusPending
	case errors.Is(err, deploy.ErrPostDeployUnhealthy):
		return deploy.FailurePostDeployUnhealthy
	case errors.Is(err, deploy.ErrDeploymentMismatch):
		return deploy.FailureObservedMismatch
	case errors.Is(err, deploy.ErrVerificationUnavailable):
		return deploy.FailureVerificationUnavailable
	case errors.Is(err, deploy.ErrInvalidRequest), errors.Is(err, deploy.ErrNoPriorReceipt),
		errors.Is(err, deploy.ErrCapabilityUnavailable), errors.Is(err, deploy.ErrNoDeployStep):
		return deploy.FailureRequestRejected
	case errors.Is(err, deploy.ErrDeploymentFailed):
		return deploy.FailureTargetError
	default:
		return deploy.FailureTargetError
	}
}

// deployOutputFromRecord builds the activity output from a durable record.
func deployOutputFromRecord(record DeploymentOperationRecord, outcome, reason string) LifecycleDeployOutput {
	output := LifecycleDeployOutput{
		ChangeID:         record.ChangeID,
		Outcome:          outcome,
		Reason:           reason,
		Target:           record.Target.Name,
		Environment:      record.Environment,
		CompletionClass:  record.Target.CompletionClass,
		RollbackClass:    record.RollbackClass,
		OperationID:      record.OperationID,
		Revision:         record.Revision,
		PriorRevision:    record.PriorRevision,
		PriorGeneration:  record.PriorGeneration,
		ExternalDeployID: record.ExternalDeployID,
		FailureClass:     record.FailureClass,
		Detail:           record.Detail,
		Attempts:         record.Attempts,
		DryRun:           record.DryRun,
	}
	if record.Receipt != nil {
		output.ObservedRevision = record.Receipt.ObservedRevision
		output.ObservedGeneration = record.Receipt.ObservedGeneration
	}
	return output
}

// verifiedDeploymentReceipt builds the authoritative receipt from the factory's
// own observation.
func verifiedDeploymentReceipt(record DeploymentOperationRecord, observation deploy.Observation, at time.Time) deploy.DeploymentReceipt {
	receipt := deploymentReceiptForRecord(record)
	receipt.Status = deploy.StatusDeployed
	receipt.Completion = deploy.CompletionDeployedAndVerified
	receipt.FailureClass = ""
	receipt.Detail = ""
	receipt.ExternalDeployID = firstNonEmptyTrimmed(observation.ExternalDeployID, record.ExternalDeployID)
	receipt.ObservedRevision = observation.Revision
	receipt.ObservedGeneration = observation.Generation
	receipt.ObservedHealth = observation.Health
	receipt.ObservedAt = observation.ObservedAt
	receipt.FinishedAt = at
	if record.DispatchedAt != nil {
		receipt.DispatchedAt = *record.DispatchedAt
	}
	return receipt
}

// failedDeploymentReceipt builds the recorded receipt of an observed failure.
func failedDeploymentReceipt(record DeploymentOperationRecord, observation deploy.Observation, status deploy.Status, failureClass, detail string, at time.Time) deploy.DeploymentReceipt {
	receipt := deploymentReceiptForRecord(record)
	receipt.Status = status
	receipt.Completion = ""
	receipt.FailureClass = failureClass
	receipt.Detail = detail
	receipt.ObservedRevision = observation.Revision
	receipt.ObservedGeneration = observation.Generation
	receipt.ObservedHealth = observation.Health
	observedAt := observation.ObservedAt
	if observedAt.IsZero() {
		switch status {
		case deploy.StatusMismatch, deploy.StatusUnhealthy:
			observedAt = at
		}
	}
	receipt.ObservedAt = observedAt
	receipt.FinishedAt = at
	if record.DispatchedAt != nil {
		receipt.DispatchedAt = *record.DispatchedAt
	}
	return receipt
}

// deploymentReceiptForRecord rebuilds the receipt binding from a durable record.
func deploymentReceiptForRecord(record DeploymentOperationRecord) deploy.DeploymentReceipt {
	return deploymentReceiptForRequest(deployRequestForRecord(record, record.CreatedAt), record.CreatedAt)
}

// ── Deploy activities ───────────────────────────────────────────────────────

// PrepareDeployment classifies what the deploy phase must do for a merged
// change: dispatch, verify, reconcile, record the published intent, complete as
// merged-with-no-deploy, or refuse before dispatch. It performs no external
// mutation and writes no factory truth.
func (a *ChangeLifecycleActivities) PrepareDeployment(_ context.Context, in LifecycleDeployPrepareInput) (LifecycleDeployPrepareOutput, error) {
	output := LifecycleDeployPrepareOutput{ChangeID: in.ChangeID}
	change, err := a.loadChange(in.ChangeID)
	if err != nil {
		return output, err
	}
	output.State = change.Lifecycle.State
	switch change.Lifecycle.State {
	case LifecycleDeployed, LifecycleMergedNoDeploy, LifecycleRolledBack, LifecycleRollbackFailed,
		LifecycleNeedsHuman, LifecycleBlocked, LifecycleCancelled, LifecycleFailed,
		LifecycleRejected, LifecycleApprovalExpired, LifecycleSuperseded, LifecycleAbandoned,
		LifecycleVerificationFailed:
		output.Outcome = DeployOutcomeAlreadyComplete
		output.Reason = fmt.Sprintf("the change is already %q; no deploy is dispatched", change.Lifecycle.State)
		return output, nil
	}
	if a.delivery.Deploy == nil || a.delivery.Deploy.Store == nil {
		// No deploy surface is configured at all. The deploy feature is off by
		// default, so a verified merge remains the last recorded state.
		output.Outcome = DeployOutcomeDisabled
		output.Reason = "deploy is not configured; a verified merge remains the last recorded state"
		return output, nil
	}
	switch change.Lifecycle.State {
	case LifecycleMerged, LifecycleDeploying, LifecyclePostDeployVerify, LifecycleReconciling:
	default:
		output.Outcome = DeployOutcomeAlreadyComplete
		output.Reason = fmt.Sprintf("a deploy cannot start from state %q", change.Lifecycle.State)
		return output, nil
	}
	facts, err := a.loadDeployFacts(in.ChangeID)
	if err != nil {
		if errors.Is(err, errDeployNoMergeEvidence) {
			output.Outcome = DeployOutcomeRefused
			output.FailureClass = DeployBlockNoMergeEvidence
			output.Reason = a.redactReason(err.Error())
			return output, nil
		}
		return output, fmt.Errorf("deploy prepare: %w", err)
	}
	store := a.delivery.Deploy.Store

	// A recorded rollback means the change is in rework, never a new deploy.
	if rollback, err := store.LatestRollback(in.ChangeID); err == nil {
		switch rollback.State {
		case RollbackOperationVerified:
			output.Outcome = DeployOutcomeRework
			output.OperationID = rollback.OperationID
			output.Target = rollback.Target.Name
			output.Environment = rollback.Environment
			output.Revision = rollback.FailedRevision
			output.RollbackClass = rollback.RollbackClass
			output.Reason = "the deployment was rolled back and waits for a linked revert or durable deploy block before completion"
			return output, nil
		case RollbackOperationPrepared, RollbackOperationAmbiguous, RollbackOperationPending, RollbackOperationUnverified:
			output.Outcome = DeployOutcomeAlreadyComplete
			output.Reason = "the rollback result is unresolved; operator reconciliation is required"
			return output, nil
		case RollbackOperationFailed, RollbackOperationRefused:
			output.Outcome = DeployOutcomeAlreadyComplete
			output.Reason = "the rollback ended without a verified restore; operator review is required"
			return output, nil
		}
	} else if !errors.Is(err, ErrDeploymentRecordNotFound) {
		return output, fmt.Errorf("deploy prepare: %w", err)
	}

	records, err := store.ListDeployments(in.ChangeID)
	if err != nil {
		return output, err
	}
	if len(records) > 0 {
		latest := records[len(records)-1]
		output.OperationID = latest.OperationID
		output.Target = latest.Target.Name
		output.Environment = latest.Environment
		output.Revision = latest.Revision
		output.PriorRevision = latest.PriorRevision
		output.PriorGeneration = latest.PriorGeneration
		output.RollbackClass = latest.RollbackClass
		output.CompletionClass = latest.Target.CompletionClass
		output.Attempts = latest.Attempts
		output.FailureClass = latest.FailureClass
		output.Reason = latest.Detail
		binding, ok := a.deployTargetBinding(latest.Target.Name)
		if !ok {
			output.Outcome = DeployOutcomeRefused
			output.FailureClass = DeployBlockTargetNotConfigured
			output.Reason = fmt.Sprintf("the deploy target %q recorded on the receipt is no longer configured", latest.Target.Name)
			return output, nil
		}
		if binding.Target != latest.Target {
			output.Outcome = DeployOutcomeRefused
			output.FailureClass = DeployBlockEnvironmentMismatch
			output.Reason = fmt.Sprintf("the recorded deploy target %q no longer matches the configured target", latest.Target.Name)
			return output, nil
		}
		switch latest.State {
		case DeployOperationVerified:
			output.Outcome = DeployOutcomeDeployed
			return output, nil
		case DeployOperationDryRun:
			output.Outcome = DeployOutcomeDryRun
			return output, nil
		case DeployOperationFailed:
			if deploymentRefusalClass(latest.FailureClass) {
				output.Outcome = DeployOutcomeRefused
			} else {
				output.Outcome = DeployOutcomeRollback
			}
			return output, nil
		case DeployOperationPending, DeployOperationUnverified:
			output.Outcome = DeployOutcomeVerify
			return output, nil
		case DeployOperationAmbiguous:
			output.Outcome = DeployOutcomeReconcile
			return output, nil
		case DeployOperationNotApplied:
			if latest.Attempts < maxDeployDispatchAttempts {
				output.Outcome = DeployOutcomeDeploy
			} else {
				output.Outcome = DeployOutcomeReconcile
			}
			return output, nil
		default:
			// Prepared or dispatched: the dispatch activity reconciles by
			// operation id before it considers dispatching again.
			if change.Lifecycle.State == LifecyclePostDeployVerify {
				output.Outcome = DeployOutcomeVerify
			} else {
				output.Outcome = DeployOutcomeDeploy
			}
			return output, nil
		}
	}

	// No receipt yet: resolve the operator-mapped target.
	targetName := strings.TrimSpace(facts.triage.DeploymentTarget)
	if targetName == "" {
		output.Outcome = DeployOutcomeMergedNoDeploy
		output.CompletionClass = deploy.CompletionMergedNoDeploy
		output.Revision = facts.deployRevision()
		output.Reason = "the operator mapping names no deploy target; the change completes as merged with no deploy step"
		return output, nil
	}
	binding, ok := a.deployTargetBinding(targetName)
	if !ok {
		output.Outcome = DeployOutcomeRefused
		output.FailureClass = DeployBlockTargetNotConfigured
		output.Revision = facts.deployRevision()
		output.Reason = fmt.Sprintf("the mapped deploy target %q is not configured", targetName)
		return output, nil
	}
	output.Target = binding.Target.Name
	output.Environment = binding.Target.Environment
	output.CompletionClass = binding.Target.CompletionClass
	output.RollbackClass = binding.Target.RollbackClass
	output.Revision = facts.deployRevision()
	if !binding.Target.HasDeployStep() {
		output.Outcome = DeployOutcomeMergedNoDeploy
		output.Reason = fmt.Sprintf("deploy target %q declares completion_class %q; no deploy is dispatched",
			targetName, binding.Target.CompletionClass)
		return output, nil
	}
	if environment := strings.TrimSpace(facts.triage.Environment); environment != "" && environment != binding.Target.Environment {
		output.Outcome = DeployOutcomeRefused
		output.FailureClass = DeployBlockEnvironmentMismatch
		output.Reason = fmt.Sprintf("the mapped environment %q does not match deploy target %q environment %q",
			environment, targetName, binding.Target.Environment)
		return output, nil
	}
	if binding.Deployer == nil {
		output.Outcome = DeployOutcomeRefused
		output.FailureClass = DeployBlockNoDeployAdapter
		output.Reason = fmt.Sprintf("deploy target %q has no configured deploy adapter", targetName)
		return output, nil
	}
	if err := binding.Target.Validate(); err != nil {
		output.Outcome = DeployOutcomeRefused
		output.FailureClass = DeployBlockInvalidRequest
		output.Reason = a.redactReason(err.Error())
		return output, nil
	}
	if err := binding.Deployer.Capabilities().ValidateForTarget(binding.Target); err != nil {
		output.Outcome = DeployOutcomeRefused
		output.FailureClass = DeployBlockCapabilityUnavailable
		output.Reason = a.redactReason(err.Error())
		return output, nil
	}
	baseline, err := store.CurrentDeployment(binding, in.ChangeID)
	if err != nil {
		return output, err
	}
	if err := baseline.Validate(); err != nil {
		output.Outcome = DeployOutcomeRefused
		output.FailureClass = DeployBlockNoPriorBaseline
		output.Reason = a.redactReason("no current prior deployment records the rollback baseline: " + err.Error())
		return output, nil
	}
	output.PriorRevision = baseline.Revision
	output.PriorGeneration = baseline.Generation
	output.OperationID = deploy.DeployOperationID(targetName, facts.deployRevision())
	if in.DryRun {
		output.Outcome = DeployOutcomeDryRun
		output.Reason = "dry_run records the intended deploy operation and dispatches nothing"
		return output, nil
	}
	// The deploy phase is not allowed to widen the policy's autonomy. A tier
	// the policy does not list in auto_deploy stops at MERGED; the audited
	// operator deploy action is the only way to dispatch it. dry_run records an
	// intent and dispatches nothing, so it is not gated here.
	if !in.Operator {
		if reason := a.autoDeployRefusal(facts.triage); reason != "" {
			tier := enforcedRiskTier(facts.triage)
			output.Outcome = DeployOutcomeAutoDeployRequired
			output.Reason = fmt.Sprintf("%s; the change stays MERGED until an operator runs `factory lifecycle deploy %s --confirm`", reason, in.ChangeID)
			if err := a.appendDeployAudit(in.ChangeID, output.OperationID, AuditDeploy, "AUTO_DEPLOY_REFUSED", map[string]any{
				"tier": string(tier), "policy": facts.triage.PolicyName,
				"auto_deploy": facts.triage.Policy.AutoDeploy,
			}, output.Reason); err != nil {
				return output, err
			}
			return output, nil
		}
	}
	output.Outcome = DeployOutcomeDeploy
	return output, nil
}

// enforcedRiskTier returns the enforceable tier recorded by the post-gate
// evaluation. An unreadable tier is treated as high risk so it can never take
// an unattended path.
func enforcedRiskTier(triage RiskTriageRecord) RiskTier {
	decision := triage.Provisional
	if triage.Enforced != nil {
		decision = *triage.Enforced
	}
	tier, err := ParseRiskTier(string(decision.Tier))
	if err != nil {
		return RiskTierHigh
	}
	return tier
}

// autoDeployRefusal reports why the change may not deploy automatically.
func (a *ChangeLifecycleActivities) autoDeployRefusal(triage RiskTriageRecord) string {
	if problem := policyChangeProblem(a.artifacts.Root(), triage); problem != "" {
		return a.redactReason(problem)
	}
	if strings.TrimSpace(triage.PolicyFailClosed) != "" {
		return "the risk policy failed closed (" + strings.TrimSpace(triage.PolicyFailClosed) + "), so no automatic deploy is permitted"
	}
	tier := enforcedRiskTier(triage)
	if triage.Policy.allowsAutoDeploy(tier) {
		return ""
	}
	return fmt.Sprintf("the enforced risk tier %q is not listed in auto_deploy for risk policy %q", tier, firstNonEmptyTrimmed(triage.PolicyName, "unknown"))
}

// deploymentRefusalClass reports whether a recorded failure happened before any
// external effect, so the rollback path must not run. In particular, restoring
// the prior baseline after supersession would overwrite a newer deployment.
func deploymentRefusalClass(failureClass string) bool {
	switch failureClass {
	case deploy.FailureUnauthorized, deploy.FailureRefused, deploy.FailureRequestRejected, deploy.FailureSuperseded:
		return true
	default:
		return false
	}
}

// recordedDispatchOutcome classifies receipts both before and after waiting
// for the target lock. Only an unresolved attempt may need a provider read
// before dispatching.
func recordedDispatchOutcome(record DeploymentOperationRecord) string {
	switch record.State {
	case DeployOperationVerified:
		return DeployOutcomeDeployed
	case DeployOperationDryRun:
		return DeployOutcomeDryRun
	case DeployOperationFailed:
		if deploymentRefusalClass(record.FailureClass) {
			return DeployOutcomeRefused
		}
		return DeployOutcomeRollback
	case DeployOperationPending, DeployOperationUnverified:
		return DeployOutcomeVerify
	case DeployOperationAmbiguous:
		return DeployOutcomeReconcile
	case DeployOperationNotApplied, DeployOperationPrepared, DeployOperationDispatched:
		if record.Attempts >= maxDeployDispatchAttempts {
			return DeployOutcomeReconcile
		}
	}
	return ""
}

// DeployMergedChange dispatches one deploy operation under the durable
// per-target lock. It writes the receipt before dispatch, reconciles a recorded
// operation by its id before any retry, and never claims completion from the
// adapter's answer: the factory's own observation in VerifyDeployment decides.
func (a *ChangeLifecycleActivities) DeployMergedChange(ctx context.Context, in LifecycleDeployInput) (LifecycleDeployOutput, error) {
	output := LifecycleDeployOutput{ChangeID: in.ChangeID}
	if in.DryRun {
		return output, errors.New("deploy dispatch: a dry-run lifecycle must record the intent, not dispatch")
	}
	operationID := strings.TrimSpace(in.OperationID)
	if !deployOperationIDPattern.MatchString(operationID) {
		return output, fmt.Errorf("deploy dispatch: invalid operation id %q", operationID)
	}
	change, err := a.loadChange(in.ChangeID)
	if err != nil {
		return output, err
	}
	switch change.Lifecycle.State {
	case LifecycleDeploying, LifecycleReconciling:
	default:
		return output, fmt.Errorf("deploy dispatch: change %s is %q, not deploying", in.ChangeID, change.Lifecycle.State)
	}
	facts, err := a.loadDeployFacts(in.ChangeID)
	if err != nil {
		if errors.Is(err, errDeployNoMergeEvidence) {
			output.OperationID = operationID
			output.Outcome = DeployOutcomeRefused
			output.FailureClass = DeployBlockNoMergeEvidence
			output.Reason = a.redactReason(err.Error())
			return output, nil
		}
		return output, fmt.Errorf("deploy dispatch: %w", err)
	}
	store, err := a.deployStore()
	if err != nil {
		return output, err
	}
	var record *DeploymentOperationRecord
	expectedID := deploy.DeployOperationID(strings.TrimSpace(facts.triage.DeploymentTarget), facts.deployRevision())
	if operationID != expectedID {
		output.Outcome = DeployOutcomeRefused
		output.FailureClass = deploy.FailureRequestRejected
		output.Reason = "the operation does not match the authorized target and merged revision"
		return output, nil
	}
	if existing, readErr := store.readActiveDeployment(in.ChangeID, operationID); readErr == nil {
		if outcome := recordedDispatchOutcome(existing); outcome != "" {
			return deployOutputFromRecord(existing, outcome, existing.Detail), nil
		}
		record = &existing
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return output, fmt.Errorf("deploy dispatch: %w", readErr)
	}

	targetName := strings.TrimSpace(facts.triage.DeploymentTarget)
	if record != nil {
		// A recorded operation is reconciled from its own durable binding: an
		// operator configuration change after dispatch must not authorize a
		// different target, prior baseline or policy.
		targetName = record.Target.Name
	}
	binding, ok := a.deployTargetBinding(targetName)
	if !ok {
		output.Outcome = DeployOutcomeRefused
		output.FailureClass = DeployBlockTargetNotConfigured
		output.Reason = fmt.Sprintf("the mapped deploy target %q is not configured", targetName)
		return output, nil
	}
	if binding.Deployer == nil {
		output.Outcome = DeployOutcomeRefused
		output.FailureClass = DeployBlockNoDeployAdapter
		output.Reason = fmt.Sprintf("deploy target %q has no configured deploy adapter", binding.Target.Name)
		return output, nil
	}
	if record != nil && binding.Target != record.Target {
		output.Outcome = DeployOutcomeRefused
		output.FailureClass = DeployBlockEnvironmentMismatch
		output.Reason = fmt.Sprintf("the recorded deploy target %q no longer matches the configured target", targetName)
		return output, nil
	}
	baseline, err := store.CurrentDeployment(binding, in.ChangeID)
	if err != nil {
		return output, err
	}
	request := deploy.DeployRequest{
		Target:         binding.Target,
		Revision:       facts.deployRevision(),
		ArtifactDigest: facts.triage.ArtifactDigest,
		EvidenceDigest: facts.publication.RunEvidenceDigest,
		Approver:       deployApprover(facts.triage),
		PolicyDigest:   facts.triage.PolicyDigest,
		OperationID:    operationID,
		Prior:          baseline,
		RollbackClass:  binding.Target.RollbackClass,
		RequestedAt:    time.Now().UTC(),
	}
	if record != nil {
		request = deployRequestForRecord(*record, request.RequestedAt)
	}
	if err := request.Validate(); err != nil {
		output = deployOutputFromRecord(DeploymentOperationRecord{
			ChangeID: in.ChangeID, OperationID: operationID, Target: binding.Target,
			Revision: request.Revision, PriorRevision: baseline.Revision, PriorGeneration: baseline.Generation,
			RollbackClass: binding.Target.RollbackClass,
		}, DeployOutcomeRefused, a.redactReason(err.Error()))
		output.FailureClass = deploy.FailureRequestRejected
		return output, nil
	}

	lock, err := acquireDeployTargetLock(ctx, a.artifacts.Root(), binding.Target.Name)
	if err != nil {
		return output, err
	}
	defer lock()

	// Re-read under the lock: another process may have completed it.
	if current, readErr := store.readActiveDeployment(in.ChangeID, operationID); readErr == nil {
		if outcome := recordedDispatchOutcome(current); outcome != "" {
			return deployOutputFromRecord(current, outcome, current.Detail), nil
		}
		record = &current
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return output, fmt.Errorf("deploy dispatch: %w", readErr)
	}
	now := time.Now().UTC()

	// A recorded attempt is reconciled by operation id before any retry. The
	// target may already have applied the operation; a second effect would be
	// exactly the blind retry R34 forbids.
	if record != nil && (record.State == DeployOperationPrepared || record.State == DeployOperationDispatched || record.State == DeployOperationNotApplied) {
		observation, observeErr := binding.Deployer.Status(ctx, deploy.StatusQuery{Target: binding.Target, OperationID: operationID})
		if observeErr == nil {
			if verifyErr := deploy.VerifyDeployment(binding.Deployer.Capabilities(), request, observation); verifyErr == nil {
				receipt := verifiedDeploymentReceipt(*record, observation, now)
				record.Receipt = &receipt
				record.State = DeployOperationVerified
				record.FailureClass = ""
				record.Detail = ""
				record.ExternalDeployID = firstNonEmptyTrimmed(observation.ExternalDeployID, record.ExternalDeployID)
				record.ObservedAt = timePointer(now)
				record.FinishedAt = timePointer(now)
				record.UpdatedAt = now
				if err := store.SaveDeployment(*record); err != nil {
					return output, err
				}
				return deployOutputFromRecord(*record, DeployOutcomeDeployed, "a recorded deploy operation was reconciled by operation id"), nil
			}
			return a.recordObservedDeploymentFailure(store, *record, binding, request, observation, now)
		}
		if !errors.Is(observeErr, deploy.ErrOperationNotFound) {
			// The effect cannot be proven. Do not dispatch a second time.
			record.State = DeployOperationUnverified
			record.FailureClass = deploy.FailureVerificationUnavailable
			record.Detail = a.redactReason(truncateForError(observeErr.Error(), maxDeployDetailBytes))
			record.UpdatedAt = now
			if err := store.SaveDeployment(*record); err != nil {
				return output, err
			}
			return deployOutputFromRecord(*record, DeployOutcomeUnverified, record.Detail), nil
		}
		// The target has no record of the operation: no effect was applied, so
		// dispatching the same operation id is a reconciled retry.
	}

	// Recover an existing effect above, but require current authority before
	// making a new attempt, including a retry after a worker restart.
	if !in.Operator {
		if reason := a.autoDeployRefusal(facts.triage); reason != "" {
			output.OperationID = operationID
			output.Outcome = DeployOutcomeRefused
			output.FailureClass = deploy.FailureRefused
			output.Reason = reason
			return output, nil
		}
	}

	// Re-read the prior-deployment baseline under the per-target lock. The
	// operation was prepared from an earlier read; another change that deployed
	// in between makes this operation superseded, and dispatching it would
	// replace a deployment the operation never named.
	lockedBaseline, err := store.CurrentDeployment(binding, in.ChangeID)
	if err != nil {
		return output, err
	}
	preparedBaseline := request.Prior
	if record == nil && strings.TrimSpace(in.PriorRevision) != "" {
		preparedBaseline = deploy.DeploymentBaseline{Revision: strings.TrimSpace(in.PriorRevision), Generation: in.PriorGeneration}
	}
	if lockedBaseline != preparedBaseline {
		output = deployOutputFromRecord(DeploymentOperationRecord{
			ChangeID: in.ChangeID, OperationID: operationID, Target: binding.Target,
			Revision: request.Revision, PriorRevision: lockedBaseline.Revision, PriorGeneration: lockedBaseline.Generation,
			RollbackClass: binding.Target.RollbackClass,
		}, DeployOutcomeSuperseded,
			"another deployment changed the target's prior baseline from "+preparedBaseline.Revision+
				" to "+lockedBaseline.Revision+" before this operation could dispatch")
		output.FailureClass = DeployBlockSuperseded
		return output, nil
	}

	// The target's own current state must prove the supersession check could be
	// made. An unreadable or empty observation is not evidence that no newer
	// deployment exists, so the factory fails closed instead of dispatching.
	current, observeErr := binding.Deployer.Status(ctx, deploy.StatusQuery{Target: binding.Target})
	if observeErr != nil {
		output = deployOutputFromRecord(DeploymentOperationRecord{
			ChangeID: in.ChangeID, OperationID: operationID, Target: binding.Target,
			Revision: request.Revision, PriorRevision: preparedBaseline.Revision, PriorGeneration: preparedBaseline.Generation,
			RollbackClass: binding.Target.RollbackClass,
		}, DeployOutcomeRefused,
			a.redactReason("the target's current deployment state could not be observed, so supersession cannot be ruled out: "+truncateForError(observeErr.Error(), maxDeployDetailBytes)))
		output.FailureClass = DeployBlockTargetUnavailable
		return output, nil
	}
	if strings.TrimSpace(current.Revision) == "" {
		output = deployOutputFromRecord(DeploymentOperationRecord{
			ChangeID: in.ChangeID, OperationID: operationID, Target: binding.Target,
			Revision: request.Revision, PriorRevision: preparedBaseline.Revision, PriorGeneration: preparedBaseline.Generation,
			RollbackClass: binding.Target.RollbackClass,
		}, DeployOutcomeRefused,
			"the target returned an empty current deployment observation, so supersession cannot be ruled out")
		output.FailureClass = DeployBlockTargetUnavailable
		return output, nil
	}
	if current.Revision != preparedBaseline.Revision ||
		(current.Generation != 0 && current.Generation != preparedBaseline.Generation) {
		output = deployOutputFromRecord(DeploymentOperationRecord{
			ChangeID: in.ChangeID, OperationID: operationID, Target: binding.Target,
			Revision: request.Revision, PriorRevision: preparedBaseline.Revision, PriorGeneration: preparedBaseline.Generation,
			RollbackClass: binding.Target.RollbackClass,
		}, DeployOutcomeSuperseded,
			fmt.Sprintf("the target's observed current deployment %q generation %d is not the prepared prior baseline %q generation %d",
				current.Revision, current.Generation, preparedBaseline.Revision, preparedBaseline.Generation))
		output.FailureClass = DeployBlockSuperseded
		return output, nil
	}

	attempts := 1
	createdAt := now
	if record != nil {
		attempts = record.Attempts + 1
		createdAt = record.CreatedAt
	}
	receipt := deploymentReceiptForRequest(request, createdAt)
	next := DeploymentOperationRecord{
		ChangeID:        in.ChangeID,
		Stage:           DeployStage,
		OperationID:     operationID,
		State:           DeployOperationPrepared,
		Attempts:        attempts,
		Provider:        deploy.ProviderHTTP,
		Repository:      facts.merge.Repository,
		Target:          binding.Target,
		Environment:     binding.Target.Environment,
		Revision:        request.Revision,
		ArtifactDigest:  request.ArtifactDigest,
		EvidenceDigest:  request.EvidenceDigest,
		Approver:        request.Approver,
		PolicyDigest:    request.PolicyDigest,
		PriorRevision:   request.Prior.Revision,
		PriorGeneration: request.Prior.Generation,
		RollbackClass:   request.RollbackClass,
		Receipt:         &receipt,
		CreatedAt:       createdAt,
		UpdatedAt:       now,
		DispatchedAt:    timePointer(now),
	}
	if err := store.SaveDeployment(next); err != nil {
		return output, err
	}

	adapterReceipt, dispatchErr := binding.Deployer.Deploy(ctx, request)
	return a.recordDeploymentDispatchResult(ctx, store, next, binding, request, adapterReceipt, dispatchErr)
}

// recordDeploymentDispatchResult records the classified adapter answer. An
// adapter claim of success is not completion: it is stored as a dispatched
// operation awaiting the factory's own independent observation.
func (a *ChangeLifecycleActivities) recordDeploymentDispatchResult(ctx context.Context, store *DeploymentReceiptStore, record DeploymentOperationRecord, binding LifecycleDeployTarget, request deploy.DeployRequest, adapterReceipt deploy.DeploymentReceipt, dispatchErr error) (LifecycleDeployOutput, error) {
	now := time.Now().UTC()
	output := deployOutputFromRecord(record, "", "")
	if dispatchErr == nil && adapterReceipt.Status == deploy.StatusDeployed {
		// Keep the binding facts, but strip the adapter's observation claim:
		// only VerifyDeployment may record a verified receipt.
		claim := adapterReceipt
		claim.Status = deploy.StatusPending
		claim.Completion = ""
		claim.ObservedRevision = ""
		claim.ObservedGeneration = 0
		claim.ObservedHealth = ""
		claim.ObservedAt = time.Time{}
		claim.FinishedAt = time.Time{}
		claim.Detail = "the adapter reported the deploy; the factory's independent verification is pending"
		record.Receipt = &claim
		record.State = DeployOperationDispatched
		record.ExternalDeployID = adapterReceipt.ExternalDeployID
		record.FailureClass = ""
		record.Detail = ""
		record.UpdatedAt = now
		if err := store.SaveDeployment(record); err != nil {
			return output, err
		}
		// The adapter claim is only a reason to observe. The factory reads the
		// target itself while it still holds the per-target lock, so the whole
		// deploy operation is single-flight through post-deploy verification.
		return a.verifyDeploymentRecord(ctx, store, record, binding)
	}

	status := adapterReceipt.Status
	if !status.Valid() {
		status = deploy.StatusFailed
	}
	failureClass := deploymentFailureClassFor(status, adapterReceipt.FailureClass, dispatchErr)
	detail := ""
	if dispatchErr != nil {
		detail = a.redactReason(truncateForError(dispatchErr.Error(), maxDeployDetailBytes))
	} else if adapterReceipt.Detail != "" {
		detail = a.redactReason(truncateForError(adapterReceipt.Detail, maxDeployDetailBytes))
	}
	receipt := adapterReceipt
	if strings.TrimSpace(receipt.OperationID) == "" {
		if record.Receipt != nil {
			receipt = *record.Receipt
		} else {
			receipt = deploymentReceiptForRequest(request, now)
		}
	}
	receipt.Detail = a.redactReason(receipt.Detail)
	record.Receipt = &receipt
	record.ExternalDeployID = firstNonEmptyTrimmed(adapterReceipt.ExternalDeployID, record.ExternalDeployID)
	record.FailureClass = failureClass
	record.Detail = detail
	record.UpdatedAt = now
	record.FinishedAt = timePointer(now)

	outcome := DeployOutcomeFailed
	switch {
	case errors.Is(dispatchErr, deploy.ErrAmbiguous) || status == deploy.StatusAmbiguous:
		record.State = DeployOperationAmbiguous
		outcome = DeployOutcomeAmbiguous
	case errors.Is(dispatchErr, deploy.ErrStatusPending) || status == deploy.StatusPending:
		record.State = DeployOperationPending
		outcome = DeployOutcomePending
	case errors.Is(dispatchErr, deploy.ErrVerificationUnavailable) || status == deploy.StatusUnverified:
		record.State = DeployOperationUnverified
		outcome = DeployOutcomeUnverified
	case errors.Is(dispatchErr, deploy.ErrDeploymentMismatch) || status == deploy.StatusMismatch:
		record.State = DeployOperationFailed
		outcome = DeployOutcomeMismatch
	case errors.Is(dispatchErr, deploy.ErrPostDeployUnhealthy) || status == deploy.StatusUnhealthy:
		record.State = DeployOperationFailed
		outcome = DeployOutcomeUnhealthy
	case errors.Is(dispatchErr, deploy.ErrSuperseded):
		record.State = DeployOperationFailed
		outcome = DeployOutcomeSuperseded
	case errors.Is(dispatchErr, deploy.ErrInvalidRequest), errors.Is(dispatchErr, deploy.ErrNoPriorReceipt),
		errors.Is(dispatchErr, deploy.ErrCapabilityUnavailable), errors.Is(dispatchErr, deploy.ErrNoDeployStep),
		errors.Is(dispatchErr, deploy.ErrUnauthorized), errors.Is(dispatchErr, deploy.ErrRefused):
		record.State = DeployOperationFailed
		outcome = DeployOutcomeRefused
	default:
		record.State = DeployOperationFailed
		if record.FailureClass == "" {
			record.FailureClass = deploy.FailureTargetError
		}
	}
	if err := store.SaveDeployment(record); err != nil {
		return output, err
	}
	output = deployOutputFromRecord(record, outcome, detail)
	if outcome == DeployOutcomeAmbiguous {
		a.appendDeployAudit(record.ChangeID, record.OperationID, AuditDeploy, AuditOutcomeAttempted, map[string]any{
			"target": record.Target.Name, "revision": record.Revision, "failure_class": record.FailureClass,
		}, "the deploy answer was ambiguous; reconcile by operation id before any retry")
	}
	return output, nil
}

// VerifyDeployment reads the target's operation state independently and records
// the authoritative receipt. Only a matching revision, an advanced generation
// and healthy status complete the deployment.
func (a *ChangeLifecycleActivities) VerifyDeployment(ctx context.Context, in LifecycleDeployVerifyInput) (LifecycleDeployVerifyOutput, error) {
	output := LifecycleDeployVerifyOutput{ChangeID: in.ChangeID}
	store, err := a.deployStore()
	if err != nil {
		return output, err
	}
	record, err := store.readActiveDeployment(in.ChangeID, in.OperationID)
	if err != nil {
		return output, fmt.Errorf("deploy verify: %w", err)
	}
	if record.State == DeployOperationVerified {
		return deployOutputFromRecord(record, DeployOutcomeDeployed, "the deployment is already verified"), nil
	}
	binding, ok := a.deployTargetBinding(record.Target.Name)
	if !ok {
		output = deployOutputFromRecord(record, DeployOutcomeRefused, "the recorded deploy target is no longer configured")
		output.FailureClass = DeployBlockTargetNotConfigured
		return output, nil
	}
	if binding.Deployer == nil {
		output = deployOutputFromRecord(record, DeployOutcomeRefused, "the recorded deploy target has no adapter")
		output.FailureClass = DeployBlockNoDeployAdapter
		return output, nil
	}
	lock, err := acquireDeployTargetLock(ctx, a.artifacts.Root(), record.Target.Name)
	if err != nil {
		return output, err
	}
	defer lock()

	// Re-read under the lock so a concurrent verification converges.
	record, err = store.readActiveDeployment(in.ChangeID, in.OperationID)
	if err != nil {
		return output, fmt.Errorf("deploy verify: %w", err)
	}
	if record.State == DeployOperationVerified {
		return deployOutputFromRecord(record, DeployOutcomeDeployed, "the deployment is already verified"), nil
	}
	return a.verifyDeploymentRecord(ctx, store, record, binding)
}

// verifyDeploymentRecord performs the factory's own observation of a dispatched
// deploy operation and records the authoritative receipt. Callers hold the
// durable per-target lock, so dispatch and this verification are single-flight
// for the target. Only a matching revision, an advanced generation and a healthy
// target complete the deployment.
func (a *ChangeLifecycleActivities) verifyDeploymentRecord(ctx context.Context, store *DeploymentReceiptStore, record DeploymentOperationRecord, binding LifecycleDeployTarget) (LifecycleDeployOutput, error) {
	output := deployOutputFromRecord(record, "", "")
	observation, observeErr := binding.Deployer.Status(ctx, deploy.StatusQuery{Target: record.Target, OperationID: record.OperationID})
	if observeErr != nil {
		failureClass := deploy.FailureVerificationUnavailable
		if errors.Is(observeErr, deploy.ErrTimeout) {
			failureClass = deploy.FailureTimeout
		}
		now := time.Now().UTC()
		record.State = DeployOperationUnverified
		record.FailureClass = failureClass
		record.Detail = a.redactReason(truncateForError(observeErr.Error(), maxDeployDetailBytes))
		record.UpdatedAt = now
		if err := store.SaveDeployment(record); err != nil {
			return output, err
		}
		return deployOutputFromRecord(record, DeployOutcomeUnverified, record.Detail), nil
	}
	request := deployRequestForRecord(record, time.Now().UTC())
	if err := request.Validate(); err != nil {
		output = deployOutputFromRecord(record, DeployOutcomeRefused, a.redactReason(err.Error()))
		output.FailureClass = deploy.FailureRequestRejected
		return output, nil
	}
	now := time.Now().UTC()
	if verifyErr := deploy.VerifyDeployment(binding.Deployer.Capabilities(), request, observation); verifyErr != nil {
		return a.recordObservedDeploymentFailure(store, record, binding, request, observation, now)
	}
	receipt := verifiedDeploymentReceipt(record, observation, now)
	record.Receipt = &receipt
	record.State = DeployOperationVerified
	record.FailureClass = ""
	record.Detail = ""
	record.ExternalDeployID = firstNonEmptyTrimmed(observation.ExternalDeployID, record.ExternalDeployID)
	record.ObservedAt = timePointer(now)
	record.FinishedAt = timePointer(now)
	record.UpdatedAt = now
	if err := store.SaveDeployment(record); err != nil {
		return output, err
	}
	return deployOutputFromRecord(record, DeployOutcomeDeployed, "the factory observed the deployed revision, an advanced generation and a healthy target"), nil
}

// recordObservedDeploymentFailure records the factory's observed failure and
// returns the classified outcome. It never marks a deployment verified.
func (a *ChangeLifecycleActivities) recordObservedDeploymentFailure(store *DeploymentReceiptStore, record DeploymentOperationRecord, binding LifecycleDeployTarget, request deploy.DeployRequest, observation deploy.Observation, at time.Time) (LifecycleDeployOutput, error) {
	output := deployOutputFromRecord(record, "", "")
	verifyErr := deploy.VerifyDeployment(binding.Deployer.Capabilities(), request, observation)
	status := deploy.StatusFailed
	outcome := DeployOutcomeFailed
	failureClass := deploy.FailureTargetError
	switch {
	case errors.Is(verifyErr, deploy.ErrStatusPending):
		status, outcome, failureClass = deploy.StatusPending, DeployOutcomePending, deploy.FailureStatusPending
	case errors.Is(verifyErr, deploy.ErrDeploymentMismatch):
		status, outcome, failureClass = deploy.StatusMismatch, DeployOutcomeMismatch, deploy.FailureObservedMismatch
	case errors.Is(verifyErr, deploy.ErrPostDeployUnhealthy):
		status, outcome, failureClass = deploy.StatusUnhealthy, DeployOutcomeUnhealthy, deploy.FailurePostDeployUnhealthy
	case errors.Is(verifyErr, deploy.ErrCapabilityUnavailable):
		status, outcome, failureClass = deploy.StatusUnverified, DeployOutcomeUnverified, deploy.FailureVerificationUnavailable
	}
	detail := ""
	if verifyErr != nil {
		detail = a.redactReason(truncateForError(verifyErr.Error(), maxDeployDetailBytes))
	}
	receipt := failedDeploymentReceipt(record, observation, status, failureClass, detail, at)
	record.Receipt = &receipt
	record.State = deploymentOperationState(status)
	record.FailureClass = failureClass
	record.Detail = detail
	record.ExternalDeployID = firstNonEmptyTrimmed(observation.ExternalDeployID, record.ExternalDeployID)
	record.ObservedAt = timePointer(at)
	record.FinishedAt = timePointer(at)
	record.UpdatedAt = at
	if err := store.SaveDeployment(record); err != nil {
		return output, err
	}
	return deployOutputFromRecord(record, outcome, detail), nil
}

// ReconcileDeployment resolves an ambiguous deploy operation by its operation
// id. It reads the target's own record; only when the target has no record of
// the operation does a bounded re-dispatch become possible.
func (a *ChangeLifecycleActivities) ReconcileDeployment(ctx context.Context, in LifecycleDeployReconcileInput) (LifecycleDeployReconcileOutput, error) {
	output := LifecycleDeployReconcileOutput{ChangeID: in.ChangeID}
	store, err := a.deployStore()
	if err != nil {
		return output, err
	}
	record, err := store.readActiveDeployment(in.ChangeID, in.OperationID)
	if err != nil {
		return output, fmt.Errorf("deploy reconcile: %w", err)
	}
	switch record.State {
	case DeployOperationVerified:
		return deployOutputFromRecord(record, DeployOutcomeDeployed, "the operation is already verified"), nil
	case DeployOperationFailed:
		if deploymentRefusalClass(record.FailureClass) {
			return deployOutputFromRecord(record, DeployOutcomeRefused, record.Detail), nil
		}
		return deployOutputFromRecord(record, DeployOutcomeRollback, record.Detail), nil
	case DeployOperationDryRun:
		return deployOutputFromRecord(record, DeployOutcomeDryRun, "the record is a dry-run intent"), nil
	}
	binding, ok := a.deployTargetBinding(record.Target.Name)
	if !ok {
		output = deployOutputFromRecord(record, DeployOutcomeRefused, "the recorded deploy target is no longer configured")
		output.FailureClass = DeployBlockTargetNotConfigured
		return output, nil
	}
	if binding.Deployer == nil {
		output = deployOutputFromRecord(record, DeployOutcomeRefused, "the recorded deploy target has no adapter")
		output.FailureClass = DeployBlockNoDeployAdapter
		return output, nil
	}
	lock, err := acquireDeployTargetLock(ctx, a.artifacts.Root(), record.Target.Name)
	if err != nil {
		return output, err
	}
	defer lock()
	record, err = store.readActiveDeployment(in.ChangeID, in.OperationID)
	if err != nil {
		return output, fmt.Errorf("deploy reconcile: %w", err)
	}
	if record.State == DeployOperationVerified {
		return deployOutputFromRecord(record, DeployOutcomeDeployed, "the operation is already verified"), nil
	}
	now := time.Now().UTC()
	observation, observeErr := binding.Deployer.Status(ctx, deploy.StatusQuery{Target: record.Target, OperationID: record.OperationID})
	if observeErr != nil {
		if errors.Is(observeErr, deploy.ErrOperationNotFound) {
			// The target never recorded the operation: no external effect was
			// applied. A bounded re-dispatch of the same operation id is safe.
			record.State = DeployOperationNotApplied
			record.Detail = a.redactReason("the target has no record of the operation")
			record.UpdatedAt = now
			if err := store.SaveDeployment(record); err != nil {
				return output, err
			}
			if record.Attempts < maxDeployDispatchAttempts {
				return deployOutputFromRecord(record, DeployOutcomeNotApplied, "the target has no record of the operation; one bounded retry is permitted"), nil
			}
			return deployOutputFromRecord(record, DeployOutcomeAmbiguous, "the target still has no record of the operation after the bounded attempts; operator reconciliation is required"), nil
		}
		record.State = DeployOperationUnverified
		record.FailureClass = deploy.FailureVerificationUnavailable
		record.Detail = a.redactReason(truncateForError(observeErr.Error(), maxDeployDetailBytes))
		record.UpdatedAt = now
		if err := store.SaveDeployment(record); err != nil {
			return output, err
		}
		return deployOutputFromRecord(record, DeployOutcomeUnverified, record.Detail), nil
	}
	request := deployRequestForRecord(record, now)
	if err := request.Validate(); err != nil {
		output = deployOutputFromRecord(record, DeployOutcomeRefused, a.redactReason(err.Error()))
		output.FailureClass = deploy.FailureRequestRejected
		return output, nil
	}
	if verifyErr := deploy.VerifyDeployment(binding.Deployer.Capabilities(), request, observation); verifyErr == nil {
		receipt := verifiedDeploymentReceipt(record, observation, now)
		record.Receipt = &receipt
		record.State = DeployOperationVerified
		record.FailureClass = ""
		record.Detail = ""
		record.ExternalDeployID = firstNonEmptyTrimmed(observation.ExternalDeployID, record.ExternalDeployID)
		record.ObservedAt = timePointer(now)
		record.FinishedAt = timePointer(now)
		record.UpdatedAt = now
		if err := store.SaveDeployment(record); err != nil {
			return output, err
		}
		return deployOutputFromRecord(record, DeployOutcomeDeployed, "the operation was reconciled by operation id to one verified deployment"), nil
	}
	return a.recordObservedDeploymentFailure(store, record, binding, request, observation, now)
}

// ReconcileRollback resolves one recorded rollback operation by its own durable
// operation id. It is the cancellation seam for an in-flight rollback and the
// operator seam for an ambiguous one. It never dispatches a new rollback: it
// reads the durable receipt and the target's own state, and records what
// actually happened. A verified rollback is ROLLED_BACK only once a linked
// revert or durable deploy block is recorded; the caller applies that rule.
func (a *ChangeLifecycleActivities) ReconcileRollback(ctx context.Context, in LifecycleRollbackReconcileInput) (LifecycleRollbackOutput, error) {
	output := LifecycleRollbackOutput{ChangeID: in.ChangeID}
	store, err := a.deployStore()
	if err != nil {
		return output, err
	}
	change, err := a.loadChange(in.ChangeID)
	if err != nil {
		return output, err
	}
	output.State = change.Lifecycle.State

	operationID := strings.TrimSpace(in.OperationID)
	if operationID == "" {
		if failed := strings.TrimSpace(in.FailedOperationID); failed != "" {
			operationID = deploy.RollbackOperationID(failed)
		}
	}
	var record RollbackOperationRecord
	if operationID != "" {
		record, err = store.ReadRollback(in.ChangeID, operationID)
	} else {
		record, err = store.LatestRollback(in.ChangeID)
	}
	if err != nil {
		if errors.Is(err, ErrDeploymentRecordNotFound) {
			output.Outcome = RollbackOutcomeAbsent
			output.Reason = "no rollback operation is recorded; the cancellation arrived before a rollback was prepared"
			return output, nil
		}
		return output, fmt.Errorf("rollback reconcile: %w", err)
	}
	// Dispatch may have persisted a definitive answer while reconciliation
	// was waiting for the target lock. Classify both reads identically.
	classify := func(record RollbackOperationRecord) (LifecycleRollbackOutput, error) {
		result := rollbackOutputFromRecord(record, record.Detail)
		result.State = change.Lifecycle.State
		switch record.State {
		case RollbackOperationVerified:
			result.Outcome = RollbackOutcomeRolledBack
			result.Reason = "the rollback operation is already verified"
		case RollbackOperationFailed:
			result.Outcome = RollbackOutcomeFailed
			return result, a.alertRollbackFailureOnce(ctx, in.ChangeID, record, result.Detail)
		case RollbackOperationRefused:
			switch {
			case record.FailureClass == deploy.FailureSuperseded:
				result.Outcome = RollbackOutcomeSuperseded
			case strings.TrimSpace(record.MigrationOutcome) != "":
				result.Outcome = RollbackOutcomeNotSafe
			default:
				result.Outcome = RollbackOutcomeRefused
			}
		}
		return result, nil
	}
	if output, err = classify(record); err != nil || output.Outcome != "" {
		return output, err
	}

	target := record.Target.Name
	unlock, err := acquireDeployTargetLock(ctx, a.artifacts.Root(), target)
	if err != nil {
		return output, err
	}
	defer unlock()
	record, err = store.ReadRollback(in.ChangeID, record.OperationID)
	if err != nil {
		return output, fmt.Errorf("rollback reconcile: %w", err)
	}
	if output, err = classify(record); err != nil || output.Outcome != "" {
		return output, err
	}
	binding, ok := a.deployTargetBinding(target)
	if !ok || binding.Deployer == nil || binding.Target != record.Target {
		output.Outcome = RollbackOutcomeUnverified
		output.Reason = "the recorded rollback target is no longer configured with the same adapter; operator reconciliation is required"
		return output, nil
	}
	request := rollbackRequestForRecord(record)
	if err := request.Validate(); err != nil {
		output.Outcome = RollbackOutcomeUnverified
		output.Reason = a.redactReason("the recorded rollback request is not valid for an observation: " + err.Error())
		return output, nil
	}
	observed, err := a.observeAndRecordRollback(ctx, store, record, binding, request, time.Now().UTC())
	observed.State = change.Lifecycle.State
	return observed, err
}

// ── Rollback, completion and linked-revert activities ──────────────────────

// RollbackDeployment restores the recorded prior revision when the migration
// class permits an automatic rollback, and records the migration outcome when it
// does not. A successful rollback is recorded only from the factory's own
// independent observation of the restored revision and a healthy target.
func (a *ChangeLifecycleActivities) RollbackDeployment(ctx context.Context, in LifecycleRollbackInput) (LifecycleRollbackOutput, error) {
	output := LifecycleRollbackOutput{ChangeID: in.ChangeID}
	change, err := a.loadChange(in.ChangeID)
	if err != nil {
		return output, err
	}
	switch change.Lifecycle.State {
	case LifecycleDeploying, LifecyclePostDeployVerify, LifecycleReconciling:
	default:
		return output, fmt.Errorf("rollback: change %s is %q, not an active deploy state", in.ChangeID, change.Lifecycle.State)
	}
	facts, err := a.loadDeployFacts(in.ChangeID)
	if err != nil {
		return output, fmt.Errorf("rollback: %w", err)
	}
	store, err := a.deployStore()
	if err != nil {
		return output, err
	}
	failedRecord, err := store.LatestDeployment(in.ChangeID)
	if err != nil {
		return output, fmt.Errorf("rollback: %w", err)
	}
	if (in.OperationID != "" && failedRecord.OperationID != in.OperationID) ||
		failedRecord.OperationID != deploy.DeployOperationID(facts.triage.DeploymentTarget, facts.deployRevision()) ||
		failedRecord.EvidenceDigest != facts.publication.RunEvidenceDigest ||
		failedRecord.Revision != facts.deployRevision() ||
		failedRecord.ArtifactDigest != facts.triage.ArtifactDigest ||
		failedRecord.PolicyDigest != facts.triage.PolicyDigest {
		output.Outcome = RollbackOutcomeRefused
		output.Reason = "the recorded deployment no longer binds the captured artifact, evidence and policy; an operator must restore the prior deployment"
		return output, nil
	}
	output = LifecycleRollbackOutput{
		ChangeID:          in.ChangeID,
		Target:            failedRecord.Target.Name,
		Environment:       failedRecord.Environment,
		FailedOperationID: failedRecord.OperationID,
		Revision:          failedRecord.Revision,
		PriorRevision:     failedRecord.PriorRevision,
		PriorGeneration:   failedRecord.PriorGeneration,
		RollbackClass:     failedRecord.RollbackClass,
	}
	binding, ok := a.deployTargetBinding(failedRecord.Target.Name)
	if !ok || binding.Target != failedRecord.Target || binding.Target.Environment != failedRecord.Environment {
		output.Outcome = RollbackOutcomeRefused
		output.Reason = "the recorded deploy target or environment has changed; operator review is required"
		return output, nil
	}
	if binding.Deployer == nil {
		output.Outcome = RollbackOutcomeRefused
		output.Reason = "the recorded deploy target has no adapter; an operator must restore the prior deployment"
		return output, nil
	}
	output.RollbackClass = binding.Target.RollbackClass
	rollbackOperationID := deploy.RollbackOperationID(failedRecord.OperationID)
	unlock, err := acquireDeployTargetLock(ctx, a.artifacts.Root(), binding.Target.Name)
	if err != nil {
		return output, err
	}
	// A receipt is written before the external call. Even a prepared rollback
	// may already have taken effect. Reconcile it under its own lock.
	_, readErr := store.ReadRollback(in.ChangeID, rollbackOperationID)
	if readErr == nil {
		unlock()
		return a.ReconcileRollback(ctx, LifecycleRollbackReconcileInput{
			ChangeID: in.ChangeID, OperationID: rollbackOperationID,
		})
	}
	defer unlock()
	if !errors.Is(readErr, os.ErrNotExist) {
		return output, fmt.Errorf("rollback: %w", readErr)
	}
	// Completion and rollback dispatch share the target lock. Completion
	// may have closed the change while this request was waiting.
	change, err = a.loadChange(in.ChangeID)
	if err != nil {
		return output, err
	}
	switch change.Lifecycle.State {
	case LifecycleDeploying, LifecyclePostDeployVerify, LifecycleReconciling:
	default:
		output.Outcome = RollbackOutcomeRefused
		output.Reason = "the change left the active deployment phase before rollback dispatch"
		return output, nil
	}
	current, err := store.LatestDeployment(in.ChangeID)
	if err != nil {
		return output, fmt.Errorf("rollback: %w", err)
	}
	if current.OperationID != failedRecord.OperationID || current.Target != binding.Target ||
		current.Revision != failedRecord.Revision || current.PriorRevision != failedRecord.PriorRevision ||
		current.PriorGeneration != failedRecord.PriorGeneration || current.EvidenceDigest != failedRecord.EvidenceDigest ||
		current.ArtifactDigest != failedRecord.ArtifactDigest || current.PolicyDigest != failedRecord.PolicyDigest {
		output.Outcome = RollbackOutcomeRefused
		output.Reason = "the deployment changed before rollback dispatch"
		return output, nil
	}
	if current.State == DeployOperationVerified && !in.Force {
		output.Outcome = RollbackOutcomeRefused
		output.Reason = "a verified deployment requires an explicit force-rollback"
		return output, nil
	}
	failedRecord = current
	now := time.Now().UTC()

	rollbackClass := binding.Target.RollbackClass
	if failedRecord.RollbackClass != "" && failedRecord.RollbackClass != rollbackClass {
		rollbackClass = failedRecord.RollbackClass
	}
	if !rollbackClass.AllowsAutomaticRollback() {
		record := RollbackOperationRecord{
			ChangeID:          in.ChangeID,
			Stage:             DeployStage,
			OperationID:       deploy.RollbackOperationID(failedRecord.OperationID),
			State:             RollbackOperationRefused,
			FailedOperationID: failedRecord.OperationID,
			Repository:        failedRecord.Repository,
			Target:            binding.Target,
			Environment:       failedRecord.Environment,
			FailedRevision:    failedRecord.Revision,
			FailedGeneration:  rollbackFailedGeneration(failedRecord),
			ArtifactDigest:    failedRecord.ArtifactDigest,
			EvidenceDigest:    failedRecord.EvidenceDigest,
			PolicyDigest:      failedRecord.PolicyDigest,
			PriorRevision:     failedRecord.PriorRevision,
			PriorGeneration:   failedRecord.PriorGeneration,
			RollbackClass:     rollbackClass,
			MigrationOutcome:  fmt.Sprintf("%s migration: old code is never restored automatically over a changed migration state", rollbackClass),
			FailureClass:      "rollback-not-safe",
			Detail:            a.redactReason(strings.TrimSpace(in.Reason)),
			CreatedAt:         now,
			UpdatedAt:         now,
			FinishedAt:        timePointer(now),
		}
		if err := store.SaveRollback(record); err != nil {
			return output, err
		}
		output.OperationID = record.OperationID
		output.Outcome = RollbackOutcomeNotSafe
		output.MigrationOutcome = record.MigrationOutcome
		output.FailureClass = record.FailureClass
		output.Reason = "the migration class does not permit an automatic rollback; the migration outcome is recorded and operator review is required"
		if err := a.appendDeployAudit(in.ChangeID, record.OperationID, AuditRollback, "REFUSED", map[string]any{
			"target": record.Target.Name, "failed_revision": record.FailedRevision,
			"rollback_class": string(record.RollbackClass), "migration_outcome": record.MigrationOutcome,
		}, output.Reason); err != nil {
			return output, err
		}
		return output, nil
	}

	prior := deploy.DeploymentBaseline{Revision: failedRecord.PriorRevision, Generation: failedRecord.PriorGeneration}
	request := deploy.RollbackRequest{
		Target:            binding.Target,
		FailedOperationID: failedRecord.OperationID,
		FailedRevision:    failedRecord.Revision,
		FailedGeneration:  rollbackFailedGeneration(failedRecord),
		ArtifactDigest:    failedRecord.ArtifactDigest,
		EvidenceDigest:    failedRecord.EvidenceDigest,
		PolicyDigest:      failedRecord.PolicyDigest,
		OperationID:       rollbackOperationID,
		Prior:             prior,
		RollbackClass:     rollbackClass,
		Reason:            a.redactReason(strings.TrimSpace(in.Reason)),
		RequestedAt:       now,
	}
	output.OperationID = rollbackOperationID
	if err := request.Validate(); err != nil {
		record := RollbackOperationRecord{
			ChangeID: in.ChangeID, Stage: DeployStage, OperationID: rollbackOperationID,
			State: RollbackOperationRefused, FailedOperationID: failedRecord.OperationID,
			Repository: failedRecord.Repository, Target: binding.Target, Environment: failedRecord.Environment,
			FailedRevision: failedRecord.Revision, FailedGeneration: request.FailedGeneration,
			ArtifactDigest: failedRecord.ArtifactDigest, EvidenceDigest: failedRecord.EvidenceDigest,
			PolicyDigest: failedRecord.PolicyDigest, PriorRevision: prior.Revision, PriorGeneration: prior.Generation,
			RollbackClass: rollbackClass, FailureClass: deploy.FailureRequestRejected,
			Detail: a.redactReason(err.Error()), CreatedAt: now, UpdatedAt: now, FinishedAt: timePointer(now),
		}
		if saveErr := store.SaveRollback(record); saveErr != nil {
			return output, saveErr
		}
		output.Outcome = RollbackOutcomeRefused
		output.FailureClass = record.FailureClass
		output.Reason = a.redactReason(err.Error())
		return output, nil
	}

	bindingCaps := binding.Deployer.Capabilities()
	if !bindingCaps.Rollback {
		output.Outcome = RollbackOutcomeFailed
		output.FailureClass = DeployBlockCapabilityUnavailable
		output.Reason = "the configured deploy adapter does not declare the rollback capability"
		return output, nil
	}

	record := RollbackOperationRecord{
		ChangeID: in.ChangeID, Stage: DeployStage, OperationID: rollbackOperationID,
		State: RollbackOperationPrepared, Attempts: 1,
		FailedOperationID: failedRecord.OperationID, Repository: failedRecord.Repository,
		Target: binding.Target, Environment: failedRecord.Environment,
		FailedRevision: failedRecord.Revision, FailedGeneration: request.FailedGeneration,
		Revision: prior.Revision, ArtifactDigest: failedRecord.ArtifactDigest,
		EvidenceDigest: failedRecord.EvidenceDigest, PolicyDigest: failedRecord.PolicyDigest,
		PriorRevision: prior.Revision, PriorGeneration: prior.Generation,
		RollbackClass: rollbackClass, CreatedAt: now, UpdatedAt: now, DispatchedAt: timePointer(now),
	}
	if err := store.SaveRollback(record); err != nil {
		return output, err
	}

	adapterReceipt, dispatchErr := binding.Deployer.Rollback(ctx, request)
	return a.recordRollbackResult(ctx, store, record, binding, request, adapterReceipt, dispatchErr, now)
}

// rollbackFailedGeneration is the generation the target reported for the failed
// deployment, or the prior baseline generation when the failure was never
// observed.
func rollbackFailedGeneration(record DeploymentOperationRecord) int64 {
	if record.Receipt != nil && record.Receipt.ObservedGeneration > 0 {
		return record.Receipt.ObservedGeneration
	}
	return record.PriorGeneration
}

// rollbackOutputFromRecord builds the activity output from a rollback record.
func rollbackOutputFromRecord(record RollbackOperationRecord, reason string) LifecycleRollbackOutput {
	return LifecycleRollbackOutput{
		ChangeID:          record.ChangeID,
		Target:            record.Target.Name,
		Environment:       record.Environment,
		OperationID:       record.OperationID,
		FailedOperationID: record.FailedOperationID,
		Revision:          record.FailedRevision,
		PriorRevision:     record.PriorRevision,
		PriorGeneration:   record.PriorGeneration,
		RollbackClass:     record.RollbackClass,
		MigrationOutcome:  record.MigrationOutcome,
		FailureClass:      record.FailureClass,
		Detail:            record.Detail,
		Reason:            reason,
	}
}

// recordRollbackResult classifies the adapter answer and records the factory's
// own independent observation. A failed rollback is an incident: it is recorded
// as ROLLBACK_FAILED, alerted, and never completes the change.
func (a *ChangeLifecycleActivities) recordRollbackResult(ctx context.Context, store *DeploymentReceiptStore, record RollbackOperationRecord, binding LifecycleDeployTarget, request deploy.RollbackRequest, adapterReceipt deploy.RollbackReceipt, dispatchErr error, at time.Time) (LifecycleRollbackOutput, error) {
	output := rollbackOutputFromRecord(record, "")
	definitiveRefusal := errors.Is(dispatchErr, deploy.ErrRollbackNotSafe) ||
		errors.Is(dispatchErr, deploy.ErrSuperseded) ||
		errors.Is(dispatchErr, deploy.ErrInvalidRequest) ||
		errors.Is(dispatchErr, deploy.ErrCapabilityUnavailable) ||
		errors.Is(dispatchErr, deploy.ErrUnauthorized) ||
		errors.Is(dispatchErr, deploy.ErrRefused)
	if errors.Is(dispatchErr, deploy.ErrRollbackNotSafe) {
		record.State = RollbackOperationRefused
		record.MigrationOutcome = "the migration class does not permit automatic rollback"
		record.FailureClass = "rollback-not-safe"
		record.Detail = a.redactReason(truncateForError(dispatchErr.Error(), maxDeployDetailBytes))
		record.UpdatedAt, record.FinishedAt = at, timePointer(at)
		if err := store.SaveRollback(record); err != nil {
			return output, err
		}
		output = rollbackOutputFromRecord(record, record.Detail)
		output.Outcome = RollbackOutcomeNotSafe
		return output, nil
	}
	if !definitiveRefusal {
		return a.observeAndRecordRollback(ctx, store, record, binding, request, at)
	}

	// A definitive refusal: the rollback did not happen.
	if errors.Is(dispatchErr, deploy.ErrSuperseded) {
		record.State = RollbackOperationRefused
		record.FailureClass = deploy.FailureSuperseded
		record.MigrationOutcome = "a newer deployment superseded the recorded prior revision; the rollback was refused"
	} else {
		record.State = RollbackOperationFailed
		record.FailureClass = deploymentFailureClassFor(adapterReceipt.Status, adapterReceipt.FailureClass, dispatchErr)
	}
	record.Detail = a.redactReason(truncateForError(dispatchErr.Error(), maxDeployDetailBytes))
	record.UpdatedAt, record.FinishedAt = at, timePointer(at)
	if err := store.SaveRollback(record); err != nil {
		return output, err
	}
	output = rollbackOutputFromRecord(record, record.Detail)
	if record.State == RollbackOperationRefused {
		output.Outcome = RollbackOutcomeSuperseded
		if err := a.appendDeployAudit(record.ChangeID, record.OperationID, AuditRollback, "REFUSED", map[string]any{
			"target": record.Target.Name, "failed_operation_id": record.FailedOperationID,
			"failure_class": record.FailureClass,
		}, output.Reason); err != nil {
			return output, err
		}
		return output, nil
	}
	output.Outcome = RollbackOutcomeFailed
	a.alertRollbackFailure(ctx, record, output.Reason)
	return output, nil
}

// observeAndRecordRollback reads the target itself and records the classified
// result. An adapter answer is a claim; only deploy.VerifyRollback on the
// factory's own observation can prove the prior revision was restored.
func (a *ChangeLifecycleActivities) observeAndRecordRollback(ctx context.Context, store *DeploymentReceiptStore, record RollbackOperationRecord, binding LifecycleDeployTarget, request deploy.RollbackRequest, at time.Time) (LifecycleRollbackOutput, error) {
	output := rollbackOutputFromRecord(record, "")
	observation, observeErr := binding.Deployer.Status(ctx, deploy.StatusQuery{Target: binding.Target, OperationID: request.OperationID})
	if observeErr == nil {
		if verifyErr := deploy.VerifyRollback(binding.Deployer.Capabilities(), request, observation); verifyErr == nil {
			receipt := verifiedRollbackReceipt(record, observation, at)
			record.Receipt = &receipt
			record.State = RollbackOperationVerified
			record.FailureClass = ""
			record.Detail = ""
			record.ObservedAt = timePointer(at)
			record.FinishedAt = timePointer(at)
			record.UpdatedAt = at
			if err := store.SaveRollback(record); err != nil {
				return output, err
			}
			output = rollbackOutputFromRecord(record, "the factory observed the restored prior revision and a healthy target")
			output.Outcome = RollbackOutcomeRolledBack
			if err := a.appendDeployAudit(record.ChangeID, record.OperationID, AuditRollback, "SUCCESS", map[string]any{
				"target": record.Target.Name, "failed_operation_id": record.FailedOperationID,
				"restored_revision": record.PriorRevision, "rollback_class": string(record.RollbackClass),
			}, output.Reason); err != nil {
				return output, err
			}
			return output, nil
		} else {
			record.State = RollbackOperationFailed
			record.FailureClass = deploy.FailureRollbackFailed
			if errors.Is(verifyErr, deploy.ErrDeploymentMismatch) {
				record.FailureClass = deploy.FailureObservedMismatch
			} else if errors.Is(verifyErr, deploy.ErrPostDeployUnhealthy) {
				record.FailureClass = deploy.FailurePostDeployUnhealthy
			} else if errors.Is(verifyErr, deploy.ErrStatusPending) {
				record.State = RollbackOperationPending
				record.FailureClass = deploy.FailureStatusPending
			}
			record.Detail = a.redactReason(truncateForError(verifyErr.Error(), maxDeployDetailBytes))
			record.ObservedAt = timePointer(at)
			record.FinishedAt = timePointer(at)
			record.UpdatedAt = at
			if err := store.SaveRollback(record); err != nil {
				return output, err
			}
			output = rollbackOutputFromRecord(record, record.Detail)
			switch record.State {
			case RollbackOperationPending:
				output.Outcome = RollbackOutcomePending
			case RollbackOperationUnverified:
				output.Outcome = RollbackOutcomeUnverified
			default:
				output.Outcome = RollbackOutcomeFailed
				a.alertRollbackFailure(ctx, record, output.Detail)
			}
			return output, nil
		}
	}
	if errors.Is(observeErr, deploy.ErrOperationNotFound) {
		record.State = RollbackOperationUnverified
		record.FailureClass = deploy.FailureVerificationUnavailable
		record.Detail = "the target has no record of the rollback operation"
	} else {
		record.State = RollbackOperationUnverified
		record.FailureClass = deploy.FailureVerificationUnavailable
		record.Detail = a.redactReason(truncateForError(observeErr.Error(), maxDeployDetailBytes))
	}
	record.ObservedAt = timePointer(at)
	record.FinishedAt = timePointer(at)
	record.UpdatedAt = at
	if err := store.SaveRollback(record); err != nil {
		return output, err
	}
	output = rollbackOutputFromRecord(record, record.Detail)
	output.Outcome = RollbackOutcomeUnverified
	return output, nil
}

// rollbackRequestForRecord rebuilds the dispatch request from the durable
// rollback receipt, so a reconciliation observes exactly the operation that was
// prepared and never widens its binding.
func rollbackRequestForRecord(record RollbackOperationRecord) deploy.RollbackRequest {
	requestedAt := record.CreatedAt
	if record.DispatchedAt != nil {
		requestedAt = *record.DispatchedAt
	}
	return deploy.RollbackRequest{
		Target:            record.Target,
		FailedOperationID: record.FailedOperationID,
		FailedRevision:    record.FailedRevision,
		FailedGeneration:  record.FailedGeneration,
		ArtifactDigest:    record.ArtifactDigest,
		EvidenceDigest:    record.EvidenceDigest,
		PolicyDigest:      record.PolicyDigest,
		OperationID:       record.OperationID,
		Prior:             deploy.DeploymentBaseline{Revision: record.PriorRevision, Generation: record.PriorGeneration},
		RollbackClass:     record.RollbackClass,
		Reason:            record.Detail,
		RequestedAt:       requestedAt,
	}
}

// alertRollbackFailureOnce records the failed-rollback incident alert at most
// once per operation. The normal result path already alerts; a reconciliation
// of a cancelled in-flight rollback must alert when that path did not get to.
func (a *ChangeLifecycleActivities) alertRollbackFailureOnce(ctx context.Context, changeID string, record RollbackOperationRecord, reason string) error {
	entries, err := ReadChangeAudit(a.artifacts.Root(), changeID)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Action == AuditRollback && entry.Outcome == "FAILED" && entry.ActionID == record.OperationID {
			return nil
		}
	}
	a.alertRollbackFailure(ctx, record, reason)
	return nil
}

// verifiedRollbackReceipt builds the authoritative rollback receipt from the
// factory's own observation.
func verifiedRollbackReceipt(record RollbackOperationRecord, observation deploy.Observation, at time.Time) deploy.RollbackReceipt {
	receipt := deploy.RollbackReceipt{
		Provider:           deploy.ProviderHTTP,
		Target:             record.Target,
		Environment:        record.Environment,
		OperationID:        record.OperationID,
		FailedOperationID:  record.FailedOperationID,
		FailedRevision:     record.FailedRevision,
		FailedGeneration:   record.FailedGeneration,
		ExternalDeployID:   observation.ExternalDeployID,
		Revision:           record.PriorRevision,
		ArtifactDigest:     record.ArtifactDigest,
		EvidenceDigest:     record.EvidenceDigest,
		PolicyDigest:       record.PolicyDigest,
		PriorRevision:      record.PriorRevision,
		PriorGeneration:    record.PriorGeneration,
		ObservedRevision:   observation.Revision,
		ObservedGeneration: observation.Generation,
		ObservedHealth:     observation.Health,
		RollbackClass:      record.RollbackClass,
		Completion:         deploy.CompletionRolledBack,
		Status:             deploy.StatusRolledBack,
		CreatedAt:          record.CreatedAt,
		ObservedAt:         observation.ObservedAt,
		FinishedAt:         at,
	}
	if record.DispatchedAt != nil {
		receipt.DispatchedAt = *record.DispatchedAt
	}
	return receipt
}

// alertRollbackFailure records the incident alert for a failed rollback. The
// audit entry is always written; a configured forge surface additionally
// receives a failing required status through the durable outbox.
func (a *ChangeLifecycleActivities) alertRollbackFailure(ctx context.Context, record RollbackOperationRecord, reason string) {
	detail := "a deploy rollback failed; completion is blocked and the prior revision may not be restored"
	_ = a.appendDeployAudit(record.ChangeID, record.OperationID, AuditRollback, "FAILED", map[string]any{
		"target": record.Target.Name, "failed_operation_id": record.FailedOperationID,
		"failed_revision": record.FailedRevision, "prior_revision": record.PriorRevision,
		"failure_class": record.FailureClass, "alert": true,
	}, joinLifecycleDetail(detail, reason))
	if a == nil || a.delivery.Outbox == nil || a.delivery.Forge == nil || record.Repository == "" || record.FailedRevision == "" {
		return
	}
	_, _, _ = a.delivery.Outbox.Enqueue(forge.StatusPublication{
		Repository:  record.Repository,
		CommitSHA:   record.FailedRevision,
		Context:     a.statusContext(),
		State:       forge.StatusFailure,
		Description: mergeStatusDescription(a.redactReason("ESF lifecycle: deploy rollback failed; completion is blocked")),
	})
	_, _ = a.delivery.Outbox.DeliverDue(ctx, a.delivery.Forge)
}

// RecordVerifiedDeployment writes the verified deployment receipt facts on the
// change and advances POST_DEPLOY_VERIFY to DEPLOYED. Only a factory-verified
// receipt whose binding still matches the captured artifact and policy can
// complete the change.
func (a *ChangeLifecycleActivities) RecordVerifiedDeployment(ctx context.Context, in LifecycleDeployCompletionInput) (LifecycleDeployCompletionOutput, error) {
	output := LifecycleDeployCompletionOutput{ChangeID: in.ChangeID, OperationID: in.OperationID}
	store, err := a.deployStore()
	if err != nil {
		return output, err
	}
	initial, err := store.ReadDeployment(in.ChangeID, in.OperationID)
	if err != nil {
		return output, fmt.Errorf("deployment completion: %w", err)
	}
	unlock, err := acquireDeployTargetLock(ctx, a.artifacts.Root(), initial.Target.Name)
	if err != nil {
		return output, err
	}
	defer unlock()
	record, err := store.readActiveDeployment(in.ChangeID, in.OperationID)
	if err != nil {
		return output, fmt.Errorf("deployment completion: %w", err)
	}
	if record.Target != initial.Target {
		return output, errors.New("deployment completion: the target changed before completion")
	}
	if record.State != DeployOperationVerified || record.Receipt == nil {
		return output, fmt.Errorf("deployment completion: operation %s is %q, not a factory-verified deployment", in.OperationID, record.State)
	}
	facts, err := a.loadDeployFacts(in.ChangeID)
	if err != nil {
		return output, fmt.Errorf("deployment completion: %w", err)
	}
	if record.Revision != facts.deployRevision() ||
		record.ArtifactDigest != facts.triage.ArtifactDigest ||
		record.PolicyDigest != facts.triage.PolicyDigest ||
		record.EvidenceDigest != facts.publication.RunEvidenceDigest {
		return output, errors.New("deployment completion: the recorded deployment no longer binds the captured artifact, evidence and policy")
	}
	updated, err := a.changes.RecordVerifiedDeployment(
		in.ChangeID, record.OperationID, record.Target.Name, record.Environment,
		record.Revision, record.ExternalDeployID, record.Receipt.ObservedGeneration,
		record.PriorRevision, time.Now().UTC())
	if err != nil {
		return output, err
	}
	output.State = updated.Lifecycle.State
	output.Target = record.Target.Name
	output.Revision = record.Revision
	output.Reason = "the deployment was verified and recorded"
	if err := a.appendDeployAudit(in.ChangeID, record.OperationID, AuditDeploy, "SUCCESS", map[string]any{
		"target": record.Target.Name, "environment": record.Environment,
		"revision": record.Revision, "observed_revision": record.Receipt.ObservedRevision,
		"observed_generation": record.Receipt.ObservedGeneration,
		"prior_revision":      record.PriorRevision, "external_deploy_id": record.ExternalDeployID,
	}, output.Reason); err != nil {
		return output, err
	}
	return output, nil
}

// RecordMergedNoDeploy records the explicit merged-with-no-deploy completion of
// a target with no deploy step. It never claims a deployment.
func (a *ChangeLifecycleActivities) RecordMergedNoDeploy(_ context.Context, in LifecycleMergedNoDeployInput) (LifecycleDeployCompletionOutput, error) {
	output := LifecycleDeployCompletionOutput{ChangeID: in.ChangeID}
	store, err := a.deployStore()
	if err != nil {
		return output, err
	}
	facts, err := a.loadDeployFacts(in.ChangeID)
	if err != nil {
		return output, fmt.Errorf("merged-with-no-deploy completion: %w", err)
	}
	targetName := strings.TrimSpace(facts.triage.DeploymentTarget)
	completionClass := deploy.CompletionMergedNoDeploy
	environment := strings.TrimSpace(facts.triage.Environment)
	if targetName != "" {
		if binding, ok := a.deployTargetBinding(targetName); ok {
			completionClass = binding.Target.CompletionClass
			environment = binding.Target.Environment
			if completionClass.HasDeployStep() {
				return output, fmt.Errorf("merged-with-no-deploy completion: target %q has a deploy step", targetName)
			}
		}
	}
	now := time.Now().UTC()
	mergedRevision := facts.deployRevision()
	classification := DeploymentClassificationRecord{
		ChangeID:        in.ChangeID,
		Stage:           DeployStage,
		Target:          targetName,
		Environment:     environment,
		Revision:        mergedRevision,
		CompletionClass: completionClass,
		Reason:          a.redactReason("the change merged and its target has no deploy step"),
		CreatedAt:       now,
	}
	if err := store.SaveClassification(classification); err != nil {
		return output, err
	}
	updated, err := a.changes.RecordMergedNoDeploy(in.ChangeID, targetName, environment, mergedRevision, now)
	if err != nil {
		return output, err
	}
	output.State = updated.Lifecycle.State
	output.Target = targetName
	output.Revision = mergedRevision
	output.Reason = string(completionClass)
	if err := a.appendDeployAudit(in.ChangeID, "", AuditDeploy, "MERGED_NO_DEPLOY", map[string]any{
		"target": targetName, "environment": environment, "revision": mergedRevision,
		"completion_class": string(completionClass),
	}, output.Reason); err != nil {
		return output, err
	}
	return output, nil
}

// RecordDryRunDeployment records the intended deploy operation and receipt
// without any HTTP call. It performs no state transition.
func (a *ChangeLifecycleActivities) RecordDryRunDeployment(_ context.Context, in LifecycleDryRunDeploymentInput) (LifecycleDeployOutput, error) {
	output := LifecycleDeployOutput{ChangeID: in.ChangeID, OperationID: in.OperationID, DryRun: true}
	operationID := strings.TrimSpace(in.OperationID)
	if !deployOperationIDPattern.MatchString(operationID) {
		return output, fmt.Errorf("dry-run deploy: invalid operation id %q", operationID)
	}
	store, err := a.deployStore()
	if err != nil {
		return output, err
	}
	change, err := a.loadChange(in.ChangeID)
	if err != nil {
		return output, err
	}
	facts, err := a.loadDeployFacts(in.ChangeID)
	if err != nil {
		return output, fmt.Errorf("dry-run deploy: %w", err)
	}
	binding, ok := a.deployTargetBinding(facts.triage.DeploymentTarget)
	if !ok || !binding.Target.HasDeployStep() {
		return output, fmt.Errorf("dry-run deploy: no deploy-step target is configured for the change")
	}
	baseline, err := store.CurrentDeployment(binding, in.ChangeID)
	if err != nil {
		return output, err
	}
	now := time.Now().UTC()
	request := deploy.DeployRequest{
		Target:         binding.Target,
		Revision:       facts.deployRevision(),
		ArtifactDigest: facts.triage.ArtifactDigest,
		EvidenceDigest: facts.publication.RunEvidenceDigest,
		Approver:       deployApprover(facts.triage),
		PolicyDigest:   facts.triage.PolicyDigest,
		OperationID:    operationID,
		Prior:          baseline,
		RollbackClass:  binding.Target.RollbackClass,
		RequestedAt:    now,
	}
	if err := request.Validate(); err != nil {
		return output, err
	}
	receipt := deploymentReceiptForRequest(request, now)
	receipt.Detail = "dry_run: the intended deploy operation was recorded and no HTTP request was sent"
	record := DeploymentOperationRecord{
		ChangeID: in.ChangeID, Stage: DeployStage, OperationID: operationID, State: DeployOperationDryRun,
		DryRun: true, Provider: deploy.ProviderHTTP, Repository: facts.merge.Repository,
		Target: binding.Target, Environment: binding.Target.Environment, Revision: request.Revision,
		ArtifactDigest: request.ArtifactDigest, EvidenceDigest: request.EvidenceDigest,
		Approver: request.Approver, PolicyDigest: request.PolicyDigest,
		PriorRevision: request.Prior.Revision, PriorGeneration: request.Prior.Generation,
		RollbackClass: request.RollbackClass, Receipt: &receipt, CreatedAt: now, UpdatedAt: now,
	}
	if err := store.SaveDeployment(record); err != nil {
		return output, err
	}
	output = deployOutputFromRecord(record, DeployOutcomeDryRun, "dry_run recorded the intended operation; nothing was dispatched")
	output.State = change.Lifecycle.State
	if err := a.appendDeployAudit(in.ChangeID, operationID, AuditDeploy, "DRY-RUN", map[string]any{
		"target": binding.Target.Name, "revision": request.Revision,
		"prior_revision": request.Prior.Revision, "rollback_class": string(request.RollbackClass),
	}, output.Reason); err != nil {
		return output, err
	}
	return output, nil
}

// RecordDeploymentBlock records one pre-dispatch deploy refusal or bounded block
// on the change audit trail and in the deploy store.
func (a *ChangeLifecycleActivities) RecordDeploymentBlock(_ context.Context, in LifecycleDeploymentBlockInput) (LifecycleDeploymentBlockOutput, error) {
	output := LifecycleDeploymentBlockOutput{ChangeID: in.ChangeID}
	store, err := a.deployStore()
	if err != nil {
		return output, err
	}
	change, err := a.loadChange(in.ChangeID)
	if err != nil {
		return output, err
	}
	failureClass := strings.TrimSpace(in.FailureClass)
	if failureClass == "" {
		failureClass = DeployBlockInvalidRequest
	}
	record := DeploymentBlockRecord{
		ChangeID:     in.ChangeID,
		Stage:        DeployStage,
		Target:       strings.TrimSpace(in.Target),
		Environment:  strings.TrimSpace(in.Environment),
		Revision:     strings.TrimSpace(in.Revision),
		OperationID:  strings.TrimSpace(in.OperationID),
		FailureClass: failureClass,
		Detail:       a.redactReason(strings.TrimSpace(in.Reason)),
		CreatedAt:    time.Now().UTC(),
	}
	if err := store.SaveBlock(record); err != nil {
		return output, err
	}
	output.Recorded = true
	output.State = change.Lifecycle.State
	output.Reason = record.Detail
	if err := a.appendDeployAudit(in.ChangeID, record.OperationID, AuditDeploy, "BLOCKED", map[string]any{
		"target": record.Target, "environment": record.Environment,
		"revision": record.Revision, "failure_class": record.FailureClass,
	}, record.Detail); err != nil {
		return output, err
	}
	return output, nil
}

// CompleteRollback reports whether a verified rollback has the linked revert or
// durable deploy block completion requires, and records ROLLED_BACK when it
// does. It never completes without that link.
func (a *ChangeLifecycleActivities) CompleteRollback(ctx context.Context, in LifecycleRollbackCompletionInput) (LifecycleRollbackCompletionOutput, error) {
	store, err := a.deployStore()
	if err != nil {
		return LifecycleRollbackCompletionOutput{ChangeID: in.ChangeID}, err
	}
	return a.completeVerifiedRollback(ctx, in.ChangeID, store, time.Now().UTC())
}

// completeVerifiedRollback is the shared completion check.
func (a *ChangeLifecycleActivities) completeVerifiedRollback(ctx context.Context, changeID string, store *DeploymentReceiptStore, now time.Time) (LifecycleRollbackCompletionOutput, error) {
	output := LifecycleRollbackCompletionOutput{ChangeID: changeID}
	change, err := a.loadChange(changeID)
	if err != nil {
		return output, err
	}
	output.State = change.Lifecycle.State
	rollback, err := store.LatestRollback(changeID)
	if err != nil {
		if errors.Is(err, ErrDeploymentRecordNotFound) {
			output.Reason = "no verified rollback is recorded"
			return output, nil
		}
		return output, err
	}
	output.OperationID = rollback.OperationID
	if rollback.State != RollbackOperationVerified {
		output.Reason = "no verified rollback is recorded"
		return output, nil
	}
	revert, err := store.LoadRevert(changeID)
	if err != nil {
		if errors.Is(err, ErrDeploymentRevertNotFound) {
			output.Reason = "the rollback is verified; a linked revert or durable deploy block is required before completion"
			return output, nil
		}
		return output, err
	}
	if !revert.MatchesRollback(rollback) {
		output.Reason = "the linked revert or deploy block does not match the current rollback"
		return output, nil
	}
	output.RevertRevision = revert.RevertRevision
	output.DeployBlockID = revert.DeployBlockID
	if change.Lifecycle.State == LifecycleRolledBack {
		output.Completed = true
		output.Reason = "the change is already recorded as rolled back"
		// An operator recovery action that completes the rollback outside the
		// workflow still owes the signed bundle; this also converges a retry.
		if err := a.finalizeRollbackEvidence(ctx, changeID); err != nil {
			return output, err
		}
		return output, nil
	}
	reason := "verified rollback with a linked revert or durable deploy block"
	updated, err := a.changes.RecordRolledBack(changeID, rollback.OperationID, string(rollback.RollbackClass), rollback.Revision, reason, now)
	if err != nil {
		return output, err
	}
	output.Completed = true
	output.State = updated.Lifecycle.State
	output.Reason = reason
	if err := a.appendDeployAudit(changeID, rollback.OperationID, AuditRollback, "COMPLETED", map[string]any{
		"target": rollback.Target.Name, "restored_revision": rollback.Revision,
		"revert_revision": revert.RevertRevision, "deploy_block_id": revert.DeployBlockID,
		"linked_completion_attestation": firstNonEmptyTrimmed(revert.Attestation, "legacy-unlabelled"),
	}, reason); err != nil {
		return output, err
	}
	if err := a.finalizeRollbackEvidence(ctx, changeID); err != nil {
		return output, err
	}
	return output, nil
}

// finalizeRollbackEvidence signs the bundle for a completed rollback. The
// rollback may complete outside the lifecycle workflow (the U10 recovery
// command records the revert), so the completion activity owes the bundle
// itself; the workflow's own finalize step then converges on it.
func (a *ChangeLifecycleActivities) finalizeRollbackEvidence(ctx context.Context, changeID string) error {
	if a.delivery.Evidence == nil {
		return nil
	}
	if _, err := a.FinalizeChangeEvidence(ctx, LifecycleEvidenceInput{ChangeID: changeID}); err != nil {
		return fmt.Errorf("rollback completion: signed change evidence: %w", err)
	}
	return nil
}

// RecordDeploymentRevert records the linked revert commit or durable deploy
// block and completes a change whose rollback is verified (R16/AE20). It is the
// operator recovery seam U10 calls.
func (a *ChangeLifecycleActivities) RecordDeploymentRevert(ctx context.Context, in LifecycleDeploymentRevertInput) (LifecycleDeploymentRevertOutput, error) {
	output := LifecycleDeploymentRevertOutput{ChangeID: in.ChangeID}
	store, err := a.deployStore()
	if err != nil {
		return output, err
	}
	change, err := a.loadChange(in.ChangeID)
	if err != nil {
		return output, err
	}
	actor := strings.TrimSpace(in.Actor)
	if actor == "" {
		actor = LifecycleSystemActor
	}
	now := time.Now().UTC()
	record := DeploymentRevertRecord{
		ChangeID:       in.ChangeID,
		RevertRevision: strings.TrimSpace(in.RevertRevision),
		DeployBlockID:  strings.TrimSpace(in.DeployBlockID),
		Reason:         a.redactReason(strings.TrimSpace(in.Reason)),
		Actor:          a.redactReason(actor),
		CreatedAt:      now,
		Attestation:    DeploymentRevertAttestationOperator,
	}
	rollback, err := store.LatestRollback(in.ChangeID)
	if err != nil {
		return output, fmt.Errorf("record deployment revert: %w", err)
	}
	record.Target = rollback.Target.Name
	record.Revision = rollback.Revision
	record.PriorRevision = rollback.PriorRevision
	record.RollbackOperationID = rollback.OperationID
	if err := store.SaveRevert(record); err != nil {
		return output, err
	}
	output.Recorded = true
	output.RevertRevision = record.RevertRevision
	output.DeployBlockID = record.DeployBlockID
	completed, err := a.completeVerifiedRollback(ctx, in.ChangeID, store, now)
	if err != nil {
		return output, err
	}
	output.Completed = completed.Completed
	output.State = completed.State
	output.Reason = completed.Reason
	if change.Lifecycle.State == LifecycleRolledBack {
		output.Completed = true
	}
	return output, nil
}

// appendDeployAudit records one deploy decision or effect on the change audit
// trail. The trail is the alert seam: a failed rollback must stay visible even
// when no operator is reading the change document.
func (a *ChangeLifecycleActivities) appendDeployAudit(changeID, operationID string, action AuditAction, outcome string, detail map[string]any, reason string) error {
	merged := map[string]any{"operation_id": operationID, "stage": DeployStage}
	for key, value := range detail {
		merged[key] = value
	}
	entry := AuditEntry{
		Action:      action,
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

// ── Change-store writes for deploy completion ──────────────────────────────

// RecordVerifiedDeployment writes the deployment receipt facts on the lifecycle
// record and advances DEPLOYING or POST_DEPLOY_VERIFY to DEPLOYED. The write is
// one locked read/modify/write, so the facts and the transition cannot disagree.
func (s *ChangeStore) RecordVerifiedDeployment(changeID, operationID, target, environment, revision, deploymentID string, generation int64, priorRevision string, now time.Time) (Change, error) {
	if !deployOperationIDPattern.MatchString(strings.TrimSpace(operationID)) {
		return Change{}, fmt.Errorf("change store: invalid deploy operation id %q", operationID)
	}
	if strings.TrimSpace(revision) == "" {
		return Change{}, errors.New("change store: deployed revision is required")
	}
	return s.updateLifecycle(changeID, now, func(lifecycle *ChangeLifecycle) error {
		at := now.UTC()
		facts := &ChangeDeploy{
			OperationID:   operationID,
			Environment:   environment,
			Target:        target,
			Revision:      revision,
			DeploymentID:  deploymentID,
			Generation:    strconv.FormatInt(generation, 10),
			PriorRevision: priorRevision,
			At:            &at,
		}
		if lifecycle.Deploy == nil {
			lifecycle.Deploy = facts
		} else if lifecycle.Deploy.OperationID != operationID || lifecycle.Deploy.Revision != revision {
			return fmt.Errorf("change store: change %s already records deploy operation %s", changeID, lifecycle.Deploy.OperationID)
		}
		switch lifecycle.State {
		case LifecycleDeployed:
			return nil
		case LifecycleReconciling:
			// Cancellation may interrupt the return from reconciliation at
			// either transition. Normalize the verified state atomically with
			// recording the receipt, without dispatching the operation again.
			if err := lifecycle.Advance(LifecycleDeploying, LifecycleSystemActor,
				"reconciled verified deployment "+operationID, now); err != nil {
				return err
			}
			fallthrough
		case LifecycleDeploying:
			if err := lifecycle.Advance(LifecyclePostDeployVerify, LifecycleSystemActor,
				"deploy operation "+operationID+" was verified independently", now); err != nil {
				return err
			}
			return lifecycle.Advance(LifecycleDeployed, LifecycleSystemActor,
				"observed the deployed revision "+revision+" with an advanced generation and healthy status", now)
		case LifecyclePostDeployVerify:
			return lifecycle.Advance(LifecycleDeployed, LifecycleSystemActor,
				"observed the deployed revision "+revision+" with an advanced generation and healthy status", now)
		default:
			return fmt.Errorf("change store: change %s is %q, not post-deploy verification", changeID, lifecycle.State)
		}
	})
}

// RecordMergedNoDeploy records the explicit merged-with-no-deploy completion.
func (s *ChangeStore) RecordMergedNoDeploy(changeID, target, environment, revision string, now time.Time) (Change, error) {
	return s.updateLifecycle(changeID, now, func(lifecycle *ChangeLifecycle) error {
		at := now.UTC()
		facts := &ChangeDeploy{
			Environment: environment,
			Target:      target,
			Revision:    revision,
			At:          &at,
		}
		if lifecycle.Deploy == nil {
			lifecycle.Deploy = facts
		} else if lifecycle.Deploy.Revision != "" && lifecycle.Deploy.Revision != revision {
			return fmt.Errorf("change store: change %s already records a deployment for another revision", changeID)
		}
		switch lifecycle.State {
		case LifecycleMergedNoDeploy:
			return nil
		case LifecycleMerged:
			return lifecycle.Advance(LifecycleMergedNoDeploy, LifecycleSystemActor,
				"the verified merge has no deploy step for its target", now)
		default:
			return fmt.Errorf("change store: change %s is %q, not merged", changeID, lifecycle.State)
		}
	})
}

// RecordRolledBack records the verified rollback facts and advances an active
// deploy state to ROLLED_BACK. Completion requires the linked revert or durable
// deploy block the caller checked.
func (s *ChangeStore) RecordRolledBack(changeID, operationID, rollbackClass, targetRevision, reason string, now time.Time) (Change, error) {
	if !rollbackOperationIDPattern.MatchString(strings.TrimSpace(operationID)) {
		return Change{}, fmt.Errorf("change store: invalid rollback operation id %q", operationID)
	}
	return s.updateLifecycle(changeID, now, func(lifecycle *ChangeLifecycle) error {
		at := now.UTC()
		if lifecycle.Rollback == nil {
			lifecycle.Rollback = &ChangeRollback{
				OperationID:    operationID,
				Class:          rollbackClass,
				TargetRevision: targetRevision,
				Reason:         reason,
				At:             &at,
			}
		} else if lifecycle.Rollback.OperationID != operationID {
			return fmt.Errorf("change store: change %s already records rollback operation %s", changeID, lifecycle.Rollback.OperationID)
		}
		switch lifecycle.State {
		case LifecycleRolledBack:
			return nil
		case LifecycleDeploying, LifecyclePostDeployVerify, LifecycleReconciling:
			return lifecycle.Advance(LifecycleRolledBack, LifecycleSystemActor, reason, now)
		default:
			return fmt.Errorf("change store: change %s is %q, not an active deploy state", changeID, lifecycle.State)
		}
	})
}

// ── Signed change evidence (U9) ─────────────────────────────────────────────
//
// The bundle is written after the durable terminal transition, from the same
// authoritative records the lifecycle acted on: the change and its history, the
// run manifest and deterministic gate result, the risk triage and spec, the
// human approval records, the merge operation, and the deploy and rollback
// receipts. Nothing is derived from an adapter's optimistic answer.
//
// A missing signing key, an incomplete projection or a failed bundle write is
// returned as an error from the activity. The workflow treats that error as a
// completion failure: a change never reports DEPLOYED or ROLLED_BACK without
// its durable authoritative state and its signed bundle.

const (
	// ChangeEvidenceDirName is the directory under <artifact root>/changes that
	// holds the signed change bundles.
	ChangeEvidenceDirName = "evidence"
	// AuditEvidence is the change-audit action for one signed-bundle write.
	AuditEvidence AuditAction = "evidence"
	// maxEvidenceAttachmentBytes bounds one attachment this integration hashes.
	maxEvidenceAttachmentBytes int64 = 64 << 20
)

// LifecycleEvidenceOptions wires the signed evidence surface of the lifecycle
// activities. A nil surface writes no bundle and keeps the pre-U9 behavior.
type LifecycleEvidenceOptions struct {
	// SigningKeyFile is the absolute, owner-only Ed25519 PKCS#8 private key.
	SigningKeyFile string
	// Retain the verification keys for bundles signed before rotation.
	PublicKeyFiles      []string
	VerificationKeyFile string
	// KeyRef is the operator's stable key label recorded in the signature.
	KeyRef string
	// Directory is the absolute bundle directory.
	Directory string
	// RetentionDays is the operator retention age. It is reported by the
	// retention scan and never drives a deletion here.
	RetentionDays int
	// Secrets are literal secret values registered for bundle redaction.
	Secrets []string
}

// Validate rejects an evidence surface that cannot produce a verifiable
// bundle. Key usability is checked when a bundle is signed, so a key deleted
// after worker start still fails closed at completion.
func (o *LifecycleEvidenceOptions) Validate() error {
	if o == nil {
		return errors.New("lifecycle evidence: options are required")
	}
	var problems []string
	if path := strings.TrimSpace(o.SigningKeyFile); path == "" || path != o.SigningKeyFile || !filepath.IsAbs(path) {
		problems = append(problems, "signing key file must be an absolute path")
	}
	if dir := strings.TrimSpace(o.Directory); dir == "" || dir != o.Directory || !filepath.IsAbs(dir) {
		problems = append(problems, "bundle directory must be an absolute path")
	}
	if o.RetentionDays < 7 || o.RetentionDays > MaxEvidenceRetentionDays {
		problems = append(problems, fmt.Sprintf("retention days must be between 7 and %d", MaxEvidenceRetentionDays))
	}
	if ref := o.KeyRef; ref != "" {
		if ref != strings.TrimSpace(ref) || !evidenceKeyRefPattern.MatchString(ref) {
			problems = append(problems, "key reference must be a stable operator label")
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// bundlePath returns the absolute path of one change's bundle.
func (o *LifecycleEvidenceOptions) bundlePath(changeID string) (string, error) {
	if o == nil {
		return "", errors.New("lifecycle evidence: options are required")
	}
	if err := validateLifecyclePathSegment("change id", changeID); err != nil {
		return "", err
	}
	return filepath.Join(o.Directory, changeID+".json"), nil
}

// ChangeEvidenceDir returns the directory holding signed change bundles.
func ChangeEvidenceDir(artifactRoot string, create bool) (string, error) {
	if strings.TrimSpace(artifactRoot) == "" {
		return "", errors.New("change evidence: artifact root is required")
	}
	abs, err := filepath.Abs(artifactRoot)
	if err != nil {
		return "", fmt.Errorf("change evidence: resolve root %q: %w", artifactRoot, err)
	}
	dir := filepath.Join(abs, ChangeDirName, ChangeEvidenceDirName)
	if create {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", fmt.Errorf("change evidence: create %s: %w", dir, err)
		}
	}
	return dir, nil
}

// ChangeEvidencePath returns the absolute bundle path for one change.
func ChangeEvidencePath(artifactRoot, changeID string) (string, error) {
	dir, err := ChangeEvidenceDir(artifactRoot, false)
	if err != nil {
		return "", err
	}
	if err := validateLifecyclePathSegment("change id", changeID); err != nil {
		return "", err
	}
	return filepath.Join(dir, changeID+".json"), nil
}

// LifecycleEvidenceInput names the terminal change whose bundle is written.
type LifecycleEvidenceInput struct {
	ChangeID string `json:"change_id"`
}

// LifecycleEvidenceOutput reports one bundle write.
type LifecycleEvidenceOutput struct {
	ChangeID       string `json:"change_id"`
	Configured     bool   `json:"configured"`
	Written        bool   `json:"written"`
	AlreadyWritten bool   `json:"already_written,omitempty"`
	// Skipped reports that the change ended in a terminal state reached before
	// the post-gate artifact capture, so no complete bundle can be built. The
	// reason is recorded on the durable change audit as an evidence SKIPPED
	// entry; it is never presented as a signed bundle.
	Skipped    bool   `json:"skipped,omitempty"`
	SkipReason string `json:"skip_reason,omitempty"`
	// Partial reports a signed bundle recorded on the change when the change
	// ended before publication, so there is no published change to carry the
	// digest writeback. Signing and durability are complete; only the provider
	// writeback is unavailable, and the reason is audited.
	Partial      bool      `json:"partial,omitempty"`
	BundleDigest string    `json:"bundle_digest,omitempty"`
	BundlePath   string    `json:"bundle_path,omitempty"`
	KeyID        string    `json:"key_id,omitempty"`
	KeyRef       string    `json:"key_ref,omitempty"`
	SignedAt     time.Time `json:"signed_at,omitempty"`
	Writeback    bool      `json:"writeback,omitempty"`
}

// PreflightChangeEvidence checks the evidence surface before the workflow
// starts any implementation work. A missing or unusable signing key fails the
// workflow while the change is still pre-terminal, so a completion is never
// claimed and then found unverifiable.
func (a *ChangeLifecycleActivities) PreflightChangeEvidence(_ context.Context, in LifecycleEvidenceInput) (LifecycleEvidenceOutput, error) {
	output := LifecycleEvidenceOutput{ChangeID: strings.TrimSpace(in.ChangeID)}
	options := a.delivery.Evidence
	if options == nil {
		return output, errors.New("signed change evidence is enabled for this change, but the lifecycle has no evidence surface: configure [evidence] and restart the worker")
	}
	output.Configured = true
	if err := options.Validate(); err != nil {
		return output, fmt.Errorf("change evidence preflight: %w", err)
	}
	key, err := evidence.LoadSigningKey(options.SigningKeyFile)
	if err != nil {
		return output, fmt.Errorf("change evidence preflight: the signing key is not usable: %w", err)
	}
	publicKey, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return output, errors.New("change evidence preflight: the signing key is not an Ed25519 key")
	}
	output.KeyID = evidence.KeyID(publicKey)
	output.KeyRef = options.KeyRef
	if output.KeyRef == "" {
		output.KeyRef = output.KeyID
	}
	return output, nil
}

// FinalizeChangeEvidence signs and writes the change evidence bundle after the
// durable terminal transition, stores its digest and path on the change and
// writes the digest back to the published change. Any failure is returned so
// the workflow fails instead of claiming completion.
func (a *ChangeLifecycleActivities) FinalizeChangeEvidence(ctx context.Context, in LifecycleEvidenceInput) (LifecycleEvidenceOutput, error) {
	output := LifecycleEvidenceOutput{ChangeID: strings.TrimSpace(in.ChangeID)}
	options := a.delivery.Evidence
	if options == nil {
		return output, errors.New("signed change evidence is required but the worker has no evidence configuration")
	}
	output.Configured = true
	if output.ChangeID == "" {
		return output, errors.New("change evidence: change id is required")
	}
	// Serialize file publication with the change reference and any reopen.
	// Release the change lock before contacting the forge.
	unlock, err := a.changes.lockChange(output.ChangeID)
	if err != nil {
		return output, fmt.Errorf("change evidence: lock change: %w", err)
	}
	change, err := a.loadChange(output.ChangeID)
	if err != nil {
		unlock()
		return output, fmt.Errorf("change evidence: %w", err)
	}
	state := change.Lifecycle.State
	output, err = a.persistChangeEvidence(change, output)
	unlock()
	if err != nil || output.Skipped {
		return output, err
	}

	// R36: the final signed-bundle digest is written back to the published
	// change after signing. A configured writeback failure blocks completion so
	// the published record never disagrees with the durable evidence.
	writeback, err := a.WritebackBundleDigest(ctx, LifecycleBundleWritebackInput{
		ChangeID:     output.ChangeID,
		BundleDigest: output.BundleDigest,
	})
	if err != nil {
		// A terminal state reached before publication has no published change
		// to carry the digest. The signed bundle is recorded on the change, and
		// the unavailable writeback is recorded as a durable partial-evidence
		// reason instead of failing the workflow after its terminal transition.
		if reason, limited := a.preCaptureWritebackLimit(output.ChangeID, state, err); limited {
			if auditErr := a.recordEvidencePartial(output.ChangeID, state, output.BundleDigest, reason); auditErr != nil {
				return output, auditErr
			}
			output.Partial = true
			output.SkipReason = reason
			return output, nil
		}
		return output, fmt.Errorf("change evidence: write the bundle digest back to the published change: %w", err)
	}
	output.Writeback = writeback.Written || writeback.Recorded
	return output, nil
}

// persistChangeEvidence runs under the change lock.
func (a *ChangeLifecycleActivities) persistChangeEvidence(change Change, output LifecycleEvidenceOutput) (LifecycleEvidenceOutput, error) {
	options := a.delivery.Evidence
	state := change.Lifecycle.State
	if !state.Terminal() {
		return output, fmt.Errorf("change evidence: change %s is %q, not a terminal state", output.ChangeID, state)
	}
	bundlePath, err := options.bundlePath(output.ChangeID)
	if err != nil {
		return output, fmt.Errorf("change evidence: %w", err)
	}
	output.BundlePath = bundlePath

	if ref := change.Lifecycle.Evidence; ref != nil {
		if ref.Path != "" && filepath.Clean(ref.Path) != bundlePath {
			return output, errors.New("change evidence: recorded bundle path differs from the configured path")
		}
		result, err := options.verifyBundle(bundlePath)
		if err != nil {
			return output, fmt.Errorf("change evidence: verify recorded bundle: %w", err)
		}
		if err := VerifyChangeEvidenceBinding(change, result); err != nil {
			return output, err
		}
		output.AlreadyWritten = true
		output.Written = true
		output.BundleDigest = result.BundleDigest
		output.KeyID = result.KeyID
		output.KeyRef = result.KeyRef
		output.SignedAt = result.SignedAt
		return output, nil
	}
	bundle, err := a.buildChangeEvidence(output.ChangeID)
	if err != nil {
		// A terminal state reached before the post-gate artifact capture
		// (deterministic verification failed, or the run was cancelled) has
		// no complete bundle to sign. That limit must not fail the workflow
		// after the durable terminal transition; record a durable
		// no-bundle reason instead and document the limit.
		if reason, limited := preCaptureEvidenceLimit(state, err); limited {
			if auditErr := a.recordEvidenceSkipped(output.ChangeID, state, reason); auditErr != nil {
				return output, auditErr
			}
			output.Skipped = true
			output.SkipReason = reason
			output.BundlePath = ""
			return output, nil
		}
		return output, fmt.Errorf("change evidence: %w", err)
	}
	document, signature, err := evidence.Sign(bundle, evidence.SignOptions{
		PrivateKeyPath: options.SigningKeyFile,
		KeyRef:         options.KeyRef,
		SignedAt:       time.Now().UTC(),
		Secrets:        options.Secrets,
	})
	if err != nil {
		return output, fmt.Errorf("change evidence: sign bundle: %w", err)
	}
	if _, err := os.Lstat(bundlePath); err == nil {
		existing, err := options.verifyBundle(bundlePath)
		if err != nil {
			return output, fmt.Errorf("change evidence: verify existing bundle: %w", err)
		}
		if existing.BundleDigest == signature.BundleDigest {
			// A crash can leave the signed document durable just before its
			// reference. Only recover it when the complete rebuilt body agrees.
			output.AlreadyWritten = true
			signature.KeyID, signature.KeyRef, signature.SignedAt = existing.KeyID, existing.KeyRef, existing.SignedAt
		} else if err := options.archivePriorEvidence(change, bundlePath, existing); err != nil {
			return output, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return output, fmt.Errorf("change evidence: inspect bundle: %w", err)
	}
	if !output.AlreadyWritten {
		if err := evidence.WriteFile(bundlePath, document); err != nil {
			return output, fmt.Errorf("change evidence: write bundle: %w", err)
		}
	}
	if _, err := a.changes.recordChangeEvidenceLocked(change, signature.BundleDigest, bundlePath, signature.KeyID, signature.KeyRef, signature.SignedAt, time.Now().UTC()); err != nil {
		return output, fmt.Errorf("change evidence: record bundle on the change: %w", err)
	}
	output.Written = true
	output.BundleDigest = signature.BundleDigest
	output.KeyID = signature.KeyID
	output.KeyRef = signature.KeyRef
	output.SignedAt = signature.SignedAt.UTC()
	if err := a.appendEvidenceAudit(output.ChangeID, signature.BundleDigest, signature.KeyID, signature.KeyRef, state); err != nil {
		return output, err
	}
	return output, nil
}

var errArtifactNotCaptured = errors.New("the captured artifact digest is not recorded")

// preCaptureEvidenceLimit reports whether a terminal state was reached before
// the post-gate artifact capture, so a complete bundle cannot be built. The
// limitation applies only to the bundle build: the signed-write path still
// fails closed, and every non-pre-capture terminal state still requires its
// bundle.
func preCaptureEvidenceLimit(state ChangeState, buildErr error) (string, bool) {
	if !errors.Is(buildErr, errArtifactNotCaptured) {
		return "", false
	}
	switch state {
	case LifecycleVerificationFailed, LifecycleCancelled:
	default:
		return "", false
	}
	reason := "signed evidence is limited: the change ended " + string(state) +
		" before the post-gate artifact capture, so no complete bundle can be built (" +
		truncateForError(buildErr.Error(), maxDeployDetailBytes) + ")"
	return reason, true
}

// preCaptureWritebackLimit reports whether a failed digest writeback is the
// documented pre-publication limit rather than an evidence defect. A change
// that ended VERIFICATION_FAILED or CANCELLED before a review surface was
// published has no published change to update; every other state, and every
// state where a publication exists, still requires the writeback.
func (a *ChangeLifecycleActivities) preCaptureWritebackLimit(changeID string, state ChangeState, writebackErr error) (string, bool) {
	switch state {
	case LifecycleVerificationFailed, LifecycleCancelled:
	default:
		return "", false
	}
	if _, err := readLifecyclePublication(a.artifacts.Root(), changeID); err == nil {
		return "", false
	} else if !errors.Is(err, ErrLifecyclePublicationNotFound) {
		// A corrupt or unreadable publication is an evidence defect, not the
		// documented pre-publication limit.
		return "", false
	}
	reason := "signed evidence is partial: the change ended " + string(state) +
		" before publication, so no published change exists to carry the bundle digest writeback (" +
		truncateForError(writebackErr.Error(), maxDeployDetailBytes) + ")"
	return reason, true
}

// recordEvidencePartial writes the durable partial-evidence reason on the
// change audit trail. It records the signed bundle that exists and the one
// unavailable step; it never claims the writeback happened.
func (a *ChangeLifecycleActivities) recordEvidencePartial(changeID string, state ChangeState, digest, reason string) error {
	entry := AuditEntry{
		Action:      AuditEvidence,
		ActorID:     LifecycleSystemActor,
		ActorSource: identity.SourceSystem,
		Verified:    true,
		Channel:     "lifecycle",
		ActionID:    changeID,
		Outcome:     "PARTIAL",
		Detail: map[string]any{
			"final_state":   string(state),
			"schema":        evidence.SchemaVersion,
			"bundle":        "written",
			"bundle_digest": digest,
			"writeback":     "unavailable-before-publication",
		},
		Error: a.redactReason(reason),
	}
	return AppendChangeAudit(a.artifacts.Root(), changeID, entry, a.redactor)
}

// recordEvidenceSkipped writes the durable no-bundle reason on the change audit
// trail. It records that evidence was expected but could not be produced; it
// never claims a signed bundle.
func (a *ChangeLifecycleActivities) recordEvidenceSkipped(changeID string, state ChangeState, reason string) error {
	entry := AuditEntry{
		Action:      AuditEvidence,
		ActorID:     LifecycleSystemActor,
		ActorSource: identity.SourceSystem,
		Verified:    true,
		Channel:     "lifecycle",
		ActionID:    changeID,
		Outcome:     "SKIPPED",
		Detail: map[string]any{
			"final_state": string(state),
			"schema":      evidence.SchemaVersion,
			"bundle":      "not-written",
		},
		Error: a.redactReason(reason),
	}
	return AppendChangeAudit(a.artifacts.Root(), changeID, entry, a.redactor)
}

// VerifyChangeEvidenceBinding checks an already signature-verified bundle
// against the authoritative lifecycle record. Older records can lack key
// metadata, but every recorded field must agree with the signed document.
func VerifyChangeEvidenceBinding(change Change, result evidence.VerifyResult) error {
	if !change.HasLifecycle() {
		return errors.New("change evidence: missing lifecycle record")
	}
	l := change.Lifecycle
	if err := verifyEvidenceReference(change.ChangeID, l.State, l.Evidence, result); err != nil {
		return err
	}
	differs := func(recorded, signed string) bool { return recorded != "" && recorded != signed }
	if m := l.Merge; m != nil && (differs(m.OperationID, result.MergeOperationID) ||
		differs(m.Commit, result.MergeCommit) || differs(m.Revision, result.MergeRevision)) {
		return errors.New("change evidence: signed bundle disagrees with the merge receipt")
	}
	if d := l.Deploy; d != nil {
		if l.State == LifecycleMergedNoDeploy {
			// This completion records the target and merged revision on the
			// change but has no deployment receipt in the signed document.
			if d.OperationID != "" || differs(d.Revision, result.MergeCommit) {
				return errors.New("change evidence: signed bundle disagrees with the no-deploy completion")
			}
		} else if differs(d.OperationID, result.DeployOperationID) || differs(d.Target, result.DeployTarget) ||
			differs(d.Environment, result.DeployEnvironment) || differs(d.Revision, result.DeployRevision) ||
			differs(d.PriorRevision, result.DeployPriorRevision) || differs(d.Generation, strconv.FormatInt(result.DeployGeneration, 10)) {
			return errors.New("change evidence: signed bundle disagrees with the deployment receipt")
		}
	}
	if r := l.Rollback; r != nil && (differs(r.OperationID, result.RollbackOperationID) ||
		differs(r.TargetRevision, result.RollbackRevision) || differs(r.Class, string(result.RollbackClass))) {
		return errors.New("change evidence: signed bundle disagrees with the rollback receipt")
	}
	return nil
}

func verifyEvidenceReference(id string, state ChangeState, ref *ChangeEvidence, result evidence.VerifyResult) error {
	switch {
	case ref == nil || ref.BundleDigest == "":
		return errors.New("change evidence: missing signed bundle reference")
	case id != result.ChangeID:
		return errors.New("change evidence: signed bundle names a different change ID")
	case string(state) != string(result.FinalState):
		return errors.New("change evidence: signed bundle final state differs from the recorded state")
	case ref.BundleDigest != result.BundleDigest:
		return errors.New("change evidence: signed bundle digest differs from the recorded digest")
	case ref.KeyID != "" && ref.KeyID != result.KeyID, ref.KeyRef != "" && ref.KeyRef != result.KeyRef:
		return errors.New("change evidence: signing key differs from the recorded key")
	case ref.SignedAt != nil && !ref.SignedAt.Equal(result.SignedAt):
		return errors.New("change evidence: signature time differs from the recorded time")
	}
	return nil
}

func (o *LifecycleEvidenceOptions) verifyBundle(path string) (evidence.VerifyResult, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return evidence.VerifyResult{}, err
	}
	if !info.Mode().IsRegular() {
		return evidence.VerifyResult{}, errors.New("change evidence: signed bundle is not a regular file")
	}
	config := EvidenceConfig{PublicKeyFiles: o.PublicKeyFiles, VerificationKeyFile: o.VerificationKeyFile}
	keys, problems := config.verificationKeys()
	if len(problems) != 0 {
		return evidence.VerifyResult{}, errors.New(strings.Join(problems, "; "))
	}
	if len(keys) == 0 {
		// A configuration without a retained ring trusts only its active key.
		key, err := evidence.LoadSigningKey(o.SigningKeyFile)
		if err != nil {
			return evidence.VerifyResult{}, err
		}
		keys = []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}
	}
	return evidence.VerifyFile(path, evidence.VerifyOptions{PublicKeys: keys})
}

// ArchivedChangeEvidencePath locates a prior activation by its verified digest.
func ArchivedChangeEvidencePath(path, digest string) string {
	if !lifecycleDigestPattern.MatchString(digest) {
		return ""
	}
	return filepath.Join(filepath.Dir(path), "archive", strings.TrimPrefix(digest, "sha256:")+".json")
}

// Archive only a verified document named in the change history. The next
// atomic rename replaces the canonical path without replacing the archive.
func (o *LifecycleEvidenceOptions) archivePriorEvidence(change Change, path string, existing evidence.VerifyResult) error {
	for _, transition := range change.Lifecycle.History {
		ref := transition.PriorEvidence
		if ref == nil || ref.BundleDigest != existing.BundleDigest {
			continue
		}
		if err := verifyEvidenceReference(change.ChangeID, transition.From, ref, existing); err != nil {
			return err
		}
		archive := ArchivedChangeEvidencePath(path, existing.BundleDigest)
		dir := filepath.Dir(archive)
		if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("change evidence: create archive directory: %w", err)
		}
		if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
			return errors.New("change evidence: invalid archive directory")
		}
		if err := os.Link(path, archive); err != nil && !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("change evidence: archive prior bundle: %w", err)
		}
		verified, err := o.verifyBundle(archive)
		if err != nil {
			return fmt.Errorf("change evidence: verify archived bundle: %w", err)
		}
		return verifyEvidenceReference(change.ChangeID, transition.From, ref, verified)
	}
	return errors.New("change evidence: refusing to replace a bundle absent from the change history")
}

// appendEvidenceAudit records the bundle digest and signing key on the
// append-only change audit. The key id lives in the signed signature block and
// here; the change record carries the digest, path and signing time.
func (a *ChangeLifecycleActivities) appendEvidenceAudit(changeID, bundleDigest, keyID, keyRef string, state ChangeState) error {
	entry := AuditEntry{
		Action:      AuditEvidence,
		ActorID:     LifecycleSystemActor,
		ActorSource: identity.SourceSystem,
		Verified:    true,
		Channel:     "lifecycle",
		ActionID:    changeID,
		Outcome:     "WRITTEN",
		Detail: map[string]any{
			"bundle_digest": bundleDigest,
			"key_id":        keyID,
			"key_ref":       keyRef,
			"final_state":   string(state),
			"schema":        evidence.SchemaVersion,
		},
		Error: "signed change evidence bundle written after the terminal transition",
	}
	return AppendChangeAudit(a.artifacts.Root(), changeID, entry, a.redactor)
}

// RecordChangeEvidence stores the signed bundle reference and signing key
// identity on the lifecycle record. It refuses to replace a different digest,
// so a replayed activity can only converge on the bundle it already published.
func (s *ChangeStore) RecordChangeEvidence(changeID, bundleDigest, path, keyID, keyRef string, signedAt, now time.Time) (Change, error) {
	unlock, err := s.lockChange(changeID)
	if err != nil {
		return Change{}, err
	}
	defer unlock()
	change, err := s.Load(changeID)
	if err != nil {
		return Change{}, err
	}
	if !change.HasLifecycle() {
		return Change{}, fmt.Errorf("change store: change %s has no lifecycle record", changeID)
	}
	return s.recordChangeEvidenceLocked(change, bundleDigest, path, keyID, keyRef, signedAt, now)
}

func (s *ChangeStore) recordChangeEvidenceLocked(change Change, bundleDigest, path, keyID, keyRef string, signedAt, now time.Time) (Change, error) {
	bundleDigest = strings.TrimSpace(bundleDigest)
	path = strings.TrimSpace(path)
	keyID = strings.TrimSpace(keyID)
	keyRef = strings.TrimSpace(keyRef)
	if !lifecycleDigestPattern.MatchString(bundleDigest) {
		return Change{}, errors.New("change store: evidence bundle digest must be a sha256:<hex> digest")
	}
	if path == "" || !filepath.IsAbs(path) {
		return Change{}, errors.New("change store: evidence bundle path must be absolute")
	}
	if keyID != "" && !lifecycleDigestPattern.MatchString(keyID) {
		return Change{}, errors.New("change store: evidence key id must be a sha256:<hex> digest")
	}
	if signedAt.IsZero() {
		return Change{}, errors.New("change store: evidence signing time is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	lifecycle := change.Lifecycle
	at := signedAt.UTC()
	if lifecycle.Evidence != nil && strings.TrimSpace(lifecycle.Evidence.BundleDigest) != "" &&
		lifecycle.Evidence.BundleDigest != bundleDigest {
		return Change{}, fmt.Errorf("change store: change %s already records evidence bundle %s", change.ChangeID, lifecycle.Evidence.BundleDigest)
	}
	evidence := ChangeEvidence{BundleDigest: bundleDigest, Path: path, SignedAt: &at}
	if lifecycle.Evidence != nil {
		// A retried activity keeps the key identity it already recorded;
		// this also lets an older record gain one when it is re-signed.
		evidence.KeyID = lifecycle.Evidence.KeyID
		evidence.KeyRef = lifecycle.Evidence.KeyRef
	}
	if keyID != "" {
		evidence.KeyID = keyID
	}
	if keyRef != "" {
		evidence.KeyRef = keyRef
	}
	lifecycle.Evidence = &evidence
	change.UpdatedAt = now.UTC()
	if err := s.save(change); err != nil {
		return Change{}, err
	}
	return change, nil
}

// buildChangeEvidence projects the durable lifecycle records into the v1
// evidence bundle. It fails closed when a record the terminal state implies is
// missing, instead of signing a bundle that misstates the change.
func (a *ChangeLifecycleActivities) buildChangeEvidence(changeID string) (evidence.Bundle, error) {
	change, err := a.loadChange(changeID)
	if err != nil {
		return evidence.Bundle{}, err
	}
	final := change.Lifecycle.State
	if !final.Terminal() {
		return evidence.Bundle{}, fmt.Errorf("change %s is %q, not terminal", changeID, final)
	}
	finalState := evidence.FinalState(final)
	if !finalState.Valid() {
		return evidence.Bundle{}, fmt.Errorf("final state %q is not a bundle terminal state", final)
	}
	triageStore, err := newRiskTriageReader(a.artifacts.Root())
	if err != nil {
		return evidence.Bundle{}, err
	}
	triage, err := triageStore.Load(changeID)
	if err != nil {
		return evidence.Bundle{}, fmt.Errorf("the risk triage record is unavailable: %w", err)
	}
	if strings.TrimSpace(triage.PolicyDigest) == "" || strings.TrimSpace(triage.PolicyName) == "" {
		return evidence.Bundle{}, errors.New("the risk policy digest is not recorded on the triage record")
	}
	decision := triage.Provisional
	if triage.Enforced != nil {
		decision = *triage.Enforced
	}
	if strings.TrimSpace(triage.ArtifactDigest) == "" {
		return evidence.Bundle{}, errArtifactNotCaptured
	}
	if decision.RequiresSpec && strings.TrimSpace(triage.SpecDigest) == "" {
		return evidence.Bundle{}, errors.New("the policy requires a spec but no approved spec digest is recorded")
	}
	runID := change.LastRunID
	if runID == "" && len(change.Activations) > 0 {
		runID = change.Activations[len(change.Activations)-1].RunID
	}
	if runID == "" {
		return evidence.Bundle{}, errors.New("no implementation activation is recorded; a complete bundle cannot be built")
	}
	manifest, err := ReadManifest(a.artifacts, runID)
	if err != nil {
		return evidence.Bundle{}, fmt.Errorf("read the implementation run manifest: %w", err)
	}
	baseline := strings.TrimSpace(manifest.BaselineSHA)
	if !lifecycleCommitPattern.MatchString(baseline) {
		baseline = strings.TrimSpace(change.RequestedRevision)
	}
	if !lifecycleCommitPattern.MatchString(baseline) {
		return evidence.Bundle{}, errors.New("the baseline commit is unavailable; the run manifest and requested revision record no commit sha")
	}
	resultCommit := strings.TrimSpace(triage.Head)
	if !lifecycleCommitPattern.MatchString(resultCommit) {
		resultCommit = strings.TrimSpace(manifest.ResultingSHA)
	}
	if !lifecycleCommitPattern.MatchString(resultCommit) {
		return evidence.Bundle{}, errors.New("the result commit is unavailable; the triage record and run manifest record no commit sha")
	}
	taskHash := strings.TrimSpace(change.TaskHash)
	if change.Task != "" {
		taskHash = repository.HashTask(change.Task)
	}
	if !evidenceTaskHashPattern.MatchString(taskHash) {
		return evidence.Bundle{}, errors.New("the task hash is unavailable")
	}

	repositoryIdentity := evidenceRepositoryIdentity(a.artifacts.Root(), change)
	merge, err := a.lifecycleMergeEvidence(change, triage, repositoryIdentity)
	if err != nil {
		return evidence.Bundle{}, err
	}
	gates, err := a.lifecycleGateEvidence(runID, merge != nil)
	if err != nil {
		return evidence.Bundle{}, err
	}
	ci, err := a.lifecycleCIEvidence(change, triage, repositoryIdentity)
	if err != nil {
		return evidence.Bundle{}, err
	}
	approvals, err := a.lifecycleApprovalEvidence(changeID, triage)
	if err != nil {
		return evidence.Bundle{}, err
	}
	deploy, rollback, err := a.lifecycleDeployEvidence(change)
	if err != nil {
		return evidence.Bundle{}, err
	}
	if merge != nil && deploy != nil && deploy.Revision != merge.MergeCommit {
		return evidence.Bundle{}, fmt.Errorf("the recorded deployment revision %s is not the verified merge commit %s; the v1 bundle requires the merged revision, so completion is blocked until the deploy path deploys the merge commit", deploy.Revision, merge.MergeCommit)
	}
	attachments, err := a.lifecycleEvidenceAttachments(change, triage, merge, deploy, rollback)
	if err != nil {
		return evidence.Bundle{}, err
	}
	stages, err := lifecycleStageTimestamps(change, final, time.Now().UTC())
	if err != nil {
		return evidence.Bundle{}, err
	}
	nonClaims := evidence.DefaultNonClaims()
	nonClaims = append(nonClaims,
		"Local conformance is not production qualification: this bundle records what the factory observed, not an independent assessment.",
		"Refused or non-human decisions remain in the append-only change audit; the approvals section carries provider-verified human records only.",
		"An agent or reviewer finding is advisory; it never satisfies a deterministic gate or a human approval.",
	)
	return evidence.Bundle{
		SchemaVersion: evidence.SchemaVersion,
		Change: evidence.ChangeIdentity{
			ID:                change.ChangeID,
			Scope:             change.Scope,
			Repository:        repositoryIdentity,
			RequestedRevision: change.RequestedRevision,
			WorkType:          change.Lifecycle.WorkType,
			RiskTier:          string(decision.Tier),
			FinalState:        finalState,
		},
		WorkItem:       lifecycleWorkItemEvidence(change, triage),
		TaskHash:       taskHash,
		SpecHash:       triage.SpecDigest,
		ArtifactDigest: triage.ArtifactDigest,
		BaselineCommit: baseline,
		ResultCommit:   resultCommit,
		Policy: evidence.PolicyEvidence{
			Name:              triage.PolicyName,
			Digest:            triage.PolicyDigest,
			Tier:              string(decision.Tier),
			RequiredApprovals: decision.RequiredApprovals,
			RequiresSpec:      decision.RequiresSpec,
		},
		Verification: evidence.VerificationEvidence{Gates: gates, CI: ci},
		Approvals:    approvals,
		Merge:        merge,
		Deploy:       deploy,
		Rollback:     rollback,
		Stages:       stages,
		NonClaims:    nonClaims,
		Attachments:  attachments,
	}, nil
}

// evidenceRepositoryIdentity returns the provider-native repository identity
// when a durable record names one. The bundle compares merge and CI records
// against this value, so it must be the identity those records carry.
func evidenceRepositoryIdentity(artifactRoot string, change Change) string {
	if publication, err := readLifecyclePublication(artifactRoot, change.ChangeID); err == nil {
		if value := strings.TrimSpace(publication.Repository); value != "" {
			return value
		}
	}
	if value := strings.TrimSpace(change.Repository); value != "" {
		return value
	}
	return "unknown"
}

// Evidence projection patterns. They mirror internal/evidence's field grammar;
// a value that does not fit is a projection error, never silently normalized
// except for an operator gate id that cannot be a bundle name.
var (
	lifecycleCommitPattern         = regexp.MustCompile(`^[0-9a-f]{40,64}$`)
	evidenceTaskHashPattern        = regexp.MustCompile(`^(?:sha256:)?[0-9a-f]{64}$`)
	evidenceGateNamePattern        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	evidenceDeploymentClassPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	evidenceDigestShapePattern     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// lifecycleMergeEvidence projects the durable merge operation into the bundle.
func (a *ChangeLifecycleActivities) lifecycleMergeEvidence(change Change, triage RiskTriageRecord, repositoryIdentity string) (*evidence.MergeRecord, error) {
	final := evidence.FinalState(change.Lifecycle.State)
	if change.Lifecycle.Merge == nil || strings.TrimSpace(change.Lifecycle.Merge.OperationID) == "" {
		if final.MergeRequired() {
			return nil, errors.New("the final state requires a merge record, but the change records no merge operation")
		}
		return nil, nil
	}
	record, err := ReadMergeOperation(a.artifacts.Root(), change.ChangeID, change.Lifecycle.Merge.OperationID)
	if err != nil {
		return nil, fmt.Errorf("read the verified merge receipt: %w", err)
	}
	if !record.VerifiedMerge() {
		return nil, fmt.Errorf("merge operation %s is %q, not a verified merge", record.OperationID, record.State)
	}
	if recorded := strings.TrimSpace(change.Lifecycle.Merge.Commit); recorded != "" && recorded != record.MergeCommit {
		return nil, errors.New("the signed evidence cannot project a merge whose change record and merge receipt disagree on the merge commit")
	}
	mergedAt := record.MergedAt
	if mergedAt.IsZero() && record.FinishedAt != nil {
		mergedAt = *record.FinishedAt
	}
	if mergedAt.IsZero() {
		mergedAt = record.CreatedAt
	}
	baseCommit := ""
	if gate, gateErr := ReadMergeGate(a.artifacts.Root(), change.ChangeID); gateErr == nil {
		baseCommit = gate.BaseSHA
	}
	merge := &evidence.MergeRecord{
		OperationID:    record.OperationID,
		Provider:       record.Provider,
		Repository:     repositoryIdentity,
		Revision:       record.Revision,
		MergeCommit:    record.MergeCommit,
		BaseCommit:     baseCommit,
		ArtifactDigest: record.ArtifactDigest,
		PolicyDigest:   record.PolicyDigest,
		MergedAt:       mergedAt.UTC(),
		MergedBy:       record.MergedBy,
		AutoApproved:   triage.AutoApproved,
		Verification:   firstNonEmptyTrimmed(record.Verification, record.Receipt.Verification),
	}
	return merge, nil
}

// lifecycleGateEvidence projects the deterministic verification result. A
// verified merge without a gate result cannot produce an authoritative bundle.
func (a *ChangeLifecycleActivities) lifecycleGateEvidence(runID string, merging bool) ([]evidence.GateResult, error) {
	data, err := ReadArtifact(a.artifacts, runID, ArtifactVerificationResult)
	if err != nil {
		if merging {
			return nil, fmt.Errorf("the deterministic gate result is unavailable: %w", err)
		}
		return nil, nil
	}
	var result verification.Result
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("decode the deterministic gate result: %w", err)
	}
	gates := make([]evidence.GateResult, 0, len(result.Steps))
	for _, step := range result.Steps {
		status := evidence.GateFailed
		exitCode := step.ExitCode
		if step.Passed {
			status = evidence.GatePassed
		} else if exitCode == 0 {
			// A timed-out or unrunnable mandatory gate has no exit code; the
			// bundle records the failure, not a fabricated zero exit.
			exitCode = -1
		}
		name := lifecycleEvidenceGateName(step.ID)
		command := append([]string(nil), step.Argv...)
		if len(command) == 0 {
			command = []string{name}
		}
		detail := strings.TrimSpace(step.Error)
		if detail == "" {
			detail = strings.TrimSpace(step.Description)
		}
		gate := evidence.GateResult{
			Name:       name,
			Command:    command,
			ExitCode:   exitCode,
			Status:     status,
			Mandatory:  step.Mandatory,
			StartedAt:  step.StartedAt.UTC(),
			FinishedAt: step.CompletedAt.UTC(),
			Detail:     a.redactReason(truncateForError(detail, maxDeployDetailBytes)),
		}
		if step.StdoutArtifact != "" {
			if stdout, readErr := ReadArtifact(a.artifacts, runID, step.StdoutArtifact); readErr == nil {
				gate.OutputDigest = digestOfBytes(stdout)
			}
		}
		gates = append(gates, gate)
	}
	if merging {
		if len(gates) == 0 {
			return nil, errors.New("the verified merge has no deterministic gate result")
		}
		for _, gate := range gates {
			if gate.Mandatory && gate.Status != evidence.GatePassed {
				return nil, fmt.Errorf("mandatory gate %q did not pass; a bundle cannot report a verified merge", gate.Name)
			}
		}
	}
	return gates, nil
}

// lifecycleEvidenceGateName maps an operator gate id onto the bundle's bounded
// name grammar. A renamed id keeps its original text in the gate detail.
func lifecycleEvidenceGateName(value string) string {
	trimmed := strings.TrimSpace(value)
	if evidenceGateNamePattern.MatchString(trimmed) {
		return trimmed
	}
	var builder strings.Builder
	for _, r := range trimmed {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '_', r == '-':
			builder.WriteRune(r)
		default:
			builder.WriteByte('-')
		}
	}
	name := strings.Trim(builder.String(), ".-_")
	if name == "" {
		name = "gate"
	}
	if len(name) > 64 {
		name = name[:64]
	}
	if first := name[0]; !(first >= 'a' && first <= 'z' || first >= 'A' && first <= 'Z' || first >= '0' && first <= '9') {
		name = "gate-" + name
	}
	return name
}

// lifecycleCIEvidence projects the required check for the exact reviewed
// head. Another repository's result can never supply missing evidence.
func (a *ChangeLifecycleActivities) lifecycleCIEvidence(change Change, triage RiskTriageRecord, repositoryIdentity string) ([]evidence.CIResult, error) {
	publication, err := readLifecyclePublication(a.artifacts.Root(), change.ChangeID)
	if errors.Is(err, ErrLifecyclePublicationNotFound) && change.Lifecycle != nil && change.Lifecycle.Merge == nil {
		// Pre-publication failures have no review target. An unrelated CI run
		// with the same commit cannot establish or invalidate their evidence.
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	reader, err := a.publicationCI(publication)
	if err != nil {
		return nil, err
	}
	if reader == nil {
		return nil, nil
	}
	head := strings.TrimSpace(triage.Head)
	if head == "" {
		return nil, nil
	}
	checkContext := a.ciCheckContext()
	records, err := reader.ListRecords()
	if err != nil {
		return nil, fmt.Errorf("list authenticated CI results: %w", err)
	}
	match := selectCIResult(records, reader.Name(), forge.CIExpectation{
		Repository: repositoryIdentity, Commit: head, CheckContext: checkContext,
	})
	record := match.current
	if record == nil {
		if match.foreignRepository != "" {
			return nil, fmt.Errorf("the authenticated CI result for %s names repository %q, not the change repository", checkContext, match.foreignRepository)
		}
		if publication.CIProvider != "" && change.Lifecycle != nil && change.Lifecycle.Merge != nil {
			return nil, errors.New("the merged change has no authenticated result for the required CI check")
		}
		return nil, nil
	}
	conclusion := evidence.CIConclusion(record.Result.Conclusion)
	if !conclusion.Valid() {
		return nil, fmt.Errorf("the authenticated CI result for %s has an unknown conclusion %q", checkContext, record.Result.Conclusion)
	}
	return []evidence.CIResult{{
		Provider:     record.Result.Provider,
		Repository:   record.Result.Repository,
		RunID:        record.Result.RunID,
		Commit:       record.Result.Commit,
		CheckContext: record.Result.CheckContext,
		Conclusion:   conclusion,
		Actor:        record.Result.Actor,
		ObservedAt:   record.Result.ObservedAt.UTC(),
		ResultDigest: record.ResultDigest,
	}}, nil
}

// Only accepted decisions belong in approvals. The audit and attachment
// digests preserve the other attempts, including repeat decisions.
func (a *ChangeLifecycleActivities) lifecycleApprovalEvidence(changeID string, triage RiskTriageRecord) ([]evidence.Approval, error) {
	store, err := newApprovalReader(a.artifacts.Root())
	if err != nil {
		return nil, err
	}
	out := make([]evidence.Approval, 0, len(triage.AcceptedApprovals))
	for _, accepted := range triage.AcceptedApprovals {
		record, err := store.Load(changeID, accepted.ApprovalID)
		if err != nil {
			return nil, fmt.Errorf("read accepted approval %s: %w", accepted.ApprovalID, err)
		}
		if record.ChangeID != changeID || record.ApprovalID != accepted.ApprovalID ||
			record.Decision != accepted.Decision || normalizeApprovalSubject(record.Actor.ID) != normalizeApprovalSubject(accepted.Actor) {
			return nil, fmt.Errorf("approval %s does not match the accepted decision", accepted.ApprovalID)
		}
		if !record.Actor.HumanApprovalEligible() || record.AccountType != ApprovalAccountUser {
			return nil, fmt.Errorf("accepted approval %s lacks a verified human actor", record.ApprovalID)
		}
		approval := evidence.Approval{
			ApprovalID:         record.ApprovalID,
			Decision:           string(record.Decision),
			Actor:              record.Actor,
			AccountType:        record.AccountType,
			Permission:         record.Permission,
			PermissionVerified: record.PermissionVerified,
			Channel:            record.Channel,
			ArtifactDigest:     record.ArtifactDigest,
			ApprovedHead:       record.ApprovedHead,
			SpecHash:           record.SpecHash,
			PolicyDigest:       record.PolicyDigest,
			Tier:               string(record.Tier),
			DeploymentTarget:   record.DeploymentTarget,
			Reason:             a.redactReason(record.Reason),
			Early:              record.Early,
			ApprovedAt:         record.ApprovedAt.UTC(),
			ExpiresAt:          record.ExpiresAt.UTC(),
		}
		invalidation, invalidated, err := store.Invalidation(changeID, record.ApprovalID)
		if err != nil {
			return nil, fmt.Errorf("read invalidation of approval %s: %w", record.ApprovalID, err)
		}
		if invalidated {
			if invalidation.At.IsZero() {
				return nil, fmt.Errorf("approval %s has an unreadable invalidation", record.ApprovalID)
			}
			at := invalidation.At.UTC()
			approval.InvalidatedAt = &at
			approval.InvalidationReason = firstNonEmptyTrimmed(invalidation.Kind, "invalidated")
			if reason := strings.TrimSpace(invalidation.Reason); reason != "" {
				approval.InvalidationReason += ": " + a.redactReason(reason)
			}
		} else if approval.Approve() && strings.TrimSpace(record.DeploymentTarget) != strings.TrimSpace(triage.DeploymentTarget) {
			return nil, fmt.Errorf("approval %s does not match the triaged deployment target", record.ApprovalID)
		}
		out = append(out, approval)
	}
	return out, nil
}

// lifecycleDeployEvidence projects the authoritative deployment and rollback
// receipts. A terminal state that requires a receipt cannot be signed without
// one; an adapter acceptance alone never becomes a deploy record because this
// reads only the factory's own verified receipt.
func (a *ChangeLifecycleActivities) lifecycleDeployEvidence(change Change) (*evidence.DeployRecord, *evidence.RollbackRecord, error) {
	final := evidence.FinalState(change.Lifecycle.State)
	if final == evidence.FinalStateMergedNoDeploy {
		return nil, nil, nil
	}
	surface := a.delivery.Deploy
	if surface == nil || surface.Store == nil {
		if final.DeployRequired() {
			return nil, nil, errors.New("the final state requires a deployment receipt, but no deploy receipt store is configured")
		}
		return nil, nil, nil
	}
	store := surface.Store
	if final == evidence.FinalStateDeployed {
		if change.Lifecycle.Deploy == nil {
			return nil, nil, errors.New("the final state DEPLOYED requires a recorded deployment")
		}
		record, err := store.readActiveDeployment(change.ChangeID, change.Lifecycle.Deploy.OperationID)
		if err != nil {
			return nil, nil, fmt.Errorf("read the active deployment for DEPLOYED evidence: %w", err)
		}
		if record.State != DeployOperationVerified {
			return nil, nil, errors.New("the final state DEPLOYED requires a verified deployment receipt")
		}
		return a.evidenceDeployRecord(record), nil, nil
	}
	var latestRollback *RollbackOperationRecord
	if records, err := store.ListRollbacks(change.ChangeID); err == nil && len(records) > 0 {
		copied := records[len(records)-1]
		latestRollback = &copied
	}
	var deployRecord DeploymentOperationRecord
	found := false
	switch {
	case latestRollback != nil:
		if record, err := store.ReadDeployment(change.ChangeID, latestRollback.FailedOperationID); err == nil {
			deployRecord, found = record, true
		}
	case change.Lifecycle.Deploy != nil && strings.TrimSpace(change.Lifecycle.Deploy.OperationID) != "":
		if record, err := store.ReadDeployment(change.ChangeID, change.Lifecycle.Deploy.OperationID); err == nil {
			deployRecord, found = record, true
		}
	default:
		if record, err := store.LatestDeployment(change.ChangeID); err == nil {
			deployRecord, found = record, true
		}
	}
	if !found {
		if final.DeployRequired() {
			return nil, nil, errors.New("no authoritative deployment receipt is recorded for a terminal state that requires one")
		}
		return nil, nil, nil
	}
	if deployRecord.Receipt == nil {
		return nil, nil, fmt.Errorf("deployment operation %s has no receipt", deployRecord.OperationID)
	}
	deploy := a.evidenceDeployRecord(deployRecord)
	var rollback *evidence.RollbackRecord
	if latestRollback != nil && final.RollbackRequired() {
		rollback = a.evidenceRollbackRecord(*latestRollback)
		if final == evidence.FinalStateRolledBack && rollback.Status != evidence.RollbackRestored {
			return nil, nil, fmt.Errorf("the final state ROLLED_BACK carries a %q rollback receipt, not a restored rollback", rollback.Status)
		}
	}
	return deploy, rollback, nil
}

// evidenceDeployRecord maps one durable deployment operation onto the bundle.
func (a *ChangeLifecycleActivities) evidenceDeployRecord(record DeploymentOperationRecord) *evidence.DeployRecord {
	receipt := record.Receipt
	status := evidence.DeploymentStatus(string(receipt.Status))
	switch status {
	case evidence.DeploymentPending, evidence.DeploymentDeployed, evidence.DeploymentFailed,
		evidence.DeploymentAmbiguous, evidence.DeploymentMismatch, evidence.DeploymentUnhealthy:
	default:
		status = evidence.DeploymentFailed
	}
	health := evidence.Health(string(receipt.ObservedHealth))
	if !health.Valid() {
		health = evidence.HealthUnknown
	}
	rollbackClass := evidence.RollbackClass(string(receipt.RollbackClass))
	if !rollbackClass.Valid() {
		rollbackClass = evidence.RollbackClass(string(record.RollbackClass))
	}
	failureClass := strings.TrimSpace(record.FailureClass)
	if failureClass == "" && status != evidence.DeploymentDeployed {
		failureClass = "deploy-failed"
	}
	detail := firstNonEmptyTrimmed(record.Detail, receipt.Detail)
	deploy := &evidence.DeployRecord{
		OperationID:        record.OperationID,
		Provider:           firstNonEmptyTrimmed(receipt.Provider, deploy.ProviderHTTP),
		Target:             record.Target.Name,
		Environment:        firstNonEmptyTrimmed(record.Environment, record.Target.Environment),
		Revision:           record.Revision,
		ArtifactDigest:     record.ArtifactDigest,
		EvidenceDigest:     record.EvidenceDigest,
		PolicyDigest:       record.PolicyDigest,
		Approver:           record.Approver,
		PriorRevision:      record.PriorRevision,
		PriorGeneration:    record.PriorGeneration,
		ObservedRevision:   receipt.ObservedRevision,
		ObservedGeneration: receipt.ObservedGeneration,
		ObservedHealth:     health,
		RollbackClass:      rollbackClass,
		Status:             status,
		FailureClass:       failureClass,
		Detail:             a.redactReason(truncateForError(detail, maxDeployDetailBytes)),
		DispatchedAt:       receipt.DispatchedAt.UTC(),
		ObservedAt:         receipt.ObservedAt.UTC(),
		FinishedAt:         receipt.FinishedAt.UTC(),
	}
	if deploy.DispatchedAt.IsZero() && record.DispatchedAt != nil {
		deploy.DispatchedAt = record.DispatchedAt.UTC()
	}
	if deploy.ObservedAt.IsZero() && record.ObservedAt != nil {
		deploy.ObservedAt = record.ObservedAt.UTC()
	}
	if deploy.FinishedAt.IsZero() && record.FinishedAt != nil {
		deploy.FinishedAt = record.FinishedAt.UTC()
	}
	if deploy.PriorRevision == "" {
		deploy.PriorRevision = receipt.PriorRevision
	}
	if deploy.PriorGeneration == 0 {
		deploy.PriorGeneration = receipt.PriorGeneration
	}
	return deploy
}

// evidenceRollbackRecord maps one durable rollback operation onto the bundle.
func (a *ChangeLifecycleActivities) evidenceRollbackRecord(record RollbackOperationRecord) *evidence.RollbackRecord {
	receipt := record.Receipt
	status := evidence.RollbackRestored
	if record.State != RollbackOperationVerified {
		status = evidence.RollbackFailed
	} else if receipt != nil {
		status = evidence.RollbackStatus(string(receipt.Status))
	}
	switch status {
	case evidence.RollbackRestored, evidence.RollbackPending, evidence.RollbackFailed,
		evidence.RollbackAmbiguous, evidence.RollbackMismatch, evidence.RollbackUnhealthy:
	default:
		status = evidence.RollbackFailed
	}
	health := evidence.HealthUnknown
	observedRevision, observedGeneration := "", int64(0)
	dispatchedAt, observedAt, finishedAt := time.Time{}, time.Time{}, time.Time{}
	if receipt != nil {
		health = evidence.Health(string(receipt.ObservedHealth))
		observedRevision = receipt.ObservedRevision
		observedGeneration = receipt.ObservedGeneration
		dispatchedAt = receipt.DispatchedAt.UTC()
		observedAt = receipt.ObservedAt.UTC()
		finishedAt = receipt.FinishedAt.UTC()
	}
	if !health.Valid() {
		health = evidence.HealthUnknown
	}
	failureClass := strings.TrimSpace(record.FailureClass)
	if failureClass == "" && status != evidence.RollbackRestored {
		failureClass = "rollback-failed"
	}
	rollbackClass := evidence.RollbackClass(string(record.RollbackClass))
	if !rollbackClass.Valid() {
		rollbackClass = evidence.RollbackClass(string(record.Target.RollbackClass))
	}
	rollback := &evidence.RollbackRecord{
		OperationID:        record.OperationID,
		FailedOperationID:  record.FailedOperationID,
		Provider:           deploy.ProviderHTTP,
		Target:             record.Target.Name,
		Environment:        record.Environment,
		FailedRevision:     record.FailedRevision,
		FailedGeneration:   record.FailedGeneration,
		RestoredRevision:   record.Revision,
		RestoredGeneration: record.PriorGeneration,
		ObservedRevision:   observedRevision,
		ObservedGeneration: observedGeneration,
		ObservedHealth:     health,
		RollbackClass:      rollbackClass,
		Status:             status,
		FailureClass:       failureClass,
		Detail:             a.redactReason(truncateForError(record.Detail, maxDeployDetailBytes)),
		DispatchedAt:       dispatchedAt,
		ObservedAt:         observedAt,
		FinishedAt:         finishedAt,
	}
	if receipt != nil {
		rollback.Provider = firstNonEmptyTrimmed(receipt.Provider, rollback.Provider)
	}
	if rollback.DispatchedAt.IsZero() && record.DispatchedAt != nil {
		rollback.DispatchedAt = record.DispatchedAt.UTC()
	}
	if rollback.ObservedAt.IsZero() && record.ObservedAt != nil {
		rollback.ObservedAt = record.ObservedAt.UTC()
	}
	if rollback.FinishedAt.IsZero() && record.FinishedAt != nil {
		rollback.FinishedAt = record.FinishedAt.UTC()
	}
	return rollback
}

// lifecycleEvidenceAttachments records the post-redaction digests of the
// durable files the bundle links. A missing optional file is skipped; the
// bundle never invents an attachment.
func (a *ChangeLifecycleActivities) lifecycleEvidenceAttachments(change Change, triage RiskTriageRecord, merge *evidence.MergeRecord, deployRecord *evidence.DeployRecord, rollback *evidence.RollbackRecord) ([]evidence.Attachment, error) {
	root := a.artifacts.Root()
	items := make([]evidence.Attachment, 0, 16)
	seen := map[string]bool{}
	add := func(absolute string, kind evidence.AttachmentKind) error {
		return addChangeEvidenceAttachment(&items, seen, root, absolute, kind)
	}
	runID := change.LastRunID
	if runID == "" && len(change.Activations) > 0 {
		runID = change.Activations[len(change.Activations)-1].RunID
	}
	if runID != "" {
		runDir := filepath.Join(root, "runs", runID)
		for path, kind := range map[string]evidence.AttachmentKind{
			filepath.Join(runDir, ArtifactRun):                evidence.AttachmentRunManifest,
			filepath.Join(runDir, ArtifactPatch):              evidence.AttachmentPatch,
			filepath.Join(runDir, ArtifactPatchCapture):       evidence.AttachmentOtherAttachment,
			filepath.Join(runDir, ArtifactVerificationResult): evidence.AttachmentGateLog,
		} {
			if err := add(path, kind); err != nil {
				return nil, err
			}
		}
	}
	// The change document and the publication record are deliberately not
	// attachments: the bundle write itself updates both (the evidence reference
	// and the digest writeback), so a digest taken before signing would not
	// describe the stored file. The bundle's own digest on the change record is
	// the link to this document.
	if triagePath, err := riskTriageStoreRoot(root); err == nil {
		if err := add(filepath.Join(triagePath, change.ChangeID+".json"), evidence.AttachmentOtherAttachment); err != nil {
			return nil, err
		}
	}
	if triage.SpecDigest != "" && triage.SpecVersion > 0 {
		if specPath, err := riskSpecPath(root, change.ChangeID, triage.SpecVersion, triage.SpecDigest); err == nil {
			if err := add(specPath, evidence.AttachmentSpec); err != nil {
				return nil, err
			}
		}
	}
	if store, err := newApprovalReader(root); err == nil {
		if records, listErr := store.List(change.ChangeID); listErr == nil {
			for _, record := range records {
				if path, pathErr := store.recordPath(change.ChangeID, record.ApprovalID); pathErr == nil {
					if err := add(path, evidence.AttachmentOtherAttachment); err != nil {
						return nil, err
					}
				}
			}
		}
	}
	if merge != nil {
		if path, err := mergeOperationPath(root, change.ChangeID, merge.OperationID); err == nil {
			if err := add(path, evidence.AttachmentOtherAttachment); err != nil {
				return nil, err
			}
		}
	}
	surface := a.delivery.Deploy
	if surface != nil && surface.Store != nil {
		if deployRecord != nil {
			if path, err := surface.Store.deploymentRecordPath("receipts", change.ChangeID, deployRecord.OperationID); err == nil {
				if err := add(path, evidence.AttachmentDeployLog); err != nil {
					return nil, err
				}
			}
		}
		if rollback != nil {
			if path, err := surface.Store.rollbackRecordPath(change.ChangeID, rollback.OperationID); err == nil {
				if err := add(path, evidence.AttachmentDeployLog); err != nil {
					return nil, err
				}
			}
			if path := filepath.Join(surface.Store.root, "reverts", change.ChangeID+".json"); path != "" {
				if err := add(path, evidence.AttachmentOtherAttachment); err != nil {
					return nil, err
				}
			}
		}
	}
	// A crash after publication can require rebuilding the exact canonical
	// body to recover the reference. Map iteration order must not affect it.
	sort.Slice(items, func(i, j int) bool { return items[i].Path < items[j].Path })
	return items, nil
}

// addChangeEvidenceAttachment appends the digest of one durable file. Paths are
// relative to the artifact root, which is also the verifier's attachment root.
func addChangeEvidenceAttachment(items *[]evidence.Attachment, seen map[string]bool, root, absolute string, kind evidence.AttachmentKind) error {
	if strings.TrimSpace(absolute) == "" {
		return nil
	}
	relative, err := filepath.Rel(root, absolute)
	if err != nil || relative == "." || strings.HasPrefix(relative, "..") {
		return nil
	}
	info, err := os.Lstat(absolute)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("change evidence: stat attachment %s: %w", relative, err)
	}
	if !info.Mode().IsRegular() {
		return nil
	}
	if info.Size() > maxEvidenceAttachmentBytes {
		return fmt.Errorf("change evidence: attachment %s exceeds %d bytes", relative, maxEvidenceAttachmentBytes)
	}
	slash := filepath.ToSlash(relative)
	if seen[slash] {
		return nil
	}
	data, err := os.ReadFile(absolute)
	if err != nil {
		return fmt.Errorf("change evidence: read attachment %s: %w", relative, err)
	}
	seen[slash] = true
	*items = append(*items, evidence.Attachment{
		Path:   slash,
		Kind:   kind,
		Digest: digestOfBytes(data),
		Size:   int64(len(data)),
	})
	return nil
}

// lifecycleStageTimestamps projects the append-only lifecycle history into the
// bundle's per-stage timestamps. The list starts at INTAKE and ends at the
// recorded final state.
func lifecycleStageTimestamps(change Change, final ChangeState, now time.Time) ([]evidence.StageTimestamp, error) {
	if change.Lifecycle == nil {
		return nil, errors.New("the change has no lifecycle record")
	}
	stages := make([]evidence.StageTimestamp, 0, len(change.Lifecycle.History)+1)
	for _, transition := range change.Lifecycle.History {
		if transition.To == "" || transition.At.IsZero() {
			continue
		}
		stages = append(stages, evidence.StageTimestamp{Stage: string(transition.To), At: transition.At.UTC()})
	}
	if len(stages) == 0 {
		created := change.CreatedAt.UTC()
		if created.IsZero() {
			return nil, errors.New("the change records no lifecycle stage timestamps")
		}
		stages = append(stages, evidence.StageTimestamp{Stage: string(LifecycleIntake), At: created})
	}
	if stages[0].Stage != string(LifecycleIntake) {
		created := change.CreatedAt.UTC()
		if created.IsZero() || created.After(stages[0].At) {
			created = stages[0].At
		}
		stages = append([]evidence.StageTimestamp{{Stage: string(LifecycleIntake), At: created}}, stages...)
	}
	if last := stages[len(stages)-1]; last.Stage != string(final) {
		at := now.UTC()
		if at.Before(last.At) {
			at = last.At
		}
		stages = append(stages, evidence.StageTimestamp{Stage: string(final), At: at})
	}
	return stages, nil
}

// lifecycleWorkItemEvidence projects source attribution. No field here selects
// an execution resource.
func lifecycleWorkItemEvidence(change Change, triage RiskTriageRecord) evidence.WorkItem {
	kind := evidence.WorkItemCLI
	id := change.ChangeID
	requester := ""
	if source := change.Lifecycle.Source; source != nil {
		kind = lifecycleWorkItemKind(source.Kind)
		if value := strings.TrimSpace(source.ID); value != "" {
			id = value
		}
		requester = source.Requester
	}
	inputDigest := ""
	if evidenceDigestShapePattern.MatchString(strings.TrimSpace(triage.InputDigest)) {
		inputDigest = strings.TrimSpace(triage.InputDigest)
	}
	return evidence.WorkItem{
		Kind:        kind,
		ID:          id,
		Requester:   requester,
		Sponsor:     change.Lifecycle.Sponsor,
		InputDigest: inputDigest,
	}
}

// lifecycleWorkItemKind maps the intake source kind onto the bundle's closed
// work-item vocabulary. An unknown source is treated as a tracker item, never
// promoted into a forge identity it did not prove.
func lifecycleWorkItemKind(kind string) evidence.WorkItemKind {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "github", "forge", "gitlab", "bitbucket":
		return evidence.WorkItemForge
	case "schedule", "cron", "timer":
		return evidence.WorkItemSchedule
	case "cli", "operator":
		return evidence.WorkItemCLI
	case "incident", "alert":
		return evidence.WorkItemIncident
	default:
		return evidence.WorkItemTracker
	}
}

// ── Evidence retention and accounting ───────────────────────────────────────

// ChangeEvidenceArtifact is one signed bundle selected by the retention scan.
// Path is relative to the artifact root, so a preview plan can be shown and
// applied without trusting an absolute path.
type ChangeEvidenceArtifact struct {
	FileSHA256   string      `json:"file_sha256"`
	ChangeID     string      `json:"change_id"`
	State        ChangeState `json:"state"`
	Path         string      `json:"path"`
	Bytes        int64       `json:"bytes"`
	SignedAt     time.Time   `json:"signed_at"`
	BundleDigest string      `json:"bundle_digest,omitempty"`
}

// The bundle digest covers the signed payload. Retention must also bind
// the signature and the exact file bytes shown in the preview.
func retentionBundleHash(path string) (int64, string, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > evidence.MaxBundleBytes {
		return 0, "", errors.New("invalid evidence file")
	}
	file, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer file.Close()
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(file, evidence.MaxBundleBytes+1))
	if err != nil || n != info.Size() {
		return 0, "", errors.New("could not read complete evidence file")
	}
	return n, hex.EncodeToString(hash.Sum(nil)), nil
}

// ScanExpiredChangeEvidence lists the signed bundles whose recorded signing
// time is before the cutoff. It never deletes anything.
func ScanExpiredChangeEvidence(artifactRoot string, before time.Time) ([]ChangeEvidenceArtifact, error) {
	if _, err := ChangeEvidenceDir(artifactRoot, false); err != nil {
		return nil, err
	}
	root, err := filepath.Abs(artifactRoot)
	if err != nil {
		return nil, err
	}
	changesDir := filepath.Join(root, ChangeDirName)
	entries, err := os.ReadDir(changesDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []ChangeEvidenceArtifact{}, nil
		}
		return nil, fmt.Errorf("change evidence retention: list changes: %w", err)
	}
	items := make([]ChangeEvidenceArtifact, 0)
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		data, readErr := os.ReadFile(filepath.Join(changesDir, entry.Name()))
		if readErr != nil {
			return nil, fmt.Errorf("change evidence retention: read %s: %w", entry.Name(), readErr)
		}
		var change Change
		if decodeErr := json.Unmarshal(data, &change); decodeErr != nil {
			// A malformed change document cannot authorize a deletion.
			continue
		}
		if !change.HasLifecycle() || change.Lifecycle.Evidence == nil || change.Lifecycle.Evidence.SignedAt == nil {
			continue
		}
		if !change.Lifecycle.Evidence.SignedAt.Before(before) {
			continue
		}
		absolute, err := ChangeEvidencePath(root, change.ChangeID)
		if err != nil || entry.Name() != filepath.Base(absolute) {
			continue
		}
		if path := change.Lifecycle.Evidence.Path; path != "" && path != absolute {
			continue
		}
		size, digest, err := retentionBundleHash(absolute)
		if err != nil {
			continue
		}
		items = append(items, ChangeEvidenceArtifact{
			ChangeID:     change.ChangeID,
			State:        change.Lifecycle.State,
			Path:         filepath.ToSlash(filepath.Join(ChangeDirName, ChangeEvidenceDirName, entry.Name())),
			Bytes:        size,
			FileSHA256:   digest,
			SignedAt:     change.Lifecycle.Evidence.SignedAt.UTC(),
			BundleDigest: change.Lifecycle.Evidence.BundleDigest,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].SignedAt.Equal(items[j].SignedAt) {
			return items[i].SignedAt.Before(items[j].SignedAt)
		}
		return items[i].ChangeID < items[j].ChangeID
	})
	return items, nil
}

// ApplyExpiredChangeEvidence deletes the exact signed bundles a preview listed.
// It rechecks every candidate before removing any file, and removes only the
// bundle: the change record and run evidence stay under their own retention.
func ApplyExpiredChangeEvidence(artifactRoot string, items []ChangeEvidenceArtifact) error {
	if len(items) == 0 {
		return nil
	}
	root, err := filepath.Abs(artifactRoot)
	if err != nil {
		return err
	}
	changes, err := NewChangeStore(root)
	if err != nil {
		return err
	}
	paths := make([]string, 0, len(items))
	for _, item := range items {
		absolute, err := ChangeEvidencePath(root, item.ChangeID)
		if err != nil || item.Path != filepath.ToSlash(filepath.Join(ChangeDirName, ChangeEvidenceDirName, filepath.Base(absolute))) {
			return fmt.Errorf("change evidence retention: %q is not a signed bundle path", item.Path)
		}
		if err := checkRetentionCandidate(changes, item, absolute); err != nil {
			return err
		}
		paths = append(paths, absolute)
	}
	for i, item := range items {
		// Finalization can reuse this path for a later activation. Repeat
		// the preview checks under the same lock as publication and reopen.
		unlock, err := changes.lockChange(item.ChangeID)
		if err != nil {
			return err
		}
		err = checkRetentionCandidate(changes, item, paths[i])
		if err == nil {
			err = os.Remove(paths[i])
		}
		unlock()
		if err != nil {
			return fmt.Errorf("change evidence retention: remove %s: %w", paths[i], err)
		}
	}
	return nil
}

func checkRetentionCandidate(changes *ChangeStore, item ChangeEvidenceArtifact, absolute string) error {
	change, err := changes.Load(item.ChangeID)
	if err != nil {
		return err
	}
	if change.ChangeID != item.ChangeID || !change.HasLifecycle() || change.Lifecycle.Evidence == nil {
		return fmt.Errorf("change evidence retention: missing reference for %s", item.ChangeID)
	}
	ref := change.Lifecycle.Evidence
	if ref.BundleDigest != item.BundleDigest || ref.SignedAt == nil || !ref.SignedAt.Equal(item.SignedAt) ||
		(ref.Path != "" && ref.Path != absolute) {
		return fmt.Errorf("change evidence retention: reference changed for %s", item.ChangeID)
	}
	size, digest, err := retentionBundleHash(absolute)
	if err != nil || size != item.Bytes || digest != item.FileSHA256 {
		return fmt.Errorf("change evidence retention candidate changed: %s", item.Path)
	}
	return nil
}

// ChangeEvidenceUsage reports the size of the signed-bundle store and of the
// patch-capture artifacts the storage view accounts separately.
func ChangeEvidenceUsage(artifactRoot string) (bundles int64, evidenceBytes int64, captureBytes int64, err error) {
	root, err := filepath.Abs(artifactRoot)
	if err != nil {
		return 0, 0, 0, err
	}
	if dir, dirErr := ChangeEvidenceDir(root, false); dirErr == nil {
		walkErr := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || !entry.Type().IsRegular() {
				return nil
			}
			info, infoErr := entry.Info()
			if infoErr != nil {
				return infoErr
			}
			bundles++
			evidenceBytes += info.Size()
			return nil
		})
		if walkErr != nil && !errors.Is(walkErr, fs.ErrNotExist) {
			return 0, 0, 0, walkErr
		}
	}
	runsDir := filepath.Join(root, "runs")
	walkErr := filepath.WalkDir(runsDir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || entry.Name() != ArtifactPatchCapture || !entry.Type().IsRegular() {
			return nil
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			return infoErr
		}
		captureBytes += info.Size()
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, fs.ErrNotExist) {
		return 0, 0, 0, walkErr
	}
	return bundles, evidenceBytes, captureBytes, nil
}
