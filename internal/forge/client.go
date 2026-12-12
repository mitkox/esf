package forge

// This file defines the provider-agnostic delivery contracts the lifecycle
// consumes: forge publication and review reads, CI result ingestion, durable
// status writeback, and the signed merge-executor transport. It contains types
// and validation only; adapters live in github.go, ci.go and outbox.go.
//
// The package stays below internal/factory: a lifecycle activity maps these
// provider facts onto the durable approval, merge and deploy records, while the
// adapters never write factory truth and never import the factory.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// ProviderGitHub is the configured provider name of the GitHub reference
// adapter. It is recorded as the provider on every fact and receipt.
const ProviderGitHub = "github"

// ForgeCapabilities declares which forge operations an adapter implements. A
// caller must check the capability it needs before using the matching method;
// an adapter that is configured off reports no capabilities and every
// operation fails closed with ErrCapabilityUnavailable.
type ForgeCapabilities struct {
	PublishBranch      bool `json:"publish_branch"`
	PublishPullRequest bool `json:"publish_pull_request"`
	// ReadyForReview reports that the adapter can promote a draft pull request
	// to ready-for-review. Publication needs it to converge a retried
	// non-draft publication onto a draft pull request.
	ReadyForReview    bool `json:"ready_for_review"`
	PublishStatus     bool `json:"publish_status"`
	PublishComment    bool `json:"publish_comment"`
	ReadReviews       bool `json:"read_reviews"`
	ReadPermission    bool `json:"read_permission"`
	WritebackEvidence bool `json:"writeback_evidence"`
	Merge             bool `json:"merge"`
}

// CICapabilities declares which CI operations an adapter implements.
type CICapabilities struct {
	// IngestResults reports that the adapter accepts authenticated CI results.
	IngestResults bool `json:"ingest_results"`
}

// MergeExecutorCapabilities declares which external merge-executor operations
// an adapter implements.
type MergeExecutorCapabilities struct {
	// RequestMerge reports that the adapter delivers a signed merge request.
	RequestMerge bool `json:"request_merge"`
	// ReadReceipt reports that the adapter can read a provider-verified receipt
	// back for an operation.
	ReadReceipt bool `json:"read_receipt"`
}

// Forge is the provider-agnostic forge contract used to publish a change and
// read provider facts back. Implementations return provider facts only; durable
// approval authority, merge gating and factory truth stay with the lifecycle.
//
// Every method fails closed with ErrCapabilityUnavailable when the matching
// ForgeCapabilities field is false.
type Forge interface {
	// Name is the configured provider name recorded with each fact.
	Name() string
	// Capabilities reports what this adapter supports.
	Capabilities() ForgeCapabilities
	// PublishBranch publishes the exact review head on a deterministic branch.
	PublishBranch(ctx context.Context, publication BranchPublication) (Branch, error)
	// PublishPullRequest publishes a draft pull request for the exact review
	// head, idempotently per change and revision.
	PublishPullRequest(ctx context.Context, publication PullRequestPublication) (PullRequest, error)
	// ReadyForReview promotes a draft pull request to ready-for-review. It is
	// idempotent: an already-ready pull request is returned unchanged.
	ReadyForReview(ctx context.Context, request ReadyForReviewRequest) (PullRequest, error)
	// PublishStatus writes one commit status or check.
	PublishStatus(ctx context.Context, publication StatusPublication) (StatusReceipt, error)
	// PublishComment writes one bounded comment onto the pull request.
	PublishComment(ctx context.Context, publication CommentPublication) (Comment, error)
	// ReadReviews reads provider review facts for one pull request.
	ReadReviews(ctx context.Context, query ReviewQuery) ([]Review, error)
	// ReadPermission reads one actor's provider repository permission.
	ReadPermission(ctx context.Context, query PermissionQuery) (PermissionFact, error)
	// WritebackEvidence writes the final signed-bundle digest into the pull
	// request evidence block after completion.
	WritebackEvidence(ctx context.Context, writeback EvidenceWriteback) (PullRequest, error)
	// Merge merges the approved head and returns a provider-verified receipt.
	// U7's lifecycle merge gate decides whether a merge may be dispatched; this
	// call is the transport only. A receipt's Verified/Verification fields are
	// transport evidence observed from the provider, never authority the
	// caller may assert on its own: U7 must gate on its own dispatch record
	// and approval binding.
	Merge(ctx context.Context, request MergeRequest) (MergeReceipt, error)
}

// StatusPublisher is the narrow writeback surface the durable outbox delivers
// through. A Forge satisfies it structurally.
type StatusPublisher interface {
	Name() string
	PublishStatus(ctx context.Context, publication StatusPublication) (StatusReceipt, error)
}

// CI is the provider-agnostic CI result ingestion contract. Results are keyed
// by provider, run, commit and check context; a result for another revision is
// stale and an unsigned or unattributable result is refused.
type CI interface {
	Name() string
	Capabilities() CICapabilities
	Ingest(ctx context.Context, expected CIExpectation, result SignedCIResult) (CIResultRecord, error)
}

// MergeExecutor is the external-executor transport for a forge without a
// first-party merge adapter. The factory sends a signed merge request and
// accepts only a provider-verified receipt, never a bare acknowledgement.
type MergeExecutor interface {
	Name() string
	Capabilities() MergeExecutorCapabilities
	RequestMerge(ctx context.Context, request SignedMergeRequest) (MergeReceipt, error)
	ReadMergeReceipt(ctx context.Context, query MergeReceiptQuery) (MergeReceipt, error)
}

// Refusal sentinels. Callers classify a refusal with errors.Is. Every message
// is bounded and contains no credential, raw payload or response body.
var (
	// ErrCapabilityUnavailable reports that the adapter does not implement the
	// operation the caller asked for.
	ErrCapabilityUnavailable = errors.New("forge: adapter capability is disabled")
	// ErrInvalidPublication reports a publication request that cannot identify
	// one review target.
	ErrInvalidPublication = errors.New("forge: invalid publication")
	// ErrBranchConflict reports that the deterministic review branch already
	// exists at a different commit. The adapter never moves a published review
	// branch.
	ErrBranchConflict = errors.New("forge: review branch already exists at another commit")
	// ErrHeadMoved reports that the provider head is not the approved head.
	ErrHeadMoved = errors.New("forge: pull request head is not the approved head")
	// ErrPullRequestClosed reports that the pull request cannot be merged
	// because the provider closed it.
	ErrPullRequestClosed = errors.New("forge: pull request is closed without a merge")
	// ErrPullRequestNotOpen reports that an existing pull request found by a
	// publication retry is closed or already merged. Publication fails closed
	// instead of reporting the dead pull request as a success.
	ErrPullRequestNotOpen = errors.New("forge: existing pull request is not open")
	// ErrPullRequestDraft reports that a merge was requested for a draft pull
	// request. A draft must be promoted to ready-for-review first.
	ErrPullRequestDraft = errors.New("forge: pull request is still a draft")
	// ErrMergeNotConfirmed reports that the provider did not confirm a merge.
	ErrMergeNotConfirmed = errors.New("forge: provider did not confirm the merge")
	// ErrMergeReceiptMismatch reports a receipt that does not bind to the
	// dispatched request.
	ErrMergeReceiptMismatch = errors.New("forge: merge receipt does not match the request")
	// ErrMergeReceiptUnverified reports a receipt the provider did not verify.
	ErrMergeReceiptUnverified = errors.New("forge: merge receipt is not provider-verified")
	// ErrMergeReceiptNotFound reports that an executor has no receipt for the
	// operation yet. It is a definitive "no completed effect was recorded"
	// answer, distinct from a read failure: a caller may reconcile and then
	// dispatch the same operation id again, because the executor keys the
	// effect by that id.
	ErrMergeReceiptNotFound = errors.New("forge: merge receipt not found")
	// ErrMergeRequestSignature reports a missing or invalid merge-request
	// signature.
	ErrMergeRequestSignature = errors.New("forge: merge request signature is invalid")
	// ErrEvidenceBlockMissing reports a pull request whose evidence block
	// cannot be found for a digest writeback.
	ErrEvidenceBlockMissing = errors.New("forge: pull request evidence block is missing")
	// ErrEvidenceChangeMismatch reports an evidence writeback whose change does
	// not match the change recorded in the pull request's evidence block.
	ErrEvidenceChangeMismatch = errors.New("forge: evidence block belongs to another change")
	// ErrPaginationLimit reports a provider list that did not terminate within
	// the bounded page cap. A truncated fact list is refused rather than
	// reported as complete.
	ErrPaginationLimit = errors.New("forge: provider list pagination exceeded the page cap")
	// ErrPaginationUnsafe reports a provider continuation link that left the
	// configured provider endpoint.
	ErrPaginationUnsafe = errors.New("forge: provider pagination left the configured endpoint")
	// ErrSecretInPayload reports outbound text that contains credential
	// material, refused before it reaches the provider or evidence.
	ErrSecretInPayload = errors.New("forge: payload contains credential material")
)

// StatusState is one provider commit status state. The lifecycle publishes
// pending and clears it only when its own conditions hold.
type StatusState string

const (
	StatusPending StatusState = "pending"
	StatusSuccess StatusState = "success"
	StatusFailure StatusState = "failure"
	StatusError   StatusState = "error"
)

// Valid reports whether the state is one a provider understands.
func (s StatusState) Valid() bool {
	switch s {
	case StatusPending, StatusSuccess, StatusFailure, StatusError:
		return true
	default:
		return false
	}
}

// ReviewDecision is the decision a provider review records.
type ReviewDecision string

const (
	// ReviewApprove and ReviewReject are the only decisions that can authorize
	// a lifecycle transition after the lifecycle re-checks every binding.
	ReviewApprove ReviewDecision = "approve"
	ReviewReject  ReviewDecision = "reject"
	// ReviewComment is advisory evidence, never an approval.
	ReviewComment ReviewDecision = "comment"
	// ReviewPending is a review the provider has not submitted.
	ReviewPending ReviewDecision = "pending"
	// ReviewDismissed is a decision the provider invalidated.
	ReviewDismissed ReviewDecision = "dismissed"
	// ReviewUnknown is a provider decision this binary does not map. It is
	// preserved and reported, never guessed into approve or reject.
	ReviewUnknown ReviewDecision = "unknown"
)

// Valid reports whether d is a decision this binary understands.
func (d ReviewDecision) Valid() bool {
	switch d {
	case ReviewApprove, ReviewReject, ReviewComment, ReviewPending, ReviewDismissed, ReviewUnknown:
		return true
	default:
		return false
	}
}

// Decides reports whether the decision is approving or rejecting. A comment is
// evidence, not a decision.
func (d ReviewDecision) Decides() bool { return d == ReviewApprove || d == ReviewReject }

// Repository permission names and their order. The names match the factory's
// approval record so a lifecycle can compare them without translation.
const (
	PermissionNone     = "none"
	PermissionRead     = "read"
	PermissionTriage   = "triage"
	PermissionWrite    = "write"
	PermissionMaintain = "maintain"
	PermissionAdmin    = "admin"
)

var permissionOrder = []string{
	PermissionNone,
	PermissionRead,
	PermissionTriage,
	PermissionWrite,
	PermissionMaintain,
	PermissionAdmin,
}

// ValidRepositoryPermission reports whether name is a permission this binary
// understands.
func ValidRepositoryPermission(name string) bool {
	_, ok := permissionRank(strings.ToLower(strings.TrimSpace(name)))
	return ok
}

// ParseRepositoryPermission parses a configured minimum permission. Empty
// defaults to write, matching the intake connector's default.
func ParseRepositoryPermission(value string) (string, error) {
	permission := strings.ToLower(strings.TrimSpace(value))
	if permission == "" {
		return PermissionWrite, nil
	}
	if !ValidRepositoryPermission(permission) {
		return "", fmt.Errorf("forge: unknown repository permission %q (want admin, maintain, write, triage, read or none)", value)
	}
	return permission, nil
}

// permissionRank returns the permission's index and whether it is known.
func permissionRank(name string) (int, bool) {
	for i, candidate := range permissionOrder {
		if candidate == name {
			return i, true
		}
	}
	return 0, false
}

// MeetsRepositoryPermission reports whether have satisfies want. An unknown
// permission meets nothing.
func MeetsRepositoryPermission(have, want string) bool {
	haveRank, ok := permissionRank(strings.ToLower(strings.TrimSpace(have)))
	if !ok {
		return false
	}
	wantRank, ok := permissionRank(strings.ToLower(strings.TrimSpace(want)))
	if !ok {
		return false
	}
	return haveRank >= wantRank
}

// BranchPublication publishes one review branch at the exact review head.
type BranchPublication struct {
	Repository string `json:"repository"`
	ChangeID   string `json:"change_id"`
	// Revision identifies the review target. Together with ChangeID it derives
	// the deterministic branch name; a new revision is a new branch.
	Revision   string `json:"revision"`
	BaseBranch string `json:"base_branch"`
	HeadSHA    string `json:"head_sha"`
}

// Validate rejects a publication that cannot identify one review branch.
func (p BranchPublication) Validate() error {
	var problems []string
	if _, err := validateRepository(p.Repository); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := ValidateSelectorValue("change id", p.ChangeID); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := ValidateSelectorValue("revision", p.Revision); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := validateBranchName("base branch", p.BaseBranch); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := validateCommitSHA("head sha", p.HeadSHA); err != nil {
		problems = append(problems, err.Error())
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidPublication, strings.Join(problems, "; "))
	}
	return nil
}

// Branch is one published provider branch.
type Branch struct {
	Provider   string `json:"provider"`
	Repository string `json:"repository"`
	Name       string `json:"name"`
	HeadSHA    string `json:"head_sha"`
	BaseBranch string `json:"base_branch,omitempty"`
	// Created reports that this call created the branch. Existing reports that
	// the deterministic branch was already published at the same head.
	Created  bool `json:"created"`
	Existing bool `json:"existing"`
}

// PullRequestPublication publishes the pull request a human reviews. Draft
// selects the initial provider state; a retried non-draft publication promotes
// an existing draft rather than returning it unchanged.
type PullRequestPublication struct {
	Repository string `json:"repository"`
	ChangeID   string `json:"change_id"`
	Revision   string `json:"revision"`
	BaseBranch string `json:"base_branch"`
	HeadSHA    string `json:"head_sha"`
	Title      string `json:"title,omitempty"`
	// ArtifactDigest and RunEvidenceDigest are the exact digests available at
	// publication. They are part of the pull-request evidence block.
	ArtifactDigest    string `json:"artifact_digest"`
	RunEvidenceDigest string `json:"run_evidence_digest"`
	EvidenceSummary   string `json:"evidence_summary,omitempty"`
	// Draft requests a draft pull request. A non-draft publication converges on
	// the ready-for-review state (see ForgeCapabilities.ReadyForReview).
	Draft bool `json:"draft"`
}

// Validate rejects a publication that cannot produce one bounded, attributable
// pull request.
func (p PullRequestPublication) Validate() error {
	var problems []string
	if _, err := validateRepository(p.Repository); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := ValidateSelectorValue("change id", p.ChangeID); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := ValidateSelectorValue("revision", p.Revision); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := validateBranchName("base branch", p.BaseBranch); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := validateCommitSHA("head sha", p.HeadSHA); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := validateDigest("artifact digest", p.ArtifactDigest); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := validateDigest("run evidence digest", p.RunEvidenceDigest); err != nil {
		problems = append(problems, err.Error())
	}
	if p.Title != "" {
		if _, err := validateSingleLineText("title", p.Title, maxPublicationTitleBytes); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if p.EvidenceSummary != "" {
		if _, err := validateBoundedText("evidence summary", p.EvidenceSummary, maxEvidenceSummaryBytes); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidPublication, strings.Join(problems, "; "))
	}
	return nil
}

// PullRequest is one provider pull request.
type PullRequest struct {
	Provider   string `json:"provider"`
	Repository string `json:"repository"`
	Number     int    `json:"number"`
	URL        string `json:"url,omitempty"`
	Branch     string `json:"branch"`
	BaseBranch string `json:"base_branch"`
	HeadSHA    string `json:"head_sha"`
	State      string `json:"state,omitempty"`
	Draft      bool   `json:"draft"`
	// Body is the provider body after the write, with provider-supplied text
	// redacted before the caller can persist it as evidence.
	Body string `json:"body,omitempty"`
	// Created and Existing report what this call did. A retried publication
	// returns the same pull request with Existing true.
	Created  bool `json:"created"`
	Existing bool `json:"existing"`
}

// ReadyForReviewRequest promotes one draft pull request to ready-for-review.
type ReadyForReviewRequest struct {
	Repository        string `json:"repository"`
	PullRequestNumber int    `json:"pull_request_number"`
}

// Validate rejects a promotion request that cannot address one pull request.
func (r ReadyForReviewRequest) Validate() error {
	var problems []string
	if _, err := validateRepository(r.Repository); err != nil {
		problems = append(problems, err.Error())
	}
	if r.PullRequestNumber <= 0 {
		problems = append(problems, "pull request number is required")
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidPublication, strings.Join(problems, "; "))
	}
	return nil
}

// StatusPublication writes one commit status or check. The lifecycle owns the
// state transition; the adapter never clears a pending status on its own.
type StatusPublication struct {
	Repository  string      `json:"repository"`
	CommitSHA   string      `json:"commit_sha"`
	Context     string      `json:"context"`
	State       StatusState `json:"state"`
	Description string      `json:"description,omitempty"`
	TargetURL   string      `json:"target_url,omitempty"`
}

// Validate rejects a status write that cannot bind to one commit and context.
func (p StatusPublication) Validate() error {
	var problems []string
	if _, err := validateRepository(p.Repository); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := validateCommitSHA("commit sha", p.CommitSHA); err != nil {
		problems = append(problems, err.Error())
	}
	if strings.TrimSpace(p.Context) != "" {
		if _, err := ValidateSelectorValue("status context", p.Context); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if !p.State.Valid() {
		problems = append(problems, fmt.Sprintf("unknown status state %q", p.State))
	}
	if p.Description != "" {
		if _, err := validateSingleLineText("status description", p.Description, maxStatusDescriptionBytes); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if p.TargetURL != "" {
		if _, err := validateHTTPURL("status target url", p.TargetURL); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidPublication, strings.Join(problems, "; "))
	}
	return nil
}

// StatusReceipt is the provider's answer to one status write.
type StatusReceipt struct {
	Provider   string      `json:"provider"`
	Repository string      `json:"repository"`
	CommitSHA  string      `json:"commit_sha"`
	Context    string      `json:"context"`
	State      StatusState `json:"state"`
	ID         string      `json:"id,omitempty"`
	ObservedAt time.Time   `json:"observed_at"`
}

// CommentPublication writes one bounded comment onto a pull request.
type CommentPublication struct {
	Repository        string `json:"repository"`
	PullRequestNumber int    `json:"pull_request_number"`
	Body              string `json:"body"`
	// OperationID optionally distinguishes two intentional writes with the
	// same body. It is part of the deterministic comment marker, so a retried
	// write converges on the comment the first attempt created.
	OperationID string `json:"operation_id,omitempty"`
}

// Validate rejects a comment that cannot be written to a known pull request.
func (p CommentPublication) Validate() error {
	var problems []string
	if _, err := validateRepository(p.Repository); err != nil {
		problems = append(problems, err.Error())
	}
	if p.PullRequestNumber <= 0 {
		problems = append(problems, "pull request number is required")
	}
	if _, err := validateBoundedText("comment body", p.Body, maxCommentBodyBytes); err != nil {
		problems = append(problems, err.Error())
	}
	if p.OperationID != "" {
		if _, err := validateOperationID(p.OperationID); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidPublication, strings.Join(problems, "; "))
	}
	return nil
}

// Comment is one published provider comment.
type Comment struct {
	Provider          string `json:"provider"`
	Repository        string `json:"repository"`
	ID                string `json:"id,omitempty"`
	PullRequestNumber int    `json:"pull_request_number"`
	Body              string `json:"body"`
	URL               string `json:"url,omitempty"`
	// Existing reports that the comment was already present and this call
	// converged on it instead of posting a duplicate.
	Existing bool `json:"existing"`
}

// ReviewQuery selects the provider review facts for one pull request.
type ReviewQuery struct {
	Repository        string `json:"repository"`
	PullRequestNumber int    `json:"pull_request_number"`
	// ExpectedHead, when set, is the review target. A review for another commit
	// is reported as unverified.
	ExpectedHead string `json:"expected_head,omitempty"`
	// MinimumPermission is the provider repository permission a decided review
	// must hold. Empty defaults to write.
	MinimumPermission string `json:"minimum_permission,omitempty"`
}

// Validate rejects a review query that cannot identify one pull request.
func (q ReviewQuery) Validate() error {
	var problems []string
	if _, err := validateRepository(q.Repository); err != nil {
		problems = append(problems, err.Error())
	}
	if q.PullRequestNumber <= 0 {
		problems = append(problems, "pull request number is required")
	}
	if strings.TrimSpace(q.ExpectedHead) == "" {
		problems = append(problems, "expected head is required (a review must bind to the reviewed revision)")
	} else if _, err := validateCommitSHA("expected head", q.ExpectedHead); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := ParseRepositoryPermission(q.MinimumPermission); err != nil {
		problems = append(problems, err.Error())
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidPublication, strings.Join(problems, "; "))
	}
	return nil
}

// Review is one provider review fact.
//
// Verified is the layer's authority answer: true only when the provider
// reported a human account, the review binds to the expected head, and the
// actor's provider repository permission meets the required minimum. A bot, a
// read-only collaborator, an unattributed review or a review for another head
// is returned with Verified false and UnverifiedReason set; the adapter reports
// the fact instead of guessing a decision.
//
// Superseded marks an earlier decision by the same actor that a later decision
// by that actor replaced (for example an approval followed by a
// changes-requested review). A superseded review is never Verified, so a
// lifecycle cannot act on an approval the provider has already replaced.
type Review struct {
	Provider          string `json:"provider"`
	Repository        string `json:"repository"`
	PullRequestNumber int    `json:"pull_request_number"`
	ReviewID          string `json:"review_id"`
	Actor             string `json:"actor"`
	AccountType       string `json:"account_type,omitempty"`
	Permission        string `json:"permission,omitempty"`
	// PermissionVerified reports that the provider answered the permission
	// read. It is independent of Verified: a bot's permission is a fact but the
	// bot still cannot approve.
	PermissionVerified bool           `json:"permission_verified"`
	HeadSHA            string         `json:"head_sha,omitempty"`
	Decision           ReviewDecision `json:"decision"`
	SubmittedAt        time.Time      `json:"submitted_at,omitempty"`
	Verified           bool           `json:"verified"`
	UnverifiedReason   string         `json:"unverified_reason,omitempty"`
	Superseded         bool           `json:"superseded,omitempty"`
}

// PermissionQuery reads one actor's provider repository permission.
type PermissionQuery struct {
	Repository string `json:"repository"`
	Actor      string `json:"actor"`
	// MinimumPermission is compared by MeetsRepositoryPermission. Empty
	// defaults to write.
	MinimumPermission string `json:"minimum_permission,omitempty"`
}

// Validate rejects a permission query that cannot identify one actor.
func (q PermissionQuery) Validate() error {
	var problems []string
	if _, err := validateRepository(q.Repository); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := validateAccountName("actor", q.Actor); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := ParseRepositoryPermission(q.MinimumPermission); err != nil {
		problems = append(problems, err.Error())
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidPublication, strings.Join(problems, "; "))
	}
	return nil
}

// PermissionFact is one provider permission read.
//
// Verified reports that the provider answered the permission read.
// MeetsRequirement additionally requires a human account and a permission at or
// above the configured minimum. A provider 404 is reported as permission
// "none", not as a transient error.
type PermissionFact struct {
	Provider         string `json:"provider"`
	Repository       string `json:"repository"`
	Actor            string `json:"actor"`
	AccountType      string `json:"account_type,omitempty"`
	Permission       string `json:"permission"`
	Verified         bool   `json:"verified"`
	MeetsRequirement bool   `json:"meets_requirement"`
	Reason           string `json:"reason,omitempty"`
}

// EvidenceWriteback adds the final signed-bundle digest to the pull request
// evidence block. The artifact and run-evidence digests written at publication
// stay in place.
type EvidenceWriteback struct {
	Repository        string `json:"repository"`
	PullRequestNumber int    `json:"pull_request_number"`
	ChangeID          string `json:"change_id"`
	BundleDigest      string `json:"bundle_digest"`
}

// Validate rejects a writeback that cannot bind to one evidence block.
func (w EvidenceWriteback) Validate() error {
	var problems []string
	if _, err := validateRepository(w.Repository); err != nil {
		problems = append(problems, err.Error())
	}
	if w.PullRequestNumber <= 0 {
		problems = append(problems, "pull request number is required")
	}
	if _, err := ValidateSelectorValue("change id", w.ChangeID); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := validateDigest("bundle digest", w.BundleDigest); err != nil {
		problems = append(problems, err.Error())
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidPublication, strings.Join(problems, "; "))
	}
	return nil
}

// PullRequestIdentity is the provider pull-request binding a merge request and
// its receipt share.
type PullRequestIdentity struct {
	Provider   string `json:"provider"`
	Repository string `json:"repository"`
	Number     int    `json:"number"`
	Branch     string `json:"branch,omitempty"`
	BaseBranch string `json:"base_branch,omitempty"`
	HeadSHA    string `json:"head_sha,omitempty"`
}

// Validate rejects an identity that cannot address one pull request.
func (i PullRequestIdentity) Validate() error {
	var problems []string
	if _, err := ValidateSelectorValue("provider", i.Provider); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := validateRepository(i.Repository); err != nil {
		problems = append(problems, err.Error())
	}
	if i.Number <= 0 {
		problems = append(problems, "pull request number is required")
	}
	if i.Branch != "" {
		if _, err := validateBranchName("branch", i.Branch); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if i.BaseBranch != "" {
		if _, err := validateBranchName("base branch", i.BaseBranch); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if i.HeadSHA != "" {
		if _, err := validateCommitSHA("head sha", i.HeadSHA); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidPublication, strings.Join(problems, "; "))
	}
	return nil
}

// MergeRequest is one dispatch to a merge transport. The lifecycle merge gate
// (U7) decides whether it is allowed; the fields bind the dispatch to the exact
// artifact, approved head, policy and operation so a receipt cannot authorize
// anything else.
type MergeRequest struct {
	ChangeID       string `json:"change_id"`
	ArtifactDigest string `json:"artifact_digest"`
	ApprovedHead   string `json:"approved_head"`
	// BaseSHA pins the direct GitHub adapter's last preflight to the gate.
	// It is not part of the signed external executor protocol.
	BaseSHA      string `json:"-"`
	PolicyDigest string `json:"policy_digest"`
	// OperationID is the deterministic idempotency key of the external effect.
	// A retry with the same operation id converges on one merge.
	OperationID string              `json:"operation_id"`
	PullRequest PullRequestIdentity `json:"pull_request"`
	// MergeMethod is the provider merge method. Empty defaults to merge.
	MergeMethod string `json:"merge_method,omitempty"`
	// Nonce binds a signed request to one dispatch attempt. It is covered by
	// the signature and echoed by an executor that verifies it.
	Nonce    string    `json:"nonce,omitempty"`
	IssuedAt time.Time `json:"issued_at"`
}

// Validate rejects a merge request whose binding is incomplete.
func (r MergeRequest) Validate() error {
	var problems []string
	if _, err := ValidateSelectorValue("change id", r.ChangeID); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := validateDigest("artifact digest", r.ArtifactDigest); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := validateCommitSHA("approved head", r.ApprovedHead); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := validateDigest("policy digest", r.PolicyDigest); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := validateOperationID(r.OperationID); err != nil {
		problems = append(problems, err.Error())
	}
	if err := r.PullRequest.Validate(); err != nil {
		problems = append(problems, err.Error())
	}
	if r.MergeMethod != "" && !validMergeMethod(r.MergeMethod) {
		problems = append(problems, fmt.Sprintf("unknown merge method %q", r.MergeMethod))
	}
	if r.Nonce != "" {
		if _, err := ValidateSelectorValue("nonce", r.Nonce); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if r.IssuedAt.IsZero() {
		problems = append(problems, "issued_at is required")
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidPublication, strings.Join(problems, "; "))
	}
	return nil
}

// MergeReceipt is the provider-verified result of one merge dispatch.
//
// Trust seam: Verified and Verification are transport evidence that an adapter
// observed the merged state from the provider. They are not a self-asserted
// authority and not permission to deploy. U7 owns the lifecycle merge gate: it
// decides whether to dispatch, gates on its own durable dispatch/approval
// record, and still verifies deployment separately. A receipt that reports a
// merge the lifecycle did not dispatch is identified by PreExisting.
type MergeReceipt struct {
	Provider     string              `json:"provider"`
	OperationID  string              `json:"operation_id"`
	ChangeID     string              `json:"change_id"`
	PullRequest  PullRequestIdentity `json:"pull_request"`
	MergeCommit  string              `json:"merge_commit"`
	ObservedHead string              `json:"observed_head"`
	MergedAt     time.Time           `json:"merged_at"`
	// PreExisting reports that the pull request was already merged when this
	// dispatch observed it. MergedBy is the provider-reported merging account
	// (for example the human who merged it directly), when the provider names
	// one. U7 uses these facts to distinguish a lifecycle-dispatched merge from
	// an external one instead of trusting only its own request echo.
	PreExisting bool   `json:"pre_existing,omitempty"`
	MergedBy    string `json:"merged_by,omitempty"`
	// Verified is set only by an adapter that observed the merged state from
	// the provider rather than trusting its own dispatch response.
	Verified     bool   `json:"verified"`
	Verification string `json:"verification"`
	// ArtifactDigest and PolicyDigest echo the dispatched binding when the
	// provider reports them.
	ArtifactDigest string `json:"artifact_digest,omitempty"`
	PolicyDigest   string `json:"policy_digest,omitempty"`
}

// MergeReceiptQuery asks an executor for the receipt of one operation.
type MergeReceiptQuery struct {
	OperationID string              `json:"operation_id"`
	PullRequest PullRequestIdentity `json:"pull_request"`
}

// Validate checks that the query can identify one operation.
func (q MergeReceiptQuery) Validate() error {
	if _, err := validateOperationID(q.OperationID); err != nil {
		return fmt.Errorf("%w: %s", ErrInvalidPublication, err)
	}
	if err := q.PullRequest.Validate(); err != nil {
		return err
	}
	return nil
}

// MergeCandidateQuery selects the pre-merge provider state the lifecycle merge
// gate verifies. It is a read: the adapter observes the pull request's current
// head, base and mergeability; it never changes provider state.
type MergeCandidateQuery struct {
	Repository        string `json:"repository"`
	PullRequestNumber int    `json:"pull_request_number"`
	// ApprovedHead is the revision the lifecycle verified. The adapter reports
	// the observed head even when it differs; it never merges or guesses.
	ApprovedHead string `json:"approved_head"`
}

// Validate rejects a query that cannot identify one pull request and one
// verified revision.
func (q MergeCandidateQuery) Validate() error {
	var problems []string
	if _, err := validateRepository(q.Repository); err != nil {
		problems = append(problems, err.Error())
	}
	if q.PullRequestNumber <= 0 {
		problems = append(problems, "pull request number is required")
	}
	if _, err := validateCommitSHA("approved head", q.ApprovedHead); err != nil {
		problems = append(problems, err.Error())
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidPublication, strings.Join(problems, "; "))
	}
	return nil
}

// MergeCandidate is one provider read of the state a merge would act on.
//
// Verified and Verification mean the adapter observed the facts from the
// provider. They are transport evidence only: the lifecycle merge gate still
// decides whether the observed candidate matches its own approved artifact,
// approval and verification records.
//
// MergeableState carries the provider's own vocabulary (for example GitHub's
// clean, unstable, behind, dirty, blocked or unknown). A state this binary does
// not recognize is preserved and treated as "not verified clean": the gate
// fails closed instead of guessing that an unknown state is mergeable.
type MergeCandidate struct {
	Provider   string `json:"provider"`
	Repository string `json:"repository"`
	Number     int    `json:"number"`
	// State is the provider pull-request state: open, closed or merged.
	State string `json:"state"`
	Draft bool   `json:"draft"`
	// HeadSHA is the current pull-request head. A moved head is never merged.
	HeadSHA string `json:"head_sha,omitempty"`
	// BaseBranch and BaseSHA record the base the provider evaluated the
	// candidate against. A base the lifecycle did not publish against is a
	// mismatch.
	BaseBranch string `json:"base_branch,omitempty"`
	BaseSHA    string `json:"base_sha,omitempty"`
	// Mergeable is the provider's answer to "can this merge right now".
	// MergeableState is its finer-grained reason.
	Mergeable      bool      `json:"mergeable"`
	MergeableState string    `json:"mergeable_state,omitempty"`
	Merged         bool      `json:"merged"`
	MergeCommit    string    `json:"merge_commit,omitempty"`
	MergedBy       string    `json:"merged_by,omitempty"`
	ObservedAt     time.Time `json:"observed_at"`
	Verified       bool      `json:"verified"`
	Verification   string    `json:"verification"`
	// Reason is a bounded, redacted diagnostic. It never carries a credential
	// or a raw provider response body.
	Reason string `json:"reason,omitempty"`
}

// MergeCandidateReader reads the pre-merge provider state. A first-party forge
// adapter that supports the lifecycle merge gate implements it; the lifecycle
// refuses to merge through an adapter that cannot report the state its gate is
// supposed to verify.
type MergeCandidateReader interface {
	ReadMergeCandidate(ctx context.Context, query MergeCandidateQuery) (MergeCandidate, error)
}

// MergeSignatureAlgorithm is the signature scheme of a signed merge request.
const MergeSignatureAlgorithm = "hmac-sha256"

// SignedMergeRequest is the factory's signed request to an external merge
// executor. The signature covers the canonical JSON of Request, so an executor
// cannot be steered to another change, head, artifact, policy or operation.
type SignedMergeRequest struct {
	Algorithm string       `json:"algorithm"`
	Request   MergeRequest `json:"request"`
	Signature string       `json:"signature"`
}

// SignMergeRequest signs one merge request with the operator's executor key.
// The key is read from an owner-only private file and is never stored on the
// request or receipt.
func SignMergeRequest(key []byte, request MergeRequest) (SignedMergeRequest, error) {
	if len(key) < mergeSigningKeyMinBytes {
		return SignedMergeRequest{}, fmt.Errorf("forge: merge signing key must be at least %d bytes", mergeSigningKeyMinBytes)
	}
	if err := request.Validate(); err != nil {
		return SignedMergeRequest{}, err
	}
	canonical, err := json.Marshal(request)
	if err != nil {
		return SignedMergeRequest{}, fmt.Errorf("forge: encode merge request: %w", err)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(canonical)
	return SignedMergeRequest{
		Algorithm: MergeSignatureAlgorithm,
		Request:   request,
		Signature: hex.EncodeToString(mac.Sum(nil)),
	}, nil
}

// VerifySignedMergeRequest verifies an executor request signature and its
// binding. It fails closed on an unknown algorithm, a missing key or a
// malformed signature.
func VerifySignedMergeRequest(key []byte, signed SignedMergeRequest) error {
	if len(key) < mergeSigningKeyMinBytes {
		return fmt.Errorf("%w: signing key is not configured", ErrMergeRequestSignature)
	}
	if signed.Algorithm != MergeSignatureAlgorithm {
		return fmt.Errorf("%w: unsupported algorithm %q", ErrMergeRequestSignature, signed.Algorithm)
	}
	if err := signed.Request.Validate(); err != nil {
		return fmt.Errorf("%w: %s", ErrMergeRequestSignature, err)
	}
	canonical, err := json.Marshal(signed.Request)
	if err != nil {
		return fmt.Errorf("%w: encode request", ErrMergeRequestSignature)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(canonical)
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(strings.ToLower(strings.TrimSpace(signed.Signature)))) {
		return ErrMergeRequestSignature
	}
	return nil
}

// ValidateMergeReceipt checks that a provider receipt binds to the dispatched
// request and that the provider verified it. A mismatch is refused; the
// lifecycle may reconcile a missing receipt but never treats it as a merge.
func ValidateMergeReceipt(request MergeRequest, receipt MergeReceipt) error {
	if !receipt.Verified || strings.TrimSpace(receipt.Verification) == "" {
		return fmt.Errorf("%w: provider verification is missing", ErrMergeReceiptUnverified)
	}
	var problems []string
	if receipt.Provider == "" || (request.PullRequest.Provider != "" && receipt.Provider != request.PullRequest.Provider) {
		problems = append(problems, "provider does not match the dispatched request")
	}
	if request.PullRequest.Provider == "" || receipt.PullRequest.Provider != request.PullRequest.Provider {
		problems = append(problems, "pull request provider does not match the dispatched request")
	}
	if receipt.OperationID != request.OperationID {
		problems = append(problems, fmt.Sprintf("operation id %q does not match %q", receipt.OperationID, request.OperationID))
	}
	if receipt.ChangeID != request.ChangeID {
		problems = append(problems, "change id does not match")
	}
	if receipt.ObservedHead != request.ApprovedHead {
		problems = append(problems, "observed head is not the approved head")
	}
	if request.PullRequest.HeadSHA != "" && receipt.ObservedHead != request.PullRequest.HeadSHA {
		problems = append(problems, "observed head is not the dispatched pull-request head")
	}
	if _, err := validateCommitSHA("merge commit", receipt.MergeCommit); err != nil {
		problems = append(problems, err.Error())
	}
	if receipt.MergedAt.IsZero() {
		problems = append(problems, "merged_at is required")
	}
	if !request.IssuedAt.IsZero() && !receipt.MergedAt.IsZero() {
		// Freshness is measured against the observed merge, not against the
		// wall clock, so reconciling a receipt later still validates the
		// original dispatch.
		if request.IssuedAt.After(receipt.MergedAt.Add(maxMergeRequestSkew)) {
			problems = append(problems, "merge request was issued in the future relative to the merge")
		}
		if request.IssuedAt.Before(receipt.MergedAt.Add(-maxMergeRequestAge)) {
			problems = append(problems, "merge request is older than the maximum age")
		}
	}
	if receipt.ArtifactDigest != "" && receipt.ArtifactDigest != request.ArtifactDigest {
		problems = append(problems, "artifact digest does not match")
	}
	if receipt.PolicyDigest != "" && receipt.PolicyDigest != request.PolicyDigest {
		problems = append(problems, "policy digest does not match")
	}
	if !samePullRequestIdentity(receipt.PullRequest, request.PullRequest) {
		problems = append(problems, "pull request identity does not match")
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrMergeReceiptMismatch, strings.Join(problems, "; "))
	}
	return nil
}

// samePullRequestIdentity compares the provider binding. Optional fields on the
// receipt must match when the request supplies them.
func samePullRequestIdentity(receipt, request PullRequestIdentity) bool {
	if receipt.Repository != request.Repository || receipt.Number != request.Number {
		return false
	}
	if request.Provider != "" && receipt.Provider != request.Provider {
		return false
	}
	for _, pair := range []struct{ receipt, request string }{
		{receipt.Branch, request.Branch},
		{receipt.BaseBranch, request.BaseBranch},
		{receipt.HeadSHA, request.HeadSHA},
	} {
		if pair.request != "" && pair.receipt != pair.request {
			return false
		}
	}
	return true
}

// MergeRefusalKind classifies one provider refusal of a merge dispatch. It
// exists because the lifecycle must not treat every non-2xx answer as a
// definitive "nothing happened": an "already merged" or "not mergeable" answer
// can be the provider's reaction to a merge this lifecycle dispatched whose
// answer was lost, and only reconciliation can decide.
type MergeRefusalKind string

const (
	// MergeRefusalUnknown is a refusal the classifier could not place. The
	// lifecycle fails closed and reconciles instead of retrying.
	MergeRefusalUnknown MergeRefusalKind = ""
	// MergeRefusalBranchProtection is a refusal by the provider's own branch
	// protection rules, which the lifecycle never bypasses.
	MergeRefusalBranchProtection MergeRefusalKind = "branch-protection"
	// MergeRefusalConflict is a merge conflict with the base.
	MergeRefusalConflict MergeRefusalKind = "conflict"
	// MergeRefusalAlreadyMerged reports that the pull request is already
	// merged. It must be reconciled by operation id, not retried.
	MergeRefusalAlreadyMerged MergeRefusalKind = "already-merged"
	// MergeRefusalNotMergeable is a transient or unexplained "not mergeable"
	// answer. It may be the result of a merge whose response was lost, so it is
	// reconciled rather than recorded as a definitive provider error.
	MergeRefusalNotMergeable MergeRefusalKind = "not-mergeable"
)

// mergeRefusalCodes are the provider error codes and messages that identify a
// structured refusal. They are matched before any free-form English keyword so
// a provider-localized message cannot change the class.
var mergeRefusalCodes = map[string]MergeRefusalKind{
	"protected_branch":              MergeRefusalBranchProtection,
	"required_status_checks":        MergeRefusalBranchProtection,
	"required_status_check":         MergeRefusalBranchProtection,
	"required_pull_request_reviews": MergeRefusalBranchProtection,
	"branch_protection":             MergeRefusalBranchProtection,
	"merge_conflict":                MergeRefusalConflict,
	"conflict":                      MergeRefusalConflict,
	"already_merged":                MergeRefusalAlreadyMerged,
	"already_merged_error":          MergeRefusalAlreadyMerged,
	"not_mergeable":                 MergeRefusalNotMergeable,
	"pull_request_not_mergeable":    MergeRefusalNotMergeable,
}

// ClassifyMergeStatusError classifies one provider merge refusal. A structured
// error code or message is authoritative; the free-form provider text is only
// a fallback. A 405/422 answer that names no class is treated as "not
// mergeable" rather than a definitive provider error, because that is exactly
// the shape a lost or raced merge answer takes.
func ClassifyMergeStatusError(statusErr *HTTPStatusError) MergeRefusalKind {
	if statusErr == nil {
		return MergeRefusalUnknown
	}
	kind := classifyMergeRefusalBody(statusErr.Body)
	if kind != MergeRefusalUnknown {
		return kind
	}
	switch statusErr.StatusCode {
	case http.StatusMethodNotAllowed, http.StatusUnprocessableEntity:
		return MergeRefusalNotMergeable
	default:
		return MergeRefusalUnknown
	}
}

// classifyMergeRefusalBody reads the structured error fields of a provider
// body and falls back to the bounded message text.
func classifyMergeRefusalBody(body string) MergeRefusalKind {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return MergeRefusalUnknown
	}
	type providerError struct {
		Message string `json:"message"`
		Code    string `json:"code"`
		Errors  []struct {
			Code     string `json:"code"`
			Message  string `json:"message"`
			Field    string `json:"field"`
			Resource string `json:"resource"`
		} `json:"errors"`
	}
	var decoded providerError
	structured := json.Unmarshal([]byte(trimmed), &decoded) == nil
	if structured {
		var codes []string
		codes = append(codes, decoded.Code)
		for _, item := range decoded.Errors {
			codes = append(codes, item.Code)
		}
		if kind := matchMergeRefusalCode(codes); kind != MergeRefusalUnknown {
			return kind
		}
		// A structured provider message is still a provider-authored fact; it
		// is matched after the codes but before the raw-body fallback.
		if kind := matchMergeRefusalPhrase(strings.ToLower(decoded.Message)); kind != MergeRefusalUnknown {
			return kind
		}
		for _, item := range decoded.Errors {
			if kind := matchMergeRefusalPhrase(strings.ToLower(item.Message)); kind != MergeRefusalUnknown {
				return kind
			}
		}
		return MergeRefusalUnknown
	}
	return matchMergeRefusalPhrase(strings.ToLower(trimmed))
}

// matchMergeRefusalCode matches provider-structured error codes.
func matchMergeRefusalCode(codes []string) MergeRefusalKind {
	for _, raw := range codes {
		code := strings.ToLower(strings.TrimSpace(raw))
		if code == "" {
			continue
		}
		if kind, ok := mergeRefusalCodes[code]; ok {
			return kind
		}
	}
	return MergeRefusalUnknown
}

// matchMergeRefusalPhrase is the bounded fallback for a provider that returns
// only prose. Branch protection is checked first so a body that names both is
// never mistaken for a plain conflict.
func matchMergeRefusalPhrase(body string) MergeRefusalKind {
	switch {
	case strings.Contains(body, "branch protection"), strings.Contains(body, "protected branch"),
		strings.Contains(body, "required status check"), strings.Contains(body, "required check"),
		strings.Contains(body, "protected"):
		return MergeRefusalBranchProtection
	case strings.Contains(body, "already merged"), strings.Contains(body, "already been merged"):
		return MergeRefusalAlreadyMerged
	case strings.Contains(body, "not mergeable"), strings.Contains(body, "cannot be merged"),
		strings.Contains(body, "merge is not allowed"):
		return MergeRefusalNotMergeable
	case strings.Contains(body, "conflict"):
		return MergeRefusalConflict
	default:
		return MergeRefusalUnknown
	}
}

// LoadMergeSigningKey reads the merge-executor signing key through the shared
// bounded, owner-only private-file reader.
func LoadMergeSigningKey(path string) ([]byte, error) {
	body, err := readForgeSecret(path, "merge signing key")
	if err != nil {
		return nil, fmt.Errorf("forge: merge signing key: %w", err)
	}
	key := []byte(strings.TrimSpace(string(body)))
	if len(key) < mergeSigningKeyMinBytes {
		return nil, fmt.Errorf("forge: merge signing key must be at least %d bytes", mergeSigningKeyMinBytes)
	}
	if strings.ContainsAny(string(key), " \t\r\n") {
		return nil, errors.New("forge: merge signing key must not contain whitespace")
	}
	return key, nil
}

// Bounds shared by the delivery contract.
const (
	mergeSigningKeyMinBytes   = 32
	maxPublicationTitleBytes  = 256
	maxEvidenceSummaryBytes   = 1000
	maxStatusDescriptionBytes = 140
	maxCommentBodyBytes       = 64 << 10
	maxRecordBytes            = 1 << 20
	// maxMergeRequestAge bounds how long before a merge a request may have been
	// issued. It is compared against the receipt's merge time, so later receipt
	// reconciliation still validates the original dispatch.
	maxMergeRequestAge = time.Hour
	// maxMergeRequestSkew bounds how far in the future, relative to the merge,
	// a request timestamp may be.
	maxMergeRequestSkew = 5 * time.Minute
)

var (
	digestPattern      = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	commitSHAPattern   = regexp.MustCompile(`^[0-9a-f]{40,64}$`)
	repositoryPattern  = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	operationIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	branchPattern      = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)
	accountPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@\[\]-]{0,127}$`)
)

func validateRepository(value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed != value {
		return "", errors.New("repository must not have surrounding whitespace")
	}
	if !repositoryPattern.MatchString(trimmed) || len(trimmed) > 200 {
		return "", fmt.Errorf("repository %q must be an owner/name identifier", value)
	}
	return trimmed, nil
}

func validateCommitSHA(field, value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if !commitSHAPattern.MatchString(trimmed) {
		return "", fmt.Errorf("%s must be a provider commit sha", field)
	}
	return trimmed, nil
}

func validateDigest(field, value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if !digestPattern.MatchString(trimmed) {
		return "", fmt.Errorf("%s must be a sha256:<hex> digest", field)
	}
	return trimmed, nil
}

func validateOperationID(value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if !operationIDPattern.MatchString(trimmed) {
		return "", fmt.Errorf("operation id %q must be a bounded identifier", value)
	}
	return trimmed, nil
}

func validateBranchName(field, value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	if len(trimmed) > 250 || !branchPattern.MatchString(trimmed) {
		return "", fmt.Errorf("%s %q is not a valid branch name", field, value)
	}
	return trimmed, nil
}

func validateAccountName(field, value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if !accountPattern.MatchString(trimmed) {
		return "", fmt.Errorf("%s %q must be a provider account name", field, value)
	}
	return trimmed, nil
}

func validateSingleLineText(field, value string, maxBytes int) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	if len(trimmed) > maxBytes {
		return "", fmt.Errorf("%s exceeds %d bytes", field, maxBytes)
	}
	if strings.ContainsAny(trimmed, "\x00\n\r\t") {
		return "", fmt.Errorf("%s must not contain control characters", field)
	}
	return trimmed, nil
}

func validateBoundedText(field, value string, maxBytes int) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	if len(trimmed) > maxBytes {
		return "", fmt.Errorf("%s exceeds %d bytes", field, maxBytes)
	}
	if strings.ContainsAny(trimmed, "\x00") {
		return "", fmt.Errorf("%s must not contain NUL", field)
	}
	return trimmed, nil
}

// validateHTTPURL accepts one absolute http(s) URL and refuses embedded
// credentials or control characters.
func validateHTTPURL(field, value string) (string, error) {
	if value != strings.TrimSpace(value) {
		return "", fmt.Errorf("%s must not have surrounding whitespace", field)
	}
	if len(value) > 2048 {
		return "", fmt.Errorf("%s exceeds 2048 bytes", field)
	}
	if strings.ContainsAny(value, "\x00\n\r\t") {
		return "", fmt.Errorf("%s must not contain control characters", field)
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", fmt.Errorf("%s must be an absolute http(s) URL", field)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("%s must use http or https", field)
	}
	if parsed.User != nil {
		return "", fmt.Errorf("%s must not embed credentials", field)
	}
	return value, nil
}

func validMergeMethod(value string) bool {
	switch value {
	case "merge", "squash", "rebase":
		return true
	default:
		return false
	}
}

// deterministicBranchName derives the one review branch for a change and
// revision. The same pair always produces the same branch; a new revision
// produces a new branch rather than moving a published one.
func deterministicBranchName(changeID, revision string) (string, error) {
	change, err := ValidateSelectorValue("change id", changeID)
	if err != nil {
		return "", err
	}
	revision, err = ValidateSelectorValue("revision", revision)
	if err != nil {
		return "", err
	}
	var slug strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(change) {
		valid := r >= 'a' && r <= 'z' || r >= '0' && r <= '9'
		if valid {
			if slug.Len() < maxBranchSlugBytes {
				slug.WriteRune(r)
				lastDash = false
			}
			continue
		}
		if !lastDash && slug.Len() > 0 && slug.Len() < maxBranchSlugBytes {
			slug.WriteByte('-')
			lastDash = true
		}
	}
	name := strings.Trim(strings.ToLower(slug.String()), "-")
	if name == "" {
		name = "change"
	}
	sum := sha256.Sum256([]byte("esf-forge-review-branch\x00" + change + "\x00" + revision))
	return "esf/change-" + name + "-" + hex.EncodeToString(sum[:8]), nil
}

const maxBranchSlugBytes = 40
