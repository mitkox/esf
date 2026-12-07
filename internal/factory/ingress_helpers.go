package factory

// The operator ingress helpers.
//
// `factory ci ingest` and `factory teams decision` are thin command shells over
// the same durable stores and lifecycle activities the worker registers. The
// helpers here own the two pieces a command must not re-implement: reading the
// review target a provider fact has to match, and constructing the lifecycle
// activity set with its configured delivery adapters.
//
// They add no new authority. A binding is a read-only projection of the change,
// triage and (when present) publication records, and the activity set is the
// one the lifecycle worker already builds.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/forge"
)

// LifecycleIngressBinding is the durable review target one ingress command must
// bind a provider fact to. It is derived from the change record, the captured
// triage record and the published review surface; an ingress command never
// accepts a review target from its payload.
type LifecycleIngressBinding struct {
	ChangeID   string `json:"change_id"`
	Provider   string `json:"provider,omitempty"`
	Repository string `json:"repository,omitempty"`
	BaseBranch string `json:"base_branch,omitempty"`
	// HeadSHA is the approved head the provider fact must name.
	HeadSHA string `json:"head_sha,omitempty"`
	// ArtifactDigest is the reviewed artifact digest.
	ArtifactDigest   string `json:"artifact_digest,omitempty"`
	SpecDigest       string `json:"spec_digest,omitempty"`
	PolicyDigest     string `json:"policy_digest,omitempty"`
	DeploymentTarget string `json:"deployment_target,omitempty"`

	// Published reports that a durable review-surface record exists. Both a
	// Teams card and a CI result bind to the published review head, so an
	// ingress command requires it.
	Published         bool      `json:"published"`
	PullRequestNumber int       `json:"pull_request_number,omitempty"`
	PullRequestURL    string    `json:"pull_request_url,omitempty"`
	TeamsNonce        string    `json:"teams_nonce,omitempty"`
	TeamsExpiresAt    time.Time `json:"teams_expires_at,omitempty"`
}

// ChatBinding projects the review target onto the exact binding a Teams card
// judge. The mapping is direct: the lifecycle sends the card with these values
// and re-checks them against its triage record when the decision is recorded.
func (b LifecycleIngressBinding) ChatBinding() chat.Binding {
	return chat.Binding{
		ChangeID:         b.ChangeID,
		ArtifactDigest:   b.ArtifactDigest,
		ApprovedHead:     b.HeadSHA,
		SpecHash:         b.SpecDigest,
		PolicyDigest:     b.PolicyDigest,
		DeploymentTarget: b.DeploymentTarget,
	}
}

// CIExpectation projects the review target onto the expectation the CI
// ingester compares a signed result against. The expected commit is required:
// without it a stale result could be accepted.
func (b LifecycleIngressBinding) CIExpectation(checkContext string) forge.CIExpectation {
	return forge.CIExpectation{
		Repository:   strings.TrimSpace(b.Repository),
		Commit:       strings.TrimSpace(b.HeadSHA),
		CheckContext: strings.TrimSpace(checkContext),
	}
}

// LoadLifecycleIngressBinding reads the current review binding of one change.
//
// The change supplies the repository, the triage record supplies the review
// head and digests, and the publication record (when it exists) is the review
// target of record. A publication that no longer describes the triage target is
// refused rather than silently preferring one of the two: a moved review target
// needs a new review.
func LoadLifecycleIngressBinding(artifactRoot, changeID string) (LifecycleIngressBinding, error) {
	changeID = strings.TrimSpace(changeID)
	if changeID == "" {
		return LifecycleIngressBinding{}, errors.New("lifecycle ingress: change id is required")
	}
	changes, err := NewChangeStore(artifactRoot)
	if err != nil {
		return LifecycleIngressBinding{}, err
	}
	change, err := changes.Load(changeID)
	if err != nil {
		return LifecycleIngressBinding{}, fmt.Errorf("lifecycle ingress: load change %s: %w", changeID, err)
	}
	if !change.HasLifecycle() {
		return LifecycleIngressBinding{}, fmt.Errorf("lifecycle ingress: change %s has no lifecycle record", changeID)
	}
	triageStore, err := newRiskTriageReader(artifactRoot)
	if err != nil {
		return LifecycleIngressBinding{}, err
	}
	triage, err := triageStore.Load(changeID)
	if err != nil {
		if errors.Is(err, ErrRiskTriageNotFound) {
			return LifecycleIngressBinding{}, fmt.Errorf("lifecycle ingress: change %s has no captured review target yet: %w", changeID, err)
		}
		return LifecycleIngressBinding{}, err
	}

	binding := LifecycleIngressBinding{
		ChangeID:         changeID,
		Repository:       strings.TrimSpace(change.Repository),
		HeadSHA:          strings.TrimSpace(triage.Head),
		ArtifactDigest:   strings.TrimSpace(triage.ArtifactDigest),
		SpecDigest:       strings.TrimSpace(triage.SpecDigest),
		PolicyDigest:     strings.TrimSpace(triage.PolicyDigest),
		DeploymentTarget: strings.TrimSpace(triage.DeploymentTarget),
	}

	publication, err := readLifecyclePublication(artifactRoot, changeID)
	switch {
	case err == nil:
	case errors.Is(err, ErrLifecyclePublicationNotFound):
		return binding, nil
	default:
		return LifecycleIngressBinding{}, err
	}
	binding.Published = true
	binding.Provider = strings.TrimSpace(publication.Provider)
	binding.BaseBranch = strings.TrimSpace(publication.BaseBranch)
	binding.PullRequestNumber = publication.PullRequestNumber
	binding.PullRequestURL = publication.PullRequestURL
	binding.TeamsNonce = publication.TeamsNonce
	binding.TeamsExpiresAt = publication.TeamsExpiresAt
	// The published record names the provider repository slug. The change
	// record may name the intake clone URL, so the publication is preferred
	// when it is present.
	if repository := strings.TrimSpace(publication.Repository); repository != "" {
		binding.Repository = repository
	}
	if publishedHead := strings.TrimSpace(publication.HeadSHA); publishedHead != "" {
		if binding.HeadSHA != "" && binding.HeadSHA != publishedHead {
			return LifecycleIngressBinding{}, fmt.Errorf("lifecycle ingress: the published review head %q is not the recorded review target %q; the review target moved", publishedHead, binding.HeadSHA)
		}
		binding.HeadSHA = publishedHead
	}
	if publishedDigest := strings.TrimSpace(publication.ArtifactDigest); publishedDigest != "" {
		if binding.ArtifactDigest != "" && binding.ArtifactDigest != publishedDigest {
			return LifecycleIngressBinding{}, fmt.Errorf("lifecycle ingress: the published artifact digest is not the captured artifact digest; the review target moved")
		}
		binding.ArtifactDigest = publishedDigest
	}
	return binding, nil
}

// LifecycleIngress is the lifecycle activity set one operator ingress command
// calls, together with the runtime resources the commands must release.
type LifecycleIngress struct {
	activities *ChangeLifecycleActivities
	runtime    *Runtime
}

// NewLifecycleIngress builds the lifecycle activity set for an ingress command.
//
// It is the same wiring the lifecycle worker registers, built without starting
// a worker: the configured forge, CI, outbox and Teams adapters are validated
// and read through their normal private-file loaders. A nil signaler is the
// documented durable poll-only path; the decision or CI result is stored before
// any transport is attempted, so a command never needs a live workflow.
func NewLifecycleIngress(ctx context.Context, cfg Config, signaler LifecycleSignaler) (*LifecycleIngress, error) {
	if !cfg.Lifecycle.Enabled {
		return nil, fmt.Errorf("lifecycle ingress: %w", ErrLifecycleDisabled)
	}
	runtime, err := NewRuntime(ctx, RuntimeOptions{Config: cfg})
	if err != nil {
		return nil, fmt.Errorf("lifecycle ingress: %w", err)
	}
	activities, err := runtime.LifecycleActivities(signaler)
	if err != nil {
		_ = runtime.Close(ctx)
		return nil, err
	}
	return &LifecycleIngress{activities: activities, runtime: runtime}, nil
}

// Activities returns the configured lifecycle activity set.
func (i *LifecycleIngress) Activities() *ChangeLifecycleActivities {
	if i == nil {
		return nil
	}
	return i.activities
}

// Close releases the runtime resources the ingress command borrowed.
func (i *LifecycleIngress) Close(ctx context.Context) error {
	if i == nil || i.runtime == nil {
		return nil
	}
	return i.runtime.Close(ctx)
}
