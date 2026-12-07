package factory

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/identity"
	"go.temporal.io/sdk/testsuite"
)

// The forge/CI/Teams wiring tests exercise the lifecycle's provider-facing
// activities against fakes at the provider boundary. The durable approval,
// triage and change stores are the real ones: what is under test is the
// mapping from a provider fact to factory authority, and the publication,
// CI-wait and writeback seams.

// ── Provider-boundary fakes ─────────────────────────────────────────────────

type fakeLifecycleForge struct {
	mu sync.Mutex

	provider forge.ForgeCapabilities
	name     string

	prPublications []forge.PullRequestPublication
	branchName     string
	prNumber       int
	prDraft        bool
	prPublishes    int
	promotions     int
	statuses       []forge.StatusPublication
	comments       []forge.CommentPublication
	writebacks     []forge.EvidenceWriteback
	reviews        []forge.Review
	permissions    map[string]forge.PermissionFact

	publishBranchErr   error
	publishPRErr       error
	statusErr          error
	readyForReviewErr  error
	readReviewsErr     error
	readPermissionErr  error
	writebackErr       error
	mergeCalls         int
	writebackPR        forge.PullRequest
	statusReceiptState forge.StatusState
}

func newFakeLifecycleForge() *fakeLifecycleForge {
	return &fakeLifecycleForge{
		name:        forge.ProviderGitHub,
		prNumber:    41,
		prDraft:     true,
		permissions: map[string]forge.PermissionFact{},
		provider: forge.ForgeCapabilities{
			PublishBranch: true, PublishPullRequest: true, ReadyForReview: true,
			PublishStatus: true, PublishComment: true, ReadReviews: true,
			ReadPermission: true, WritebackEvidence: true, Merge: true,
		},
	}
}

func (f *fakeLifecycleForge) Name() string { return f.name }

func (f *fakeLifecycleForge) Capabilities() forge.ForgeCapabilities { return f.provider }

func (f *fakeLifecycleForge) PublishBranch(_ context.Context, publication forge.BranchPublication) (forge.Branch, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.publishBranchErr != nil {
		return forge.Branch{}, f.publishBranchErr
	}
	f.prPublications = append(f.prPublications, forge.PullRequestPublication{})
	f.branchName = "esf/" + publication.ChangeID
	return forge.Branch{
		Provider: f.name, Repository: publication.Repository, Name: f.branchName,
		HeadSHA: publication.HeadSHA, BaseBranch: publication.BaseBranch,
	}, nil
}

func (f *fakeLifecycleForge) PublishPullRequest(_ context.Context, publication forge.PullRequestPublication) (forge.PullRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.publishPRErr != nil {
		return forge.PullRequest{}, f.publishPRErr
	}
	f.prPublishes++
	f.prPublications = append(f.prPublications, publication)
	f.prDraft = publication.Draft
	return forge.PullRequest{
		Provider: f.name, Repository: publication.Repository, Number: f.prNumber,
		URL:    "https://github.com/acme/service/pull/41",
		Branch: f.branchName, BaseBranch: publication.BaseBranch,
		HeadSHA: publication.HeadSHA, Draft: f.prDraft, State: "open",
		Created: f.prPublishes == 1, Existing: f.prPublishes > 1,
	}, nil
}

func (f *fakeLifecycleForge) ReadyForReview(_ context.Context, request forge.ReadyForReviewRequest) (forge.PullRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.readyForReviewErr != nil {
		return forge.PullRequest{}, f.readyForReviewErr
	}
	f.promotions++
	f.prDraft = false
	return forge.PullRequest{
		Provider: f.name, Repository: request.Repository, Number: request.PullRequestNumber,
		URL: "https://github.com/acme/service/pull/41", State: "open", Draft: false,
	}, nil
}

func (f *fakeLifecycleForge) PublishStatus(_ context.Context, publication forge.StatusPublication) (forge.StatusReceipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statuses = append(f.statuses, publication)
	if f.statusErr != nil {
		return forge.StatusReceipt{}, f.statusErr
	}
	state := publication.State
	if f.statusReceiptState != "" {
		state = f.statusReceiptState
	}
	return forge.StatusReceipt{
		Provider: f.name, Repository: publication.Repository, CommitSHA: publication.CommitSHA,
		Context: publication.Context, State: state, ObservedAt: time.Now().UTC(),
	}, nil
}

func (f *fakeLifecycleForge) PublishComment(_ context.Context, publication forge.CommentPublication) (forge.Comment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	existing := false
	for _, previous := range f.comments {
		if previous.Repository == publication.Repository &&
			previous.PullRequestNumber == publication.PullRequestNumber &&
			previous.OperationID == publication.OperationID {
			existing = true
			break
		}
	}
	if !existing {
		f.comments = append(f.comments, publication)
	}
	return forge.Comment{
		Provider: f.name, Repository: publication.Repository, ID: "comment-1",
		PullRequestNumber: publication.PullRequestNumber, Body: publication.Body,
		Existing: existing,
	}, nil
}

func (f *fakeLifecycleForge) ReadReviews(_ context.Context, query forge.ReviewQuery) ([]forge.Review, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.readReviewsErr != nil {
		return nil, f.readReviewsErr
	}
	out := make([]forge.Review, 0, len(f.reviews))
	for _, review := range f.reviews {
		if query.ExpectedHead != "" && review.HeadSHA == "" {
			review.HeadSHA = query.ExpectedHead
		}
		out = append(out, review)
	}
	return out, nil
}

func (f *fakeLifecycleForge) ReadPermission(_ context.Context, query forge.PermissionQuery) (forge.PermissionFact, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.readPermissionErr != nil {
		return forge.PermissionFact{}, f.readPermissionErr
	}
	if fact, ok := f.permissions[query.Actor]; ok {
		return fact, nil
	}
	return forge.PermissionFact{
		Provider: f.name, Repository: query.Repository, Actor: query.Actor,
		AccountType: ApprovalAccountUser, Permission: forge.PermissionWrite,
		Verified: true, MeetsRequirement: true,
	}, nil
}

func (f *fakeLifecycleForge) WritebackEvidence(_ context.Context, writeback forge.EvidenceWriteback) (forge.PullRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writebackErr != nil {
		return forge.PullRequest{}, f.writebackErr
	}
	f.writebacks = append(f.writebacks, writeback)
	return forge.PullRequest{
		Provider: f.name, Repository: writeback.Repository, Number: writeback.PullRequestNumber,
		HeadSHA: "head", State: "open", Body: "bundle " + writeback.BundleDigest,
	}, nil
}

func (f *fakeLifecycleForge) Merge(_ context.Context, request forge.MergeRequest) (forge.MergeReceipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mergeCalls++
	return forge.MergeReceipt{}, errors.New("lifecycle U6c must not dispatch a merge")
}

func (f *fakeLifecycleForge) statusPublishes() []forge.StatusPublication {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]forge.StatusPublication(nil), f.statuses...)
}

func (f *fakeLifecycleForge) commentPublishes() []forge.CommentPublication {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]forge.CommentPublication(nil), f.comments...)
}

func (f *fakeLifecycleForge) prPublicationCalls() []forge.PullRequestPublication {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]forge.PullRequestPublication, 0, len(f.prPublications))
	for _, publication := range f.prPublications {
		if publication.ChangeID != "" {
			out = append(out, publication)
		}
	}
	return out
}

func (f *fakeLifecycleForge) promotionCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.promotions
}

type fakeLifecycleChat struct {
	mu       sync.Mutex
	requests []chat.ApprovalRequest
	sentErr  error
}

func (f *fakeLifecycleChat) Name() string { return chat.ChannelTeams }

func (f *fakeLifecycleChat) Capabilities() chat.Capabilities {
	return chat.Capabilities{SendApprovalRequest: true, ReadDecision: true, VerifyCardAction: true}
}

func (f *fakeLifecycleChat) SendApprovalRequest(_ context.Context, request chat.ApprovalRequest) (chat.SentRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sentErr != nil {
		return chat.SentRequest{}, f.sentErr
	}
	f.requests = append(f.requests, request)
	return chat.SentRequest{
		Channel: chat.ChannelTeams, ConversationID: request.ConversationID,
		MessageID: "teams-message-1", Nonce: "teams-nonce", IssuedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}, nil
}

func (f *fakeLifecycleChat) VerifyAction(_ *http.Request, _ chat.Binding) (chat.VerifiedDecision, error) {
	return chat.VerifiedDecision{}, errors.New("not used in lifecycle activity tests")
}

func (f *fakeLifecycleChat) sentRequests() []chat.ApprovalRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]chat.ApprovalRequest(nil), f.requests...)
}

// ── Fixture ─────────────────────────────────────────────────────────────────

type lifecycleForgeFixture struct {
	*lifecycleFixture
	forge      *fakeLifecycleForge
	chat       *fakeLifecycleChat
	outbox     *forge.Outbox
	ci         *forge.CIIngester
	ciKey      []byte
	repository string
	delivery   LifecycleDeliveryOptions
}

func newLifecycleForgeFixture(t *testing.T, changeID, runID string) *lifecycleForgeFixture {
	t.Helper()
	base := newLifecycleFixture(t, changeID, runID)
	writeLifecycleRunManifest(t, base.artifacts, runID, base.successManifest())
	// The forge publication contract requires an owner/name repository. The
	// general lifecycle fixture is repository-agnostic, so this fixture gives
	// the change a publishable repository without touching its run identity.
	change, err := base.changes.Load(changeID)
	if err != nil {
		t.Fatalf("load fixture change: %v", err)
	}
	change.Repository = "acme/service"
	if err := base.changes.Save(change); err != nil {
		t.Fatalf("save publishable fixture change: %v", err)
	}
	// Record the enforceable tier and captured artifact digest exactly as the
	// post-gate evaluation does inside the workflow.
	if _, err := base.acts.EvaluateChangeRisk(context.Background(), LifecycleRiskInput{ChangeID: changeID, RunID: runID}); err != nil {
		t.Fatalf("evaluate lifecycle risk: %v", err)
	}

	fakeForge := newFakeLifecycleForge()
	outbox, err := forge.NewOutbox(forge.OutboxConfig{
		Provider:     forge.ProviderGitHub,
		ArtifactRoot: base.root,
		Policy:       forge.DefaultRetryPolicy(),
	})
	if err != nil {
		t.Fatalf("forge.NewOutbox: %v", err)
	}
	keyPath := filepath.Join(t.TempDir(), "ci.key")
	ciKey := []byte(strings.Repeat("k", 40))
	if err := os.WriteFile(keyPath, ciKey, 0o600); err != nil {
		t.Fatalf("write CI key: %v", err)
	}
	ingester, err := forge.NewCIIngester(forge.CIConfig{
		Provider:       "github-actions",
		ArtifactRoot:   base.root,
		SigningKeyFile: keyPath,
	})
	if err != nil {
		t.Fatalf("forge.NewCIIngester: %v", err)
	}

	fixture := &lifecycleForgeFixture{
		lifecycleFixture: base,
		forge:            fakeForge,
		chat:             &fakeLifecycleChat{},
		outbox:           outbox,
		ci:               ingester,
		ciKey:            ciKey,
		repository:       "acme/service",
	}
	fixture.delivery = LifecycleDeliveryOptions{
		Forge:               fakeForge,
		Chat:                fixture.chat,
		CI:                  ingester,
		CIReader:            ingester,
		Outbox:              outbox,
		StatusContext:       "esf/change-lifecycle",
		RequiredPermission:  PermissionWrite,
		CheckContext:        "esf/verified",
		TeamsConversationID: "conversation-1",
	}
	fixture.rebuildActs(t)
	return fixture
}

func (f *lifecycleForgeFixture) rebuildActs(t *testing.T) {
	t.Helper()
	acts, err := NewChangeLifecycleActivities(ChangeLifecycleActivitiesOptions{
		Changes:   f.changes,
		Actions:   f.actions,
		Artifacts: f.artifacts,
		Redactor:  NewRedactor(),
		Delivery:  f.delivery,
	})
	if err != nil {
		t.Fatalf("NewChangeLifecycleActivities: %v", err)
	}
	f.acts = acts
}

// withoutCI removes the CI surface, so a workflow test can focus on the
// publication/decision path.
func (f *lifecycleForgeFixture) withoutCI(t *testing.T) {
	t.Helper()
	f.delivery.CI = nil
	f.delivery.CIReader = nil
	f.rebuildActs(t)
}

func (f *lifecycleForgeFixture) input() LifecycleWorkflowInput {
	in := f.lifecycleFixture.input()
	in.BaseBranch = "main"
	in.PollInterval = time.Minute
	in.CITimeout = 5 * time.Minute
	return in
}

func (f *lifecycleForgeFixture) publish(t *testing.T) LifecyclePublicationOutput {
	t.Helper()
	out, err := f.acts.PublishReviewSurface(context.Background(), LifecyclePublicationInput{
		ChangeID:   f.changeID,
		RunID:      f.runID,
		BaseBranch: "main",
	})
	if err != nil {
		t.Fatalf("PublishReviewSurface: %v", err)
	}
	return out
}

func (f *lifecycleForgeFixture) advanceToReview(t *testing.T) {
	t.Helper()
	if _, err := f.acts.StartImplementation(context.Background(), LifecycleStartInput{
		ChangeID: f.changeID,
		RunID:    f.runID,
		Reason:   "test activation",
	}); err != nil {
		t.Fatalf("start implementation: %v", err)
	}
	if _, err := f.acts.AdvanceLifecycle(context.Background(), LifecycleAdvanceInput{
		ChangeID: f.changeID,
		Path:     []ChangeState{LifecycleImplementing, LifecycleVerifying, LifecycleReview},
		Actor:    LifecycleSystemActor,
		Reason:   "test review gate",
	}); err != nil {
		t.Fatalf("advance to review: %v", err)
	}
}

func (f *lifecycleForgeFixture) publicationRecord(t *testing.T) LifecyclePublicationRecord {
	t.Helper()
	record, err := readLifecyclePublication(f.root, f.changeID)
	if err != nil {
		t.Fatalf("read lifecycle publication: %v", err)
	}
	return record
}

func (f *lifecycleForgeFixture) reviewFor(actor string, decision forge.ReviewDecision) forge.Review {
	return forge.Review{
		Provider: forge.ProviderGitHub, Repository: f.repository, PullRequestNumber: f.forge.prNumber,
		ReviewID: "review-" + actor, Actor: actor, AccountType: ApprovalAccountUser,
		Permission: forge.PermissionWrite, PermissionVerified: true,
		HeadSHA: testSHA, Decision: decision, SubmittedAt: time.Now().UTC(), Verified: true,
	}
}

func (f *lifecycleForgeFixture) chatDecision(t *testing.T, actor string) chat.VerifiedDecision {
	t.Helper()
	triage, err := f.triage.Load(f.changeID)
	if err != nil {
		t.Fatalf("load triage: %v", err)
	}
	now := time.Now().UTC()
	return chat.VerifiedDecision{
		Channel:  chat.ChannelTeams,
		Decision: chat.DecisionApprove,
		Binding: chat.Binding{
			ChangeID:         f.changeID,
			ArtifactDigest:   triage.ArtifactDigest,
			ApprovedHead:     triage.Head,
			SpecHash:         triage.SpecDigest,
			PolicyDigest:     triage.PolicyDigest,
			DeploymentTarget: triage.DeploymentTarget,
		},
		Nonce: "teams-nonce", Actor: identity.Actor{ID: actor, Source: identity.SourceForge, Verified: true},
		AccountType: chat.AccountTypeUser, RepositoryPermissionVerified: false,
		IssuedAt: now, ExpiresAt: now.Add(time.Hour), VerifiedAt: now,
	}
}

// ── Publication ─────────────────────────────────────────────────────────────

func TestLifecyclePublicationIsIdempotentAndBindsDigests(t *testing.T) {
	fixture := newLifecycleForgeFixture(t, "change-publish", "run-publish")

	first := fixture.publish(t)
	second := fixture.publish(t)
	if !first.Configured || !second.Configured {
		t.Fatal("configured forge adapter was reported as unconfigured")
	}
	if first.PullRequestNumber <= 0 || second.PullRequestNumber != first.PullRequestNumber {
		t.Fatalf("pull request numbers = %d, %d", first.PullRequestNumber, second.PullRequestNumber)
	}
	if first.Branch == "" || second.Branch != first.Branch {
		t.Fatalf("branch names = %q, %q", first.Branch, second.Branch)
	}

	calls := fixture.forge.prPublicationCalls()
	if len(calls) != 2 {
		t.Fatalf("provider publication calls = %d, want 2 idempotent calls", len(calls))
	}
	triage, err := fixture.triage.Load(fixture.changeID)
	if err != nil {
		t.Fatalf("load triage: %v", err)
	}
	expectedEvidence, err := lifecycleRunEvidenceDigest(fixture.artifacts, fixture.runID)
	if err != nil {
		t.Fatalf("run evidence digest: %v", err)
	}
	for _, call := range calls {
		if call.ArtifactDigest != triage.ArtifactDigest {
			t.Fatalf("publication artifact digest = %q, want %q", call.ArtifactDigest, triage.ArtifactDigest)
		}
		if call.RunEvidenceDigest != expectedEvidence {
			t.Fatalf("publication run evidence digest = %q, want %q", call.RunEvidenceDigest, expectedEvidence)
		}
		if call.HeadSHA != triage.Head {
			t.Fatalf("publication head = %q, want %q", call.HeadSHA, triage.Head)
		}
		if !call.Draft {
			t.Fatal("the first publication must create a draft pull request")
		}
		if !strings.Contains(call.EvidenceSummary, triage.ArtifactDigest) || !strings.Contains(call.EvidenceSummary, expectedEvidence) {
			t.Fatalf("pull request evidence summary does not name both digests: %q", call.EvidenceSummary)
		}
	}

	comments := fixture.forge.commentPublishes()
	if len(comments) != 1 {
		t.Fatalf("evidence comments = %d, want one idempotent comment", len(comments))
	}
	if !strings.Contains(comments[0].Body, triage.ArtifactDigest) || !strings.Contains(comments[0].Body, expectedEvidence) {
		t.Fatalf("evidence comment does not name both digests: %q", comments[0].Body)
	}
	record := fixture.publicationRecord(t)
	if record.HeadSHA != triage.Head || record.ArtifactDigest != triage.ArtifactDigest ||
		record.RunEvidenceDigest != expectedEvidence || record.PullRequestNumber != first.PullRequestNumber {
		t.Fatalf("publication record = %+v", record)
	}
}

func TestLifecyclePublicationUsesThePendingRequiredStatus(t *testing.T) {
	fixture := newLifecycleForgeFixture(t, "change-status", "run-status")
	fixture.publish(t)

	entries, err := fixture.outbox.Entries()
	if err != nil {
		t.Fatalf("outbox entries: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("publication did not enqueue a status writeback")
	}
	for _, entry := range entries {
		if entry.Publication.Context != "esf/change-lifecycle" {
			t.Fatalf("status context = %q", entry.Publication.Context)
		}
		if entry.Publication.State != forge.StatusPending {
			t.Fatalf("status state = %q, want pending; U6c may not clear the merge gate", entry.Publication.State)
		}
		if !entry.Delivered {
			t.Fatalf("due status entry was not delivered: %+v", entry)
		}
	}
	statuses := fixture.forge.statusPublishes()
	if len(statuses) != 1 || statuses[0].State != forge.StatusPending {
		t.Fatalf("provider status publications = %+v", statuses)
	}
}

func TestLifecyclePublicationPromotesDraftOnlyWhenAsked(t *testing.T) {
	fixture := newLifecycleForgeFixture(t, "change-promote", "run-promote")
	fixture.publish(t)

	if calls := fixture.forge.promotionCalls(); calls != 0 {
		t.Fatalf("publication promoted the draft before a decision: %d", calls)
	}
	promoted, err := fixture.acts.PromoteReviewPullRequest(context.Background(), LifecyclePromoteInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("PromoteReviewPullRequest: %v", err)
	}
	if !promoted.Configured || !promoted.Promoted {
		t.Fatalf("promotion output = %+v", promoted)
	}
	if fixture.forge.promotionCalls() != 1 {
		t.Fatalf("promotion calls = %d, want 1", fixture.forge.promotionCalls())
	}
	record := fixture.publicationRecord(t)
	if !record.Promoted || record.PromotedAt.IsZero() {
		t.Fatalf("promotion was not recorded: %+v", record)
	}
	// A retried promotion is idempotent and does not contact the provider twice.
	if _, err := fixture.acts.PromoteReviewPullRequest(context.Background(), LifecyclePromoteInput{ChangeID: fixture.changeID}); err != nil {
		t.Fatalf("second PromoteReviewPullRequest: %v", err)
	}
	if fixture.forge.promotionCalls() != 1 {
		t.Fatalf("idempotent promotion contacted the provider %d times", fixture.forge.promotionCalls())
	}
}

func TestLifecyclePublicationRefusesAMovedHead(t *testing.T) {
	fixture := newLifecycleForgeFixture(t, "change-head", "run-head")
	fixture.publish(t)

	// Simulate the review target moving: the triage record now names another
	// head, but the published change was reviewed at the old one.
	fixture.writeTriage(t, func(triage *RiskTriageRecord) {
		triage.Head = "ffffffffffffffffffffffffffffffffffffffff"
	})
	if _, err := fixture.acts.PublishReviewSurface(context.Background(), LifecyclePublicationInput{
		ChangeID: fixture.changeID, RunID: fixture.runID, BaseBranch: "main",
	}); err == nil {
		t.Fatal("publication accepted a head that no longer matches the published review target")
	}
	if fixture.forge.promotionCalls() != 0 {
		t.Fatal("a moved head was promoted")
	}
}

func TestLifecycleFailedWritebackLeavesFactoryTruthUnchanged(t *testing.T) {
	fixture := newLifecycleForgeFixture(t, "change-writeback", "run-writeback")
	fixture.advanceToReview(t)
	fixture.forge.statusErr = errors.New("provider 503: status write failed")

	before := fixture.state(t)
	out, err := fixture.acts.PublishReviewSurface(context.Background(), LifecyclePublicationInput{
		ChangeID: fixture.changeID, RunID: fixture.runID, BaseBranch: "main",
	})
	if err != nil {
		t.Fatalf("a failed status writeback must not fail publication: %v", err)
	}
	if out.WritebackDelivered {
		t.Fatal("writeback reported delivered after a provider failure")
	}
	if got := fixture.state(t); got != before {
		t.Fatalf("failed writeback changed factory truth: %q -> %q", before, got)
	}
	entries, err := fixture.outbox.Pending()
	if err != nil {
		t.Fatalf("pending outbox entries: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("failed writeback was not retained in the durable outbox")
	}
	if entries[0].Attempts == 0 {
		t.Fatal("failed writeback did not record an attempt")
	}
}

func TestLifecyclePublicationFailureRedactsCredentialMaterial(t *testing.T) {
	fixture := newLifecycleForgeFixture(t, "change-secret", "run-secret")
	const secret = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
	fixture.forge.publishPRErr = errors.New("provider rejected token " + secret)

	_, err := fixture.acts.PublishReviewSurface(context.Background(), LifecyclePublicationInput{
		ChangeID: fixture.changeID, RunID: fixture.runID, BaseBranch: "main",
	})
	if err == nil {
		t.Fatal("publication accepted a provider failure")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("publication error leaked a credential: %v", err)
	}
	if strings.Contains(err.Error(), secret[4:20]) {
		t.Fatalf("publication error leaked a credential fragment: %v", err)
	}
}

// ── CI ingestion and readback ───────────────────────────────────────────────

func (f *lifecycleForgeFixture) signedCIResult(commit string, conclusion forge.CIConclusion) forge.SignedCIResult {
	result := forge.CIResult{
		Provider: "github-actions", Repository: f.repository, RunID: "ci-run-1",
		Commit: commit, CheckContext: "esf/verified", Conclusion: conclusion,
		Actor: "ci-bot", ObservedAt: time.Now().UTC(),
	}
	signed, err := forge.SignCIResult(f.ciKey, result)
	if err != nil {
		panic(err)
	}
	return signed
}

func TestLifecycleCIReadReportsCurrentStaleAndPending(t *testing.T) {
	fixture := newLifecycleForgeFixture(t, "change-ci", "run-ci")

	// No result yet: pending.
	read, err := fixture.acts.ReadCIResult(context.Background(), LifecycleCIReadInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("ReadCIResult: %v", err)
	}
	if !read.Configured || read.State != LifecycleCIStatePending {
		t.Fatalf("empty CI store = %+v, want pending", read)
	}

	// A result for the current head is current.
	if _, err := fixture.ci.Ingest(context.Background(), forge.CIExpectation{Repository: fixture.repository, Commit: testSHA, CheckContext: "esf/verified"}, fixture.signedCIResult(testSHA, forge.CIConclusionSuccess)); err != nil {
		t.Fatalf("ingest current result: %v", err)
	}
	read, err = fixture.acts.ReadCIResult(context.Background(), LifecycleCIReadInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("ReadCIResult: %v", err)
	}
	if read.State != LifecycleCIStateSuccess || read.Commit != testSHA {
		t.Fatalf("current CI read = %+v", read)
	}

	// A green result on another commit is stale, never current.
	fixture.writeTriage(t, func(triage *RiskTriageRecord) {
		triage.Head = "ffffffffffffffffffffffffffffffffffffffff"
	})
	read, err = fixture.acts.ReadCIResult(context.Background(), LifecycleCIReadInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("ReadCIResult: %v", err)
	}
	if read.State != LifecycleCIStateStale {
		t.Fatalf("stale CI read = %+v", read)
	}
}

func TestLifecycleCIIngestionSeamRefusesUnsignedAndStale(t *testing.T) {
	fixture := newLifecycleForgeFixture(t, "change-ci-ingest", "run-ci-ingest")

	unsigned := forge.SignedCIResult{Result: forge.CIResult{
		Provider: "github-actions", Repository: fixture.repository, RunID: "ci-run-2",
		Commit: testSHA, CheckContext: "esf/verified", Conclusion: forge.CIConclusionSuccess,
		Actor: "ci-bot", ObservedAt: time.Now().UTC(),
	}}
	out, err := fixture.acts.IngestCIResult(context.Background(), LifecycleCIIngestInput{
		ChangeID: fixture.changeID, Result: unsigned,
	})
	if err != nil {
		t.Fatalf("IngestCIResult (unsigned): %v", err)
	}
	if out.Accepted || out.State != LifecycleCIStateUnsigned {
		t.Fatalf("unsigned ingestion = %+v, want refused as unsigned", out)
	}

	stale := fixture.signedCIResult("ffffffffffffffffffffffffffffffffffffffff", forge.CIConclusionSuccess)
	out, err = fixture.acts.IngestCIResult(context.Background(), LifecycleCIIngestInput{
		ChangeID: fixture.changeID, Result: stale,
	})
	if err != nil {
		t.Fatalf("IngestCIResult (stale): %v", err)
	}
	if out.Accepted || out.State != LifecycleCIStateStale {
		t.Fatalf("stale ingestion = %+v, want refused as stale", out)
	}
	if records, err := fixture.ci.ListRecords(); err != nil || len(records) != 0 {
		t.Fatalf("refused CI results were stored: records=%v err=%v", records, err)
	}
}

// ── Approval mapping ────────────────────────────────────────────────────────

func TestLifecycleVerifiedForgeReviewBecomesADurableApproval(t *testing.T) {
	fixture := newLifecycleForgeFixture(t, "change-review", "run-review")
	fixture.advanceToReview(t)
	fixture.publish(t)
	fixture.forge.reviews = []forge.Review{fixture.reviewFor("bob", forge.ReviewApprove)}

	polled, err := fixture.acts.PollReviewDecisions(context.Background(), LifecycleDecisionPollInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("PollReviewDecisions: %v", err)
	}
	if !polled.Configured || len(polled.ApprovalIDs) != 1 {
		t.Fatalf("polled decisions = %+v", polled)
	}
	approval, err := fixture.approvals.Load(fixture.changeID, polled.ApprovalIDs[0])
	if err != nil {
		t.Fatalf("load mapped approval: %v", err)
	}
	triage, err := fixture.triage.Load(fixture.changeID)
	if err != nil {
		t.Fatalf("load triage: %v", err)
	}
	if approval.Actor.ID != "bob" || approval.Channel != "forge" || approval.AccountType != ApprovalAccountUser {
		t.Fatalf("mapped approval actor/channel = %+v", approval)
	}
	if !approval.PermissionVerified || approval.Permission != PermissionWrite {
		t.Fatalf("mapped approval permission = %q verified=%v", approval.Permission, approval.PermissionVerified)
	}
	if approval.ArtifactDigest != triage.ArtifactDigest || approval.ApprovedHead != triage.Head ||
		approval.PolicyDigest != triage.PolicyDigest || approval.Tier != triage.Enforced.Tier {
		t.Fatalf("mapped approval binding = %+v (triage %+v)", approval, triage)
	}

	// A second poll for the same review converges instead of recording a
	// second single-use approval.
	polled, err = fixture.acts.PollReviewDecisions(context.Background(), LifecycleDecisionPollInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("second PollReviewDecisions: %v", err)
	}
	if len(polled.ApprovalIDs) != 1 || polled.ApprovalIDs[0] != approval.ApprovalID {
		t.Fatalf("second poll = %+v, want the same approval id", polled)
	}
	if views, err := ReadApprovalViews(fixture.root, fixture.changeID); err != nil || len(views) != 1 {
		t.Fatalf("approval views = %v, err=%v", views, err)
	}
}

func TestLifecycleForgeReviewsThatCannotApproveAreRefused(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*forge.Review)
	}{
		{name: "bot", mutate: func(r *forge.Review) {
			r.AccountType = ApprovalAccountBot
			r.Verified = false
			r.UnverifiedReason = "bot account"
		}},
		{name: "unverified", mutate: func(r *forge.Review) {
			r.Verified = false
			r.UnverifiedReason = "provider did not verify the actor"
		}},
		{name: "read-only", mutate: func(r *forge.Review) {
			r.Permission = PermissionRead
		}},
		{name: "stale-head", mutate: func(r *forge.Review) {
			r.HeadSHA = "ffffffffffffffffffffffffffffffffffffffff"
		}},
		{name: "superseded", mutate: func(r *forge.Review) {
			r.Superseded = true
		}},
		{name: "comment", mutate: func(r *forge.Review) {
			r.Decision = forge.ReviewComment
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newLifecycleForgeFixture(t, "change-refuse", "run-refuse")
			fixture.advanceToReview(t)
			fixture.publish(t)
			review := fixture.reviewFor("mallory", forge.ReviewApprove)
			tc.mutate(&review)
			fixture.forge.reviews = []forge.Review{review}
			// A read-only fact must also defeat a review that claims Verified.
			fixture.forge.permissions["mallory"] = forge.PermissionFact{
				Provider: forge.ProviderGitHub, Repository: fixture.repository, Actor: "mallory",
				AccountType: ApprovalAccountUser, Permission: forge.PermissionRead,
				Verified: true, MeetsRequirement: false,
			}

			polled, err := fixture.acts.PollReviewDecisions(context.Background(), LifecycleDecisionPollInput{ChangeID: fixture.changeID})
			if err != nil {
				t.Fatalf("PollReviewDecisions: %v", err)
			}
			if len(polled.ApprovalIDs) != 0 {
				t.Fatalf("a %s review was mapped to an approval: %+v", tc.name, polled)
			}
			views, err := ReadApprovalViews(fixture.root, fixture.changeID)
			if err != nil {
				t.Fatalf("approval views: %v", err)
			}
			if len(views) != 0 {
				t.Fatalf("a %s review produced a durable approval record: %+v", tc.name, views)
			}
		})
	}
}

func TestLifecycleTeamsDecisionRequiresForgeResolvedPermission(t *testing.T) {
	fixture := newLifecycleForgeFixture(t, "change-teams", "run-teams")
	fixture.advanceToReview(t)
	fixture.publish(t)
	decision := fixture.chatDecision(t, "carol")

	// The Teams adapter verifies the tenant and the human, not repository
	// permission. Here the forge says the linked login is read-only.
	fixture.forge.permissions["carol"] = forge.PermissionFact{
		Provider: forge.ProviderGitHub, Repository: fixture.repository, Actor: "carol",
		AccountType: ApprovalAccountUser, Permission: PermissionRead,
		Verified: true, MeetsRequirement: false,
	}
	refused, err := fixture.acts.RecordChatDecision(context.Background(), LifecycleChatDecisionInput{
		ChangeID: fixture.changeID, Decision: decision,
	})
	if err != nil {
		t.Fatalf("RecordChatDecision (read-only): %v", err)
	}
	if refused.Recorded || refused.ApprovalID != "" {
		t.Fatalf("Teams decision with unverified repository permission was recorded: %+v", refused)
	}
	if views, err := ReadApprovalViews(fixture.root, fixture.changeID); err != nil || len(views) != 0 {
		t.Fatalf("refused Teams decision produced an approval record: %v err=%v", views, err)
	}

	// Once the forge resolves write permission, the same decision maps to a
	// durable approval with the forge-verified permission.
	fixture.forge.permissions["carol"] = forge.PermissionFact{
		Provider: forge.ProviderGitHub, Repository: fixture.repository, Actor: "carol",
		AccountType: ApprovalAccountUser, Permission: PermissionWrite,
		Verified: true, MeetsRequirement: true,
	}
	accepted, err := fixture.acts.RecordChatDecision(context.Background(), LifecycleChatDecisionInput{
		ChangeID: fixture.changeID, Decision: decision,
	})
	if err != nil {
		t.Fatalf("RecordChatDecision (write): %v", err)
	}
	if !accepted.Recorded {
		t.Fatalf("Teams decision was not recorded: %+v", accepted)
	}
	approval, err := fixture.approvals.Load(fixture.changeID, accepted.ApprovalID)
	if err != nil {
		t.Fatalf("load Teams approval: %v", err)
	}
	if approval.Channel != chat.ChannelTeams || !approval.PermissionVerified ||
		approval.Permission != PermissionWrite || approval.Actor.ID != "carol" {
		t.Fatalf("mapped Teams approval = %+v", approval)
	}
}

func TestLifecycleTeamsDecisionBindingMismatchIsRefused(t *testing.T) {
	fixture := newLifecycleForgeFixture(t, "change-teams-stale", "run-teams-stale")
	fixture.advanceToReview(t)
	fixture.publish(t)
	decision := fixture.chatDecision(t, "dave")
	decision.Binding.ArtifactDigest = "sha256:another-artifact"

	out, err := fixture.acts.RecordChatDecision(context.Background(), LifecycleChatDecisionInput{
		ChangeID: fixture.changeID, Decision: decision,
	})
	if err != nil {
		t.Fatalf("RecordChatDecision: %v", err)
	}
	if out.Recorded {
		t.Fatal("a Teams card for another artifact was recorded as an approval")
	}
}

// ── Workflow integration ────────────────────────────────────────────────────

func TestLifecycleWorkflowPublishesBeforeTheDecision(t *testing.T) {
	fixture := newLifecycleForgeFixture(t, "change-wf-forge", "run-wf-forge")
	fixture.withoutCI(t)
	fixture.forge.reviews = []forge.Review{fixture.reviewFor("bob", forge.ReviewApprove)}

	env := fixture.newWorkflowEnv()
	fixture.mockChildSucceeds(t, env)
	result, err := fixture.run(env, fixture.input())
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleMergeReady {
		t.Fatalf("result state = %q, want MERGE_READY (detail: %s)", result.State, result.Detail)
	}
	record := fixture.publicationRecord(t)
	if record.PullRequestNumber != fixture.forge.prNumber {
		t.Fatalf("workflow publication record = %+v", record)
	}
	if !record.Promoted {
		t.Fatal("the approved pull request was not promoted to ready-for-review")
	}
	if fixture.forge.mergeCalls != 0 {
		t.Fatalf("the lifecycle workflow dispatched %d merge call(s)", fixture.forge.mergeCalls)
	}
	// The required merge-gate status stays pending until U7 clears it.
	for _, status := range fixture.forge.statusPublishes() {
		if status.State != forge.StatusPending {
			t.Fatalf("lifecycle published a %q status; only U7 may clear the merge gate", status.State)
		}
	}
}

func TestLifecycleWorkflowCITimeoutEndsNeedsHuman(t *testing.T) {
	fixture := newLifecycleForgeFixture(t, "change-wf-ci", "run-wf-ci")

	env := fixture.newWorkflowEnv()
	fixture.mockChildSucceeds(t, env)
	in := fixture.input()
	in.CITimeout = 5 * time.Minute
	in.PollInterval = time.Minute
	result, err := fixture.run(env, in)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleNeedsHuman {
		t.Fatalf("CI timeout ended as %q, want NEEDS_HUMAN (detail: %s)", result.State, result.Detail)
	}
	if !strings.Contains(strings.ToLower(result.Detail), "ci") {
		t.Fatalf("CI timeout detail does not name CI: %s", result.Detail)
	}
	if fixture.forge.mergeCalls != 0 {
		t.Fatal("a CI timeout dispatched a merge")
	}
}

// ── Bundle writeback seam ───────────────────────────────────────────────────

func TestLifecycleBundleDigestWritebackSeam(t *testing.T) {
	fixture := newLifecycleForgeFixture(t, "change-bundle", "run-bundle")
	fixture.publish(t)

	const bundle = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	out, err := fixture.acts.WritebackBundleDigest(context.Background(), LifecycleBundleWritebackInput{
		ChangeID: fixture.changeID, BundleDigest: bundle,
	})
	if err != nil {
		t.Fatalf("WritebackBundleDigest: %v", err)
	}
	if !out.Configured || !out.Written {
		t.Fatalf("bundle writeback = %+v", out)
	}
	if len(fixture.forge.writebacks) != 1 || fixture.forge.writebacks[0].BundleDigest != bundle {
		t.Fatalf("provider writebacks = %+v", fixture.forge.writebacks)
	}
	record := fixture.publicationRecord(t)
	if record.BundleDigest != bundle {
		t.Fatalf("bundle digest not recorded: %+v", record)
	}
}

// ── Workflow environment helper for published decisions ─────────────────────

func (f *lifecycleForgeFixture) newWorkflowEnv() *testsuite.TestWorkflowEnvironment {
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.RegisterWorkflow(ChangeLifecycleWorkflow)
	env.RegisterActivity(f.acts)
	return env
}

// ── Additional refusal and containment coverage ─────────────────────────────

func TestLifecycleTeamsDecisionBindingMismatchesAreRefused(t *testing.T) {
	mutations := []struct {
		name   string
		mutate func(*chat.VerifiedDecision)
	}{
		{"artifact", func(d *chat.VerifiedDecision) { d.Binding.ArtifactDigest = "sha256:other" }},
		{"head", func(d *chat.VerifiedDecision) { d.Binding.ApprovedHead = "ffffffffffffffffffffffffffffffffffffffff" }},
		{"policy", func(d *chat.VerifiedDecision) { d.Binding.PolicyDigest = "sha256:other-policy" }},
		{"spec", func(d *chat.VerifiedDecision) { d.Binding.SpecHash = "sha256:other-spec" }},
		{"target", func(d *chat.VerifiedDecision) { d.Binding.DeploymentTarget = "production" }},
	}
	for _, mutation := range mutations {
		t.Run(mutation.name, func(t *testing.T) {
			fixture := newLifecycleForgeFixture(t, "change-binding", "run-binding")
			fixture.advanceToReview(t)
			fixture.publish(t)
			if mutation.name == "target" {
				fixture.writeTriage(t, func(triage *RiskTriageRecord) {
					triage.DeploymentTarget = "staging"
				})
			}
			decision := fixture.chatDecision(t, "erin")
			mutation.mutate(&decision)
			out, err := fixture.acts.RecordChatDecision(context.Background(), LifecycleChatDecisionInput{
				ChangeID: fixture.changeID, Decision: decision,
			})
			if err != nil {
				t.Fatalf("RecordChatDecision: %v", err)
			}
			if out.Recorded {
				t.Fatalf("a Teams card with a mismatched %s binding was recorded", mutation.name)
			}
		})
	}
}

func TestLifecycleDeliveryBuildsNothingWhenDisabled(t *testing.T) {
	cfg := Default()
	cfg.Lifecycle.Enabled = false
	cfg.ForgeConnector.GitHub.Enabled = true
	cfg.ForgeConnector.GitHub.TokenFile = "/nonexistent/github.token"
	cfg.Chat.Teams.Enabled = true
	cfg.Chat.Teams.CredentialFile = "/nonexistent/teams.token"

	delivery, err := lifecycleDeliveryFromConfig(cfg, t.TempDir())
	if err != nil {
		t.Fatalf("a disabled lifecycle tried to build an adapter: %v", err)
	}
	if delivery.Forge != nil || delivery.Chat != nil || delivery.CI != nil || delivery.Outbox != nil {
		t.Fatalf("a disabled lifecycle built an adapter: %+v", delivery)
	}
}

func TestLifecyclePublicationFailureLeavesNoSecretInHistory(t *testing.T) {
	fixture := newLifecycleForgeFixture(t, "change-history-secret", "run-history-secret")
	const secret = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
	fixture.forge.publishPRErr = errors.New("provider rejected token " + secret)

	env := fixture.newWorkflowEnv()
	fixture.mockChildSucceeds(t, env)
	result, err := fixture.run(env, fixture.input())
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleNeedsHuman {
		t.Fatalf("publication failure ended as %q, want NEEDS_HUMAN", result.State)
	}
	if strings.Contains(result.Detail, secret) || strings.Contains(result.Detail, secret[4:20]) {
		t.Fatalf("workflow result leaked a credential: %s", result.Detail)
	}
	// Sweep every durable file the lifecycle wrote: neither the credential nor
	// a recognizable fragment may appear.
	err = filepath.WalkDir(fixture.root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() {
			return walkErr
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if strings.Contains(string(data), secret) || strings.Contains(string(data), secret[4:20]) {
			t.Fatalf("credential material was stored in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk durable lifecycle files: %v", err)
	}
}

func TestLifecycleWorkflowWaitsForCurrentCI(t *testing.T) {
	fixture := newLifecycleForgeFixture(t, "change-wf-ci-green", "run-wf-ci-green")
	if _, err := fixture.ci.Ingest(context.Background(), forge.CIExpectation{
		Repository:   fixture.repository,
		Commit:       testSHA,
		CheckContext: "esf/verified",
	}, fixture.signedCIResult(testSHA, forge.CIConclusionSuccess)); err != nil {
		t.Fatalf("ingest current CI result: %v", err)
	}
	fixture.forge.reviews = []forge.Review{fixture.reviewFor("bob", forge.ReviewApprove)}

	env := fixture.newWorkflowEnv()
	fixture.mockChildSucceeds(t, env)
	result, err := fixture.run(env, fixture.input())
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleMergeReady {
		t.Fatalf("result state = %q, want MERGE_READY (detail: %s)", result.State, result.Detail)
	}
	if !fixture.publicationRecord(t).Promoted {
		t.Fatal("CI-cleared, approved pull request was not promoted")
	}
}
