package factory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"

	"github.com/mitkox/esf/internal/agentharness"
	"github.com/mitkox/esf/internal/deploy"
	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/factoryartifacts"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/repository"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/verification"
)

type failingEvidenceFactory struct {
	artifacts.Factory
	fail string
}
type failingEvidenceStore struct {
	artifacts.Store
	fail string
}

func (f failingEvidenceFactory) ForRun(id string) (artifacts.Store, error) {
	s, err := f.Factory.ForRun(id)
	return failingEvidenceStore{s, f.fail}, err
}
func (s failingEvidenceStore) Write(path string, data []byte) error {
	if path == s.fail {
		return fmt.Errorf("disk full writing %s", path)
	}
	return s.Store.Write(path, data)
}

func TestActivitiesSurfaceEvidenceWriteFailures(t *testing.T) {
	for _, path := range []string{ArtifactAgentStdout, ArtifactAgentStderr, ArtifactAgentPrompt, ArtifactAgentResult, "verification/check.stdout", "verification/check.stderr", ArtifactVerificationResult} {
		t.Run(path, func(t *testing.T) {
			provider := sandbox.NewFake()
			sb, err := provider.Create(context.Background(), sandbox.Spec{})
			if err != nil {
				t.Fatal(err)
			}
			store, err := artifacts.NewLocal(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			harness, err := agentharness.NewGeneric(agentharness.Spec{Name: "test", Executable: "agent", Timeout: time.Minute})
			if err != nil {
				t.Fatal(err)
			}
			registry := agentharness.NewRegistry()
			if err := registry.Register(harness); err != nil {
				t.Fatal(err)
			}
			acts, err := NewActivities(ActivitiesOptions{
				Provider: provider, Repositories: repository.New(nil), Harnesses: registry,
				ArtifactFactory: failingEvidenceFactory{store, path}, Redactor: NewRedactor(),
				Profiles: verification.Profiles{Profiles: map[string]verification.Profile{"test": {Name: "test", Steps: []verification.Step{{ID: "check", Argv: []string{"true"}}}}}},
			})
			if err != nil {
				t.Fatal(err)
			}
			var evidence string
			if strings.HasPrefix(path, "verification") {
				out, err := acts.RunVerification(context.Background(), RunVerificationInput{RunID: "run-test", SandboxID: sb.ID(), Profile: "test", RepositoryDir: "/repo"})
				if err != nil {
					t.Fatalf("must not trigger execution retry: %v", err)
				}
				evidence = out.EvidenceError
			} else {
				out, err := acts.RunAgent(context.Background(), RunAgentInput{RunID: "run-test", SandboxID: sb.ID(), Harness: "test", RepositoryDir: "/repo", Prompt: "task", Timeout: time.Minute})
				if err != nil {
					t.Fatalf("must not trigger execution retry: %v", err)
				}
				evidence = out.EvidenceError
			}
			if !strings.Contains(evidence, "disk full") {
				t.Fatalf("storage error lost: %q", evidence)
			}
		})
	}
}

// ── U9 signed change evidence ───────────────────────────────────────────────

// writeLifecycleEvidenceKeyPair creates an owner-only Ed25519 PKCS#8 signing
// key and its published verification key. Key material stays in a temp dir and
// is never placed in a bundle or error.
func writeLifecycleEvidenceKeyPair(t *testing.T) (privatePath, publicPath string) {
	t.Helper()
	dir := t.TempDir()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	privatePath = filepath.Join(dir, "evidence-signing-key.pem")
	if err := os.WriteFile(privatePath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write signing key: %v", err)
	}
	publicKey, ok := privateKey.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("generated key is not Ed25519")
	}
	publicPEM, err := evidence.EncodePublicKeyPEM(publicKey)
	if err != nil {
		t.Fatalf("encode public key: %v", err)
	}
	publicPath = filepath.Join(dir, "evidence-public-key.pem")
	if err := os.WriteFile(publicPath, publicPEM, 0o600); err != nil {
		t.Fatalf("write public key: %v", err)
	}
	return privatePath, publicPath
}

// evidenceDeployFixture is a merge-and-deploy-capable lifecycle fixture with a
// signed evidence surface. The default provider merge fast-forwards, so the
// merged commit is the reviewed head; a test that needs a squash or rebase
// merge restores the merge fake's default, which observes another merge commit.
type evidenceDeployFixture struct {
	*deployFixture
	merge          *fakeMergeForge
	privateKeyPath string
	publicKeyPath  string
}

func newEvidenceDeployFixture(t *testing.T, changeID, runID string, mutate func(*LifecycleEvidenceOptions)) *evidenceDeployFixture {
	t.Helper()
	return newEvidenceDeployFixtureWithBinding(t, changeID, runID, nil, mutate)
}

// newEvidenceDeployFixtureWithBinding adds deploy-binding control, so a test
// can model a target with no deploy step or another completion class.
func newEvidenceDeployFixtureWithBinding(t *testing.T, changeID, runID string, mutateBinding func(*LifecycleDeployTarget), mutate func(*LifecycleEvidenceOptions)) *evidenceDeployFixture {
	t.Helper()
	base, mergeFake := newMergeForgeFixture(t, changeID, runID)
	mergeFake.setMergeFn(func(request forge.MergeRequest, fake *fakeMergeForge) (forge.MergeReceipt, error) {
		receipt := fake.receipt(request, false)
		// Fast-forward merge: the provider's merged revision is the reviewed
		// head, which U8 deploys.
		receipt.MergeCommit = request.ApprovedHead
		fake.setCandidate(func(candidate *forge.MergeCandidate) {
			candidate.Merged = true
			candidate.State = "merged"
			candidate.MergeCommit = request.ApprovedHead
			candidate.MergedBy = "factory"
		})
		return receipt, nil
	})
	fixture, fakeDeployer := attachDeploySurface(t, base, deploy.RollbackSafe, mutateBinding)
	setDeployTarget(t, fixture)
	fixture.allowAutoDeploy(t)
	now := time.Now().UTC()
	writeLifecycleVerificationResult(t, fixture.artifacts, runID, verification.Result{
		Profile: "default", Passed: true,
		StartedAt: now.Add(-time.Minute), CompletedAt: now,
		Steps: []verification.StepResult{{
			ID: "build", Description: "deterministic build", Argv: []string{"./build.sh"},
			Mandatory: true, StartedAt: now.Add(-time.Minute), CompletedAt: now,
			ExitCode: 0, Passed: true,
		}},
	})
	privatePath, publicPath := writeLifecycleEvidenceKeyPair(t)
	directory, err := ChangeEvidenceDir(fixture.root, true)
	if err != nil {
		t.Fatalf("ChangeEvidenceDir: %v", err)
	}
	options := &LifecycleEvidenceOptions{
		SigningKeyFile: privatePath,
		KeyRef:         "factory-evidence-test",
		Directory:      directory,
		RetentionDays:  365,
	}
	if mutate != nil {
		mutate(options)
	}
	fixture.delivery.Evidence = options
	fixture.rebuildActs(t)
	_ = fakeDeployer
	return &evidenceDeployFixture{
		deployFixture:  fixture,
		merge:          mergeFake,
		privateKeyPath: privatePath,
		publicKeyPath:  publicPath,
	}
}

// deployWithEvidence runs the lifecycle through merge and deploy with evidence
// resolved at intake.
func (f *evidenceDeployFixture) deployWithEvidence(t *testing.T) (LifecycleResult, error) {
	t.Helper()
	return f.deployWorkflowWith(t, func(in *LifecycleWorkflowInput) { in.EvidenceEnabled = true })
}

// requireVerifiedBundle verifies the written bundle offline and returns it.
func requireVerifiedBundle(t *testing.T, fixture *evidenceDeployFixture, change Change) evidence.Bundle {
	t.Helper()
	if change.Lifecycle == nil || change.Lifecycle.Evidence == nil {
		t.Fatal("the change records no signed evidence bundle")
	}
	if change.Lifecycle.Evidence.BundleDigest == "" || change.Lifecycle.Evidence.Path == "" || change.Lifecycle.Evidence.SignedAt == nil {
		t.Fatalf("change evidence incomplete: %+v", change.Lifecycle.Evidence)
	}
	if !filepath.IsAbs(change.Lifecycle.Evidence.Path) {
		t.Fatalf("bundle path is not absolute: %q", change.Lifecycle.Evidence.Path)
	}
	verdict, err := evidence.VerifyFile(change.Lifecycle.Evidence.Path, evidence.VerifyOptions{PublicKeyPath: fixture.publicKeyPath})
	if err != nil {
		t.Fatalf("offline bundle verification: %v", err)
	}
	if verdict.BundleDigest != change.Lifecycle.Evidence.BundleDigest {
		t.Fatalf("bundle digest %s != recorded %s", verdict.BundleDigest, change.Lifecycle.Evidence.BundleDigest)
	}
	if err := VerifyChangeEvidenceBinding(change, verdict); err != nil {
		t.Fatalf("signed bundle does not describe the change: %v", err)
	}
	if verdict.KeyRef != "factory-evidence-test" {
		t.Fatalf("bundle key ref = %q", verdict.KeyRef)
	}
	if change.Lifecycle.Evidence.KeyID != verdict.KeyID || change.Lifecycle.Evidence.KeyRef != verdict.KeyRef {
		t.Fatalf("change evidence key identity = %q/%q, want the signing key %q/%q",
			change.Lifecycle.Evidence.KeyID, change.Lifecycle.Evidence.KeyRef, verdict.KeyID, verdict.KeyRef)
	}
	data, err := os.ReadFile(change.Lifecycle.Evidence.Path)
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}
	var bundle evidence.Bundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		t.Fatalf("decode bundle: %v", err)
	}
	return bundle
}

func TestChangeEvidenceDeployedBundleVerifiesOffline(t *testing.T) {
	fixture := newEvidenceDeployFixture(t, "change-evidence-deployed", "run-evidence-deployed", nil)
	result, err := fixture.deployWithEvidence(t)
	if err != nil {
		t.Fatalf("lifecycle with evidence: %v", err)
	}
	if result.State != LifecycleDeployed {
		t.Fatalf("state = %q, want DEPLOYED (detail: %s)", result.State, result.Detail)
	}
	change := fixture.loadChange(t)
	bundle := requireVerifiedBundle(t, fixture, change)

	if bundle.Change.FinalState != evidence.FinalStateDeployed {
		t.Fatalf("bundle final state = %q", bundle.Change.FinalState)
	}
	if bundle.Merge == nil || bundle.Deploy == nil || bundle.Deploy.Status != evidence.DeploymentDeployed {
		t.Fatalf("authoritative merge/deploy records = %+v / %+v", bundle.Merge, bundle.Deploy)
	}
	if len(bundle.Approvals) == 0 {
		t.Fatal("bundle records no human approval")
	}
	if len(bundle.NonClaims) == 0 {
		t.Fatal("bundle records no explicit non-claims")
	}
	if len(bundle.Stages) < 2 || bundle.Stages[0].Stage != "INTAKE" || bundle.Stages[len(bundle.Stages)-1].Stage != "DEPLOYED" {
		t.Fatalf("stage timestamps = %+v", bundle.Stages)
	}
	for index := 1; index < len(bundle.Stages); index++ {
		if bundle.Stages[index].At.Before(bundle.Stages[index-1].At) {
			t.Fatalf("stage timestamps are not ordered: %+v", bundle.Stages)
		}
	}
	if result.EvidenceDigest != change.Lifecycle.Evidence.BundleDigest || result.EvidencePath != change.Lifecycle.Evidence.Path {
		t.Fatalf("workflow result evidence = %q %q", result.EvidenceDigest, result.EvidencePath)
	}

	// R36: the final signed-bundle digest is written back to the published
	// change, and the publication record keeps it durably.
	publication := fixture.publicationRecord(t)
	if publication.BundleDigest != change.Lifecycle.Evidence.BundleDigest || !publication.BundleWritten {
		t.Fatalf("publication bundle writeback = %+v", publication)
	}
	if len(fixture.forge.writebacks) == 0 || fixture.forge.writebacks[len(fixture.forge.writebacks)-1].BundleDigest != change.Lifecycle.Evidence.BundleDigest {
		t.Fatalf("forge evidence writebacks = %+v", fixture.forge.writebacks)
	}

	// The signed bundle is portable evidence: its attachment digests describe
	// stored files under the artifact root.
	if count, err := evidence.VerifyAttachments(bundle, fixture.root); err != nil {
		t.Fatalf("verify attachment digests: %v", err)
	} else if count == 0 || count != len(bundle.Attachments) {
		t.Fatalf("verified %d of %d attachments", count, len(bundle.Attachments))
	}
}

// TestChangeEvidenceSquashMergeSignsTheMergedRevision covers a provider that
// squashes the reviewed head into a new commit: the deploy must name that merge
// commit, while the bundle keeps the reviewed head as its result commit and the
// merge/approval binding. The signed bundle must verify offline.
func TestChangeEvidenceSquashMergeSignsTheMergedRevision(t *testing.T) {
	fixture := newEvidenceDeployFixture(t, "change-evidence-squash", "run-evidence-squash", nil)
	// The default merge fake models a provider merge that creates its own
	// commit (testMergeCommit), which differs from the reviewed head (testSHA).
	fixture.merge.setMergeFn(nil)
	result, err := fixture.deployWithEvidence(t)
	if err != nil {
		t.Fatalf("lifecycle with a squash merge: %v", err)
	}
	if result.State != LifecycleDeployed {
		t.Fatalf("state = %q, want DEPLOYED (detail: %s)", result.State, result.Detail)
	}
	change := fixture.loadChange(t)
	bundle := requireVerifiedBundle(t, fixture, change)

	// The reviewed head stays the captured result and the merge/approval
	// binding; the merge commit is the revision the provider created.
	if bundle.ResultCommit != testSHA {
		t.Fatalf("bundle result commit = %q, want the reviewed head %q", bundle.ResultCommit, testSHA)
	}
	if bundle.Merge == nil || bundle.Merge.Revision != testSHA || bundle.Merge.MergeCommit != testMergeCommit {
		t.Fatalf("bundle merge = %+v, want revision %q merged as %q", bundle.Merge, testSHA, testMergeCommit)
	}
	if bundle.Deploy == nil || bundle.Deploy.Status != evidence.DeploymentDeployed {
		t.Fatalf("bundle deploy = %+v, want a verified deployment", bundle.Deploy)
	}
	if bundle.Deploy.Revision != testMergeCommit || bundle.Deploy.ObservedRevision != testMergeCommit {
		t.Fatalf("bundle deploy revision/observed = %q/%q, want the merge commit %q",
			bundle.Deploy.Revision, bundle.Deploy.ObservedRevision, testMergeCommit)
	}
	triage, err := fixture.triage.Load(fixture.changeID)
	if err != nil {
		t.Fatalf("load triage: %v", err)
	}
	publication := fixture.publicationRecord(t)
	if bundle.Deploy.ArtifactDigest != triage.ArtifactDigest ||
		bundle.Deploy.EvidenceDigest != publication.RunEvidenceDigest ||
		bundle.Deploy.PolicyDigest != triage.PolicyDigest ||
		bundle.Deploy.Approver != deployApprover(triage) {
		t.Fatalf("bundle deploy bindings = %+v, want the merge artifact, run evidence, policy and approver", bundle.Deploy)
	}
	if bundle.Deploy.PriorRevision != testDeployPriorSHA {
		t.Fatalf("bundle deploy prior revision = %q, want the current prior deployment %q",
			bundle.Deploy.PriorRevision, testDeployPriorSHA)
	}
	records := fixture.deployReceipts(t)
	if len(records) != 1 || records[0].Revision != testMergeCommit ||
		records[0].Receipt == nil || records[0].Receipt.ObservedRevision != testMergeCommit {
		t.Fatalf("deploy receipts = %+v, want one verified deployment of the merge commit", records)
	}
}

func TestChangeEvidenceRolledBackBundleVerifies(t *testing.T) {
	fixture := newEvidenceDeployFixture(t, "change-evidence-rollback", "run-evidence-rollback", nil)
	fixture.fake.setDeployFn(func(request deploy.DeployRequest, _ *fakeDeployer) (deploy.DeploymentReceipt, error) {
		return failedDeploymentReceiptFor(request, deploy.FailureTargetError), deploy.ErrDeploymentFailed
	})
	result, err := fixture.deployWithEvidence(t)
	if err != nil {
		t.Fatalf("lifecycle with evidence: %v", err)
	}
	if result.State != LifecycleReconciling {
		t.Fatalf("state = %q, want RECONCILING until a linked revert is recorded (detail: %s)", result.State, result.Detail)
	}
	recorded, err := fixture.acts.RecordDeploymentRevert(context.Background(), LifecycleDeploymentRevertInput{
		ChangeID:       fixture.changeID,
		RevertRevision: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
		Actor:          "operator@example.org",
		Reason:         "reverted the merged change on the base branch",
	})
	if err != nil {
		t.Fatalf("RecordDeploymentRevert: %v", err)
	}
	if !recorded.Completed || recorded.State != LifecycleRolledBack {
		t.Fatalf("linked revert completion = %+v", recorded)
	}
	// The recovery completion activity writes the bundle itself: a rollback
	// completed outside the workflow still publishes its signed evidence.
	change := fixture.loadChange(t)
	if change.Lifecycle.Evidence == nil || change.Lifecycle.Evidence.BundleDigest == "" {
		t.Fatal("the recovery completion did not write the signed evidence bundle")
	}
	bundle := requireVerifiedBundle(t, fixture, change)
	if bundle.Change.FinalState != evidence.FinalStateRolledBack {
		t.Fatalf("bundle final state = %q", bundle.Change.FinalState)
	}
	if bundle.Rollback == nil || bundle.Rollback.Status != evidence.RollbackRestored {
		t.Fatalf("bundle rollback = %+v", bundle.Rollback)
	}
	if bundle.Deploy == nil || bundle.Deploy.Status == evidence.DeploymentDeployed {
		t.Fatalf("bundle deploy = %+v, want the failed deployment record", bundle.Deploy)
	}
	if restored := bundle.Rollback.ObservedRevision; restored != bundle.Deploy.PriorRevision {
		t.Fatalf("rollback observed %q, want the deploy prior revision %q", restored, bundle.Deploy.PriorRevision)
	}
}

func TestChangeEvidenceTamperFailsVerification(t *testing.T) {
	fixture := newEvidenceDeployFixture(t, "change-evidence-tamper", "run-evidence-tamper", nil)
	if _, err := fixture.deployWithEvidence(t); err != nil {
		t.Fatalf("lifecycle with evidence: %v", err)
	}
	change := fixture.loadChange(t)
	path := change.Lifecycle.Evidence.Path
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}
	tampered := bytes.Replace(data, []byte(`"final_state":"DEPLOYED"`), []byte(`"final_state":"MERGED_NO_DEPLOY"`), 1)
	if bytes.Equal(tampered, data) {
		t.Fatal("the tamper fixture did not change the signed document")
	}
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatalf("write tampered bundle: %v", err)
	}
	if _, err := evidence.VerifyFile(path, evidence.VerifyOptions{PublicKeyPath: fixture.publicKeyPath}); err == nil {
		t.Fatal("a tampered bundle verified")
	} else if !errors.Is(err, evidence.ErrTamperedBundle) {
		t.Fatalf("tamper error = %v, want ErrTamperedBundle", err)
	}
}

func TestChangeEvidenceKeyRotationVerifiesOldAndNew(t *testing.T) {
	first := newEvidenceDeployFixture(t, "change-evidence-key-old", "run-evidence-key-old", nil)
	if _, err := first.deployWithEvidence(t); err != nil {
		t.Fatalf("first lifecycle: %v", err)
	}
	second := newEvidenceDeployFixture(t, "change-evidence-key-new", "run-evidence-key-new", nil)
	if _, err := second.deployWithEvidence(t); err != nil {
		t.Fatalf("second lifecycle: %v", err)
	}
	oldChange := first.loadChange(t)
	newChange := second.loadChange(t)

	oldKey, err := evidence.LoadPublicKeys(first.publicKeyPath)
	if err != nil {
		t.Fatalf("load old public key: %v", err)
	}
	newKey, err := evidence.LoadPublicKeys(second.publicKeyPath)
	if err != nil {
		t.Fatalf("load new public key: %v", err)
	}
	ringData, err := evidence.EncodePublicKeyPEM(oldKey[0])
	if err != nil {
		t.Fatalf("encode old key: %v", err)
	}
	newPEM, err := evidence.EncodePublicKeyPEM(newKey[0])
	if err != nil {
		t.Fatalf("encode new key: %v", err)
	}
	ring := append(ringData, newPEM...)
	ringPath := filepath.Join(t.TempDir(), "verification-ring.pem")
	if err := os.WriteFile(ringPath, ring, 0o600); err != nil {
		t.Fatalf("write key ring: %v", err)
	}
	for name, change := range map[string]Change{"old": oldChange, "new": newChange} {
		if _, err := evidence.VerifyFile(change.Lifecycle.Evidence.Path, evidence.VerifyOptions{PublicKeyPath: ringPath}); err != nil {
			t.Fatalf("%s bundle did not verify with the rotated key ring: %v", name, err)
		}
	}
	// Retiring the old public key makes its bundles unverifiable by key id;
	// this is the documented revocation/rotation behavior.
	if _, err := evidence.VerifyFile(oldChange.Lifecycle.Evidence.Path, evidence.VerifyOptions{PublicKeyPath: second.publicKeyPath}); err == nil {
		t.Fatal("the old bundle verified with only the new key")
	} else if !errors.Is(err, evidence.ErrUnknownSigningKey) {
		t.Fatalf("old-key verification error = %v, want ErrUnknownSigningKey", err)
	}
}

func TestChangeEvidenceMissingSigningKeyBlocksCompletion(t *testing.T) {
	fixture := newEvidenceDeployFixture(t, "change-evidence-nokey", "run-evidence-nokey", func(options *LifecycleEvidenceOptions) {
		options.SigningKeyFile = "/nonexistent/evidence-signing-key.pem"
	})
	result, err := fixture.deployWithEvidence(t)
	if err == nil {
		t.Fatalf("a missing signing key completed the workflow: %+v", result)
	}
	if !strings.Contains(strings.ToLower(err.Error()), "signing key") {
		t.Fatalf("missing-key error = %v, want an actionable signing-key message", err)
	}
	if state := fixture.state(t); state != LifecycleReady {
		t.Fatalf("state = %q, want READY: the preflight must fail before implementation", state)
	}
	if _, statErr := os.Stat(filepath.Join(fixture.root, ChangeDirName, ChangeEvidenceDirName, fixture.changeID+".json")); !os.IsNotExist(statErr) {
		t.Fatalf("a bundle was written without a usable key: %v", statErr)
	}
}

func TestChangeEvidenceRejectsAdapterAcceptanceAndAIApproval(t *testing.T) {
	fixture := newEvidenceDeployFixture(t, "change-evidence-substitution", "run-evidence-substitution", nil)
	if _, err := fixture.deployWithEvidence(t); err != nil {
		t.Fatalf("lifecycle with evidence: %v", err)
	}
	bundle, err := fixture.acts.buildChangeEvidence(fixture.changeID)
	if err != nil {
		t.Fatalf("buildChangeEvidence: %v", err)
	}

	// An adapter's acceptance (a 2xx-shaped pending receipt) is not an
	// observed deployment: the DEPLOYED terminal state cannot carry it.
	accepted := bundle
	deployRecord := *bundle.Deploy
	deployRecord.Status = evidence.DeploymentPending
	deployRecord.ObservedRevision = ""
	deployRecord.ObservedGeneration = 0
	deployRecord.ObservedHealth = ""
	accepted.Deploy = &deployRecord
	if err := accepted.Validate(); err == nil {
		t.Fatal("an adapter acceptance was accepted as deployment evidence")
	}

	// An advisory AI review is not a human approval.
	ai := bundle
	ai.Approvals = nil
	ai.AgentReview = &evidence.AdvisoryReview{
		Reviewer:   "ai-reviewer",
		Findings:   []string{"looks good"},
		RecordedAt: time.Now().UTC(),
	}
	if err := ai.Validate(); err == nil {
		t.Fatal("an AI review satisfied the human approval requirement")
	}
}

func TestChangeEvidenceRecordsApprovedSpecHashAndDigestWriteback(t *testing.T) {
	fixture := newEvidenceDeployFixture(t, "change-evidence-spec", "run-evidence-spec", nil)
	// A spec-requiring enforceable decision with a recorded digest: the review
	// decision binds the spec hash the approver saw.
	specDigest := "sha256:" + strings.Repeat("c", 64)
	fixture.writeTriage(t, func(triage *RiskTriageRecord) {
		if triage.Enforced != nil {
			triage.Enforced.RequiresSpec = true
		}
		triage.SpecVersion = 1
		triage.SpecDigest = specDigest
	})
	if _, err := fixture.deployWithEvidence(t); err != nil {
		t.Fatalf("lifecycle with evidence: %v", err)
	}
	bundle, err := fixture.acts.buildChangeEvidence(fixture.changeID)
	if err != nil {
		t.Fatalf("buildChangeEvidence: %v", err)
	}
	if bundle.SpecHash != specDigest {
		t.Fatalf("bundle spec hash = %q, want %q", bundle.SpecHash, specDigest)
	}
	if len(bundle.Approvals) == 0 || bundle.Approvals[len(bundle.Approvals)-1].SpecHash != specDigest {
		t.Fatalf("approval records do not bind the approved spec hash: %+v", bundle.Approvals)
	}
	change := fixture.loadChange(t)
	publication := fixture.publicationRecord(t)
	if publication.BundleDigest != change.Lifecycle.Evidence.BundleDigest {
		t.Fatalf("final bundle digest was not written back: publication %q change %q", publication.BundleDigest, change.Lifecycle.Evidence.BundleDigest)
	}
}

func TestChangeEvidenceRedactsSecretShapedDeployDetail(t *testing.T) {
	fixture := newEvidenceDeployFixture(t, "change-evidence-secret", "run-evidence-secret", nil)
	if _, err := fixture.deployWithEvidence(t); err != nil {
		t.Fatalf("lifecycle with evidence: %v", err)
	}
	records := fixture.deployReceipts(t)
	if len(records) == 0 {
		t.Fatal("no deployment record")
	}
	record := records[len(records)-1]
	secret := "ghp_" + strings.Repeat("A", 24)
	record.Detail = "deploy refused: Authorization: Bearer " + secret
	if record.Receipt != nil {
		record.Receipt.Detail = "credential used: " + secret
	}
	if err := fixture.store.SaveDeployment(record); err != nil {
		t.Fatalf("SaveDeployment: %v", err)
	}
	bundle, err := fixture.acts.buildChangeEvidence(fixture.changeID)
	if err != nil {
		t.Fatalf("buildChangeEvidence: %v", err)
	}
	document, _, err := evidence.Sign(bundle, evidence.SignOptions{
		PrivateKeyPath: fixture.privateKeyPath,
		KeyRef:         "factory-evidence-test",
	})
	if err != nil {
		t.Fatalf("sign bundle: %v", err)
	}
	if bytes.Contains(document, []byte(secret)) {
		t.Fatal("a secret-shaped deploy detail reached the signed bundle")
	}
	if !bytes.Contains(document, []byte(evidence.RedactionMask)) {
		t.Fatal("the secret-shaped deploy detail was not redacted")
	}
}

func TestChangeEvidenceOlderSchemaIsRejected(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPath := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	bundle := evidence.Bundle{
		SchemaVersion: "esf.change-evidence/v0",
		Change: evidence.ChangeIdentity{
			ID: "change-old-schema", Repository: "acme/service", FinalState: evidence.FinalStateRejected,
		},
		WorkItem:       evidence.WorkItem{Kind: evidence.WorkItemForge, ID: "WI-1"},
		TaskHash:       strings.Repeat("a", 64),
		ArtifactDigest: "sha256:" + strings.Repeat("b", 64),
		BaselineCommit: strings.Repeat("1", 40),
		ResultCommit:   strings.Repeat("2", 40),
		Policy:         evidence.PolicyEvidence{Name: "standard", Digest: "sha256:" + strings.Repeat("c", 64)},
		Stages: []evidence.StageTimestamp{
			{Stage: "INTAKE", At: time.Now().UTC()},
			{Stage: "REJECTED", At: time.Now().UTC().Add(time.Second)},
		},
		NonClaims: evidence.DefaultNonClaims(),
	}
	if _, _, err := evidence.Sign(bundle, evidence.SignOptions{PrivateKeyPath: keyPath}); err == nil {
		t.Fatal("an older schema version was signed")
	} else if !errors.Is(err, evidence.ErrUnsupportedSchemaVersion) {
		t.Fatalf("older-schema error = %v, want ErrUnsupportedSchemaVersion", err)
	}
	if _, err := evidence.Marshal(bundle); err == nil {
		t.Fatal("an older schema version was marshaled")
	}
}

// assertPreCaptureEvidenceSkipped proves a pre-capture terminal state recorded a
// documented evidence limit instead of failing the workflow. The evidence is
// either a durable no-bundle reason (nothing could be captured) or a signed
// partial bundle whose only unavailable step is the provider writeback because
// the change ended before publication.
func assertPreCaptureEvidenceSkipped(t *testing.T, fixture *evidenceDeployFixture, result LifecycleResult, want ChangeState) {
	t.Helper()
	if result.State != want {
		t.Fatalf("state = %q, want %q (detail: %s)", result.State, want, result.Detail)
	}
	path, err := ChangeEvidencePath(fixture.root, fixture.changeID)
	if err != nil {
		t.Fatalf("ChangeEvidencePath: %v", err)
	}
	audit, err := ReadChangeAudit(fixture.root, fixture.changeID)
	if err != nil {
		t.Fatalf("ReadChangeAudit: %v", err)
	}
	if result.EvidenceDigest != "" {
		// The signed bundle exists and verifies; only the writeback to a
		// published change is unavailable before publication.
		if _, statErr := os.Stat(path); statErr != nil {
			t.Fatalf("a partial bundle was claimed but not written: %v", statErr)
		}
		verdict, err := evidence.VerifyFile(path, evidence.VerifyOptions{PublicKeyPath: fixture.publicKeyPath})
		if err != nil {
			t.Fatalf("partial bundle does not verify offline: %v", err)
		}
		if verdict.BundleDigest != result.EvidenceDigest {
			t.Fatalf("partial bundle digest %s != result %s", verdict.BundleDigest, result.EvidenceDigest)
		}
		found := false
		for _, entry := range audit {
			if entry.Action == AuditEvidence && entry.Outcome == "PARTIAL" {
				found = true
				if !strings.Contains(entry.Error, "before publication") {
					t.Fatalf("partial audit reason = %q, want the publication limit", entry.Error)
				}
			}
		}
		if !found {
			t.Fatalf("no durable evidence PARTIAL audit entry: %+v", audit)
		}
		return
	}
	if result.EvidencePath != "" {
		t.Fatalf("a pre-capture terminal state claimed an evidence path without a digest: %+v", result)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatalf("a pre-capture terminal state wrote a bundle: %v", statErr)
	}
	change := fixture.loadChange(t)
	if change.Lifecycle.Evidence != nil {
		t.Fatalf("a pre-capture terminal state recorded a bundle: %+v", change.Lifecycle.Evidence)
	}
	found := false
	for _, entry := range audit {
		if entry.Action != AuditEvidence || entry.Outcome != "SKIPPED" {
			continue
		}
		found = true
		if !strings.Contains(entry.Error, "before the post-gate artifact capture") {
			t.Fatalf("skip audit reason = %q, want the documented capture limit", entry.Error)
		}
	}
	if !found {
		t.Fatalf("no durable evidence SKIPPED audit entry: %+v", audit)
	}
}

// TestChangeEvidenceVerificationFailureSkipsTheBundle proves a run that fails
// deterministic verification (before the post-gate artifact capture) does not
// fail the workflow for missing evidence; the limit is recorded durably.
func TestChangeEvidenceVerificationFailureSkipsTheBundle(t *testing.T) {
	fixture := newEvidenceDeployFixture(t, "change-evidence-verify-fail", "run-evidence-verify-fail", nil)
	writeLifecycleRunManifest(t, fixture.artifacts, fixture.runID, RunManifest{
		RunID:              fixture.runID,
		ChangeID:           fixture.changeID,
		FactoryResult:      StateVerificationFailed,
		VerificationResult: OutcomeFailed,
		CleanupResult:      CleanupResult{Outcome: OutcomeSuccess, Verified: true},
	})
	env := fixture.newWorkflowEnv()
	env.OnWorkflow(SoftwareChangeWorkflow, mock.Anything, mock.Anything).Return(
		RunManifest{}, errors.New("verification failed: gates [build] did not pass"))
	in := fixture.input()
	in.EvidenceEnabled = true
	result, err := fixture.run(env, in)
	if err != nil {
		t.Fatalf("lifecycle workflow must not fail on the documented evidence limit: %v", err)
	}
	assertPreCaptureEvidenceSkipped(t, fixture, result, LifecycleVerificationFailed)
}

// TestChangeEvidenceCancellationSkipsTheBundle proves a cancellation before any
// post-gate artifact capture does not fail the workflow for missing evidence.
func TestChangeEvidenceCancellationSkipsTheBundle(t *testing.T) {
	fixture := newEvidenceDeployFixture(t, "change-evidence-cancel", "run-evidence-cancel", nil)
	// Model a cancellation before the post-gate artifact capture: the run never
	// reached the point where the captured patch digest is recorded.
	fixture.writeTriage(t, func(triage *RiskTriageRecord) { triage.ArtifactDigest = "" })
	env := fixture.newWorkflowEnv()
	env.OnWorkflow(SoftwareChangeWorkflow, mock.Anything, mock.Anything).After(10*time.Minute).Return(RunManifest{
		RunID: fixture.runID, ChangeID: fixture.changeID, FactoryResult: StateSucceeded,
	}, nil)
	env.RegisterDelayedCallback(func() { env.CancelWorkflow() }, time.Minute)
	in := fixture.input()
	in.EvidenceEnabled = true
	result, err := fixture.run(env, in)
	if err != nil {
		t.Fatalf("lifecycle workflow must not fail on the documented evidence limit: %v", err)
	}
	assertPreCaptureEvidenceSkipped(t, fixture, result, LifecycleCancelled)
}

func TestChangeEvidenceDisabledWritesNoBundle(t *testing.T) {
	fixture := newEvidenceDeployFixture(t, "change-evidence-off", "run-evidence-off", nil)
	// The evidence surface is configured, but the change was started while
	// evidence was disabled: the pre-U9 completion behavior is unchanged.
	result, err := fixture.deployWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle without evidence: %v", err)
	}
	if result.State != LifecycleDeployed || result.EvidenceDigest != "" {
		t.Fatalf("evidence-disabled result = %+v", result)
	}
	if change := fixture.loadChange(t); change.Lifecycle.Evidence != nil {
		t.Fatalf("evidence-disabled change recorded a bundle: %+v", change.Lifecycle.Evidence)
	}
	if _, statErr := os.Stat(filepath.Join(fixture.root, ChangeDirName, ChangeEvidenceDirName, fixture.changeID+".json")); !os.IsNotExist(statErr) {
		t.Fatalf("evidence-disabled lifecycle wrote a bundle: %v", statErr)
	}
}

// ── Retention and storage accounting ────────────────────────────────────────

func TestScanExpiredChangeEvidencePreviewAndApply(t *testing.T) {
	root := t.TempDir()
	evidenceDir := filepath.Join(root, ChangeDirName, ChangeEvidenceDirName)
	if err := os.MkdirAll(evidenceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeChange := func(changeID string, signedAt time.Time) expiredEvidenceFixture {
		t.Helper()
		path := filepath.Join(evidenceDir, changeID+".json")
		if err := os.WriteFile(path, []byte(`{"schema_version":"esf.change-evidence/v1"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		lifecycle := NewChangeLifecycle(signedAt)
		lifecycle.State = LifecycleRolledBack
		lifecycle.Evidence = &ChangeEvidence{
			BundleDigest: "sha256:" + strings.Repeat("d", 64),
			Path:         path,
			SignedAt:     &signedAt,
		}
		change := Change{
			ChangeID: changeID, Repository: "acme/service", Task: "retention fixture",
			TaskHash: repository.HashTask("retention fixture"), CreatedAt: signedAt, UpdatedAt: signedAt,
			Status: ChangeDone, Lifecycle: &lifecycle,
		}
		data, err := json.Marshal(change)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, ChangeDirName, changeID+".json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return expiredEvidenceFixture{path: path, size: info.Size()}
	}
	old := time.Now().AddDate(-2, 0, 0).UTC()
	fresh := time.Now().UTC()
	oldEvidence := writeChange("change-old-evidence", old)
	freshEvidence := writeChange("change-fresh-evidence", fresh)
	// An expired record must never authorize deletion of another bundle.
	writeChange("change-misdirected", old)
	record := filepath.Join(root, ChangeDirName, "change-misdirected.json")
	raw, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(raw), "change-misdirected.json", filepath.Base(freshEvidence.path), 1)
	if err := os.WriteFile(record, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	// Run evidence must survive an evidence retention apply.
	runDir := filepath.Join(root, "runs", "run-retention")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runPath := filepath.Join(runDir, ArtifactRun)
	if err := os.WriteFile(runPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	items, err := ScanExpiredChangeEvidence(root, time.Now().AddDate(-1, 0, 0))
	if err != nil {
		t.Fatalf("ScanExpiredChangeEvidence: %v", err)
	}
	if len(items) != 1 || items[0].ChangeID != "change-old-evidence" || items[0].Bytes != oldEvidence.size {
		t.Fatalf("expired evidence = %+v, want only the old bundle", items)
	}
	if items[0].Path != filepath.ToSlash(filepath.Join(ChangeDirName, ChangeEvidenceDirName, "change-old-evidence.json")) {
		t.Fatalf("expired evidence path = %q", items[0].Path)
	}

	// A changed candidate invalidates the plan instead of deleting it.
	if err := os.WriteFile(oldEvidence.path, []byte(`{"schema_version":"esf.change-evidence/v2"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ApplyExpiredChangeEvidence(root, items); err == nil {
		t.Fatal("same-size replacement was deleted")
	}
	if err := os.WriteFile(oldEvidence.path, []byte(`{"schema_version":"esf.change-evidence/v1","tampered":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ApplyExpiredChangeEvidence(root, items); err == nil {
		t.Fatal("a changed retention candidate was deleted")
	}
	if _, err := os.Stat(oldEvidence.path); err != nil {
		t.Fatalf("changed candidate disappeared: %v", err)
	}
	// Restore the previewed content and apply the exact plan.
	if err := os.WriteFile(oldEvidence.path, []byte(`{"schema_version":"esf.change-evidence/v1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(oldEvidence.path, old, old); err != nil {
		t.Fatal(err)
	}
	items, err = ScanExpiredChangeEvidence(root, time.Now().AddDate(-1, 0, 0))
	if err != nil {
		t.Fatalf("rescan: %v", err)
	}
	if err := ApplyExpiredChangeEvidence(root, items); err != nil {
		t.Fatalf("ApplyExpiredChangeEvidence: %v", err)
	}
	if _, err := os.Stat(oldEvidence.path); !os.IsNotExist(err) {
		t.Fatalf("expired bundle still present: %v", err)
	}
	if _, err := os.Stat(runPath); err != nil {
		t.Fatalf("run evidence was deleted by evidence retention: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, ChangeDirName, "change-old-evidence.json")); err != nil {
		t.Fatalf("change record was deleted by evidence retention: %v", err)
	}
	// A fresh bundle is never in the plan.
	if _, err := os.Stat(filepath.Join(evidenceDir, "change-fresh-evidence.json")); err != nil {
		t.Fatalf("fresh bundle disappeared: %v", err)
	}
}

// expiredEvidenceFixture is a small test holder for a previewed bundle.
type expiredEvidenceFixture struct {
	path string
	size int64
}

func TestChangeEvidenceUsageAccountsForBundlesAndCapture(t *testing.T) {
	root := t.TempDir()
	evidenceDir := filepath.Join(root, ChangeDirName, ChangeEvidenceDirName)
	if err := os.MkdirAll(evidenceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(evidenceDir, "change-one.json"), []byte("bundle-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	captureDir := filepath.Join(root, "runs", "run-1")
	if err := os.MkdirAll(captureDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(captureDir, ArtifactPatchCapture), []byte("capture"), 0o600); err != nil {
		t.Fatal(err)
	}
	bundles, evidenceBytes, captureBytes, err := ChangeEvidenceUsage(root)
	if err != nil {
		t.Fatalf("ChangeEvidenceUsage: %v", err)
	}
	if bundles != 1 || evidenceBytes != int64(len("bundle-bytes")) || captureBytes != int64(len("capture")) {
		t.Fatalf("usage = %d bundles, %d evidence bytes, %d capture bytes", bundles, evidenceBytes, captureBytes)
	}
}

func TestChangeEvidenceBundleWriteFailureBlocksCompletion(t *testing.T) {
	fixture := newEvidenceDeployFixture(t, "change-evidence-writefail", "run-evidence-writefail", nil)
	// A file where the bundle directory belongs makes the atomic publish fail
	// after the deploy has been verified: the workflow must fail instead of
	// reporting a completion without evidence.
	blocker := filepath.Join(t.TempDir(), "blocked")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixture.delivery.Evidence.Directory = filepath.Join(blocker, ChangeEvidenceDirName)
	fixture.rebuildActs(t)
	result, err := fixture.deployWithEvidence(t)
	if err == nil {
		t.Fatalf("a failed bundle write completed the workflow: %+v", result)
	}
	if result.EvidenceDigest != "" {
		t.Fatalf("a failed bundle write reported a digest: %+v", result)
	}
	if state := fixture.state(t); state != LifecycleDeployed {
		t.Fatalf("durable state = %q, want the verified deployment to remain durable", state)
	}
	if change := fixture.loadChange(t); change.Lifecycle.Evidence != nil {
		t.Fatalf("a failed bundle write recorded evidence: %+v", change.Lifecycle.Evidence)
	}
}

func TestChangeEvidenceRollbackFailedBundleVerifies(t *testing.T) {
	fixture := newEvidenceDeployFixture(t, "change-evidence-rollfail", "run-evidence-rollfail", nil)
	fixture.fake.setDeployFn(func(request deploy.DeployRequest, _ *fakeDeployer) (deploy.DeploymentReceipt, error) {
		return failedDeploymentReceiptFor(request, deploy.FailureTargetError), deploy.ErrDeploymentFailed
	})
	fixture.fake.setRollbackFn(func(request deploy.RollbackRequest, _ *fakeDeployer) (deploy.RollbackReceipt, error) {
		return deploy.RollbackReceipt{
			Provider: deploy.ProviderHTTP, Target: request.Target, Environment: request.Target.Environment,
			OperationID: request.OperationID, FailedOperationID: request.FailedOperationID,
			FailedRevision: request.FailedRevision, FailedGeneration: request.FailedGeneration,
			Revision: request.Prior.Revision, PriorRevision: request.Prior.Revision,
			PriorGeneration: request.Prior.Generation, RollbackClass: request.RollbackClass,
			Status: deploy.StatusFailed, FailureClass: deploy.FailureRollbackFailed,
			CreatedAt: time.Now().UTC(), FinishedAt: time.Now().UTC(),
		}, deploy.ErrRollbackFailed
	})
	fixture.fake.setStatusFn(func(query deploy.StatusQuery, fake *fakeDeployer) (deploy.Observation, error) {
		if strings.HasPrefix(query.OperationID, "rollback-") {
			return deploy.Observation{
				OperationID: query.OperationID, State: deploy.OperationFailed,
				Revision: testSHA, Generation: 5, Health: deploy.HealthHealthy,
				ObservedAt: time.Now().UTC(),
			}, nil
		}
		return fake.defaultStatus(query)
	})
	result, err := fixture.deployWithEvidence(t)
	if err != nil {
		t.Fatalf("rollback-failure lifecycle: %v", err)
	}
	if result.State != LifecycleRollbackFailed {
		t.Fatalf("rollback-failure outcome = %+v", result)
	}
	if result.Detail == "" {
		t.Fatal("rollback failure recorded no detail")
	}
	change := fixture.loadChange(t)
	bundle := requireVerifiedBundle(t, fixture, change)
	if bundle.Change.FinalState != evidence.FinalStateRollbackFailed {
		t.Fatalf("bundle final state = %q", bundle.Change.FinalState)
	}
	if bundle.Rollback == nil || bundle.Rollback.Status != evidence.RollbackFailed || bundle.Rollback.FailureClass == "" {
		t.Fatalf("bundle rollback = %+v, want a failed rollback with a failure class", bundle.Rollback)
	}
	if bundle.Deploy == nil || bundle.Deploy.Status == evidence.DeploymentDeployed {
		t.Fatalf("bundle deploy = %+v, want the failed deployment", bundle.Deploy)
	}
}

func TestChangeEvidenceMergedNoDeployBundleVerifies(t *testing.T) {
	fixture := newEvidenceDeployFixtureWithBinding(t, "change-evidence-nostep", "run-evidence-nostep",
		func(binding *LifecycleDeployTarget) {
			binding.Target.CompletionClass = deploy.CompletionMergedNoDeploy
			binding.Target.RollbackClass = ""
			binding.Deployer = nil
		}, nil)
	result, err := fixture.deployWithEvidence(t)
	if err != nil {
		t.Fatalf("lifecycle with evidence: %v", err)
	}
	if result.State != LifecycleMergedNoDeploy {
		t.Fatalf("state = %q, want MERGED_NO_DEPLOY (detail: %s)", result.State, result.Detail)
	}
	change := fixture.loadChange(t)
	bundle := requireVerifiedBundle(t, fixture, change)
	if bundle.Change.FinalState != evidence.FinalStateMergedNoDeploy {
		t.Fatalf("bundle final state = %q", bundle.Change.FinalState)
	}
	if bundle.Merge == nil {
		t.Fatal("the merged-with-no-deploy bundle records no merge")
	}
	if bundle.Deploy != nil || bundle.Rollback != nil {
		t.Fatalf("MERGED_NO_DEPLOY must not carry deploy/rollback records: %+v %+v", bundle.Deploy, bundle.Rollback)
	}
}

// TestChangeEvidenceRefusesToSignWhenTheDeployedRevisionIsNotTheMergeCommit
// keeps the projection guard: a durable deployment receipt that names another
// revision than the verified merge commit must fail the bundle closed, even
// though the deploy path itself now dispatches the merge commit.
func TestChangeEvidenceRefusesToSignWhenTheDeployedRevisionIsNotTheMergeCommit(t *testing.T) {
	fixture := newEvidenceDeployFixture(t, "change-evidence-moved-merge", "run-evidence-moved-merge", nil)
	fixture.merge.setMergeFn(nil)
	if _, err := fixture.deployWithEvidence(t); err != nil {
		t.Fatalf("lifecycle with a squash merge: %v", err)
	}
	records := fixture.deployReceipts(t)
	if len(records) != 1 || records[0].Receipt == nil {
		t.Fatalf("deploy receipts = %+v, want one verified receipt", records)
	}
	// Rewrite the durable receipt to the reviewed head, as an older deploy path
	// or a tampered store would. The projection must not sign it against the
	// merge receipt's merge commit.
	tampered := records[0]
	tampered.Revision = testSHA
	tampered.Receipt.Revision = testSHA
	tampered.Receipt.ObservedRevision = testSHA
	if err := fixture.store.SaveDeployment(tampered); err != nil {
		t.Fatalf("SaveDeployment: %v", err)
	}
	signed := fixture.loadChange(t).Lifecycle.Evidence
	if signed == nil || signed.BundleDigest == "" {
		t.Fatal("the squash-merge deployment did not record its signed evidence")
	}
	_, err := fixture.acts.buildChangeEvidence(fixture.changeID)
	if err == nil {
		t.Fatal("the moved-merge boundary signed a bundle")
	}
	if !strings.Contains(err.Error(), "merge commit") {
		t.Fatalf("boundary error = %v, want an actionable merge-commit message", err)
	}
	if change := fixture.loadChange(t); change.Lifecycle.Evidence == nil ||
		change.Lifecycle.Evidence.BundleDigest != signed.BundleDigest {
		t.Fatalf("a refused projection changed the recorded evidence: %+v", change.Lifecycle.Evidence)
	}
}
