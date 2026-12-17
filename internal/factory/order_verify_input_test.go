package factory

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/evidence"
)

func v2BlobPath(desk *V2Desk, digest string) string {
	return filepath.Join(desk.cfg.Orders.Root, "v2", desk.policy.Project, "blobs", strings.TrimPrefix(digest, "sha256:"))
}

func v2RewriteBlob(t *testing.T, desk *V2Desk, digest string, data []byte) {
	t.Helper()
	path := v2BlobPath(desk, digest)
	_ = os.Chmod(path, 0600)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestBuildOrderV2QualifyInputDerivesCompleteAuthorizedInput(t *testing.T) {
	f := v2VerificationFixtureFor(t)
	input, err := f.desk.BuildOrderV2QualifyInput(f.order.ID)
	if err != nil {
		t.Fatalf("BuildOrderV2QualifyInput: %v", err)
	}
	pins, err := v2ProfileQualifyPins(f.profile.profile)
	if err != nil {
		t.Fatal(err)
	}
	if input.OrderID != f.order.ID || input.Revision != f.scope.Revision || input.Generation != 1 ||
		input.PreviousReceipt != "" || len(input.History) != 0 || len(input.Corrections) != 0 || len(input.Reuse) != 0 {
		t.Fatalf("input identity/history = %+v", input)
	}
	if input.ScopeSeal.Digest != f.scopeSeal.Digest || digestOf(input.Scope) != digestOf(f.scope) {
		t.Fatalf("input scope seal does not bind the authorized scope")
	}
	if !orderV2QualifSameJSON(input.Pins, pins) {
		t.Fatalf("input pins differ from the profile: %+v", input.Pins)
	}
	proposal, err := f.desk.ProposalStatus(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	riskGrant, err := v2RiskGrantOf(proposal)
	if err != nil {
		t.Fatal(err)
	}
	if input.Authorization.MaxRisk != parseRiskTierForTest(t, riskGrant.MaxRisk) ||
		input.Authorization.Votes != riskGrant.Votes || input.Authorization.RepairAttempts != 0 {
		t.Fatalf("input authorization = %+v, risk grant %+v", input.Authorization, riskGrant)
	}
	if len(input.Attempts) != 2 || len(input.Repositories) != 2 || len(input.Documents) != 0 {
		t.Fatalf("input shape attempts=%d repos=%d docs=%d", len(input.Attempts), len(input.Repositories), len(input.Documents))
	}
	for _, capture := range input.Attempts {
		attempt := capture.Attempt
		if attempt.ID != attempt.Task || attempt.Task == "" || attempt.InputTree == attempt.OutputTree ||
			attempt.PatchDigest != digestOfBytes(capture.Patch) || !bytes.HasPrefix(capture.Patch, []byte("diff --git ")) ||
			attempt.Reused || len(attempt.Paths) == 0 {
			t.Fatalf("attempt capture is unbound: %+v", attempt)
		}
	}
	for repo, assembled := range input.Repositories {
		approved, ok := f.scope.Repositories[repo]
		if !ok || assembled.Base != approved.Base || assembled.Tree != f.attemptTree[taskForRepo(t, f.scope, repo)] ||
			len(assembled.Patch) == 0 || !bytes.HasPrefix(assembled.Patch, []byte("diff --git ")) || len(assembled.Files) == 0 {
			t.Fatalf("repository %q assembly differs from the captures: %+v", repo, assembled)
		}
		for _, file := range assembled.Files {
			if file.Digest != digestOfBytes(file.Data) || orderV2QualifProjectionPath(file.Path) != nil {
				t.Fatalf("repository %q projection file %q is unbound", repo, file.Path)
			}
		}
	}
	trial, err := f.profile.profile.TrialInstructions()
	if err != nil || !bytes.Equal(input.TrialInstructions, trial) {
		t.Fatalf("trial instructions were not derived byte-for-byte: %v", err)
	}
	again, err := f.desk.BuildOrderV2QualifyInput(f.order.ID)
	if err != nil || orderV2QualifyInputDigest(again) != orderV2QualifyInputDigest(input) ||
		!orderV2QualifSameJSON(again, input) {
		t.Fatalf("input derivation is not deterministic: %v", err)
	}
}

func parseRiskTierForTest(t *testing.T, text string) RiskTier {
	t.Helper()
	tier, err := ParseRiskTier(text)
	if err != nil {
		t.Fatal(err)
	}
	return tier
}

func taskForRepo(t *testing.T, scope evidence.OrderV2Scope, repo string) string {
	t.Helper()
	for _, task := range scope.Tasks {
		if task.Repository == repo {
			return task.ID
		}
	}
	t.Fatalf("scope has no task for repository %q", repo)
	return ""
}

func TestBuildOrderV2QualifyInputRefusesMissingAndTamperedEvidence(t *testing.T) {
	t.Run("trial instructions missing", func(t *testing.T) {
		f := v2VerificationFixtureFor(t)
		if err := os.Remove(f.profile.trialFile); err != nil {
			t.Fatal(err)
		}
		if _, err := f.desk.BuildOrderV2QualifyInput(f.order.ID); err == nil {
			t.Fatal("qualification input accepted missing trial instructions")
		}
	})
	t.Run("attempt capture blob tampered", func(t *testing.T) {
		f := v2VerificationFixtureFor(t)
		order, _, err := f.desk.Load(f.order.ID)
		if err != nil {
			t.Fatal(err)
		}
		state, err := v2ExecutionState(&order)
		if err != nil {
			t.Fatal(err)
		}
		delta := state.Outputs["api-export"].Delta
		v2RewriteBlob(t, f.desk, delta, []byte(`{"item_id":"api-export"}`))
		if _, err := f.desk.BuildOrderV2QualifyInput(f.order.ID); err == nil {
			t.Fatal("qualification input accepted a tampered captured delta")
		}
	})
	t.Run("attempt output missing", func(t *testing.T) {
		f := v2VerificationFixtureFor(t)
		event := v2ProfileEvent(t, "test", "coordinator", f.desk.Project(), "drop-output", f.profile.clock, map[string]string{"step": "drop"})
		if _, err := f.desk.Update(f.order.ID, event, func(order *V2Order) (string, error) {
			state, err := v2ExecutionState(order)
			if err != nil {
				return "", err
			}
			delete(state.Outputs, "api-export")
			return "dropped", state.store(order)
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.desk.BuildOrderV2QualifyInput(f.order.ID); err == nil {
			t.Fatal("qualification input accepted a missing attempt output")
		}
	})
	t.Run("projection manifest tampered", func(t *testing.T) {
		f := v2VerificationFixtureFor(t)
		order, _, err := f.desk.Load(f.order.ID)
		if err != nil {
			t.Fatal(err)
		}
		state, err := v2ExecutionState(&order)
		if err != nil {
			t.Fatal(err)
		}
		projection := state.Outputs["api-export"].Projection
		if !orderV2QualifDigest(projection) {
			t.Fatal("fixture has no captured projection")
		}
		v2RewriteBlob(t, f.desk, projection, []byte(`{"schema":"esf/order/projection/v2"}`))
		if _, err := f.desk.BuildOrderV2QualifyInput(f.order.ID); err == nil {
			t.Fatal("qualification input accepted a tampered projection manifest")
		}
	})
	t.Run("grant expired", func(t *testing.T) {
		f := v2VerificationFixtureFor(t)
		old := f.desk.now
		defer func() { f.desk.now = old }()
		f.desk.now = func() time.Time { return f.profile.clock.Add(24 * time.Hour) }
		if _, err := f.desk.BuildOrderV2QualifyInput(f.order.ID); err == nil {
			t.Fatal("qualification input accepted an expired authorization grant")
		}
	})
	t.Run("order not running or held", func(t *testing.T) {
		f := v2VerificationFixtureFor(t)
		event := v2ProfileEvent(t, "hold", "coordinator", f.desk.Project(), "hold-order", f.profile.clock, map[string]string{"step": "hold"})
		if _, err := f.desk.Update(f.order.ID, event, func(order *V2Order) (string, error) {
			order.Hold = "reconciliation"
			return "held", order.Transition(V2StageHeld, "held", event)
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.desk.BuildOrderV2QualifyInput(f.order.ID); err == nil {
			t.Fatal("qualification input accepted a held order")
		}
	})
	t.Run("scope seal bytes tampered", func(t *testing.T) {
		f := v2VerificationFixtureFor(t)
		state, err := f.desk.V2ScopeState(f.order.ID)
		if err != nil {
			t.Fatal(err)
		}
		v2RewriteBlob(t, f.desk, state.Current.Blob, []byte(`{"tampered":true}`))
		if _, err := f.desk.BuildOrderV2QualifyInput(f.order.ID); err == nil {
			t.Fatal("qualification input accepted a tampered scope blob")
		}
	})
}

func TestSupportingDocumentsAreDigestBoundAndTamperProof(t *testing.T) {
	f := v2VerificationFixtureFor(t)
	order, _, err := f.desk.Load(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.desk.loadSupportingDocuments(&order, []string{"extra.json"}); err == nil {
		t.Fatal("missing required supporting document was accepted")
	}
	docs := map[string][]byte{"extra.json": []byte(`{"ok":true}`), "notes.md": []byte("verified notes\n")}
	event := v2ProfileEvent(t, "supporting_documents", "coordinator", f.desk.Project(), "docs-1", f.profile.clock, map[string]string{"step": "docs"})
	if _, err = f.desk.V2RecordSupportingDocuments(f.order.ID, event, docs); err != nil {
		t.Fatalf("record supporting documents: %v", err)
	}
	order, _, err = f.desk.Load(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := f.desk.loadSupportingDocuments(&order, []string{"extra.json", "notes.md"})
	if err != nil || !bytes.Equal(got["extra.json"], docs["extra.json"]) || !bytes.Equal(got["notes.md"], docs["notes.md"]) {
		t.Fatalf("load supporting documents = %v %v", got, err)
	}
	// The journal holds only content-addressed digests; tampering a blob is
	// refused and a missing required document is never defaulted.
	var state V2QualificationInputState
	if err = order.Unit(v2QualificationInputUnit, &state); err != nil {
		t.Fatal(err)
	}
	digest := state.Documents["extra.json"]
	if !orderV2QualifDigest(digest) {
		t.Fatalf("journal document digest is invalid: %q", digest)
	}
	v2RewriteBlob(t, f.desk, digest, []byte(`{"ok":false}`))
	if _, err = f.desk.loadSupportingDocuments(&order, []string{"extra.json"}); err == nil {
		t.Fatal("tampered supporting document blob was accepted")
	}
}

func TestVerificationManifestMaterializationIsDigestBoundAndOpaque(t *testing.T) {
	f := v2VerificationFixtureFor(t)
	input, err := f.desk.BuildOrderV2QualifyInput(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := f.desk.orderV2QualifPrepare(&input)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := f.desk.BudgetPolicy()
	if err != nil {
		t.Fatal(err)
	}
	plan.policy = policy
	jobID := v2QualificationJobID(input.OrderID, input.Generation, input.ScopeSeal.Digest)
	challenge := v2QualificationChallenge(input.OrderID, input.Generation, input.ScopeSeal.Digest)
	order, _, err := f.desk.Load(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	request, manifest, err := f.desk.v2MaterializeVerificationInput(f.inputDir, &input, plan, jobID, challenge, policy, order.Generation, order.Created)
	if err != nil {
		t.Fatalf("materialize input: %v", err)
	}
	if manifest.Schema != OrderV2VerificationManifestSchema || manifest.Version != OrderV2VerificationConfigVersion2 ||
		manifest.Order != f.order.ID || manifest.JobID != jobID || manifest.Challenge != challenge ||
		manifest.InputDigest != orderV2QualifyInputDigest(input) || manifest.OrderGeneration != order.Generation ||
		!orderV2QualifDigest(request.ManifestDigest) || request.ManifestDigest != digestOfBytes(mustV2JSON(t, manifest)) {
		t.Fatalf("manifest identity is wrong: %+v", manifest)
	}
	if len(manifest.Blobs) == 0 || len(manifest.Blobs) != len(request.Blobs) || len(manifest.Phases) != len(f.scope.Phases) {
		t.Fatalf("manifest blobs/phases incomplete: %d/%d/%d", len(manifest.Blobs), len(request.Blobs), len(manifest.Phases))
	}
	if request.Schema != OrderV2VerificationRequestSchema || request.Order != f.order.ID || request.JobID != jobID ||
		len(request.Blobs) != len(manifest.Blobs) || request.Limits.MaxBlobBytes <= 0 || request.Limits.MaxTotalBytes < request.Limits.MaxBlobBytes {
		t.Fatalf("request is not bounded: %+v", request)
	}
	// Only opaque identities, digests, limits and public pins cross Temporal.
	payload, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{
		v2ProfileTrialText, "func Export()", "Export() {}", "signing", "journal", "blob_root", "policy_file",
		f.profile.trialFile, f.profile.profileFile, f.cfg.Orders.PolicyFile,
	} {
		if bytes.Contains(payload, []byte(forbidden)) {
			t.Fatalf("verification request leaked private input %q: %s", forbidden, payload)
		}
	}
	// Every blob is resolver-addressed by digest and immutable in the input
	// mount; the sealed job manifest verifies with the coordinator public key.
	for _, ref := range manifest.Blobs {
		path := filepath.Join(f.inputDir, orderV2VerificationBlobDir, strings.TrimPrefix(ref.Digest, "sha256:"))
		info, statErr := os.Stat(path)
		if statErr != nil || info.Mode().Perm() != 0400 {
			t.Fatalf("materialized blob %s mode/stat = %v %v", ref.ID, info, statErr)
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil || digestOfBytes(data) != ref.Digest || int64(len(data)) != ref.Size {
			t.Fatalf("materialized blob %s is unbound", ref.ID)
		}
	}
	if _, statErr := os.Stat(filepath.Join(f.inputDir, orderV2VerificationBlobDir, strings.TrimPrefix(request.ManifestDigest, "sha256:"))); statErr != nil {
		t.Fatalf("manifest blob is missing: %v", statErr)
	}
	jobRaw, err := os.ReadFile(filepath.Join(f.inputDir, orderV2VerificationJobDir, jobID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var job OrderV2VerificationJob
	if err = decodeOrder(jobRaw, &job); err != nil {
		t.Fatal(err)
	}
	if job.Schema != OrderV2VerificationJobSchema || job.JobID != jobID || job.Order != f.order.ID ||
		job.ManifestDigest != request.ManifestDigest ||
		!ed25519.Verify(f.desk.journal.pub, []byte(OrderV2VerificationDomain+job.ManifestDigest), job.Signature) {
		t.Fatalf("sealed job manifest does not verify: %+v", job)
	}
	// Replaying the identical deterministic job verifies existing bytes.
	again, againManifest, err := f.desk.v2MaterializeVerificationInput(f.inputDir, &input, plan, jobID, challenge, policy, order.Generation, order.Created)
	if err != nil || !orderV2QualifSameJSON(again, request) || !orderV2QualifSameJSON(againManifest, manifest) {
		t.Fatalf("replayed materialization differs: %v", err)
	}
	// A tampered immutable input blob fails closed instead of being rewritten.
	ref := manifest.Blobs[0]
	materialized := filepath.Join(f.inputDir, orderV2VerificationBlobDir, strings.TrimPrefix(ref.Digest, "sha256:"))
	if err = os.Chmod(materialized, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(materialized, []byte("tampered input"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = f.desk.v2MaterializeVerificationInput(f.inputDir, &input, plan, jobID, challenge, policy, order.Generation, order.Created); err == nil {
		t.Fatal("materialization accepted a tampered immutable input blob")
	}
}

func mustV2JSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestWorkerReconstructsManifestInputAndEnforcesLimits(t *testing.T) {
	f := v2VerificationFixtureFor(t)
	// Use a fresh isolated input directory for the worker-side reconstruction.
	inputDir := filepath.Join(f.root, "worker-reconstruct-input")
	if err := os.Mkdir(inputDir, 0700); err != nil {
		t.Fatal(err)
	}
	input, err := f.desk.BuildOrderV2QualifyInput(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := f.desk.orderV2QualifPrepare(&input)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := f.desk.BudgetPolicy()
	if err != nil {
		t.Fatal(err)
	}
	order, _, err := f.desk.Load(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	jobID := v2QualificationJobID(input.OrderID, input.Generation, input.ScopeSeal.Digest)
	challenge := v2QualificationChallenge(input.OrderID, input.Generation, input.ScopeSeal.Digest)
	request, _, err := f.desk.v2MaterializeVerificationInput(inputDir, &input, plan, jobID, challenge, policy, order.Generation, order.Created)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := v2ProfileQualifyPins(f.profile.profile)
	if err != nil {
		t.Fatal(err)
	}
	manifest, blobs, err := v2LoadVerificationManifest(inputDir, &request, pins)
	if err != nil {
		t.Fatalf("load verification manifest: %v", err)
	}
	reconstructed, err := v2ReconstructQualifyInput(manifest, blobs, pins)
	if err != nil {
		t.Fatalf("reconstruct input: %v", err)
	}
	if orderV2QualifyInputDigest(reconstructed) != orderV2QualifyInputDigest(input) ||
		!orderV2QualifSameJSON(reconstructed.Pins, input.Pins) ||
		reconstructed.Generation != input.Generation || reconstructed.Revision != input.Revision ||
		!bytes.Equal(reconstructed.TrialInstructions, input.TrialInstructions) {
		t.Fatalf("reconstructed qualification input differs from the derived input")
	}
	if manifest.Phases[0].Phase != f.scope.Phases[0] || len(blobs) != len(manifest.Blobs) {
		t.Fatalf("reconstructed phases/blobs differ")
	}
	// Wrong pins and wrong request binding refuse before any guest creation.
	if _, _, err = v2LoadVerificationManifest(inputDir, &request, OrderV2QualifyPins{}); err == nil {
		t.Fatal("wrong pins were accepted")
	}
	tampered := request
	tampered.JobID = "q2-" + strings.Repeat("0", 24)
	if _, _, err = v2LoadVerificationManifest(inputDir, &tampered, pins); err == nil {
		t.Fatal("mismatched request job id was accepted")
	}
	tampered = request
	tampered.Blobs = map[string]string{}
	for id, digest := range request.Blobs {
		tampered.Blobs[id] = digest
	}
	for id := range tampered.Blobs {
		tampered.Blobs[id] = request.Blobs[id]
		break
	}
	tampered.Blobs["b99999999"] = digestOfBytes([]byte("extra"))
	if _, _, err = v2LoadVerificationManifest(inputDir, &tampered, pins); err == nil {
		t.Fatal("extra unbound blob in request was accepted")
	}
	// Tampering one blob file is refused at read time.
	ref := manifest.Blobs[0]
	path := filepath.Join(inputDir, orderV2VerificationBlobDir, strings.TrimPrefix(ref.Digest, "sha256:"))
	if err = os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = v2LoadVerificationManifest(inputDir, &request, pins); err == nil {
		t.Fatal("tampered input blob was accepted")
	}
}
