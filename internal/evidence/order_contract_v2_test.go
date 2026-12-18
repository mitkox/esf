package evidence

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

var orderV2TestBase = time.Date(2026, time.January, 1, 12, 0, 0, 0, time.UTC)

const orderV2TestOrder = "order-v2"

// orderV2Fixture builds one complete, internally consistent V2 candidate for
// mutations. Every payload is synthetic; no real expected value or fixture
// crosses this test file.
type orderV2Fixture struct {
	bundle          OrderV2Bundle
	scope           OrderV2Scope
	candidate       OrderV2Candidate
	trials          []OrderV2Trial
	trialRefs       []int
	history         []OrderV2Disposition
	disposition     OrderV2Disposition
	checkpoint      OrderV2Checkpoint
	opts            OrderV2VerifyOptions
	attachments     map[string][]byte
	withDisposition bool
	withCheckpoint  bool

	// headCandidate and headGeneration override the checkpoint head so a test
	// can prove a record is historical or refuse a stale anchor.
	headCandidate  string
	headGeneration uint64
}

func newOrderV2Fixture(t *testing.T) *orderV2Fixture {
	t.Helper()
	packageBytes := []byte("installable package v2")
	fixtureReplay := []byte("fixture replay bytes")
	fixtureVisible := []byte("fixture visible bytes")
	rawReplay := []byte("raw replay observation")
	rawVisible := []byte("raw visible capture")
	sanitizedVisible := []byte("sanitized png derivative")
	trialDocument := []byte("Open the export and inspect quoted rows\n")
	patchStorage := []byte("diff --git a/src/store b/src/store\n--- a/src/store\n+++ b/src/store\n@@ -1 +1 @@\n-two\n+one\n")
	patchExport := []byte("diff --git a/src/export b/src/export\n--- a/src/export\n+++ b/src/export\n@@ -1 +1 @@\n-old\n+new\n")
	patchDocs := []byte("diff --git a/docs/readme.md b/docs/readme.md\n--- a/docs/readme.md\n+++ b/docs/readme.md\n@@ -1 +1 @@\n-old\n+new\n")
	patchCombined := []byte("diff --git a/src/store b/src/store\n--- a/src/store\n+++ b/src/store\n@@ -1 +1 @@\n-two\n+one\n")
	packageDigest := digestOfBytes(packageBytes)
	challenge := "challenge-v2"

	phase := func(name, cube, program, input string, start, end int, fresh bool) OrderV2PhaseReceipt {
		return OrderV2PhaseReceipt{
			Phase: name, CubeID: cube, Challenge: challenge, ProgramDigest: program,
			InputDigest: input, Outcome: OrderV2PhasePass, Cleanup: true, Fresh: fresh,
			StartedAt: orderV2TestBase.Add(time.Duration(start) * time.Minute),
			EndedAt:   orderV2TestBase.Add(time.Duration(end) * time.Minute),
		}
	}
	scope := OrderV2Scope{
		OrderID: orderV2TestOrder, Revision: 2, Generation: 1,
		PolicyDigest: testDigest("policy"), ContextDigest: testDigest("context"),
		Repositories: map[string]OrderV2Repository{"api": {Base: testCommit(1)}},
		Tasks: []OrderV2Task{
			{ID: "storage", Repository: "api", Owner: "ana", ReadPaths: []string{"src/store"}, WritePaths: []string{"src/store"}, Interfaces: map[string]string{"store": "v1"}},
			{ID: "export", Repository: "api", Owner: "bo", ReadPaths: []string{"src/export"}, WritePaths: []string{"src/export"}, Interfaces: map[string]string{"export": "v1"}, DependsOn: []string{"storage"}},
			{ID: "docs", Repository: "api", Owner: "cy", ReadPaths: []string{"docs"}, WritePaths: []string{"docs"}},
		},
		Checks: map[string]OrderV2Check{
			"replay":  {Family: OrderV2FamilyProgrammatic, Expected: "one", Unit: "row", FixtureDigest: digestOfBytes(fixtureReplay), ToolDigest: testDigest("verifier-tool"), Mandatory: true},
			"visible": {Family: OrderV2FamilyVisible, Expected: "shown", Unit: "page", FixtureDigest: digestOfBytes(fixtureVisible), ToolDigest: testDigest("verifier-tool"), Mandatory: true},
			"review":  {Family: OrderV2FamilyManual, Expected: "found", Unit: "section", Mandatory: true, ManualRole: "reviewer", Rubric: "find the recovery steps"},
		},
		Obligations: []OrderV2Obligation{
			{ID: "replay", Check: "replay", Task: "storage"},
			{ID: "visible", Check: "visible", Task: "export"},
			{ID: "review", Check: "review", Task: "storage", Manual: true},
		},
		Programs: OrderV2Programs{
			Builder: testDigest("builder"), Installer: testDigest("installer"), Verifier: testDigest("verifier"),
			Observer: testDigest("observer"), Sanitizer: testDigest("sanitizer"),
		},
		Limits:                  OrderV2Limits{AttachmentBytes: 16 << 20, AttachmentFiles: 64, SpendMicros: 1_000_000, RepairAttempts: 2, TrialMinutes: 30},
		Phases:                  []string{OrderV2PhaseBuilder, OrderV2PhaseTarget, OrderV2PhaseVerifier, OrderV2PhaseCapture},
		Files:                   []string{"package.bin", "sbom.json", "provenance.json", "reproduction.json", "runbook.md", "rollback.md", OrderV2TrialInstructionsFile},
		Trials:                  []OrderV2TrialAssignment{{ID: "trial-ana", Reviewer: "ana", Role: "reviewer"}},
		TrialInstructionsDigest: digestOfBytes(trialDocument),
	}
	candidate := OrderV2Candidate{
		Generation: 2,
		Challenge:  challenge,
		Attempts: []OrderV2Attempt{
			{ID: "storage", Task: "storage", InputTree: testCommit(3), OutputTree: testCommit(4), PatchDigest: digestOfBytes(patchStorage), Paths: []string{"src/store"}},
			{ID: "export", Task: "export", InputTree: testCommit(4), OutputTree: testCommit(5), PatchDigest: digestOfBytes(patchExport), Paths: []string{"src/export"}},
			{ID: "docs", Task: "docs", InputTree: testCommit(6), OutputTree: testCommit(7), PatchDigest: digestOfBytes(patchDocs), Paths: []string{"docs"}, Reused: true},
		},
		Reuse: []OrderV2Reuse{{
			Task: "docs", Attempt: "docs", SourceCandidate: testDigest("prior-candidate"), SourceAttempt: "docs",
			SourceTree: testCommit(6), SourcePatchDigest: digestOfBytes(patchDocs),
			TargetTree: testCommit(7), TargetPatchDigest: digestOfBytes(patchDocs),
		}},
		Repositories: map[string]OrderV2CombinedTree{
			"api": {Base: testCommit(1), Tree: testCommit(8), PatchDigest: digestOfBytes(patchCombined)},
		},
		Phases: map[string]OrderV2PhaseReceipt{
			OrderV2PhaseBuilder:  phase(OrderV2PhaseBuilder, "cube-builder", testDigest("builder"), "", 0, 10, false),
			OrderV2PhaseTarget:   phase(OrderV2PhaseTarget, "cube-target", testDigest("installer"), packageDigest, 10, 20, true),
			OrderV2PhaseVerifier: phase(OrderV2PhaseVerifier, "cube-verifier", testDigest("verifier"), packageDigest, 20, 30, false),
			OrderV2PhaseCapture:  phase(OrderV2PhaseCapture, "cube-capture", testDigest("observer"), packageDigest, 30, 40, false),
		},
		PackageDigest:     packageDigest,
		ProofManifest:     map[string]string{"replay": digestOfBytes(rawReplay), "visible": digestOfBytes(rawVisible)},
		Corrections:       []string{"correction-1"},
		TrialInstructions: digestOfBytes(trialDocument),
		Results: []OrderV2Result{
			{
				ID: "replay", Check: "replay", Status: OrderV2StatusPass, Actual: "one", Unit: "row",
				PackageDigest: packageDigest, TargetCubeID: "cube-target", Challenge: challenge,
				FixtureDigest: digestOfBytes(fixtureReplay), ToolDigest: testDigest("verifier-tool"),
				RawProofDigest: digestOfBytes(rawReplay), Proof: "proof-replay.bin",
			},
			{
				ID: "visible", Check: "visible", Status: OrderV2StatusPass, Actual: "shown", Unit: "page",
				PackageDigest: packageDigest, TargetCubeID: "cube-target", Challenge: challenge,
				FixtureDigest: digestOfBytes(fixtureVisible), ToolDigest: testDigest("verifier-tool"),
				RawProofDigest: digestOfBytes(rawVisible), MediaRef: "media-visible",
			},
			{ID: "review", Check: "review", Status: OrderV2StatusPendingHuman, PackageDigest: packageDigest, TargetCubeID: "cube-target", Challenge: challenge},
		},
		Media: []OrderV2MediaBinding{{
			ID: "media-visible", Result: "visible", TargetCubeID: "cube-target", Challenge: challenge,
			PackageDigest: packageDigest, Criterion: "visible", FixtureDigest: digestOfBytes(fixtureVisible),
			RawProofDigest: digestOfBytes(rawVisible), SanitizedDigest: digestOfBytes(sanitizedVisible),
			Derivative: "media-visible.png", SanitizerDigest: testDigest("sanitizer"), Redactions: 2,
		}},
	}
	attachments := map[string][]byte{
		"package.bin":                packageBytes,
		"sbom.json":                  []byte(`{"components":["store"]}`),
		"provenance.json":            []byte(`{"package":"recorded"}`),
		"reproduction.json":          []byte(`{"build":"build the store"}`),
		"runbook.md":                 []byte("Install and check the service\n"),
		"rollback.md":                []byte("Restore the previous package\n"),
		OrderV2TrialInstructionsFile: trialDocument,
		"source-api.patch":           patchCombined,
		"attempt-storage.patch":      patchStorage,
		"attempt-export.patch":       patchExport,
		"attempt-docs.patch":         patchDocs,
		"proof-replay.bin":           rawReplay,
		"fixture-replay.bin":         fixtureReplay,
		"fixture-visible.bin":        fixtureVisible,
		"media-visible.png":          sanitizedVisible,
	}
	f := &orderV2Fixture{
		scope: scope, candidate: candidate, attachments: attachments,
		trials: []OrderV2Trial{{
			Assignment: "trial-ana", Reviewer: "ana", Role: "reviewer",
			SessionGrant: testDigest("grant"), AccessLog: testDigest("access"), Teardown: testDigest("teardown"),
			AllowedInputs:    []string{testDigest("site-range")},
			OpenedAt:         orderV2TestBase.Add(60 * time.Minute),
			ClosedAt:         orderV2TestBase.Add(120 * time.Minute),
			Usage:            OrderV2TrialUsage{Sessions: 2, Seconds: 1800, Inputs: []string{testDigest("site-range")}},
			CleanupConfirmed: true,
		}},
		trialRefs: []int{0},
		history: []OrderV2Disposition{{
			OrderID: orderV2TestOrder, Revision: 1, Generation: 1, CandidateDigest: testDigest("prior-candidate"),
			Outcome: OrderV2OutcomeReturned,
			HumanEvents: []OrderV2HumanEvent{{
				ID: "return-1", Actor: "ana", Role: "reviewer", Purpose: "package_review",
				Subject: OrderV2OutcomeSubject, Answer: OrderV2AnswerReturn, Digest: testDigest("return-event"),
			}},
			Corrections: []OrderV2Correction{{
				ID: "correction-1", Criterion: "replay", Check: "replay",
				Source: testDigest("prior-return"), Digest: testDigest("correction-record"),
			}},
		}},
		disposition: OrderV2Disposition{
			Outcome: OrderV2OutcomeAccepted,
			HumanEvents: []OrderV2HumanEvent{
				{ID: "judgment-review", Actor: "ana", Role: "reviewer", Purpose: "package_review", Subject: "review", Answer: OrderV2AnswerPass, Digest: testDigest("judgment")},
				{ID: "decision-accept", Actor: "ana", Role: "reviewer", Purpose: "package_review", Subject: OrderV2OutcomeSubject, Answer: OrderV2AnswerAccept, Digest: testDigest("decision")},
			},
		},
		withDisposition: true,
		withCheckpoint:  true,
	}
	f.refreshManifest()
	f.seal(t)
	return f
}

func (f *orderV2Fixture) refreshManifest() {
	manifest := make(map[string]string, len(f.attachments))
	for name, data := range f.attachments {
		manifest[name] = digestOfBytes(data)
	}
	f.candidate.Manifest = manifest
}

func (f *orderV2Fixture) correctionDigests() []string {
	var digests []string
	for _, row := range f.history {
		for _, correction := range row.Corrections {
			digests = append(digests, correction.Digest)
		}
	}
	if f.withDisposition {
		for _, correction := range f.disposition.Corrections {
			digests = append(digests, correction.Digest)
		}
	}
	return digests
}

// seal rebuilds every cross-reference and signs the documents in append order:
// returns, candidate, trials, disposition, checkpoint.
func (f *orderV2Fixture) seal(t *testing.T) {
	t.Helper()
	if f.attachments == nil {
		f.attachments = map[string][]byte{}
	}
	f.bundle.Attachments = f.attachments
	f.scope.OrderID = orderV2TestOrder
	f.bundle.Scope = orderSeal(t, OrderKindScopeV2, f.scope)
	previous := ""
	f.bundle.History = nil
	for index := range f.history {
		row := &f.history[index]
		row.OrderID = f.scope.OrderID
		if row.Revision == 0 {
			row.Revision = f.scope.Revision - 1
		}
		if row.Generation == 0 {
			row.Generation = 1
		}
		row.PreviousReceipt = previous
		seal := orderSeal(t, OrderKindDispositionV2, *row)
		f.bundle.History = append(f.bundle.History, seal)
		previous = seal.Digest
	}
	f.candidate.OrderID = f.scope.OrderID
	f.candidate.Revision = f.scope.Revision
	f.candidate.ScopeDigest = f.bundle.Scope.Digest
	if f.candidate.Generation == 0 {
		f.candidate.Generation = f.scope.Generation
	}
	if len(f.history) > 0 {
		f.candidate.PreviousReceipt = previous
	} else {
		f.candidate.PreviousReceipt = ""
	}
	f.bundle.Candidate = orderSeal(t, OrderKindCandidateV2, f.candidate)
	f.bundle.Trials = nil
	for index := range f.trials {
		trial := &f.trials[index]
		trial.OrderID = f.scope.OrderID
		trial.Revision = f.scope.Revision
		trial.Generation = f.candidate.Generation
		trial.CandidateDigest = f.bundle.Candidate.Digest
		trial.InstructionsDigest = f.candidate.TrialInstructions
		f.bundle.Trials = append(f.bundle.Trials, orderSeal(t, OrderKindTrialV2, *trial))
	}
	f.bundle.Disposition = OrderSeal{}
	if f.withDisposition {
		disposition := &f.disposition
		disposition.OrderID = f.scope.OrderID
		disposition.Revision = f.scope.Revision
		disposition.Generation = f.candidate.Generation
		disposition.CandidateDigest = f.bundle.Candidate.Digest
		disposition.PreviousReceipt = f.candidate.PreviousReceipt
		disposition.TrialRefs = nil
		for _, index := range f.trialRefs {
			disposition.TrialRefs = append(disposition.TrialRefs, f.bundle.Trials[index].Digest)
		}
		f.bundle.Disposition = orderSeal(t, OrderKindDispositionV2, *disposition)
	}
	f.bundle.Checkpoint = OrderSeal{}
	if f.withCheckpoint {
		checkpoint := &f.checkpoint
		checkpoint.OrderID = f.scope.OrderID
		checkpoint.Revision = f.scope.Revision
		if checkpoint.Sequence == 0 {
			checkpoint.Sequence = 1
		}
		if checkpoint.ObservedAt.IsZero() {
			checkpoint.ObservedAt = orderV2TestBase.Add(3 * time.Hour)
		}
		checkpoint.Candidate = f.bundle.Candidate.Digest
		checkpoint.Generation = f.candidate.Generation
		checkpoint.Disposition = ""
		checkpoint.Trials = nil
		checkpoint.Corrections = nil
		if f.withDisposition {
			checkpoint.Disposition = f.bundle.Disposition.Digest
			checkpoint.Trials = append([]string(nil), f.disposition.TrialRefs...)
		}
		checkpoint.Corrections = f.correctionDigests()
		if f.headCandidate != "" && f.headCandidate != f.bundle.Candidate.Digest {
			checkpoint.Candidate = f.headCandidate
			checkpoint.Generation = f.headGeneration
			checkpoint.Disposition = ""
			checkpoint.Trials = nil
			checkpoint.Corrections = nil
		}
		f.bundle.Checkpoint = orderSeal(t, OrderKindCheckpointV2, *checkpoint)
	}
	f.opts = OrderV2VerifyOptions{
		PublicKeys: []ed25519.PublicKey{testPublicKey(1)},
		Revoked:    map[string]bool{},
		AsOf:       time.Now().UTC().Add(time.Minute),
	}
	if f.headCandidate != "" {
		f.opts.ActiveCandidate = f.headCandidate
		f.opts.ActiveGeneration = f.headGeneration
	} else {
		f.opts.ActiveCandidate = f.bundle.Candidate.Digest
		f.opts.ActiveGeneration = f.candidate.Generation
	}
}

func (f *orderV2Fixture) verify(t *testing.T) (OrderV2Verdict, error) {
	t.Helper()
	return VerifyOrderV2(f.bundle, f.opts)
}

func (f *orderV2Fixture) mustVerify(t *testing.T) OrderV2Verdict {
	t.Helper()
	verdict, err := f.verify(t)
	if err != nil {
		t.Fatalf("complete V2 bundle refused: %v", err)
	}
	return verdict
}

func (f *orderV2Fixture) mustRefuse(t *testing.T) error {
	t.Helper()
	verdict, err := f.verify(t)
	if err == nil {
		t.Fatalf("invalid V2 bundle verified: %+v", verdict)
	}
	return err
}

// unanchor removes every freshness authority. A candidate may still verify as
// incomplete evidence, but a decision must not.
func (f *orderV2Fixture) unanchor() {
	f.opts.AsOf = time.Time{}
	f.opts.ActiveCandidate = ""
	f.opts.ActiveGeneration = 0
	f.bundle.Checkpoint = OrderSeal{}
}

func (f *orderV2Fixture) resealCheckpoint(t *testing.T) {
	t.Helper()
	f.bundle.Checkpoint = orderSeal(t, OrderKindCheckpointV2, f.checkpoint)
}

func TestOrderV2KindsAndDomainsAreDistinct(t *testing.T) {
	kinds := []string{OrderKindScopeV2, OrderKindCandidateV2, OrderKindTrialV2, OrderKindDispositionV2, OrderKindCheckpointV2}
	keys := []ed25519.PublicKey{testPublicKey(1)}
	for _, kind := range kinds {
		if !orderKind(kind) {
			t.Fatalf("V2 kind %q is not a signed subject", kind)
		}
		seal := orderSeal(t, kind, json.RawMessage(`{"subject":1}`))
		if !strings.Contains(string(seal.message()), "esf.order-evidence/v1/"+kind+"/ed25519\n") {
			t.Fatalf("V2 kind %q does not select its own signature domain: %s", kind, seal.message())
		}
		for _, other := range append([]string{"scope", "candidate", "receipt"}, kinds...) {
			if other == kind {
				continue
			}
			if err := VerifyOrderSeal(seal, other, keys, nil); err == nil {
				t.Fatalf("%s seal verified as %s", kind, other)
			}
		}
	}
	for _, kind := range []string{"scope", "candidate", "receipt"} {
		if !orderKind(kind) {
			t.Fatalf("V1 kind %q stopped verifying", kind)
		}
	}
	unknown := orderSeal(t, OrderKindScopeV2, json.RawMessage(`{"subject":1}`))
	unknown.Kind = "scope_v3"
	if err := VerifyOrderSeal(unknown, "scope_v3", keys, nil); err == nil {
		t.Fatal("unknown V2 kind was accepted")
	}
	if _, err := SealOrder("scope_v3", json.RawMessage(`{}`), testPrivateKey(1)); err == nil {
		t.Fatal("sealed an unknown V2 kind")
	}
}

func TestOrderV2VerifiesCompleteCandidate(t *testing.T) {
	f := newOrderV2Fixture(t)
	verdict := f.mustVerify(t)
	if !verdict.Trusted || !verdict.Integrity || !verdict.Complete || !verdict.MachineReady {
		t.Fatalf("complete candidate verdict: %+v", verdict)
	}
	if verdict.Freshness != "current" || !verdict.Current || verdict.Historical || verdict.Outcome != OrderV2OutcomeAccepted {
		t.Fatalf("current acceptance verdict: %+v", verdict)
	}
	if verdict.Revocation != "not_revoked" {
		t.Fatalf("revocation verdict: %+v", verdict)
	}
	if len(f.bundle.Attachments) != 15 {
		t.Fatalf("fixture attachment set: %d", len(f.bundle.Attachments))
	}
	// The protected export must survive a round trip through its wire format.
	document, err := json.MarshalIndent(f.bundle, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	var offline OrderV2Bundle
	if err := json.Unmarshal(document, &offline); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyOrderV2(offline, f.opts); err != nil {
		t.Fatalf("exported V2 bundle: %v", err)
	}
}

func TestOrderV2RefusesTamperedSealsAndUnknownVersions(t *testing.T) {
	assertRefused := func(t *testing.T, f *orderV2Fixture, want error) {
		t.Helper()
		_, err := f.verify(t)
		if err == nil || want != nil && !errors.Is(err, want) {
			t.Fatalf("tampered bundle verdict: %v (want %v)", err, want)
		}
	}
	t.Run("scope time", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.bundle.Scope.SignedAt = f.bundle.Scope.SignedAt.Add(time.Second)
		assertRefused(t, f, ErrInvalidSignature)
	})
	t.Run("candidate payload", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.bundle.Candidate.Payload = bytes.Replace(f.bundle.Candidate.Payload, []byte(`"generation":2`), []byte(`"generation":3`), 1)
		assertRefused(t, f, ErrTamperedBundle)
	})
	t.Run("trial signature", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.bundle.Trials[0].Signature = append([]byte(nil), f.bundle.Trials[0].Signature...)
		f.bundle.Trials[0].Signature[0] ^= 0xff
		assertRefused(t, f, ErrInvalidSignature)
	})
	t.Run("disposition digest", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.bundle.Disposition.Digest = testDigest("other")
		assertRefused(t, f, ErrTamperedBundle)
	})
	t.Run("checkpoint schema", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.bundle.Checkpoint.SchemaVersion = "esf.order-evidence/v2"
		assertRefused(t, f, ErrUnsupportedSchemaVersion)
	})
	t.Run("candidate kind", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.bundle.Candidate.Kind = OrderKindScopeV2
		assertRefused(t, f, ErrInvalidSignature)
	})
	t.Run("revoked signer", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.opts.Revoked = map[string]bool{f.bundle.Checkpoint.KeyID: true}
		assertRefused(t, f, ErrInvalidSignature)
	})
	t.Run("V1 documents", func(t *testing.T) {
		v1, _, _, _, _ := orderFixture(t)
		bundle := OrderV2Bundle{Scope: v1.Scope, Candidate: v1.Candidate, Attachments: v1.Attachments}
		if _, err := VerifyOrderV2(bundle, OrderV2VerifyOptions{PublicKeys: []ed25519.PublicKey{testPublicKey(1)}}); err == nil {
			t.Fatal("V1 order documents verified as V2 evidence")
		}
	})
}

func TestOrderV2RequiresBoundEvidence(t *testing.T) {
	cases := map[string]func(*orderV2Fixture){
		"missing result": func(f *orderV2Fixture) {
			f.candidate.Results = f.candidate.Results[:2]
		},
		"duplicate result": func(f *orderV2Fixture) {
			f.candidate.Results = append(f.candidate.Results, f.candidate.Results[0])
		},
		"unexpected criterion": func(f *orderV2Fixture) {
			f.candidate.Results[2].ID = "extra"
		},
		"changed check binding": func(f *orderV2Fixture) {
			f.candidate.Results[0].Check = "visible"
		},
		"changed tool": func(f *orderV2Fixture) {
			f.scope.Checks["replay"] = OrderV2Check{Family: OrderV2FamilyProgrammatic, Expected: "one", Unit: "row", FixtureDigest: testDigest("fixture-replay"), ToolDigest: testDigest("other-tool"), Mandatory: true}
		},
		"missing attempt": func(f *orderV2Fixture) {
			f.candidate.Attempts = f.candidate.Attempts[:2]
			f.candidate.Reuse = nil
		},
		"attempt outside grant": func(f *orderV2Fixture) {
			f.candidate.Attempts[0].Paths = []string{"src/other"}
		},
		"tampered reuse link": func(f *orderV2Fixture) {
			f.candidate.Reuse[0].TargetTree = testCommit(0xf)
		},
		"unknown reuse source": func(f *orderV2Fixture) {
			f.candidate.Reuse[0].SourceCandidate = testDigest("unknown-candidate")
		},
		"source patch substituted": func(f *orderV2Fixture) {
			f.attachments["source-api.patch"] = []byte("diff --git a/other b/other\n--- a/other\n+++ b/other\n")
		},
		"required file missing": func(f *orderV2Fixture) {
			delete(f.attachments, "runbook.md")
			f.refreshManifest()
		},
		"unexpected file": func(f *orderV2Fixture) {
			f.attachments["extra.bin"] = []byte("unreviewed")
			f.refreshManifest()
		},
		"proof substituted": func(f *orderV2Fixture) {
			f.attachments["proof-replay.bin"] = []byte("another observation")
		},
		"phase cube reused": func(f *orderV2Fixture) {
			receipt := f.candidate.Phases[OrderV2PhaseVerifier]
			receipt.CubeID = "cube-builder"
			f.candidate.Phases[OrderV2PhaseVerifier] = receipt
		},
		"target not fresh": func(f *orderV2Fixture) {
			receipt := f.candidate.Phases[OrderV2PhaseTarget]
			receipt.Fresh = false
			f.candidate.Phases[OrderV2PhaseTarget] = receipt
		},
		"unconfirmed cleanup": func(f *orderV2Fixture) {
			receipt := f.candidate.Phases[OrderV2PhaseVerifier]
			receipt.Cleanup = false
			f.candidate.Phases[OrderV2PhaseVerifier] = receipt
		},
		"wrong challenge": func(f *orderV2Fixture) {
			f.candidate.Results[0].Challenge = "other-challenge"
		},
		"missing capture phase": func(f *orderV2Fixture) {
			f.scope.Phases = []string{OrderV2PhaseBuilder, OrderV2PhaseTarget, OrderV2PhaseVerifier}
			delete(f.candidate.Phases, OrderV2PhaseCapture)
		},
		"program changed": func(f *orderV2Fixture) {
			f.scope.Programs.Verifier = testDigest("different-verifier")
		},
		"trial instructions changed": func(f *orderV2Fixture) {
			f.candidate.TrialInstructions = testDigest("other-instructions")
		},
		"raw proof binding missing": func(f *orderV2Fixture) {
			delete(f.candidate.ProofManifest, "replay")
		},
		"missing observation proof": func(f *orderV2Fixture) {
			delete(f.attachments, "proof-replay.bin")
			f.refreshManifest()
		},
		"scope policy digest": func(f *orderV2Fixture) {
			f.scope.PolicyDigest = "not-a-digest"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newOrderV2Fixture(t)
			mutate(f)
			f.seal(t)
			f.mustRefuse(t)
		})
	}
}

func TestOrderV2ScopeBindsTrialInstructions(t *testing.T) {
	// The scope must carry the exact authorized trial.md digest.
	missing := newOrderV2Fixture(t)
	missing.scope.TrialInstructionsDigest = ""
	missing.seal(t)
	if err := missing.mustRefuse(t); !strings.Contains(err.Error(), "trial instructions") {
		t.Fatalf("missing authorized trial digest = %v", err)
	}
	if err := ValidateOrderV2Scope(missing.scope); err == nil {
		t.Fatal("ValidateOrderV2Scope accepted a scope without the trial digest")
	}

	// A candidate cannot substitute instructions the scope did not authorize.
	substituted := newOrderV2Fixture(t)
	substituted.scope.TrialInstructionsDigest = testDigest("other-instructions")
	substituted.seal(t)
	if err := substituted.mustRefuse(t); err == nil || !strings.Contains(err.Error(), "candidate trial instructions differ") {
		t.Fatalf("substituted trial instructions = %v", err)
	}

	// The authorized digest, candidate and exported manifest agree in a
	// complete bundle.
	complete := newOrderV2Fixture(t)
	instructions := []byte("review the export and quote row one\n")
	digest := digestOfBytes(instructions)
	complete.scope.TrialInstructionsDigest = digest
	complete.candidate.TrialInstructions = digest
	complete.attachments[OrderV2TrialInstructionsFile] = instructions
	complete.refreshManifest()
	complete.seal(t)
	complete.mustVerify(t)
}

func TestOrderV2RefusesContradictoryAndStaleEvidence(t *testing.T) {
	t.Run("PASS contradicts measurement", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.candidate.Results[0].Actual = "two"
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("FAIL matches measurement", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.candidate.Results[0].Status = OrderV2StatusFail
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("unknown stale status", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.candidate.Results[0].Status = "STALE"
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("older package evidence", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.candidate.Results[0].PackageDigest = testDigest("older-package")
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("failed product check stays negative evidence", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.withDisposition, f.withCheckpoint = false, false
		f.candidate.Results[0].Status = OrderV2StatusFail
		f.candidate.Results[0].Actual = "two"
		f.seal(t)
		f.unanchor()
		verdict, err := f.verify(t)
		if err != nil || !verdict.Trusted || verdict.MachineReady || !verdict.Complete {
			t.Fatalf("failed product check: %+v, %v", verdict, err)
		}
	})
	t.Run("missing evidence stays negative evidence", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.withDisposition, f.withCheckpoint = false, false
		f.candidate.Results[0].Status = OrderV2StatusMissing
		f.candidate.Results[0].Actual = ""
		f.candidate.Results[0].Unit = ""
		f.candidate.Results[0].FixtureDigest = ""
		f.candidate.Results[0].ToolDigest = ""
		f.candidate.Results[0].RawProofDigest = ""
		f.candidate.Results[0].Proof = ""
		delete(f.candidate.ProofManifest, "replay")
		delete(f.attachments, "proof-replay.bin")
		delete(f.attachments, "fixture-replay.bin")
		f.refreshManifest()
		f.seal(t)
		f.unanchor()
		verdict, err := f.verify(t)
		if err != nil || verdict.MachineReady || verdict.Complete {
			t.Fatalf("missing evidence: %+v, %v", verdict, err)
		}
	})
	t.Run("inconclusive evidence stays negative evidence", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.withDisposition, f.withCheckpoint = false, false
		f.candidate.Results[0].Status = OrderV2StatusInconclusive
		f.seal(t)
		f.unanchor()
		verdict, err := f.verify(t)
		if err != nil || verdict.MachineReady || !verdict.Complete {
			t.Fatalf("inconclusive evidence: %+v, %v", verdict, err)
		}
	})
	t.Run("accepted with missing evidence is refused", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.candidate.Results[0].Status = OrderV2StatusMissing
		f.candidate.Results[0].Actual = ""
		f.candidate.Results[0].Unit = ""
		f.candidate.Results[0].FixtureDigest = ""
		f.candidate.Results[0].ToolDigest = ""
		f.candidate.Results[0].RawProofDigest = ""
		f.candidate.Results[0].Proof = ""
		delete(f.candidate.ProofManifest, "replay")
		delete(f.attachments, "proof-replay.bin")
		delete(f.attachments, "fixture-replay.bin")
		f.refreshManifest()
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("stale anchor time", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.opts.AsOf = orderV2TestBase
		f.mustRefuse(t)
	})
	t.Run("phase failure is negative evidence", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.withDisposition, f.withCheckpoint = false, false
		receipt := f.candidate.Phases[OrderV2PhaseVerifier]
		receipt.Outcome = OrderV2PhaseFail
		f.candidate.Phases[OrderV2PhaseVerifier] = receipt
		f.seal(t)
		f.unanchor()
		verdict, err := f.verify(t)
		if err != nil || verdict.MachineReady || verdict.Complete {
			t.Fatalf("failed phase: %+v, %v", verdict, err)
		}
	})
}

func TestOrderV2RequiresSanitizedMedia(t *testing.T) {
	cases := map[string]func(*orderV2Fixture){
		"missing media binding": func(f *orderV2Fixture) {
			f.candidate.Media = nil
		},
		"media bound to programmatic result": func(f *orderV2Fixture) {
			f.candidate.Media[0].Result = "replay"
		},
		"unredacted derivative": func(f *orderV2Fixture) {
			f.candidate.Media[0].Redactions = 0
		},
		"derivative equals raw proof": func(f *orderV2Fixture) {
			f.candidate.Media[0].SanitizedDigest = f.candidate.Media[0].RawProofDigest
		},
		"wrong sanitizer": func(f *orderV2Fixture) {
			f.candidate.Media[0].SanitizerDigest = testDigest("other-sanitizer")
		},
		"raw proof exported": func(f *orderV2Fixture) {
			f.attachments["sbom.json"] = []byte("raw visible capture")
			f.refreshManifest()
		},
		"derivative swapped": func(f *orderV2Fixture) {
			f.candidate.Media[0].Derivative = "media-visible.jpg"
		},
		"sanitized digest changed": func(f *orderV2Fixture) {
			f.candidate.Media[0].SanitizedDigest = testDigest("other-media")
		},
		"visible check without sanitizer": func(f *orderV2Fixture) {
			f.scope.Programs.Sanitizer = ""
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newOrderV2Fixture(t)
			mutate(f)
			f.seal(t)
			f.mustRefuse(t)
		})
	}
}

func TestOrderV2RequiresTrialReceiptsAndSingleDisposition(t *testing.T) {
	t.Run("missing trial reference", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.trialRefs = nil
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("trial reviewer mismatch", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.trials[0].Reviewer = "bo"
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("unassigned trial", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.trials[0].Assignment = "trial-bo"
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("unconfirmed cleanup", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.trials[0].CleanupConfirmed = false
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("trial input outside allowed set", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.trials[0].Usage.Inputs = []string{testDigest("other-range")}
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("trial input overlaps machine proof", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.trials[0].AllowedInputs = []string{f.candidate.ProofManifest["replay"]}
		f.trials[0].Usage.Inputs = []string{f.candidate.ProofManifest["replay"]}
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("missing trial seal", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.bundle.Trials = nil
		f.mustRefuse(t)
	})
	t.Run("second disposition for candidate", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		duplicate := f.history[0]
		duplicate.CandidateDigest = f.bundle.Candidate.Digest
		duplicate.Generation = f.candidate.Generation
		duplicate.PreviousReceipt = f.bundle.History[0].Digest
		f.bundle.History = append(f.bundle.History, orderSeal(t, OrderKindDispositionV2, duplicate))
		f.mustRefuse(t)
	})
	t.Run("accepted with negative judgment", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.disposition.HumanEvents[0].Answer = OrderV2AnswerFail
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("accepted without all judgments", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.disposition.HumanEvents = f.disposition.HumanEvents[1:]
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("contradictory decision events", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.disposition.HumanEvents = append(f.disposition.HumanEvents, OrderV2HumanEvent{
			ID: "decision-reject", Actor: "bo", Role: "reviewer", Purpose: "package_review",
			Subject: OrderV2OutcomeSubject, Answer: OrderV2AnswerReject, Digest: testDigest("decision-reject"),
		})
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("decision answer differs from outcome", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.disposition.HumanEvents[1].Answer = OrderV2AnswerReturn
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("return with accept decision", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.disposition.Outcome = OrderV2OutcomeReturned
		f.disposition.Corrections = []OrderV2Correction{{
			ID: "correction-2", Criterion: "replay", Check: "replay",
			Source: testDigest("return-source"), Digest: testDigest("correction-2"),
		}}
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("return without correction", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.disposition.Outcome = OrderV2OutcomeReturned
		f.disposition.Corrections = nil
		f.disposition.HumanEvents = []OrderV2HumanEvent{{
			ID: "return-2", Actor: "ana", Role: "reviewer", Purpose: "package_review",
			Subject: OrderV2OutcomeSubject, Answer: OrderV2AnswerReturn, Digest: testDigest("return-2"),
		}}
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("rejection with corrections", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.disposition.Outcome = OrderV2OutcomeRejected
		f.disposition.Corrections = []OrderV2Correction{{
			ID: "correction-2", Criterion: "replay", Check: "replay",
			Source: testDigest("reject-source"), Digest: testDigest("correction-2"),
		}}
		f.disposition.HumanEvents = []OrderV2HumanEvent{{
			ID: "reject-1", Actor: "ana", Role: "reviewer", Purpose: "package_review",
			Subject: OrderV2OutcomeSubject, Answer: OrderV2AnswerReject, Digest: testDigest("reject-1"),
		}}
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("unknown outcome", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.disposition.Outcome = "maybe"
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("return keeps candidate open", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.disposition.Outcome = OrderV2OutcomeReturned
		f.disposition.Corrections = []OrderV2Correction{{
			ID: "correction-2", Criterion: "visible", Check: "visible",
			Source: testDigest("return-source"), Digest: testDigest("correction-2"),
		}}
		f.disposition.HumanEvents = []OrderV2HumanEvent{{
			ID: "return-2", Actor: "ana", Role: "reviewer", Purpose: "package_review",
			Subject: OrderV2OutcomeSubject, Answer: OrderV2AnswerReturn, Digest: testDigest("return-2"),
		}}
		f.trialRefs = nil
		f.seal(t)
		verdict := f.mustVerify(t)
		if verdict.Outcome != OrderV2OutcomeReturned || !verdict.MachineReady || !verdict.Current {
			t.Fatalf("return verdict: %+v", verdict)
		}
	})
	t.Run("rejection closes without success", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.disposition.Outcome = OrderV2OutcomeRejected
		f.disposition.Corrections = nil
		f.disposition.HumanEvents = []OrderV2HumanEvent{{
			ID: "reject-1", Actor: "ana", Role: "reviewer", Purpose: "package_review",
			Subject: OrderV2OutcomeSubject, Answer: OrderV2AnswerReject, Digest: testDigest("reject-1"),
		}}
		f.trialRefs = nil
		f.seal(t)
		verdict := f.mustVerify(t)
		if verdict.Outcome != OrderV2OutcomeRejected || !verdict.Current {
			t.Fatalf("rejection verdict: %+v", verdict)
		}
	})
}

func TestOrderV2FreshnessAndHistoricalVerification(t *testing.T) {
	t.Run("newer active candidate marks the record historical", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.headCandidate = testDigest("newer-candidate")
		f.headGeneration = f.candidate.Generation + 1
		f.seal(t)
		verdict := f.mustVerify(t)
		if !verdict.Historical || verdict.Current || verdict.Freshness != "historical" || verdict.Outcome != OrderV2OutcomeAccepted {
			t.Fatalf("historical verdict: %+v", verdict)
		}
	})
	t.Run("older anchor is refused", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.headCandidate = testDigest("older-candidate")
		f.headGeneration = f.candidate.Generation - 1
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("same generation different candidate is refused", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.headCandidate = testDigest("other-candidate")
		f.headGeneration = f.candidate.Generation
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("decision without a trusted checkpoint is refused", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.withCheckpoint = false
		f.seal(t)
		f.unanchor()
		f.mustRefuse(t)
	})
	t.Run("substituted losing disposition is refused", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		other := f.disposition
		other.Outcome = OrderV2OutcomeRejected
		other.Corrections = nil
		other.HumanEvents = []OrderV2HumanEvent{{
			ID: "reject-1", Actor: "ana", Role: "reviewer", Purpose: "package_review",
			Subject: OrderV2OutcomeSubject, Answer: OrderV2AnswerReject, Digest: testDigest("reject-1"),
		}}
		f.bundle.Disposition = orderSeal(t, OrderKindDispositionV2, other)
		f.mustRefuse(t)
	})
	t.Run("winning receipt omitted is refused", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.bundle.Disposition = OrderSeal{}
		f.mustRefuse(t)
	})
	t.Run("checkpoint correction history mismatch", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.checkpoint.Corrections = []string{testDigest("wrong-correction")}
		f.resealCheckpoint(t)
		f.mustRefuse(t)
	})
	t.Run("checkpoint trial list mismatch", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.checkpoint.Trials = append(f.checkpoint.Trials, testDigest("missing-trial"))
		f.resealCheckpoint(t)
		f.mustRefuse(t)
	})
	t.Run("candidate only with unknown freshness", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.withDisposition, f.withCheckpoint = false, false
		f.seal(t)
		f.unanchor()
		verdict, err := f.verify(t)
		if err != nil || verdict.Freshness != "unknown" || !verdict.MachineReady || verdict.Historical || verdict.Current {
			t.Fatalf("unanchored candidate: %+v, %v", verdict, err)
		}
	})
	t.Run("anchor after sealer time is unknown", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.withDisposition = false
		f.seal(t)
		f.opts.AsOf = orderV2TestBase
		verdict, err := f.verify(t)
		if err != nil || verdict.Freshness != "unknown" || verdict.Current || verdict.Historical {
			t.Fatalf("stale anchor: %+v, %v", verdict, err)
		}
	})
}

func TestOrderV2FreshnessErrorsAreTyped(t *testing.T) {
	freshness := map[string]func(*orderV2Fixture){
		"stale anchor time": func(f *orderV2Fixture) {
			f.opts.AsOf = orderV2TestBase
		},
		"mismatched trusted head": func(f *orderV2Fixture) {
			f.opts.ActiveCandidate = testDigest("other-candidate")
			f.opts.ActiveGeneration = f.candidate.Generation
		},
		"trusted head generation differs": func(f *orderV2Fixture) {
			f.opts.ActiveCandidate = f.bundle.Candidate.Digest
			f.opts.ActiveGeneration = f.candidate.Generation + 1
		},
		"older anchor": func(f *orderV2Fixture) {
			f.headCandidate = testDigest("older-candidate")
			f.headGeneration = f.candidate.Generation - 1
			f.seal(t)
		},
		"decision without a trusted checkpoint": func(f *orderV2Fixture) {
			f.withCheckpoint = false
			f.seal(t)
			f.unanchor()
		},
	}
	for name, mutate := range freshness {
		t.Run("freshness/"+name, func(t *testing.T) {
			f := newOrderV2Fixture(t)
			mutate(f)
			_, err := f.verify(t)
			if err == nil || !errors.Is(err, ErrV2Freshness) {
				t.Fatalf("freshness failure %v does not match ErrV2Freshness", err)
			}
		})
	}
	refused := map[string]func(t *testing.T, f *orderV2Fixture){
		"tampered checkpoint signature": func(t *testing.T, f *orderV2Fixture) {
			f.bundle.Checkpoint.Signature = append([]byte(nil), f.bundle.Checkpoint.Signature...)
			f.bundle.Checkpoint.Signature[0] ^= 0xff
		},
		"unknown checkpoint key": func(t *testing.T, f *orderV2Fixture) {
			var checkpoint OrderV2Checkpoint
			if err := VerifyOrderSeal(f.bundle.Checkpoint, OrderKindCheckpointV2, []ed25519.PublicKey{testPublicKey(1)}, &checkpoint); err != nil {
				t.Fatal(err)
			}
			seal, err := SealOrder(OrderKindCheckpointV2, checkpoint, testPrivateKey(2))
			if err != nil {
				t.Fatal(err)
			}
			f.bundle.Checkpoint = seal
		},
		"malformed checkpoint structure": func(t *testing.T, f *orderV2Fixture) {
			var checkpoint OrderV2Checkpoint
			if err := VerifyOrderSeal(f.bundle.Checkpoint, OrderKindCheckpointV2, []ed25519.PublicKey{testPublicKey(1)}, &checkpoint); err != nil {
				t.Fatal(err)
			}
			checkpoint.Candidate = "not-a-digest"
			f.bundle.Checkpoint = orderSeal(t, OrderKindCheckpointV2, checkpoint)
		},
		"checkpoint contradicts disposition": func(t *testing.T, f *orderV2Fixture) {
			f.checkpoint.Corrections = []string{testDigest("wrong-correction")}
			f.resealCheckpoint(t)
		},
	}
	for name, mutate := range refused {
		t.Run("refused/"+name, func(t *testing.T) {
			f := newOrderV2Fixture(t)
			mutate(t, f)
			_, err := f.verify(t)
			if err == nil || errors.Is(err, ErrV2Freshness) {
				t.Fatalf("checkpoint refusal %v must not match ErrV2Freshness", err)
			}
			if !errors.Is(err, ErrInvalidBundle) && !errors.Is(err, ErrInvalidSignature) && !errors.Is(err, ErrUnknownSigningKey) {
				t.Fatalf("checkpoint refusal %v was not an integrity failure", err)
			}
		})
	}
}

func TestOrderV2RetainedCorrections(t *testing.T) {
	t.Run("complete candidate carries the correction", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		if !slicesContains(f.candidate.Corrections, "correction-1") {
			t.Fatal("fixture lost its retained correction")
		}
		f.mustVerify(t)
	})
	t.Run("dropped correction is refused", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.candidate.Corrections = nil
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("repeated correction is refused", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.candidate.Corrections = []string{"correction-1", "correction-1"}
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("broken correction blocks acceptance", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.candidate.Results[0].Status = OrderV2StatusFail
		f.candidate.Results[0].Actual = "two"
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("supersession from the current revision is refused", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.history[0].Revision = f.scope.Revision
		f.scope.Supersessions = []OrderSupersession{{ID: "correction-1", Authority: "owner", Reason: "retired by the owner"}}
		f.seal(t)
		f.mustRefuse(t)
	})
	t.Run("authorized supersession retires the correction", func(t *testing.T) {
		f := newOrderV2Fixture(t)
		f.scope.Supersessions = []OrderSupersession{{ID: "correction-1", Authority: "owner", Reason: "retired by the owner"}}
		f.candidate.Corrections = nil
		f.seal(t)
		f.mustVerify(t)
	})
}

func TestOrderV2PreservesV1Evidence(t *testing.T) {
	b, _, _, receipt, opts := orderFixture(t)
	verdict, err := VerifyOrder(b, opts)
	if err != nil || !verdict.Trusted || !verdict.Integrity || !verdict.Complete || !verdict.MachineReady {
		t.Fatalf("V1 candidate: %+v, %v", verdict, err)
	}
	b.Receipt = orderSeal(t, "receipt", receipt)
	verdict, err = VerifyOrder(b, opts)
	if err != nil || !verdict.Attested || verdict.Decision != "attest" {
		t.Fatalf("V1 receipt: %+v, %v", verdict, err)
	}
	for _, kind := range []string{"scope", "candidate", "receipt"} {
		if !orderKind(kind) {
			t.Fatalf("V1 kind %q was removed", kind)
		}
	}
}

// slicesContains avoids importing slices for one assertion in the tests.
func slicesContains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
