package evidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/identity"
)

var update = flag.Bool("update", false, "rewrite testdata golden files")

// testT0 is the fixed clock every fixture uses, so a signed golden bundle is
// byte-for-byte deterministic (Ed25519 signatures are deterministic).
var testT0 = time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)

func at(minutes int) time.Time { return testT0.Add(time.Duration(minutes) * time.Minute) }

func testDigest(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func testTaskHash(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

func testCommit(nibble byte) string {
	return strings.Repeat(fmt.Sprintf("%x", nibble&0x0f), 40)
}

func testPrivateKey(seedByte byte) ed25519.PrivateKey {
	seed := bytes.Repeat([]byte{seedByte}, ed25519.SeedSize)
	return ed25519.NewKeyFromSeed(seed)
}

func testPublicKey(seedByte byte) ed25519.PublicKey {
	return testPrivateKey(seedByte).Public().(ed25519.PublicKey)
}

func writeTestPrivateKey(t *testing.T, priv ed25519.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "evidence-signing-key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write private key: %v", err)
	}
	return path
}

func writeTestPublicKey(t *testing.T, pubs ...ed25519.PublicKey) string {
	t.Helper()
	var buf bytes.Buffer
	for _, pub := range pubs {
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatalf("marshal public key: %v", err)
		}
		if err := pem.Encode(&buf, &pem.Block{Type: "PUBLIC KEY", Bytes: der}); err != nil {
			t.Fatalf("encode public key: %v", err)
		}
	}
	path := filepath.Join(t.TempDir(), "evidence-public-keys.pem")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write public key: %v", err)
	}
	return path
}

// testBundle is the complete, valid, deployed change fixture. Every field is
// fixed so signing it produces a deterministic golden document.
func testBundle() Bundle {
	baseline := testCommit(0xa)
	result := testCommit(0xb)
	mergeCommit := testCommit(0xc)
	baseCommit := testCommit(0xd)
	priorRevision := testCommit(0xe)
	repository := "https://github.com/example/service"
	return Bundle{
		SchemaVersion:  SchemaVersion,
		Change:         ChangeIdentity{ID: "chg-2026-12-07-0001", Scope: "default", Repository: repository, RequestedRevision: "main", WorkType: "feature", RiskTier: "human-approval", FinalState: FinalStateDeployed},
		WorkItem:       WorkItem{Kind: WorkItemForge, ID: "github:example/service#42", Requester: "octocat", Sponsor: "maintainer", URL: "https://github.com/example/service/issues/42", InputDigest: testDigest("work item")},
		TaskHash:       testTaskHash("golden task"),
		SpecHash:       testDigest("spec"),
		ArtifactDigest: testDigest("artifact"),
		BaselineCommit: baseline,
		ResultCommit:   result,
		Policy:         PolicyEvidence{Name: "standard", Digest: testDigest("policy"), Tier: "human-approval", RequiredApprovals: 1, RequiresSpec: true},
		Verification: VerificationEvidence{
			Gates: []GateResult{{
				Name: "unit", Command: []string{"go", "test", "./..."}, ExitCode: 0, Status: GatePassed,
				Mandatory: true, StartedAt: at(4), FinishedAt: at(5), OutputDigest: testDigest("gate output"),
			}},
			CI: []CIResult{{
				Provider: "github-actions", Repository: repository, RunID: "12345", Commit: result,
				CheckContext: "ci/test", Conclusion: CISuccess, Actor: "github-actions[bot]",
				ObservedAt: at(6), ResultDigest: testDigest("ci result"),
			}},
		},
		AgentReview: &AdvisoryReview{Reviewer: "esf-reviewer", Findings: []string{"advisory finding"}, RecordedAt: at(6)},
		Approvals: []Approval{{
			ApprovalID: "apr-0001", Decision: "approve",
			Actor:              identity.Actor{ID: "alice", Source: identity.SourceForge, Verified: true},
			AccountType:        "User",
			Permission:         "write",
			PermissionVerified: true,
			Channel:            "forge",
			ArtifactDigest:     testDigest("artifact"),
			ApprovedHead:       result,
			SpecHash:           testDigest("spec"),
			PolicyDigest:       testDigest("policy"),
			Tier:               "human-approval",
			DeploymentTarget:   "prod",
			Reason:             "reviewed the exact artifact",
			ApprovedAt:         at(7),
			ExpiresAt:          at(90),
		}},
		Merge: &MergeRecord{
			OperationID: "merge-0001", Provider: "github", Repository: repository,
			Revision: result, MergeCommit: mergeCommit, BaseCommit: baseCommit,
			ArtifactDigest: testDigest("artifact"), PolicyDigest: testDigest("policy"),
			MergedAt: at(9), MergedBy: "factory-merge",
		},
		Deploy: &DeployRecord{
			OperationID: "deploy-0001", Provider: "http", Target: "prod", Environment: "production",
			Revision: mergeCommit, ArtifactDigest: testDigest("artifact"), EvidenceDigest: testDigest("deploy evidence"),
			PolicyDigest: testDigest("policy"), Approver: "alice",
			PriorRevision: priorRevision, PriorGeneration: 41,
			ObservedRevision: mergeCommit, ObservedGeneration: 42, ObservedHealth: HealthHealthy,
			RollbackClass: RollbackSafe, Status: DeploymentDeployed,
			DispatchedAt: at(10), ObservedAt: at(11), FinishedAt: at(12),
		},
		Stages: []StageTimestamp{
			{Stage: "INTAKE", At: at(0)},
			{Stage: "TRIAGED", At: at(1)},
			{Stage: "SPEC_REVIEW", At: at(2)},
			{Stage: "READY", At: at(3)},
			{Stage: "IMPLEMENTING", At: at(4)},
			{Stage: "VERIFYING", At: at(5)},
			{Stage: "REVIEW", At: at(6)},
			{Stage: "MERGE_READY", At: at(7)},
			{Stage: "MERGING", At: at(8)},
			{Stage: "MERGED", At: at(9)},
			{Stage: "DEPLOYING", At: at(10)},
			{Stage: "POST_DEPLOY_VERIFY", At: at(11)},
			{Stage: "DEPLOYED", At: at(12)},
		},
		NonClaims: DefaultNonClaims(),
		Attachments: []Attachment{
			{Path: "changes.patch", Kind: AttachmentPatch, Digest: testDigest("patch bytes"), Size: 42, Redacted: true},
			{Path: "verification/unit.log", Kind: AttachmentGateLog, Digest: testDigest("unit log"), Size: 128},
		},
	}
}

// rolledBackBundle is the fixture for a deploy that failed post-deploy
// verification and was safely rolled back.
func rolledBackBundle() Bundle {
	b := testBundle()
	result := testCommit(0xb)
	mergeCommit := testCommit(0xc)
	priorRevision := testCommit(0xe)
	b.Change.FinalState = FinalStateRolledBack
	b.Deploy.Status = DeploymentUnhealthy
	b.Deploy.FailureClass = "post-deploy-verification"
	b.Deploy.ObservedRevision = result
	b.Deploy.ObservedHealth = HealthUnhealthy
	b.Rollback = &RollbackRecord{
		OperationID: "rollback-0001", FailedOperationID: "deploy-0001", Provider: "http",
		Target: "prod", Environment: "production",
		FailedRevision: mergeCommit, FailedGeneration: 42,
		RestoredRevision: priorRevision, RestoredGeneration: 42,
		ObservedRevision: priorRevision, ObservedGeneration: 42, ObservedHealth: HealthHealthy,
		RollbackClass: RollbackSafe, Status: RollbackRestored,
		DispatchedAt: at(11), ObservedAt: at(12), FinishedAt: at(13),
	}
	b.Stages[len(b.Stages)-1] = StageTimestamp{Stage: "ROLLED_BACK", At: at(13)}
	return b
}

func signTestBundle(t *testing.T, b Bundle) ([]byte, Signature) {
	t.Helper()
	document, signature, err := Sign(b, SignOptions{
		PrivateKeyPath: writeTestPrivateKey(t, testPrivateKey(0x01)),
		KeyRef:         "factory-evidence-2026-12",
		SignedAt:       at(20),
	})
	if err != nil {
		t.Fatalf("sign test bundle: %v", err)
	}
	return document, signature
}

func TestGoldenBundleSignsAndVerifies(t *testing.T) {
	goldenPath := filepath.Join("testdata", "golden-bundle.json")
	document, signature := signTestBundle(t, testBundle())

	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goldenPath, document, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	golden, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read golden bundle (run with -update to create it): %v", err)
	}
	if !bytes.Equal(golden, document) {
		t.Fatalf("signed bundle is not the deterministic golden document\nwant:\n%s\ngot:\n%s", golden, document)
	}

	result, err := VerifyFile(goldenPath, VerifyOptions{PublicKeyPath: writeTestPublicKey(t, testPublicKey(0x01))})
	if err != nil {
		t.Fatalf("verify golden bundle: %v", err)
	}
	if result.SchemaVersion != SchemaVersion || result.ChangeID != "chg-2026-12-07-0001" || result.FinalState != FinalStateDeployed {
		t.Fatalf("verdict lost identity: %+v", result)
	}
	if result.BundleDigest != signature.BundleDigest || result.KeyID != signature.KeyID || result.KeyRef != "factory-evidence-2026-12" {
		t.Fatalf("verdict does not match the signature: %+v vs %+v", result, signature)
	}
	if result.CurrentApprovals != 1 || result.Attachments != 2 || result.MergeCommit != testCommit(0xc) {
		t.Fatalf("verdict lost authoritative facts: %+v", result)
	}
	if len(result.NonClaims) == 0 {
		t.Fatal("verdict dropped the non-claims")
	}
}

func TestMarshalIsCanonicalAndRedactsSecrets(t *testing.T) {
	b := testBundle()
	secret := "sk-abcdefghijklmnopqrst"
	b.Deploy.Detail = "deploying with Authorization: Bearer abcdefghijklmnop and token " + secret
	b.Verification.Gates[0].Detail = "GITHUB_TOKEN=" + secret

	registered := "hunter2-super-secret"
	redacted := NewRedactor(registered).Redact("token " + registered)
	if redacted == "token "+registered || !strings.Contains(redacted, RedactionMask) {
		t.Fatalf("redactor did not mask a registered secret: %q", redacted)
	}

	canonical, err := Marshal(b)
	if err != nil {
		t.Fatalf("marshal bundle: %v", err)
	}
	if bytes.Contains(canonical, []byte(secret)) {
		t.Fatal("bundle contains the registered secret")
	}
	if bytes.Contains(canonical, []byte("Bearer abcdefghijklmnop")) {
		t.Fatal("bundle contains an unredacted bearer token")
	}
	if !bytes.Contains(canonical, []byte(RedactionMask)) {
		t.Fatal("redaction mask was not written")
	}
	again, err := Canonicalize(canonical)
	if err != nil {
		t.Fatalf("canonicalize marshaled bundle: %v", err)
	}
	if !bytes.Equal(again, canonical) {
		t.Fatal("Marshal output is not canonical")
	}

	var decoded Bundle
	if err := json.Unmarshal(canonical, &decoded); err != nil {
		t.Fatalf("decode canonical bundle: %v", err)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("redacted bundle no longer validates: %v", err)
	}
}

func TestCanonicalizationIsStableAcrossMapOrder(t *testing.T) {
	first := []byte(`{"b":{"y":2,"x":[true,null,"s"]},"a":1}`)
	second := []byte("{\n  \"a\": 1,\n  \"b\": {\"x\": [true, null, \"s\"], \"y\": 2}\n}\n")
	canonicalFirst, err := Canonicalize(first)
	if err != nil {
		t.Fatal(err)
	}
	canonicalSecond, err := Canonicalize(second)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(canonicalFirst, canonicalSecond) {
		t.Fatalf("canonicalization depends on map order: %s vs %s", canonicalFirst, canonicalSecond)
	}
	if string(canonicalFirst) != `{"a":1,"b":{"x":[true,null,"s"],"y":2}}` {
		t.Fatalf("unexpected canonical form: %s", canonicalFirst)
	}

	for name, input := range map[string]string{
		"duplicate key": `{"a":1,"a":2}`,
		"trailing data": `{"a":1}{"b":2}`,
		"malformed":     `{"a":`,
	} {
		if _, err := Canonicalize([]byte(input)); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
}

func TestBundleValidationRejectsIncompleteOrInconsistentAuthoritativeRecords(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Bundle)
		wantSub string
	}{
		{"unknown final state", func(b *Bundle) { b.Change.FinalState = "SHIPPED" }, "final_state"},
		{"missing change id", func(b *Bundle) { b.Change.ID = "" }, "change id"},
		{"missing task hash", func(b *Bundle) { b.TaskHash = "" }, "task_hash"},
		{"missing spec for spec policy", func(b *Bundle) { b.SpecHash = "" }, "spec_hash"},
		{"missing non-claims", func(b *Bundle) { b.NonClaims = nil }, "non-claims"},
		{"blank non-claim", func(b *Bundle) { b.NonClaims = []string{""} }, "non-claims"},
		{"deployed without deploy", func(b *Bundle) { b.Deploy = nil }, "deploy record"},
		{"deploy without merge", func(b *Bundle) { b.Merge = nil }, "merge record"},
		{"merge on a verification failure", func(b *Bundle) {
			b.Change.FinalState = FinalStateVerificationFailed
			b.Deploy = nil
			b.Stages[len(b.Stages)-1] = StageTimestamp{Stage: "VERIFICATION_FAILED", At: at(13)}
		}, "merge record is inconsistent"},
		{"rollback without deploy", func(b *Bundle) {
			b.Rollback = &RollbackRecord{OperationID: "rollback-0001"}
		}, "rollback"},
		{"deploy revision is not the merge commit", func(b *Bundle) { b.Deploy.Revision = testCommit(0xf) }, "merged revision"},
		{"merge revision is not the result commit", func(b *Bundle) { b.Merge.Revision = testCommit(0xf) }, "result commit"},
		{"merge artifact digest differs", func(b *Bundle) { b.Merge.ArtifactDigest = testDigest("other") }, "artifact digest"},
		{"deploy artifact digest differs", func(b *Bundle) { b.Deploy.ArtifactDigest = testDigest("other") }, "artifact digest"},
		{"required approval is missing", func(b *Bundle) { b.Approvals = nil }, "approval"},
		{"approval policy digest differs", func(b *Bundle) { b.Approvals[0].PolicyDigest = testDigest("other policy") }, "policy digest"},
		{"approval artifact digest differs", func(b *Bundle) { b.Approvals[0].ArtifactDigest = testDigest("other artifact") }, "artifact digest"},
		{"approval head differs from the merged revision", func(b *Bundle) { b.Approvals[0].ApprovedHead = testCommit(0xf) }, "approved head"},
		{"approval arrives after the merge", func(b *Bundle) { b.Approvals[0].ApprovedAt = at(46) }, "approval"},
		{"approval expired before the merge", func(b *Bundle) { b.Approvals[0].ExpiresAt = at(9) }, "approval"},
		{"approval actor is not verified", func(b *Bundle) {
			b.Approvals[0].Actor = identity.Actor{ID: "alice", Source: identity.SourceForge}
		}, "approval"},
		{"approval actor is a bot", func(b *Bundle) { b.Approvals[0].AccountType = "Bot" }, "human"},
		{"approval actor is an AI source", func(b *Bundle) {
			b.Approvals[0].Actor = identity.Actor{ID: "agent", Source: identity.SourceSystem, Verified: true}
		}, "approval"},
		{"approval permission unverified", func(b *Bundle) { b.Approvals[0].PermissionVerified = false }, "permission"},
		{"auto-approved merge with required approvals", func(b *Bundle) { b.Merge.AutoApproved = true }, "auto"},
		{"mandatory gate failed", func(b *Bundle) {
			b.Verification.Gates[0].Status = GateFailed
			b.Verification.Gates[0].ExitCode = 1
		}, "gate"},
		{"mandatory gate skipped", func(b *Bundle) { b.Verification.Gates[0].Status = GateSkipped }, "gate"},
		{"gate verdict disagrees with exit code", func(b *Bundle) { b.Verification.Gates[0].ExitCode = 1 }, "exit code"},
		{"ci failed before merge", func(b *Bundle) { b.Verification.CI[0].Conclusion = CIFailure }, "CI"},
		{"ci result is for another commit", func(b *Bundle) { b.Verification.CI[0].Commit = testCommit(0xf) }, "CI"},
		{"stage list does not end in the final state", func(b *Bundle) {
			b.Stages[len(b.Stages)-1].Stage = "MERGED"
		}, "stage"},
		{"stage timestamps go backwards", func(b *Bundle) { b.Stages[3].At = at(-1) }, "stage"},
		{"missing intake stage", func(b *Bundle) { b.Stages = b.Stages[1:] }, "INTAKE"},
		{"attachment digest is malformed", func(b *Bundle) { b.Attachments[0].Digest = "sha256:not-hex" }, "attachment"},
		{"attachment escapes the root", func(b *Bundle) { b.Attachments[0].Path = "../escape" }, "attachment"},
		{"attachment path is absolute", func(b *Bundle) { b.Attachments[0].Path = "/etc/passwd" }, "attachment"},
		{"duplicate attachment path", func(b *Bundle) { b.Attachments[1].Path = b.Attachments[0].Path }, "attachment"},
		{"unknown attachment kind", func(b *Bundle) { b.Attachments[0].Kind = "screenshot" }, "attachment"},
		{"policy digest missing", func(b *Bundle) { b.Policy.Digest = "" }, "policy"},
		{"negative required approvals", func(b *Bundle) { b.Policy.RequiredApprovals = -1 }, "required_approvals"},
		{"invalid rollback class", func(b *Bundle) { b.Deploy.RollbackClass = "sometimes" }, "rollback class"},
		{"deployed status is not observed", func(b *Bundle) { b.Deploy.ObservedHealth = HealthUnknown }, "health"},
		{"deploy did not advance the generation", func(b *Bundle) { b.Deploy.ObservedGeneration = 41 }, "generation"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := testBundle()
			tc.mutate(&b)
			err := b.Validate()
			if err == nil {
				t.Fatal("invalid bundle validated")
			}
			if !errors.Is(err, ErrInvalidBundle) {
				t.Fatalf("error is not ErrInvalidBundle: %v", err)
			}
			if tc.wantSub != "" && !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error %q does not explain %q", err, tc.wantSub)
			}
		})
	}
}

func TestRolledBackBundleValidates(t *testing.T) {
	b := rolledBackBundle()
	if err := b.Validate(); err != nil {
		t.Fatalf("valid rolled-back fixture rejected: %v", err)
	}
	b.Rollback.FailedOperationID = "deploy-9999"
	if err := b.Validate(); err == nil || !strings.Contains(err.Error(), "failed operation") {
		t.Fatalf("rollback bound to another deploy was accepted: %v", err)
	}
	b = rolledBackBundle()
	b.Rollback.RestoredRevision = testCommit(0xf)
	if err := b.Validate(); err == nil {
		t.Fatal("rollback that did not restore the prior revision was accepted")
	}
}

func TestSchemaVersionIsWrittenAndUnknownVersionRejected(t *testing.T) {
	b := testBundle()
	b.SchemaVersion = ""
	document, signature, err := Sign(b, SignOptions{
		PrivateKeyPath: writeTestPrivateKey(t, testPrivateKey(0x01)),
		SignedAt:       at(20),
	})
	if err != nil {
		t.Fatalf("sign bundle with defaulted schema version: %v", err)
	}
	if signature.BundleDigest == "" {
		t.Fatal("signature has no bundle digest")
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(document, &decoded); err != nil {
		t.Fatal(err)
	}
	var version string
	if err := json.Unmarshal(decoded["schema_version"], &version); err != nil || version != SchemaVersion {
		t.Fatalf("schema version not written: %q (%v)", version, err)
	}
	if signature.Algorithm != SignatureAlgorithmEd25519 {
		t.Fatalf("signature algorithm: %q", signature.Algorithm)
	}

	b.SchemaVersion = "esf.change-evidence/v2"
	if _, _, err := Sign(b, SignOptions{
		PrivateKeyPath: writeTestPrivateKey(t, testPrivateKey(0x01)),
		SignedAt:       at(20),
	}); !errors.Is(err, ErrUnsupportedSchemaVersion) {
		t.Fatalf("unknown schema version signed: %v", err)
	}
}
