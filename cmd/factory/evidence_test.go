package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/evidence"
)

var cliEvidenceTime = time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

// cliEvidenceBundle is a small but complete MERGED_NO_DEPLOY bundle: the
// command under test needs a valid signed document, not every lifecycle state.
func cliEvidenceBundle() evidence.Bundle {
	result := strings.Repeat("b", 40)
	mergeCommit := strings.Repeat("c", 40)
	base := strings.Repeat("a", 40)
	artifact := "sha256:" + strings.Repeat("1", 64)
	policy := "sha256:" + strings.Repeat("2", 64)
	repository := "https://github.com/example/service"
	return evidence.Bundle{
		SchemaVersion:  evidence.SchemaVersion,
		Change:         evidence.ChangeIdentity{ID: "chg-cli-0001", Scope: "default", Repository: repository, WorkType: "docs", RiskTier: "low", FinalState: evidence.FinalStateMergedNoDeploy},
		WorkItem:       evidence.WorkItem{Kind: evidence.WorkItemCLI, ID: "cli:chg-cli-0001", Requester: "operator"},
		TaskHash:       strings.Repeat("d", 64),
		ArtifactDigest: artifact,
		BaselineCommit: base,
		ResultCommit:   result,
		Policy:         evidence.PolicyEvidence{Name: "standard", Digest: policy, Tier: "low", RequiredApprovals: 0},
		Verification: evidence.VerificationEvidence{Gates: []evidence.GateResult{{
			Name: "unit", Command: []string{"go", "test", "./..."}, ExitCode: 0, Status: evidence.GatePassed,
			Mandatory: true, StartedAt: cliEvidenceTime, FinishedAt: cliEvidenceTime.Add(time.Minute),
		}}},
		Merge: &evidence.MergeRecord{
			OperationID: "merge-cli-0001", Provider: "github", Repository: repository,
			Revision: result, MergeCommit: mergeCommit, BaseCommit: base,
			ArtifactDigest: artifact, PolicyDigest: policy,
			MergedAt: cliEvidenceTime.Add(2 * time.Minute), MergedBy: "factory-merge", AutoApproved: true,
		},
		Stages: []evidence.StageTimestamp{
			{Stage: "INTAKE", At: cliEvidenceTime},
			{Stage: "MERGED_NO_DEPLOY", At: cliEvidenceTime.Add(2 * time.Minute)},
		},
		NonClaims: evidence.DefaultNonClaims(),
	}
}

// cliEvidenceKeys writes an owner-only private key and its public key file.
func cliEvidenceKeys(t *testing.T, seed byte) (privatePath, publicPath string, priv ed25519.PrivateKey) {
	t.Helper()
	priv = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	dir := t.TempDir()
	privatePath = filepath.Join(dir, "evidence-signing-key.pem")
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privatePath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	publicPath = filepath.Join(dir, "evidence-public-key.pem")
	pubDER, err := x509.MarshalPKIXPublicKey(priv.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(publicPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return privatePath, publicPath, priv
}

func cliSignEvidence(t *testing.T, b evidence.Bundle) (document []byte, bundlePath, publicPath string) {
	t.Helper()
	privatePath, publicPath, _ := cliEvidenceKeys(t, 0x41)
	document, _, err := evidence.Sign(b, evidence.SignOptions{
		PrivateKeyPath: privatePath,
		KeyRef:         "factory-evidence-2026-12",
		SignedAt:       cliEvidenceTime.Add(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("sign CLI fixture: %v", err)
	}
	bundlePath = filepath.Join(t.TempDir(), "evidence.json")
	if err := os.WriteFile(bundlePath, document, 0o600); err != nil {
		t.Fatal(err)
	}
	return document, bundlePath, publicPath
}

func TestEvidenceVerifyCommandSucceedsOffline(t *testing.T) {
	document, bundlePath, publicPath := cliSignEvidence(t, cliEvidenceBundle())
	_ = document

	output, err := executeFactoryCommand(t, "evidence", "verify", bundlePath, "--public-key", publicPath)
	if err != nil {
		t.Fatalf("evidence verify: %v\n%s", err, output)
	}
	for _, want := range []string{"EVIDENCE VERIFIED", "esf.change-evidence/v1", "chg-cli-0001", "sha256:", "VERDICT: VERIFIED"} {
		if !strings.Contains(output, want) {
			t.Fatalf("verdict output does not contain %q:\n%s", want, output)
		}
	}
	if strings.Contains(output, "PRIVATE KEY") {
		t.Fatalf("verdict output printed private-key material:\n%s", output)
	}
}

func TestEvidenceVerifyCommandFailsOnModifiedBundle(t *testing.T) {
	document, bundlePath, publicPath := cliSignEvidence(t, cliEvidenceBundle())
	tampered := bytes.Replace(document, []byte(`"final_state":"MERGED_NO_DEPLOY"`), []byte(`"final_state":"DEPLOYED"`), 1)
	if bytes.Equal(tampered, document) {
		t.Fatal("fixture did not contain the field to tamper")
	}
	if err := os.WriteFile(bundlePath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}

	output, err := executeFactoryCommand(t, "evidence", "verify", bundlePath, "--public-key", publicPath)
	if err == nil {
		t.Fatalf("modified bundle verified:\n%s", output)
	}
	if !strings.Contains(err.Error(), "evidence verification failed") {
		t.Fatalf("failure is not a clear verification verdict: %v", err)
	}
	if strings.Contains(output, "VERDICT: VERIFIED") {
		t.Fatalf("modified bundle printed a success verdict:\n%s", output)
	}
}

func TestEvidenceVerifyCommandRequiresPublicKeyAndRejectsWrongKey(t *testing.T) {
	_, bundlePath, publicPath := cliSignEvidence(t, cliEvidenceBundle())

	output, err := executeFactoryCommand(t, "evidence", "verify", bundlePath)
	if err == nil {
		t.Fatalf("verification without a key succeeded:\n%s", output)
	}
	if !strings.Contains(err.Error(), "public key") || !strings.Contains(err.Error(), "--public-key") {
		t.Fatalf("missing-key error is not actionable: %v", err)
	}

	_, otherPublicPath, _ := cliEvidenceKeys(t, 0x42)
	if _, err := executeFactoryCommand(t, "evidence", "verify", bundlePath, "--public-key", otherPublicPath); err == nil {
		t.Fatal("bundle verified under a different key")
	}

	if _, err := executeFactoryCommand(t, "evidence", "verify", bundlePath, "--public-key", publicPath, "--json"); err != nil {
		t.Fatalf("JSON verification failed: %v", err)
	}
}

func TestEvidenceVerifyCommandJSONVerdict(t *testing.T) {
	_, bundlePath, publicPath := cliSignEvidence(t, cliEvidenceBundle())
	output, err := executeFactoryCommand(t, "evidence", "verify", bundlePath, "--public-key", publicPath, "--json")
	if err != nil {
		t.Fatalf("JSON verify: %v\n%s", err, output)
	}
	var verdict map[string]any
	if err := json.Unmarshal([]byte(output), &verdict); err != nil {
		t.Fatalf("verdict is not JSON: %v\n%s", err, output)
	}
	if verdict["verdict"] != "VERIFIED" || verdict["change_id"] != "chg-cli-0001" {
		t.Fatalf("unexpected JSON verdict: %+v", verdict)
	}
}

func TestEvidenceVerifyCommandPrintsNoSecret(t *testing.T) {
	b := cliEvidenceBundle()
	// A writer that bypassed redaction would still not leak: signing redacts
	// bundle strings, and the command re-redacts before printing. The non-claim
	// is printed, so it proves the display path is redacted too.
	b.NonClaims[0] = "receipt records token=ghp_abcdefghijklmnopqrstuvwx"
	b.Merge.Verification = "receipt token=sk-abcdefghijklmnopqrst"
	privatePath, publicPath, priv := cliEvidenceKeys(t, 0x41)
	document, _, err := evidence.Sign(b, evidence.SignOptions{
		PrivateKeyPath: privatePath,
		KeyRef:         "factory-evidence-2026-12",
		SignedAt:       cliEvidenceTime.Add(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	bundlePath := filepath.Join(t.TempDir(), "evidence.json")
	if err := os.WriteFile(bundlePath, document, 0o600); err != nil {
		t.Fatal(err)
	}

	output, err := executeFactoryCommand(t, "evidence", "verify", bundlePath, "--public-key", publicPath)
	if err != nil {
		t.Fatalf("verify: %v\n%s", err, output)
	}
	for _, secret := range []string{
		"sk-abcdefghijklmnopqrst",
		"ghp_abcdefghijklmnopqrstuvwx",
		base64.StdEncoding.EncodeToString(priv.Seed()),
	} {
		if strings.Contains(output, secret) {
			t.Fatalf("verdict printed secret %q:\n%s", secret, output)
		}
	}
	if !strings.Contains(output, evidence.RedactionMask) {
		t.Fatalf("redacted value was not marked:\n%s", output)
	}
}

func TestEvidenceVerifyCommandChecksAttachmentsWhenAsked(t *testing.T) {
	patch := []byte("patch bytes")
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "changes.patch"), patch, 0o600); err != nil {
		t.Fatal(err)
	}
	b := cliEvidenceBundle()
	sum := sha256.Sum256(patch)
	b.Attachments = []evidence.Attachment{{
		Path: "changes.patch", Kind: evidence.AttachmentPatch,
		Digest: "sha256:" + hex.EncodeToString(sum[:]), Size: int64(len(patch)),
	}}
	_, bundlePath, publicPath := cliSignEvidence(t, b)

	output, err := executeFactoryCommand(t, "evidence", "verify", bundlePath, "--public-key", publicPath, "--attachments", root)
	if err != nil {
		t.Fatalf("verify with attachments: %v\n%s", err, output)
	}
	if !strings.Contains(output, "1 verified") {
		t.Fatalf("attachment verification not reported:\n%s", output)
	}

	if err := os.WriteFile(filepath.Join(root, "changes.patch"), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := executeFactoryCommand(t, "evidence", "verify", bundlePath, "--public-key", publicPath, "--attachments", root); err == nil {
		t.Fatal("modified attachment verified")
	}
}

func TestEvidenceVerifyCommandReportsUnknownSchemaVersion(t *testing.T) {
	document, bundlePath, publicPath := cliSignEvidence(t, cliEvidenceBundle())
	tampered := bytes.Replace(document, []byte(evidence.SchemaVersion), []byte("esf.change-evidence/v2"), 1)
	if err := os.WriteFile(bundlePath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	output, err := executeFactoryCommand(t, "evidence", "verify", bundlePath, "--public-key", publicPath)
	if err == nil {
		t.Fatalf("unknown schema version verified:\n%s", output)
	}
	if !strings.Contains(err.Error(), "schema") && !strings.Contains(err.Error(), "version") {
		t.Fatalf("error does not explain the schema mismatch: %v", err)
	}
}
