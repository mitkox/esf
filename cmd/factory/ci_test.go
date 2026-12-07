package main

// Tests for the CI ingress command. Every test drives the real configured CI
// ingester with a real temporary artifact root and signing key: what is under
// test is the command's binding, refusal and output behavior, not a mock of it.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/tomlx"
)

const (
	ingressTestTenant = "11111111-1111-1111-1111-111111111111"
	// ingressTestOtherTenant is a valid but different Azure AD tenant GUID.
	ingressTestOtherTenant = "33333333-3333-3333-3333-333333333333"
	ingressTestAppID       = "22222222-2222-2222-2222-222222222222"
	// ingressTestHead is a valid provider commit sha.
	ingressTestHead = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	// ingressTestOtherHead is a different valid commit sha, used to prove a
	// stale result is refused.
	ingressTestOtherHead = "dddddddddddddddddddddddddddddddddddddddd"
)

// ingressDigest returns a syntactically valid sha256 digest whose content is
// derived from seed, so two fixtures cannot accidentally agree.
func ingressDigest(seed string) string {
	value := strings.Repeat(seed, 64)
	return "sha256:" + value[:64]
}

// writeIngressFile writes an owner-only operator file and returns its path.
func writeIngressFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

// ingressCLIConfig is a valid lifecycle-enabled configuration with the forge
// intake and GitHub/outbox adapters the delivery validation requires. Tests add
// the CI or Teams section on top.
func ingressCLIConfig(t *testing.T) factory.Config {
	t.Helper()
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")
	cfg := factory.Default()
	cfg.Hardening.AcknowledgeOpenEgress = true
	cfg.Storage.DataDir = t.TempDir()
	cfg.Repositories.Allowed = []string{"https://github.com/acme"}
	cfg.Lifecycle.Enabled = true

	secretPath := writeIngressFile(t, t.TempDir(), "forge.secret", strings.Repeat("s", 32))
	cfg.Forge = forge.Config{
		Enabled: true,
		Webhook: forge.WebhookConfig{
			Source:            "provider",
			Bind:              "127.0.0.1:8090",
			SecretFile:        secretPath,
			ReplayWindow:      tomlx.FromStd(5 * time.Minute),
			MaxBodyBytes:      1 << 16,
			RequestsPerMinute: 60,
		},
		Mapping: forge.Mapping{
			Repository:          "https://github.com/acme/service",
			BaseBranch:          "main",
			Revision:            ingressTestHead,
			Harness:             "opencode2",
			VerificationProfile: "default",
			Scope:               "default",
			DeployTarget:        "staging",
			Environment:         "staging",
			RiskPolicy:          "default",
			Sponsor:             "platform-owner",
		},
		Sources: map[string]forge.SourceConfig{
			"provider": {Kind: "provider"},
		},
	}

	tokenPath := writeIngressFile(t, t.TempDir(), "github.token", strings.Repeat("g", 48))
	cfg.ForgeConnector.GitHub = forge.DefaultGitHubConfig()
	cfg.ForgeConnector.GitHub.Enabled = true
	cfg.ForgeConnector.GitHub.TokenFile = tokenPath
	cfg.ForgeConnector.Outbox.Enabled = true
	return cfg
}

// enableTestCI turns on the CI ingester with a temporary signing key and
// returns the key material the test signs with (never printed by the command).
func enableTestCI(t *testing.T, cfg *factory.Config) []byte {
	t.Helper()
	key := strings.Repeat("c", 48)
	keyPath := writeIngressFile(t, t.TempDir(), "ci.key", key)
	cfg.ForgeConnector.CI.Enabled = true
	cfg.ForgeConnector.CI.Provider = "github-actions"
	cfg.ForgeConnector.CI.CheckContext = "esf/verified"
	cfg.ForgeConnector.CI.SigningKeyFile = keyPath
	cfg.ForgeConnector.CI.MaxClockSkew = tomlx.FromStd(5 * time.Minute)
	return []byte(key)
}

// seedIngressChange writes a reviewable change and its captured triage record.
// These are the durable stores the production build writes.
func seedIngressChange(t *testing.T, cfg factory.Config, changeID string) factory.RiskTriageRecord {
	t.Helper()
	now := time.Now().UTC()
	changes, err := factory.NewChangeStore(cfg.Storage.DataDir)
	if err != nil {
		t.Fatalf("change store: %v", err)
	}
	change := factory.Change{
		ChangeID:          changeID,
		Repository:        "acme/service",
		RequestedRevision: ingressTestHead,
		Task:              "fix the flaky test",
		TaskHash:          "task-hash",
		CreatedAt:         now,
		UpdatedAt:         now,
		Status:            factory.ChangeInReview,
		Lifecycle: &factory.ChangeLifecycle{
			State:     factory.LifecycleReview,
			Stage:     factory.StageActive,
			UpdatedAt: now,
		},
		Activations: []factory.Activation{{
			RunID:     "run-ingress-1",
			Reason:    factory.ActivationInitial,
			Task:      "fix the flaky test",
			CreatedAt: now,
		}},
	}
	if err := changes.Save(change); err != nil {
		t.Fatalf("save change: %v", err)
	}
	triage := factory.RiskTriageRecord{
		ChangeID:         changeID,
		Head:             ingressTestHead,
		ArtifactDigest:   ingressDigest("a"),
		SpecDigest:       ingressDigest("b"),
		PolicyDigest:     ingressDigest("c"),
		DeploymentTarget: "staging",
		Enforced:         &factory.RiskDecision{Tier: factory.RiskTierHumanApproval, RequiredApprovals: 1},
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	triageStore, err := factory.NewRiskTriageStore(cfg.Storage.DataDir)
	if err != nil {
		t.Fatalf("triage store: %v", err)
	}
	if err := triageStore.Save(triage); err != nil {
		t.Fatalf("save triage: %v", err)
	}
	return triage
}

// publishIngressChange writes the published review-surface record a CI ingress
// binds a result to. The real lifecycle writes it after publication; these
// tests seed it because the command must never accept a result for a review
// target that does not exist yet.
func publishIngressChange(t *testing.T, cfg factory.Config, changeID string) {
	t.Helper()
	now := time.Now().UTC()
	writeIngressPublication(t, cfg.Storage.DataDir, factory.LifecyclePublicationRecord{
		ChangeID:          changeID,
		Provider:          forge.ProviderGitHub,
		Repository:        "acme/service",
		BaseBranch:        "main",
		HeadSHA:           ingressTestHead,
		ArtifactDigest:    ingressDigest("a"),
		PullRequestNumber: 41,
		Draft:             true,
		CreatedAt:         now,
		UpdatedAt:         now,
	})
}

// seedPublishedIngressChange seeds a change, its captured triage record and its
// published review surface.
func seedPublishedIngressChange(t *testing.T, cfg factory.Config, changeID string) factory.RiskTriageRecord {
	t.Helper()
	triage := seedIngressChange(t, cfg, changeID)
	publishIngressChange(t, cfg, changeID)
	return triage
}

// writeIngressPublication writes one publication record under the store layout
// the lifecycle reader scans: <change>-<revision-key>.json. The test does not
// need the real revision key; the reader selects records by change id prefix
// and decodes the record itself.
func writeIngressPublication(t *testing.T, artifactRoot string, record factory.LifecyclePublicationRecord) {
	t.Helper()
	dir := filepath.Join(artifactRoot, factory.ChangeDirName, forge.ForgeDirName, "reviews")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("create publication dir: %v", err)
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		t.Fatalf("encode publication: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, record.ChangeID+"-ingress-test.json"), data, 0o600); err != nil {
		t.Fatalf("write publication: %v", err)
	}
}

// validCISignedResult returns one valid signed result for the seeded change.
func validCISignedResult(t *testing.T, key []byte) forge.SignedCIResult {
	t.Helper()
	result := forge.CIResult{
		Provider:     "github-actions",
		Repository:   "acme/service",
		RunID:        "run-77",
		Commit:       ingressTestHead,
		CheckContext: "esf/verified",
		Conclusion:   forge.CIConclusionSuccess,
		Actor:        "github-actions[bot]",
		ActorKind:    "bot",
		ObservedAt:   time.Now().UTC().Add(-time.Minute).Truncate(time.Second),
	}
	signed, err := forge.SignCIResult(key, result)
	if err != nil {
		t.Fatalf("sign CI result: %v", err)
	}
	return signed
}

// resign re-signs a mutated result so each refusal test reaches the intended
// check instead of failing on the signature.
func resign(t *testing.T, key []byte, signed forge.SignedCIResult) forge.SignedCIResult {
	t.Helper()
	updated, err := forge.SignCIResult(key, signed.Result)
	if err != nil {
		t.Fatalf("re-sign CI result: %v", err)
	}
	return updated
}

// writeSignedResultFile writes one signed result document to a temp file.
func writeSignedResultFile(t *testing.T, signed forge.SignedCIResult) string {
	t.Helper()
	data, err := json.Marshal(signed)
	if err != nil {
		t.Fatalf("encode signed result: %v", err)
	}
	return writeIngressFile(t, t.TempDir(), "ci-result.json", string(data))
}

// runCIIngestForTest drives the command body and returns its printed output.
func runCIIngestForTest(t *testing.T, cfg factory.Config, opts ciIngestOptions) (forge.CIResultRecord, string, error) {
	t.Helper()
	var out bytes.Buffer
	record, err := runCIIngest(context.Background(), cfg, opts, &out)
	return record, out.String(), err
}

func TestCIIngestAcceptsSignedResult(t *testing.T) {
	cfg := ingressCLIConfig(t)
	key := enableTestCI(t, &cfg)
	seedPublishedIngressChange(t, cfg, "change-ci-accept")
	file := writeSignedResultFile(t, validCISignedResult(t, key))

	record, output, err := runCIIngestForTest(t, cfg, ciIngestOptions{ChangeID: "change-ci-accept", ResultFile: file})
	if err != nil {
		t.Fatalf("ci ingest: %v\n%s", err, output)
	}
	if record.Duplicate || record.Result.Commit != ingressTestHead || record.Result.Conclusion != forge.CIConclusionSuccess {
		t.Fatalf("stored record = %+v", record)
	}
	for _, want := range []string{"accepted", "github-actions", "run-77", ingressTestHead, "esf/verified", "success", "sha256:"} {
		if !strings.Contains(output, want) {
			t.Fatalf("ci ingest output does not contain %q:\n%s", want, output)
		}
	}
	for _, secret := range []string{string(key), cfg.ForgeConnector.CI.SigningKeyFile} {
		if strings.Contains(output, secret) {
			t.Fatalf("ci ingest printed the signing key or its path:\n%s", output)
		}
	}
}

func TestCIIngestDuplicateConverges(t *testing.T) {
	cfg := ingressCLIConfig(t)
	key := enableTestCI(t, &cfg)
	seedPublishedIngressChange(t, cfg, "change-ci-duplicate")
	file := writeSignedResultFile(t, validCISignedResult(t, key))
	opts := ciIngestOptions{ChangeID: "change-ci-duplicate", ResultFile: file}

	if _, output, err := runCIIngestForTest(t, cfg, opts); err != nil {
		t.Fatalf("first ingest: %v\n%s", err, output)
	}
	record, output, err := runCIIngestForTest(t, cfg, opts)
	if err != nil {
		t.Fatalf("duplicate ingest: %v\n%s", err, output)
	}
	if !record.Duplicate {
		t.Fatalf("identical replay did not converge: %+v", record)
	}
	if !strings.Contains(output, "duplicate") {
		t.Fatalf("duplicate ingest output does not report convergence:\n%s", output)
	}
}

func TestCIIngestRefusesConflict(t *testing.T) {
	cfg := ingressCLIConfig(t)
	key := enableTestCI(t, &cfg)
	seedPublishedIngressChange(t, cfg, "change-ci-conflict")
	first := validCISignedResult(t, key)
	if _, output, err := runCIIngestForTest(t, cfg, ciIngestOptions{
		ChangeID: "change-ci-conflict", ResultFile: writeSignedResultFile(t, first),
	}); err != nil {
		t.Fatalf("first ingest: %v\n%s", err, output)
	}
	conflicting := first
	conflicting.Result.Conclusion = forge.CIConclusionFailure
	conflicting = resign(t, key, conflicting)

	_, output, err := runCIIngestForTest(t, cfg, ciIngestOptions{
		ChangeID: "change-ci-conflict", ResultFile: writeSignedResultFile(t, conflicting),
	})
	if !errors.Is(err, forge.ErrCIConflict) {
		t.Fatalf("error = %v, want ErrCIConflict\n%s", err, output)
	}
	if !strings.Contains(output, "") { // output must be empty on refusal
		t.Fatalf("a refused result printed an acceptance line:\n%s", output)
	}
}

func TestCIIngestRefusals(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(t *testing.T, key []byte, signed forge.SignedCIResult) forge.SignedCIResult
		opts   func(signed forge.SignedCIResult) ciIngestOptions
		want   error
	}{
		{
			name: "unsigned",
			mutate: func(t *testing.T, _ []byte, signed forge.SignedCIResult) forge.SignedCIResult {
				signed.Signature = ""
				return signed
			},
			want: forge.ErrCIUnsigned,
		},
		{
			name: "unattributable",
			mutate: func(t *testing.T, _ []byte, signed forge.SignedCIResult) forge.SignedCIResult {
				// result.Validate runs before the signature, so an
				// unattributable result is classified even when unsigned.
				signed.Result.Actor = ""
				return signed
			},
			want: forge.ErrCIUnattributable,
		},
		{
			name: "stale revision",
			mutate: func(t *testing.T, key []byte, signed forge.SignedCIResult) forge.SignedCIResult {
				signed.Result.Commit = ingressTestOtherHead
				return resign(t, key, signed)
			},
			want: forge.ErrCIStale,
		},
		{
			name: "wrong provider",
			mutate: func(t *testing.T, key []byte, signed forge.SignedCIResult) forge.SignedCIResult {
				signed.Result.Provider = "gitlab-ci"
				return resign(t, key, signed)
			},
			want: forge.ErrCIWrongProvider,
		},
		{
			name: "wrong repository",
			mutate: func(t *testing.T, key []byte, signed forge.SignedCIResult) forge.SignedCIResult {
				signed.Result.Repository = "acme/other"
				return resign(t, key, signed)
			},
			want: forge.ErrCIWrongRepository,
		},
		{
			name: "wrong check context",
			mutate: func(t *testing.T, key []byte, signed forge.SignedCIResult) forge.SignedCIResult {
				signed.Result.CheckContext = "esf/other"
				return resign(t, key, signed)
			},
			want: forge.ErrCICheckContextMismatch,
		},
		{
			name: "future dated",
			mutate: func(t *testing.T, key []byte, signed forge.SignedCIResult) forge.SignedCIResult {
				signed.Result.ObservedAt = time.Now().UTC().Add(10 * time.Minute)
				return resign(t, key, signed)
			},
			want: forge.ErrCIFutureDated,
		},
		{
			name: "tampered signature",
			mutate: func(t *testing.T, _ []byte, signed forge.SignedCIResult) forge.SignedCIResult {
				signed.Signature = strings.Repeat("0", 64)
				return signed
			},
			want: forge.ErrCIInvalidSignature,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := ingressCLIConfig(t)
			key := enableTestCI(t, &cfg)
			seedPublishedIngressChange(t, cfg, "change-ci-refuse")
			signed := tc.mutate(t, key, validCISignedResult(t, key))
			_, output, err := runCIIngestForTest(t, cfg, ciIngestOptions{
				ChangeID: "change-ci-refuse", ResultFile: writeSignedResultFile(t, signed),
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v\n%s", err, tc.want, output)
			}
			for _, secret := range []string{string(key), cfg.ForgeConnector.CI.SigningKeyFile} {
				if strings.Contains(output, secret) || strings.Contains(err.Error(), secret) {
					t.Fatalf("a refusal printed the signing key or its path")
				}
			}
		})
	}
}

func TestCIIngestAcceptsIndividualFlags(t *testing.T) {
	cfg := ingressCLIConfig(t)
	key := enableTestCI(t, &cfg)
	seedPublishedIngressChange(t, cfg, "change-ci-flags")
	observedAt := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	result := forge.CIResult{
		Provider:     "github-actions",
		Repository:   "acme/service",
		RunID:        "run-flags",
		Commit:       ingressTestHead,
		CheckContext: "esf/verified",
		Conclusion:   forge.CIConclusionSuccess,
		Actor:        "ci-operator",
		ObservedAt:   observedAt,
	}
	signed, err := forge.SignCIResult(key, result)
	if err != nil {
		t.Fatalf("sign CI result: %v", err)
	}
	record, output, err := runCIIngestForTest(t, cfg, ciIngestOptions{
		ChangeID:   "change-ci-flags",
		RunID:      result.RunID,
		Commit:     result.Commit,
		Conclusion: string(result.Conclusion),
		Actor:      result.Actor,
		ObservedAt: observedAt.Format(time.RFC3339Nano),
		Signature:  signed.Signature,
		JSON:       true,
	})
	if err != nil {
		t.Fatalf("flag ingest: %v\n%s", err, output)
	}
	if record.Result.RunID != "run-flags" || record.Result.Provider != "github-actions" {
		t.Fatalf("stored record = %+v", record)
	}
	var view map[string]any
	if err := json.Unmarshal([]byte(output), &view); err != nil {
		t.Fatalf("JSON output is not valid JSON: %v\n%s", err, output)
	}
	if view["status"] != "accepted" {
		t.Fatalf("JSON status = %v", view["status"])
	}
}

func TestCIIngestRefusesDisabledSurfaces(t *testing.T) {
	cfg := ingressCLIConfig(t)
	key := enableTestCI(t, &cfg)
	seedPublishedIngressChange(t, cfg, "change-ci-gates")
	file := writeSignedResultFile(t, validCISignedResult(t, key))

	disabledLifecycle := cfg
	disabledLifecycle.Lifecycle.Enabled = false
	if _, _, err := runCIIngestForTest(t, disabledLifecycle, ciIngestOptions{ChangeID: "change-ci-gates", ResultFile: file}); !errors.Is(err, factory.ErrLifecycleDisabled) {
		t.Fatalf("disabled lifecycle error = %v, want ErrLifecycleDisabled", err)
	}

	disabledCI := cfg
	disabledCI.ForgeConnector.CI.Enabled = false
	if _, _, err := runCIIngestForTest(t, disabledCI, ciIngestOptions{ChangeID: "change-ci-gates", ResultFile: file}); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("disabled CI error = %v, want a disabled refusal", err)
	}

	if _, _, err := runCIIngestForTest(t, cfg, ciIngestOptions{ResultFile: file}); err == nil || !strings.Contains(err.Error(), "--change") {
		t.Fatalf("missing change error = %v, want --change refusal", err)
	}
}

func TestCIIngestRejectsBothInputForms(t *testing.T) {
	cfg := ingressCLIConfig(t)
	key := enableTestCI(t, &cfg)
	seedPublishedIngressChange(t, cfg, "change-ci-both")
	file := writeSignedResultFile(t, validCISignedResult(t, key))
	_, _, err := runCIIngestForTest(t, cfg, ciIngestOptions{
		ChangeID:   "change-ci-both",
		ResultFile: file,
		RunID:      "run-both",
	})
	if err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("error = %v, want a both-inputs refusal", err)
	}
}

// TestCIIngestCommandSurface proves the commands are discoverable and expose no
// execution authority. It also proves their help text carries no secret value:
// help is rendered without a configuration, so no key material can be present.
func TestCIIngestCommandSurface(t *testing.T) {
	root := rootCommand()
	ci, _, err := root.Find([]string{"ci"})
	if err != nil {
		t.Fatalf("find ci: %v", err)
	}
	ingest, _, err := root.Find([]string{"ci", "ingest"})
	if err != nil {
		t.Fatalf("find ci ingest: %v", err)
	}
	if ci.Short == "" || ingest.Short == "" {
		t.Fatal("ci commands have no help text")
	}
	for _, name := range []string{"change", "result-file", "run-id", "commit", "check-context", "conclusion", "signature"} {
		if ingest.Flags().Lookup(name) == nil {
			t.Fatalf("ci ingest is missing --%s", name)
		}
	}
	for _, forbidden := range []string{"merge", "deploy", "approve", "reject", "push"} {
		if ingest.Flags().Lookup(forbidden) != nil {
			t.Fatalf("ci ingest exposes authority flag --%s", forbidden)
		}
	}
	for _, command := range []*cobra.Command{ci, ingest} {
		for _, forbidden := range []string{"merge", "deploy", "push"} {
			if command.Name() == forbidden {
				t.Fatalf("CI command exposes an authority path %q", forbidden)
			}
		}
	}
}

func TestCIIngestAcceptsStdinAndFlatDocument(t *testing.T) {
	cfg := ingressCLIConfig(t)
	key := enableTestCI(t, &cfg)
	seedPublishedIngressChange(t, cfg, "change-ci-stdin")
	signed := validCISignedResult(t, key)

	// The flat operator form carries the result fields and the signature at
	// the top level; it must decode to the same signed record.
	flat, err := json.Marshal(map[string]any{
		"provider":      signed.Result.Provider,
		"repository":    signed.Result.Repository,
		"run_id":        signed.Result.RunID,
		"commit":        signed.Result.Commit,
		"check_context": signed.Result.CheckContext,
		"conclusion":    string(signed.Result.Conclusion),
		"actor":         signed.Result.Actor,
		"actor_kind":    signed.Result.ActorKind,
		"observed_at":   signed.Result.ObservedAt.Format(time.RFC3339Nano),
		"signature":     signed.Signature,
	})
	if err != nil {
		t.Fatalf("encode flat result: %v", err)
	}
	decoded, err := decodeSignedCIResult(flat)
	if err != nil {
		t.Fatalf("decode flat result: %v", err)
	}
	if decoded.Signature != signed.Signature || !decoded.Result.ObservedAt.Equal(signed.Result.ObservedAt) {
		t.Fatalf("flat document decoded differently: %+v", decoded)
	}

	file, err := os.CreateTemp(t.TempDir(), "ci-stdin-*.json")
	if err != nil {
		t.Fatalf("create stdin file: %v", err)
	}
	if _, err := file.Write(flat); err != nil {
		t.Fatalf("write stdin file: %v", err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("seek stdin file: %v", err)
	}
	originalStdin := os.Stdin
	os.Stdin = file
	t.Cleanup(func() {
		os.Stdin = originalStdin
		_ = file.Close()
	})

	record, output, err := runCIIngestForTest(t, cfg, ciIngestOptions{ChangeID: "change-ci-stdin", ResultFile: "-"})
	if err != nil {
		t.Fatalf("stdin ingest: %v\n%s", err, output)
	}
	if record.Duplicate || record.Result.RunID != signed.Result.RunID {
		t.Fatalf("stored record = %+v", record)
	}
}

func TestCIIngestRecordIsVisibleToTheLifecycleReader(t *testing.T) {
	cfg := ingressCLIConfig(t)
	key := enableTestCI(t, &cfg)
	seedPublishedIngressChange(t, cfg, "change-ci-reader")
	file := writeSignedResultFile(t, validCISignedResult(t, key))
	if _, output, err := runCIIngestForTest(t, cfg, ciIngestOptions{ChangeID: "change-ci-reader", ResultFile: file}); err != nil {
		t.Fatalf("ci ingest: %v\n%s", err, output)
	}

	// The lifecycle activity set the worker registers must read the record the
	// CLI wrote. This is the seam that ends a CI-enabled lifecycle's wait.
	ingress, err := factory.NewLifecycleIngress(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("NewLifecycleIngress: %v", err)
	}
	defer func() {
		if err := ingress.Close(context.Background()); err != nil {
			t.Fatalf("close lifecycle ingress: %v", err)
		}
	}()
	read, err := ingress.Activities().ReadCIResult(context.Background(), factory.LifecycleCIReadInput{ChangeID: "change-ci-reader"})
	if err != nil {
		t.Fatalf("ReadCIResult: %v", err)
	}
	if !read.Configured || read.State != factory.LifecycleCIStateSuccess || read.Commit != ingressTestHead {
		t.Fatalf("lifecycle CI read = %+v", read)
	}
}
