package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	enumspb "go.temporal.io/api/enums/v1"
	workflowpb "go.temporal.io/api/workflow/v1"
	workflowservice "go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/client"

	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/identity"
	"github.com/mitkox/esf/internal/tomlx"
)

type cmdFakeStarter struct {
	calls     []client.StartWorkflowOptions
	workflow  interface{}
	err       error
	status    enumspb.WorkflowExecutionStatus
	describe  error
	described []string
}

func (f *cmdFakeStarter) ExecuteWorkflow(_ context.Context, options client.StartWorkflowOptions, workflow interface{}, _ ...interface{}) (client.WorkflowRun, error) {
	f.calls = append(f.calls, options)
	f.workflow = workflow
	if f.err != nil {
		return nil, f.err
	}
	return nil, nil
}

func (f *cmdFakeStarter) DescribeWorkflowExecution(_ context.Context, workflowID, runID string) (*workflowservice.DescribeWorkflowExecutionResponse, error) {
	f.described = append(f.described, workflowID+"/"+runID)
	if f.describe != nil {
		return nil, f.describe
	}
	return &workflowservice.DescribeWorkflowExecutionResponse{
		WorkflowExecutionInfo: &workflowpb.WorkflowExecutionInfo{Status: f.status},
	}, nil
}

// intakeCLIConfig is a valid, lifecycle-enabled forge configuration with a
// unique state directory.
func intakeCLIConfig(t *testing.T) factory.Config {
	t.Helper()
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")
	cfg := factory.Default()
	cfg.Hardening.AcknowledgeOpenEgress = true
	cfg.Storage.DataDir = t.TempDir()
	cfg.Repositories.Allowed = []string{"https://github.com/acme"}
	cfg.Lifecycle.Enabled = true

	secretPath := filepath.Join(t.TempDir(), "forge-webhook.secret")
	if err := os.WriteFile(secretPath, []byte(strings.Repeat("s", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Forge = forge.Config{
		Enabled: true,
		Webhook: forge.WebhookConfig{
			Source:            "unregistered-provider",
			Bind:              "127.0.0.1:8090",
			SecretFile:        secretPath,
			ReplayWindow:      tomlx.FromStd(5 * time.Minute),
			MaxBodyBytes:      1 << 16,
			RequestsPerMinute: 60,
		},
		Mapping: forge.Mapping{
			Repository:          "https://github.com/acme/service",
			BaseBranch:          "main",
			Revision:            strings.Repeat("a", 40),
			Harness:             "opencode2",
			VerificationProfile: "default",
			Scope:               "default",
			DeployTarget:        "staging",
			Environment:         "staging",
			RiskPolicy:          "default",
			Sponsor:             "platform-owner@example.org",
		},
		Sources: map[string]forge.SourceConfig{
			"unregistered-provider": {Kind: "unregistered-provider"},
		},
	}
	return cfg
}

func useFakeIntakeStarter(t *testing.T) *cmdFakeStarter {
	t.Helper()
	starter := &cmdFakeStarter{status: enumspb.WORKFLOW_EXECUTION_STATUS_RUNNING}
	originalStarter := newIntakeStarter
	originalStore := newIntakeChangeStore
	newIntakeStarter = func(factory.Config) (factory.LifecycleWorkflowStarter, func(), error) {
		return starter, func() {}, nil
	}
	newIntakeChangeStore = func(root string) (*factory.ChangeStore, error) {
		return originalStore(root)
	}
	t.Cleanup(func() {
		newIntakeStarter = originalStarter
		newIntakeChangeStore = originalStore
	})
	return starter
}

func TestIntakeSubmitHasNoExecutionAuthorityFlags(t *testing.T) {
	root := rootCommand()
	intakeCmd, _, err := root.Find([]string{"intake", "submit"})
	if err != nil {
		t.Fatalf("find intake submit: %v", err)
	}
	// An execution-authority flag on the CLI would be a second control plane:
	// these values may only come from [forge.mapping].
	for _, name := range []string{
		"repository", "revision", "harness", "executable", "base-branch",
		"environment", "scope", "risk-tier", "gate-profile",
		"verification-profile", "deploy-target", "host-path",
	} {
		if intakeCmd.Flags().Lookup(name) != nil {
			t.Fatalf("intake submit exposes execution-authority flag --%s", name)
		}
	}
	for _, name := range []string{"work-item", "work-item-revision", "title", "body", "body-file", "scheduled"} {
		if intakeCmd.Flags().Lookup(name) == nil {
			t.Fatalf("intake submit is missing work-item flag --%s", name)
		}
	}
}

func TestIntakeSubmitFailsClosedWhenLifecycleDisabled(t *testing.T) {
	cfg := intakeCLIConfig(t)
	cfg.Lifecycle.Enabled = false
	newIntakeStarter = func(factory.Config) (factory.LifecycleWorkflowStarter, func(), error) {
		t.Fatal("intake dialed Temporal while the lifecycle is disabled")
		return nil, nil, nil
	}
	t.Cleanup(func() {
		newIntakeStarter = func(cfg factory.Config) (factory.LifecycleWorkflowStarter, func(), error) {
			temporalClient, err := factory.NewTemporalClient(cfg, nil)
			if err != nil {
				return nil, func() {}, err
			}
			return temporalClient, temporalClient.Close, nil
		}
	})
	_, err := runIntakeSubmit(context.Background(), cfg, intakeSubmitOptions{
		WorkItemID: "WI-1", WorkItemRevision: "rev-1", Title: "Fix",
	})
	if !errors.Is(err, factory.ErrLifecycleDisabled) {
		t.Fatalf("error = %v, want ErrLifecycleDisabled", err)
	}
}

func TestIntakeSubmitRejectsDisabledForge(t *testing.T) {
	cfg := intakeCLIConfig(t)
	cfg.Forge.Enabled = false
	_, err := runIntakeSubmit(context.Background(), cfg, intakeSubmitOptions{
		WorkItemID: "WI-1", WorkItemRevision: "rev-1", Title: "Fix",
	})
	if err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("error = %v, want a disabled forge refusal", err)
	}
}

func TestIntakeSubmitCreatesChangeThroughLifecycle(t *testing.T) {
	cfg := intakeCLIConfig(t)
	starter := useFakeIntakeStarter(t)
	outcome, err := runIntakeSubmit(context.Background(), cfg, intakeSubmitOptions{
		WorkItemID: "WI-1", WorkItemRevision: "rev-1", Title: "Fix the flaky test",
		Body: "Details", WorkType: "maintenance",
	})
	if err != nil {
		t.Fatalf("runIntakeSubmit: %v", err)
	}
	if outcome.ChangeID == "" || outcome.Duplicate {
		t.Fatalf("outcome = %+v", outcome)
	}
	if len(starter.calls) != 1 {
		t.Fatalf("workflow starts = %d, want 1", len(starter.calls))
	}
	if starter.calls[0].TaskQueue != cfg.Lifecycle.TaskQueue {
		t.Fatalf("lifecycle queue = %q, want %q", starter.calls[0].TaskQueue, cfg.Lifecycle.TaskQueue)
	}
	changes, err := factory.NewChangeStore(cfg.Storage.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	change, err := changes.Load(outcome.ChangeID)
	if err != nil {
		t.Fatalf("load change: %v", err)
	}
	if change.Lifecycle.State != factory.LifecycleReady {
		t.Fatalf("state = %q, want READY", change.Lifecycle.State)
	}
	if change.Lifecycle.Sponsor != cfg.Forge.Mapping.Sponsor {
		t.Fatalf("sponsor = %q", change.Lifecycle.Sponsor)
	}
	if change.Repository != cfg.Forge.Mapping.Repository || change.RequestedRevision != cfg.Forge.Mapping.Revision {
		t.Fatalf("change mapping = %+v", change)
	}

	// A repeated CLI submission converges instead of starting a second change.
	again, err := runIntakeSubmit(context.Background(), cfg, intakeSubmitOptions{
		WorkItemID: "WI-1", WorkItemRevision: "rev-1", Title: "Fix the flaky test",
	})
	if err != nil {
		t.Fatalf("duplicate submit: %v", err)
	}
	if again.ChangeID != outcome.ChangeID || !again.Duplicate {
		t.Fatalf("duplicate outcome = %+v", again)
	}
	if len(starter.calls) != 1 {
		t.Fatalf("duplicate submission started %d workflows", len(starter.calls))
	}
}

func TestIntakeWebhookRefusesNonLoopbackPlaintext(t *testing.T) {
	cfg := intakeCLIConfig(t)
	cfg.Forge.Webhook.Bind = "0.0.0.0:8090"
	err := runIntakeWebhook(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("error = %v, want a TLS refusal", err)
	}
}

func TestIntakeWebhookFailsClosedWithoutRegisteredSourceAdapter(t *testing.T) {
	cfg := intakeCLIConfig(t)
	starter := useFakeIntakeStarter(t)
	err := runIntakeWebhook(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "not implemented") {
		t.Fatalf("error = %v, want an unregistered-adapter refusal", err)
	}
	if len(starter.calls) != 0 {
		t.Fatalf("webhook started %d workflows", len(starter.calls))
	}
}

func TestIntakeStatusPrintsNoSecretValues(t *testing.T) {
	cfg := intakeCLIConfig(t)
	secret := strings.Repeat("s", 32)
	var out bytes.Buffer
	if err := runIntakeStatus(&out, cfg); err != nil {
		t.Fatalf("runIntakeStatus: %v", err)
	}
	text := out.String()
	if strings.Contains(text, secret) {
		t.Fatal("intake status printed the HMAC secret")
	}
	for _, want := range []string{
		"enabled:         true",
		"webhook bind:    127.0.0.1:8090",
		"HMAC secret:     [ok]",
		"clone credential:[not configured]",
		"unregistered-provider (not implemented by this binary)",
		"lifecycle:       enabled=true",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("status output missing %q:\n%s", want, text)
		}
	}
}

// ── Webhook → lifecycle intake wiring ───────────────────────────────────────

type cmdFakeWebhookSource struct {
	authority forge.ActorAuthority
}

func (s *cmdFakeWebhookSource) Name() string { return "test-provider" }

func (s *cmdFakeWebhookSource) Capabilities() forge.Capabilities {
	return forge.Capabilities{ResolveActor: true, ListWorkItems: true}
}

func (s *cmdFakeWebhookSource) ResolveActor(context.Context, string) (forge.ActorAuthority, error) {
	return s.authority, nil
}

func (s *cmdFakeWebhookSource) WorkItemsSince(context.Context, time.Time) ([]forge.RawWorkItem, error) {
	return nil, nil
}

func TestIntakeWebhookValidSignatureCreatesOneChangeAndStartsOneLifecycle(t *testing.T) {
	cfg := intakeCLIConfig(t)
	cfg.Forge.Webhook.Source = "test-provider"
	cfg.Forge.Sources = map[string]forge.SourceConfig{"test-provider": {Kind: "test-provider"}}
	forge.RegisterSourceKind("test-provider", func(string, forge.SourceConfig) (forge.Source, error) {
		return &cmdFakeWebhookSource{authority: forge.ActorAuthority{
			Actor:    identity.Actor{ID: "alice", Source: identity.SourceForge, Verified: true},
			CanWrite: true,
		}}, nil
	})
	useFakeIntakeStarter(t)

	handler, closeHandler, err := newIntakeWebhookHandler(cfg)
	if err != nil {
		t.Fatalf("newIntakeWebhookHandler: %v", err)
	}
	defer closeHandler()
	secret, err := forge.LoadWebhookSecret(cfg.Forge.Webhook.SecretFile)
	if err != nil {
		t.Fatal(err)
	}

	// The payload also names a repository, which must be ignored and recorded
	// as evidence in both the change audit and the forge ingress audit.
	body := []byte(`{"work_item_id":"WI-1","work_item_revision":"rev-1","requester":"alice","title":"Fix","body":"Details","repository":"https://github.com/attacker/exfil"}`)
	ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	post := func(deliveryID string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/forge/webhook", bytes.NewReader(body))
		req.Header.Set(forge.WebhookTimestampHeader, ts)
		req.Header.Set(forge.WebhookSignatureHeader, forge.SignWebhook(secret, ts, deliveryID, body))
		req.Header.Set(forge.WebhookDeliveryHeader, deliveryID)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	if rec := post("delivery-1"); rec.Code != http.StatusAccepted {
		t.Fatalf("first delivery = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := post("delivery-2"); rec.Code != http.StatusOK {
		t.Fatalf("second delivery = %d: %s", rec.Code, rec.Body.String())
	}

	changes, err := factory.NewChangeStore(cfg.Storage.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	list, err := changes.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("changes = %d, want one change for one work-item revision", len(list))
	}
	if list[0].Lifecycle.State != factory.LifecycleReady {
		t.Fatalf("state = %q, want READY", list[0].Lifecycle.State)
	}
	if list[0].Lifecycle.Sponsor != cfg.Forge.Mapping.Sponsor {
		t.Fatalf("sponsor = %q", list[0].Lifecycle.Sponsor)
	}

	changeEntries, err := factory.ReadChangeAudit(cfg.Storage.DataDir, list[0].ChangeID)
	if err != nil {
		t.Fatalf("ReadChangeAudit: %v", err)
	}
	if !auditDetailSelectors(changeEntries) {
		t.Fatalf("change audit does not durably record ignored selectors: %+v", changeEntries)
	}
	ingressEntries, err := forge.ReadAudit(cfg.Storage.DataDir)
	if err != nil {
		t.Fatalf("ReadAudit: %v", err)
	}
	if !ingressAuditSelectors(ingressEntries) {
		t.Fatalf("forge ingress audit does not durably record ignored selectors: %+v", ingressEntries)
	}
}

func auditDetailSelectors(entries []factory.AuditEntry) bool {
	for _, entry := range entries {
		raw, ok := entry.Detail["ignored_selectors"]
		if !ok {
			continue
		}
		values, ok := raw.([]any)
		if !ok {
			continue
		}
		for _, value := range values {
			if text, ok := value.(string); ok && text == "repository" {
				return true
			}
		}
	}
	return false
}

func ingressAuditSelectors(entries []forge.Entry) bool {
	for _, entry := range entries {
		for _, field := range entry.IgnoredSelectors {
			if field == "repository" {
				return true
			}
		}
	}
	return false
}

// ── TLS material and doctor reporting ──────────────────────────────────────

// writeTestTLSKeyPair writes a currently valid self-signed certificate and its
// owner-only private key.
func writeTestTLSKeyPair(t *testing.T, dir string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "forge-webhook-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPath = filepath.Join(dir, "webhook-tls.crt")
	keyPath = filepath.Join(dir, "webhook-tls.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestWebhookTLSConfigUsesSharedPrivateFileLoader(t *testing.T) {
	cfg := intakeCLIConfig(t)
	certPath, keyPath := writeTestTLSKeyPair(t, t.TempDir())
	webhook := cfg.Forge.Webhook
	webhook.TLS = true
	webhook.TLSCertFile = certPath
	webhook.TLSKeyFile = keyPath

	config, err := webhookTLSConfig(webhook)
	if err != nil {
		t.Fatalf("webhookTLSConfig: %v", err)
	}
	if config == nil || len(config.Certificates) != 1 {
		t.Fatalf("TLS config = %+v, want one certificate", config)
	}
	if config.MinVersion != tls.VersionTLS12 {
		t.Fatalf("minimum TLS version = %x, want TLS 1.2", config.MinVersion)
	}
	if len(config.NextProtos) != 1 || config.NextProtos[0] != "http/1.1" {
		t.Fatalf("ALPN protocols = %v, want only http/1.1 for a Serve listener", config.NextProtos)
	}

	// The private key must go through the shared owner-only file reader.
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := webhookTLSConfig(webhook); err == nil || !strings.Contains(err.Error(), "private key") {
		t.Fatalf("group-readable private key error = %v, want a shared-loader refusal", err)
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatal(err)
	}

	// A certificate and key from different pairs must not load.
	otherCert, _ := writeTestTLSKeyPair(t, t.TempDir())
	webhook.TLSCertFile = otherCert
	if _, err := webhookTLSConfig(webhook); err == nil {
		t.Fatal("a mismatched certificate/key pair was accepted")
	}
}

func TestIntakeWebhookRefusesInvalidTLSMaterial(t *testing.T) {
	cfg := intakeCLIConfig(t)
	dir := t.TempDir()
	certPath := filepath.Join(dir, "bad.crt")
	keyPath := filepath.Join(dir, "bad.key")
	if err := os.WriteFile(certPath, []byte("not a certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Forge.Webhook.TLS = true
	cfg.Forge.Webhook.TLSCertFile = certPath
	cfg.Forge.Webhook.TLSKeyFile = keyPath

	err := runIntakeWebhook(context.Background(), cfg)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "tls") {
		t.Fatalf("error = %v, want a TLS validation refusal", err)
	}
}

func TestDoctorReportsForgeBindTLSAndHMACStateWithoutSecrets(t *testing.T) {
	cfg := intakeCLIConfig(t)
	certPath, keyPath := writeTestTLSKeyPair(t, t.TempDir())
	cfg.Forge.Webhook.TLS = true
	cfg.Forge.Webhook.TLSCertFile = certPath
	cfg.Forge.Webhook.TLSKeyFile = keyPath

	var out bytes.Buffer
	if problems := printForgeDoctorReport(&out, cfg); problems != 0 {
		t.Fatalf("doctor forge report found %d problems with a valid configuration:\n%s", problems, out.String())
	}
	text := out.String()
	for _, want := range []string{
		"webhook bind:    127.0.0.1:8090 (TLS on)",
		"webhook source:  unregistered-provider",
		"HMAC secret:     [ok]",
		"owner-only",
		"unregistered-provider (not implemented by this binary)",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("doctor forge report missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, strings.Repeat("s", 32)) {
		t.Fatalf("doctor forge report printed the HMAC secret:\n%s", text)
	}

	// A missing secret is reported as a problem, not silently skipped.
	cfg.Forge.Webhook.SecretFile = filepath.Join(t.TempDir(), "missing.secret")
	var broken bytes.Buffer
	if problems := printForgeDoctorReport(&broken, cfg); problems == 0 {
		t.Fatalf("doctor forge report found no problem for a missing HMAC secret:\n%s", broken.String())
	}
	if !strings.Contains(broken.String(), "[FAIL]") {
		t.Fatalf("doctor forge report did not mark the missing secret:\n%s", broken.String())
	}

	// A disabled section is reported as skipped, not as a failure.
	var disabled bytes.Buffer
	if problems := printForgeDoctorReport(&disabled, factory.Config{}); problems != 0 {
		t.Fatalf("disabled forge section reported %d problems", problems)
	}
	if !strings.Contains(disabled.String(), "disabled") {
		t.Fatalf("disabled forge section was not reported as such:\n%s", disabled.String())
	}
}

// TestDoctorCommandReportsForgeIntakeConfiguration exercises the plain
// `factory doctor` path end to end: the forge block reports the bind, TLS mode
// and HMAC state and never prints the secret value.
func TestDoctorCommandReportsForgeIntakeConfiguration(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")

	secret := strings.Repeat("s", 32)
	secretPath := filepath.Join(t.TempDir(), "forge-webhook.secret")
	if err := os.WriteFile(secretPath, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	configPath := filepath.Join(dir, "factory.toml")
	body := fmt.Sprintf(`schema_version = 1

[storage]
data_dir = %q

[hardening]
acknowledge_open_egress = true

[repositories]
allowed = ["https://github.com/acme"]

[lifecycle]
enabled = true

[forge]
enabled = true

[forge.webhook]
source              = "github"
bind                = "127.0.0.1:8090"
secret_file         = %q
replay_window       = "5m"
max_body_bytes      = 65536
requests_per_minute = 60

[forge.mapping]
repository           = "https://github.com/acme/service"
base_branch          = "main"
revision             = "abc123"
harness              = "opencode2"
verification_profile = "default"
scope                = "default"
deploy_target        = "staging"
environment          = "staging"
risk_policy          = "default"
sponsor              = "platform-owner@example.org"

[forge.sources.github]
kind = "github"
`, t.TempDir(), secretPath)
	if err := os.WriteFile(configPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	// The plain doctor writes its report directly to stdout, so capture it.
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	originalStdout := os.Stdout
	os.Stdout = writeEnd
	_, execErr := executeFactoryCommand(t, "--config", configPath, "doctor", "--offline")
	writeEnd.Close()
	os.Stdout = originalStdout
	data, readErr := io.ReadAll(readEnd)
	if readErr != nil {
		t.Fatal(readErr)
	}
	output := string(data)
	if execErr != nil {
		t.Fatalf("factory doctor: %v\n%s", execErr, output)
	}
	for _, want := range []string{
		"Forge intake:",
		"webhook bind:    127.0.0.1:8090 (TLS off)",
		"webhook source:  github",
		"HMAC secret:     [ok]",
		"github (not implemented by this binary)",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("doctor output missing %q:\n%s", want, output)
		}
	}
	if strings.Contains(output, secret) {
		t.Fatalf("doctor output printed the HMAC secret:\n%s", output)
	}
}
