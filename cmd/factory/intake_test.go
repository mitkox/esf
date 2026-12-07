package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.temporal.io/sdk/client"

	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/identity"
	"github.com/mitkox/esf/internal/tomlx"
)

type cmdFakeStarter struct {
	calls    []client.StartWorkflowOptions
	workflow interface{}
	err      error
}

func (f *cmdFakeStarter) ExecuteWorkflow(_ context.Context, options client.StartWorkflowOptions, workflow interface{}, _ ...interface{}) (client.WorkflowRun, error) {
	f.calls = append(f.calls, options)
	f.workflow = workflow
	if f.err != nil {
		return nil, f.err
	}
	return nil, nil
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
	starter := &cmdFakeStarter{}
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

	body := []byte(`{"work_item_id":"WI-1","work_item_revision":"rev-1","requester":"alice","title":"Fix","body":"Details"}`)
	ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	post := func(deliveryID string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/forge/webhook", bytes.NewReader(body))
		req.Header.Set(forge.WebhookTimestampHeader, ts)
		req.Header.Set(forge.WebhookSignatureHeader, forge.SignWebhook(secret, ts, body))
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
}
