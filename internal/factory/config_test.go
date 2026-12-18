package factory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/agentharness"
	"github.com/mitkox/esf/internal/deploy"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/identity"
	"github.com/mitkox/esf/internal/tomlx"

	"github.com/mitkox/esf/internal/sandbox/cube"
)

func TestDefaultConfigIsValid(t *testing.T) {
	// Not parallel: it reads environment variables.
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")

	cfg := Default()
	// The default configuration is deliberately NOT valid on its own: it
	// inherits the deployment's network default, which permits public egress,
	// and the factory refuses to run an agent behind an unacknowledged open
	// boundary. This test pins that contract, because a future change that
	// quietly re-opens the default would otherwise pass unnoticed.
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "acknowledge_open_egress") {
		t.Fatalf("default configuration must fail closed on unacknowledged egress, got %v", err)
	}
	cfg.Hardening.AcknowledgeOpenEgress = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("acknowledged default configuration must be valid: %v", err)
	}
	if cfg.Cube.TemplateID != "tpl-test" {
		t.Fatalf("template = %q", cfg.Cube.TemplateID)
	}
	if len(cfg.Harnesses) == 0 {
		t.Fatal("default configuration has no harness")
	}
	if len(cfg.Verification) == 0 {
		t.Fatal("default configuration has no verification profile")
	}
	if len(cfg.Sandbox.BasePackages) == 0 {
		t.Fatal("git must be a factory base package: repository preparation needs it")
	}
}

func TestProductionExampleUsesPinnedTemplateAgentWithoutUploads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "factory.toml")
	if err := os.WriteFile(path, []byte(ExampleConfig()), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Sandbox.BasePackages) != 0 {
		t.Fatalf("base packages: %v", cfg.Sandbox.BasePackages)
	}
	registry, err := cfg.BuildHarnesses()
	if err != nil {
		t.Fatal(err)
	}
	h, err := registry.Resolve("opencode2")
	if err != nil {
		t.Fatal(err)
	}
	spec := h.(*agentharness.GenericCommandHarness).Spec()
	if !spec.Provision.Preinstalled || spec.Provision.BinarySource != "" || len(spec.Provision.Packages) != 0 || len(spec.PassEnv) != 0 {
		t.Fatalf("production example stages agent tools or credentials: %+v", spec)
	}
}

func TestConfigRejectsMissingCubeURL(t *testing.T) {
	t.Setenv("CUBE_API_URL", "")
	t.Setenv("E2B_API_URL", "")
	// The SDK's own default (port 3000) is deliberately NOT used: an unnoticed
	// fallback to the wrong port produces a confusing failure.
	cfg := hardenedDefaults()
	cfg.Cube.APIURL = ""
	cfg.Cube.TemplateID = "tpl-test"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected a missing API URL to be rejected")
	} else if !strings.Contains(err.Error(), "api_url") {
		t.Fatalf("error should name the missing field: %v", err)
	}
}

func TestConfigValidationProblems(t *testing.T) {
	t.Parallel()
	base := func() Config {
		cfg := Config{
			Cube:     cube.Config{APIURL: "http://127.0.0.1:4000", TemplateID: "tpl", IdleTimeout: tomlx.FromStd(time.Minute), RequestTimeout: tomlx.FromStd(time.Minute)},
			Temporal: TemporalConfig{HostPort: "127.0.0.1:7233", TaskQueue: "factory"},
			Storage:  StorageConfig{DataDir: ".factory"},
			Harnesses: map[string]HarnessConfig{
				"a": {Type: "generic", Executable: "a", Timeout: tomlx.FromStd(time.Minute)},
			},
			Verification: defaultVerificationProfiles(),
			Limits:       LimitsConfig{AgentTimeout: tomlx.FromStd(time.Minute), TotalTimeout: tomlx.FromStd(time.Hour)},
			// The base fixture is deliberately an acknowledged-open deployment:
			// the fail-closed egress rule is asserted by its own cases below.
			Hardening: HardeningConfig{AcknowledgeOpenEgress: true},
		}
		return cfg
	}

	cases := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{"valid", func(*Config) {}, ""},
		{"no task queue", func(c *Config) { c.Temporal.TaskQueue = "" }, "task_queue"},
		{"no data dir", func(c *Config) { c.Storage.DataDir = "" }, "data_dir"},
		{"no harnesses", func(c *Config) { c.Harnesses = nil }, "harness"},
		{"harness without type", func(c *Config) { c.Harnesses = map[string]HarnessConfig{"a": {Timeout: tomlx.FromStd(time.Minute)}} }, "type is required"},
		{"harness without timeout", func(c *Config) {
			c.Harnesses = map[string]HarnessConfig{"a": {Type: "generic", Executable: "a"}}
		}, "timeout"},
		{"agent timeout exceeds total", func(c *Config) {
			c.Limits.AgentTimeout = tomlx.FromStd(2 * time.Hour)
		}, "must not exceed"},
		{"unacknowledged open deployment default", func(c *Config) {
			c.Hardening.AcknowledgeOpenEgress = false
			c.Egress = nil
		}, "acknowledge_open_egress"},
		{"unacknowledged open policy", func(c *Config) {
			c.Hardening.AcknowledgeOpenEgress = false
			c.Egress = map[string]EgressPolicyConfig{"open": {AllowInternet: boolPtr(true)}}
		}, "acknowledge_open_egress"},
		{"unacknowledged nil-internet policy", func(c *Config) {
			c.Hardening.AcknowledgeOpenEgress = false
			c.Egress = map[string]EgressPolicyConfig{"implicit": {}}
		}, "acknowledge_open_egress"},
		{"explicit deny needs no acknowledgement", func(c *Config) {
			c.Hardening.AcknowledgeOpenEgress = false
			c.Egress = map[string]EgressPolicyConfig{"strict": {AllowInternet: boolPtr(false)}}
		}, ""},
		{"invalid trip severity", func(c *Config) {
			c.Hardening.TripSeverity = "APOCALYPTIC"
		}, "trip_severity"},
		{"nonroot requirement cannot disable its identity probe", func(c *Config) {
			c.Hardening.RequireNonRoot = true
			c.Hardening.EgressProbe = boolPtr(false)
		}, "require_non_root"},
		{"canary requires https", func(c *Config) {
			c.Hardening.EgressCanaryURL = "http://example.com/"
		}, "egress_canary_url"},
		{"webhook rejects embedded credentials", func(c *Config) {
			c.Hardening.AlertWebhookURL = "https://user:pass@hooks.example.com/x"
		}, "alert_webhook_url"},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := base()
			tc.mutate(&cfg)
			err := cfg.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected an error mentioning %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestBuildHarnessesRejectsUnknownType(t *testing.T) {
	t.Parallel()
	cfg := hardenedDefaults()
	cfg.Harnesses = map[string]HarnessConfig{
		"mystery": {Type: "quantum", Timeout: tomlx.FromStd(time.Minute)},
	}
	if _, err := cfg.BuildHarnesses(); err == nil {
		t.Fatal("expected an unknown harness type to be rejected")
	}
}

func TestBuildHarnessesRegistersConfiguredNames(t *testing.T) {
	t.Parallel()
	cfg := hardenedDefaults()
	registry, err := cfg.BuildHarnesses()
	if err != nil {
		t.Fatalf("BuildHarnesses: %v", err)
	}
	for _, name := range registry.Names() {
		if _, err := registry.Resolve(name); err != nil {
			t.Fatalf("registered harness %q is not resolvable: %v", name, err)
		}
	}
	// A caller cannot invent a harness.
	if _, err := registry.Resolve("not-configured"); err == nil {
		t.Fatal("an unconfigured harness name must not resolve")
	}
}

func TestBuildHarnessesCreatesPrimeHarness(t *testing.T) {
	t.Parallel()
	cfg := hardenedDefaults()
	cfg.Harnesses = map[string]HarnessConfig{
		"prime-agent": {
			Type: "prime", Binary: "/opt/esf/agents/prime-agent/prime-agent",
			Preinstalled: true,
			BinarySHA256: strings.Repeat("a", 64),
			Provider:     "opencode-go", BaseURL: "https://opencode.ai/zen/go/v1",
			Model: "deepseek-v4.1-flash", APIKeyEnv: "OPENCODE_GO_KEY",
			CredentialMode: cubeEgressCredentialMode,
			ThinkingLevel:  "high", Timeout: tomlx.FromStd(time.Minute),
			KernelPython: "/opt/esf/agents/prime-agent/kernel/bin/python",
		},
	}
	registry, err := cfg.BuildHarnesses()
	if err != nil {
		t.Fatalf("BuildHarnesses: %v", err)
	}
	harness, err := registry.Resolve("prime-agent")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	prime, ok := harness.(*agentharness.PrimeHarness)
	if !ok {
		t.Fatalf("harness type = %T, want *agentharness.PrimeHarness", harness)
	}
	if got := prime.Spec().Provision.BinaryDest; got != "/opt/esf/agents/prime-agent/prime-agent" {
		t.Fatalf("prime binary destination = %q", got)
	}
}

func TestBuildHarnessesRejectsPrimePassEnv(t *testing.T) {
	t.Parallel()
	cfg := hardenedDefaults()
	cfg.Harnesses = map[string]HarnessConfig{
		"prime-agent": {
			Type: "prime", Binary: "/opt/esf/agents/prime-agent/prime-agent", Provider: "opencode-go",
			BinarySHA256: strings.Repeat("a", 64),
			Model:        "deepseek-v4.1-flash", APIKeyEnv: "OPENCODE_GO_KEY",
			PassEnv: []string{"HOME"}, Timeout: tomlx.FromStd(time.Minute),
		},
	}
	if _, err := cfg.BuildHarnesses(); err == nil || !strings.Contains(err.Error(), "invocation is fixed") {
		t.Fatalf("BuildHarnesses error = %v", err)
	}
}

func TestBuildHarnessesRejectsCustomPrimeInvocation(t *testing.T) {
	t.Parallel()
	cfg := hardenedDefaults()
	cfg.Harnesses = map[string]HarnessConfig{
		"prime-agent": {
			Type: "prime", Binary: "/opt/esf/agents/prime-agent/prime-agent", Provider: "opencode-go",
			BinarySHA256: strings.Repeat("a", 64),
			Model:        "deepseek-v4.1-flash", APIKeyEnv: "OPENCODE_GO_KEY", Executable: "/bin/sh",
			Timeout: tomlx.FromStd(time.Minute),
		},
	}
	if _, err := cfg.BuildHarnesses(); err == nil || !strings.Contains(err.Error(), "invocation is fixed") {
		t.Fatalf("BuildHarnesses error = %v", err)
	}
}

func TestBuildHarnessesRejectsPrimeOnlyFieldsOnOtherTypes(t *testing.T) {
	t.Parallel()
	cfg := hardenedDefaults()
	cfg.Harnesses = map[string]HarnessConfig{
		"pi-durable": {
			Type: "pi", Binary: "/opt/esf/agents/pi-runner.mjs", BinarySHA256: strings.Repeat("a", 64),
			RuntimeBinary: "/opt/esf/agents/node", RuntimeSHA256: strings.Repeat("b", 64),
			Provider: "local", BaseURL: "http://192.168.0.14:8000/v1", Model: "model",
			Timeout: tomlx.FromStd(time.Minute), KernelPython: "/opt/esf/agents/prime-agent/kernel/bin/python",
		},
	}
	if _, err := cfg.BuildHarnesses(); err == nil || !strings.Contains(err.Error(), "kernel_python and agent_dir") {
		t.Fatalf("BuildHarnesses error = %v", err)
	}
}

func TestValidateRejectsUnknownHarnessType(t *testing.T) {
	cfg := hardenedDefaults()
	cfg.Cube.APIURL = "http://127.0.0.1:4000"
	cfg.Cube.TemplateID = "tpl-test"
	cfg.Harnesses = map[string]HarnessConfig{
		"legacy": {
			Type: "unreal", Binary: "/opt/esf/agents/unreal-agent-runner",
			BinarySHA256: strings.Repeat("a", 64), Timeout: tomlx.FromStd(time.Minute),
		},
	}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "unknown type") {
		t.Fatalf("Validate error = %v", err)
	}
}

func TestLoadConfigFile(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")

	dir := t.TempDir()
	path := filepath.Join(dir, "factory.toml")
	body := `
factory_version = "9.9.9"

[cube]
api_url = "http://127.0.0.1:4000"
template_id = "tpl-from-file"

[temporal]
host_port = "127.0.0.1:7233"
task_queue = "custom-queue"

[storage]
data_dir = "` + dir + `/.factory"

[sandbox]
base_packages = ["git"]

[hardening]
# This fixture exercises config loading, not egress posture; the fail-closed
# egress rule has its own cases in TestConfigValidationProblems.
acknowledge_open_egress = true

[harnesses.agent]
type = "generic"
executable = "/bin/echo"
timeout = "2m"

[verification.default]
name = "default"

[[verification.default.steps]]
id = "build"
argv = ["./build.sh"]
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.FactoryVersion != "9.9.9" {
		t.Fatalf("factory_version = %q", cfg.FactoryVersion)
	}
	if cfg.Cube.TemplateID != "tpl-from-file" {
		t.Fatalf("template = %q", cfg.Cube.TemplateID)
	}
	if cfg.Temporal.TaskQueue != "custom-queue" {
		t.Fatalf("task_queue = %q", cfg.Temporal.TaskQueue)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("loaded config is invalid: %v", err)
	}
}

func TestLoadConfigRejectsUnknownFields(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "factory.toml")
	if err := os.WriteFile(path, []byte("surprise_option = true\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	// An unknown key is almost always a typo that would otherwise silently
	// disable a setting.
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("expected an unknown configuration key to be rejected")
	}
}

// TestLoadConfigRejectsRemovedHarness2Surfaces pins the 1.0.0 configuration
// break: the removed Harness2 sections and scope keys must be rejected by the
// strict decoder, so a retained 0.7.x configuration fails loudly instead of
// silently running without the settings it still names.
func TestLoadConfigRejectsRemovedHarness2Surfaces(t *testing.T) {
	t.Parallel()

	const base = `
schema_version = 1

[cube]
api_url = "http://127.0.0.1:4000"
template_id = "tpl-test"

[temporal]
host_port = "127.0.0.1:7233"
task_queue = "factory"

[storage]
data_dir = "/var/lib/esf/factory"

[harnesses.agent]
type = "generic"
executable = "/bin/echo"
timeout = "2m"

[verification.default]
name = "default"
`

	cases := []struct {
		name    string
		snippet string
	}{
		{"harness_profiles table", "[harness_profiles]\ndefault = \"sha256:" + strings.Repeat("a", 64) + "\"\n"},
		{"improvement table", "[improvement]\nupstream_url = \"https://provider.invalid/v1\"\n"},
		{"improvement_policies table", "[improvement_policies.pilot]\nmode = \"offline\"\n"},
		{"improvement_suites table", "[improvement_suites]\nsuite = \"/var/lib/esf/suite.json\"\n"},
		{"scope harness_profiles key", "[scopes.default]\nharness_profiles = [\"default\"]\n"},
		{"scope improvement_policies key", "[scopes.default]\nimprovement_policies = [\"pilot\"]\n"},
	}

	// The base configuration on its own must load, so a failure below is
	// attributable to the removed surface rather than to the fixture.
	basePath := filepath.Join(t.TempDir(), "factory.toml")
	if err := os.WriteFile(basePath, []byte(base), 0o644); err != nil {
		t.Fatalf("write base config: %v", err)
	}
	if _, err := LoadConfig(basePath); err != nil {
		t.Fatalf("base configuration does not load: %v", err)
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "factory.toml")
			if err := os.WriteFile(path, []byte(base+tc.snippet), 0o644); err != nil {
				t.Fatalf("write: %v", err)
			}
			if _, err := LoadConfig(path); err == nil {
				t.Fatalf("LoadConfig accepted removed Harness2 configuration %q", tc.name)
			}
		})
	}
}

func TestEffectiveVersion(t *testing.T) {
	t.Parallel()
	if got := (Config{}).effectiveVersion(); got != Version {
		t.Fatalf("effectiveVersion() = %q, want %q", got, Version)
	}
	if got := (Config{FactoryVersion: "custom"}).effectiveVersion(); got != "custom" {
		t.Fatalf("effectiveVersion() = %q, want custom", got)
	}
}

func TestWorkflowIDRoundTrip(t *testing.T) {
	t.Parallel()
	id := WorkflowIDForRun("run-abc")
	if id != "factory-run-run-abc" {
		t.Fatalf("WorkflowIDForRun = %q", id)
	}
	runID, ok := RunIDFromWorkflowID(id)
	if !ok || runID != "run-abc" {
		t.Fatalf("RunIDFromWorkflowID = %q, %v", runID, ok)
	}
	if _, ok := RunIDFromWorkflowID("unrelated"); ok {
		t.Fatal("a foreign workflow id must not decode")
	}
}

// hardenedDefaults returns the development defaults with the open-egress risk
// acknowledged.
//
// Test fixtures care about the behavior under test, not the network posture;
// the fail-closed egress rule has its own dedicated cases in
// TestConfigValidationProblems and TestDefaultConfigIsValid.
//
// The per-run egress probe is disabled here because several fixtures use shim
// sandboxes that execute commands on the HOST, where the probe would make real
// network calls. The probe has dedicated tests in egress_probe_test.go.
func hardenedDefaults() Config {
	cfg := Default()
	cfg.Hardening.AcknowledgeOpenEgress = true
	cfg.Hardening.EgressProbe = boolPtr(false)
	return cfg
}

// ── Service identity configuration ─────────────────────────────────────────

// identityTestFixture is a fully configured identity section whose token files
// are private and distinct.
type identityTestFixture struct {
	config Config
	dir    string
	tokens map[identity.Role]string
	paths  map[identity.Role]string
}

func writeIdentityTokenFixture(t *testing.T, dir, name, value string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(value+"\n"), mode); err != nil {
		t.Fatalf("write identity token fixture: %v", err)
	}
	return path
}

func newIdentityTestFixture(t *testing.T) identityTestFixture {
	t.Helper()
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")

	dir := t.TempDir()
	tokens := map[identity.Role]string{
		identity.RoleOperator: "operator-test-token-" + strings.Repeat("a", 32),
		identity.RolePipeline: "pipeline-test-token-" + strings.Repeat("b", 32),
		identity.RoleReadOnly: "readonly-test-token-" + strings.Repeat("c", 32),
	}
	paths := map[identity.Role]string{
		identity.RoleOperator: writeIdentityTokenFixture(t, dir, "operator.token", tokens[identity.RoleOperator], 0o600),
		identity.RolePipeline: writeIdentityTokenFixture(t, dir, "pipeline.token", tokens[identity.RolePipeline], 0o600),
		identity.RoleReadOnly: writeIdentityTokenFixture(t, dir, "read-only.token", tokens[identity.RoleReadOnly], 0o600),
	}
	cfg := hardenedDefaults()
	cfg.Identity = IdentityConfig{
		Enabled:           true,
		OperatorTokenFile: paths[identity.RoleOperator],
		PipelineTokenFile: paths[identity.RolePipeline],
		ReadOnlyTokenFile: paths[identity.RoleReadOnly],
		AutomationSponsor: "platform-owner",
	}
	return identityTestFixture{config: cfg, dir: dir, tokens: tokens, paths: paths}
}

func TestIdentityDisabledNeedsNoTokenFiles(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")

	cfg := hardenedDefaults()
	if cfg.Identity.Enabled {
		t.Fatal("identity must be disabled by default")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a disabled identity section must not require files: %v", err)
	}
	credentials, err := cfg.Identity.LoadCredentials()
	if err != nil || credentials != nil {
		t.Fatalf("disabled identity loaded credentials: %v, %v", credentials, err)
	}
	if statuses := cfg.Identity.CredentialStatus(); len(statuses) != 0 {
		t.Fatalf("disabled identity reported %d configured roles", len(statuses))
	}

	// Stale paths on a disabled section are configuration debris, not a
	// requirement: they must stay unread rather than failing the factory.
	missing := filepath.Join(t.TempDir(), "missing.token")
	cfg.Identity.OperatorTokenFile = missing
	cfg.Identity.PipelineTokenFile = missing + ".pipeline"
	cfg.Identity.ReadOnlyTokenFile = missing + ".read-only"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a disabled identity section read configured paths: %v", err)
	}
	if statuses := cfg.Identity.CredentialStatus(); len(statuses) != 0 {
		t.Fatalf("disabled identity checked %d stale paths", len(statuses))
	}
}

func TestIdentityEnabledRequiresRolesAndSponsor(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")

	cfg := hardenedDefaults()
	cfg.Identity.Enabled = true
	err := cfg.Validate()
	if err == nil {
		t.Fatal("enabled identity without token files or a sponsor was accepted")
	}
	for _, want := range []string{"identity", "operator", "pipeline", "read-only", "token file path is required", "automation_sponsor"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not mention %q", err, want)
		}
	}
}

func TestIdentityEnabledLoadsScopedCredentials(t *testing.T) {
	fixture := newIdentityTestFixture(t)
	if err := fixture.config.Validate(); err != nil {
		t.Fatalf("valid identity configuration rejected: %v", err)
	}

	statuses := fixture.config.Identity.CredentialStatus()
	if len(statuses) != len(identity.Roles()) {
		t.Fatalf("statuses = %d, want %d", len(statuses), len(identity.Roles()))
	}
	for _, status := range statuses {
		if !status.Valid {
			t.Fatalf("role %s invalid: %s", status.Role, status.Problem)
		}
		if status.Path != fixture.paths[status.Role] {
			t.Fatalf("role %s path = %q, want %q", status.Role, status.Path, fixture.paths[status.Role])
		}
	}

	credentials, err := fixture.config.Identity.LoadCredentials()
	if err != nil {
		t.Fatalf("LoadCredentials: %v", err)
	}
	principal, ok := credentials.Authenticate(fixture.tokens[identity.RolePipeline])
	if !ok {
		t.Fatal("pipeline token did not authenticate")
	}
	if principal.Role != identity.RolePipeline {
		t.Fatalf("pipeline token resolved to role %q", principal.Role)
	}
	if !principal.Allows(identity.ActionSubmit) || principal.Allows(identity.ActionMerge) || principal.Allows(identity.ActionApprove) {
		t.Fatalf("pipeline principal gained an unauthorized action: %+v", principal)
	}
}

func TestIdentityValidationRejectsUnsafeConfigurations(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(t *testing.T, cfg *IdentityConfig, fixture identityTestFixture)
		want   string
	}{
		{
			name: "relative path",
			mutate: func(_ *testing.T, cfg *IdentityConfig, _ identityTestFixture) {
				cfg.OperatorTokenFile = "operator.token"
			},
			want: "must be absolute",
		},
		{
			name: "duplicate path",
			mutate: func(_ *testing.T, cfg *IdentityConfig, _ identityTestFixture) {
				cfg.PipelineTokenFile = cfg.OperatorTokenFile
			},
			want: "path duplicates the operator role",
		},
		{
			name: "duplicate token value",
			mutate: func(t *testing.T, cfg *IdentityConfig, fixture identityTestFixture) {
				cfg.PipelineTokenFile = writeIdentityTokenFixture(t, fixture.dir, "pipeline-dup.token", fixture.tokens[identity.RoleOperator], 0o600)
			},
			want: "token value duplicates the operator role",
		},
		{
			name: "group readable file",
			mutate: func(t *testing.T, cfg *IdentityConfig, fixture identityTestFixture) {
				cfg.ReadOnlyTokenFile = writeIdentityTokenFixture(t, fixture.dir, "read-only-readable.token", "readonly-"+strings.Repeat("d", 32), 0o644)
			},
			want: "readable outside its owner",
		},
		{
			name: "short token",
			mutate: func(t *testing.T, cfg *IdentityConfig, fixture identityTestFixture) {
				cfg.ReadOnlyTokenFile = writeIdentityTokenFixture(t, fixture.dir, "read-only-short.token", "too-short", 0o600)
			},
			want: "at least 32 characters",
		},
		{
			name: "missing file",
			mutate: func(_ *testing.T, cfg *IdentityConfig, fixture identityTestFixture) {
				cfg.ReadOnlyTokenFile = filepath.Join(fixture.dir, "missing.token")
			},
			want: "no such file",
		},
		{
			name:   "missing sponsor",
			mutate: func(_ *testing.T, cfg *IdentityConfig, _ identityTestFixture) { cfg.AutomationSponsor = "  " },
			want:   "automation_sponsor",
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			fixture := newIdentityTestFixture(t)
			cfg := fixture.config
			tc.mutate(t, &cfg.Identity, fixture)
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("%s accepted", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
			for _, token := range fixture.tokens {
				if strings.Contains(err.Error(), token) {
					t.Fatalf("identity error leaked token material: %v", err)
				}
			}
		})
	}
}

func TestLoadConfigIdentitySection(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")

	dir := t.TempDir()
	operator := writeIdentityTokenFixture(t, dir, "operator.token", "operator-loaded-token-"+strings.Repeat("a", 32), 0o600)
	pipeline := writeIdentityTokenFixture(t, dir, "pipeline.token", "pipeline-loaded-token-"+strings.Repeat("b", 32), 0o600)
	readOnly := writeIdentityTokenFixture(t, dir, "read-only.token", "readonly-loaded-token-"+strings.Repeat("c", 32), 0o600)
	path := filepath.Join(dir, "factory.toml")
	body := fmt.Sprintf(`schema_version = 1

[hardening]
acknowledge_open_egress = true

[identity]
enabled              = true
operator_token_file  = %q
pipeline_token_file  = %q
read_only_token_file = %q
automation_sponsor   = "sre-owner"
`, operator, pipeline, readOnly)
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !cfg.Identity.Enabled || cfg.Identity.OperatorTokenFile != operator || cfg.Identity.PipelineTokenFile != pipeline ||
		cfg.Identity.ReadOnlyTokenFile != readOnly || cfg.Identity.AutomationSponsor != "sre-owner" {
		t.Fatalf("identity section decoded incorrectly: %+v", cfg.Identity)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("loaded identity configuration is invalid: %v", err)
	}
}

// TestIdentityConfigurationAddsNoSandboxCredentialSurface is the regression
// test for the control-plane isolation rule: turning identity on must not add
// anything to harness provisioning or secret collection, and no identity token
// may appear in a sandbox spec.
func TestIdentityConfigurationAddsNoSandboxCredentialSurface(t *testing.T) {
	disabled := hardenedDefaults()
	enabled := newIdentityTestFixture(t)

	disabledRegistry, err := disabled.BuildHarnesses()
	if err != nil {
		t.Fatalf("BuildHarnesses (disabled): %v", err)
	}
	enabledRegistry, err := enabled.config.BuildHarnesses()
	if err != nil {
		t.Fatalf("BuildHarnesses (enabled): %v", err)
	}
	if disabledSecrets, enabledSecrets := collectSecrets(disabled, disabledRegistry), collectSecrets(enabled.config, enabledRegistry); !reflect.DeepEqual(disabledSecrets, enabledSecrets) {
		t.Fatalf("identity configuration changed secret collection:\ndisabled: %v\nenabled:  %v", disabledSecrets, enabledSecrets)
	}

	for _, name := range disabledRegistry.Names() {
		disabledHarness, err := disabledRegistry.Resolve(name)
		if err != nil {
			t.Fatal(err)
		}
		enabledHarness, err := enabledRegistry.Resolve(name)
		if err != nil {
			t.Fatal(err)
		}
		disabledSpec, ok := disabledHarness.(*agentharness.GenericCommandHarness)
		if !ok {
			t.Fatalf("harness %q type = %T", name, disabledHarness)
		}
		enabledSpec, ok := enabledHarness.(*agentharness.GenericCommandHarness)
		if !ok {
			t.Fatalf("harness %q type = %T", name, enabledHarness)
		}
		disabledJSON, err := json.Marshal(disabledSpec.Spec())
		if err != nil {
			t.Fatal(err)
		}
		enabledJSON, err := json.Marshal(enabledSpec.Spec())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(disabledJSON, enabledJSON) {
			t.Fatalf("identity configuration changed sandbox provisioning for %q:\ndisabled: %s\nenabled:  %s", name, disabledJSON, enabledJSON)
		}
		for role, token := range enabled.tokens {
			if strings.Contains(string(enabledJSON), token) {
				t.Fatalf("identity token for %s reached the sandbox spec: %s", role, enabledJSON)
			}
		}
	}
}

// TestIdentityPathsCannotReuseSandboxCredentialFiles covers the cross-surface
// case: an identity token file must never be the same file a harness stages
// into a sandbox or the alert webhook authenticates with.
func TestIdentityPathsCannotReuseSandboxCredentialFiles(t *testing.T) {
	fixture := newIdentityTestFixture(t)
	cfg := fixture.config
	name := ""
	for harnessName := range cfg.Harnesses {
		name = harnessName
		break
	}
	if name == "" {
		t.Fatal("test fixture has no harness")
	}
	harness := cfg.Harnesses[name]
	harness.APIKeyFile = fixture.paths[identity.RoleOperator]
	cfg.Harnesses[name] = harness
	if err := cfg.validateIdentityCredentialIsolation(); err == nil || !strings.Contains(err.Error(), "must not reuse") {
		t.Fatalf("identity/harness credential collision was not rejected: %v", err)
	}

	cfg = fixture.config
	harness = cfg.Harnesses[name]
	harness.ProviderFiles = map[string]string{"/run/provider.json": fixture.paths[identity.RolePipeline]}
	cfg.Harnesses[name] = harness
	if err := cfg.validateIdentityCredentialIsolation(); err == nil || !strings.Contains(err.Error(), "must not reuse") {
		t.Fatalf("identity/provider-file collision was not rejected: %v", err)
	}

	cfg = fixture.config
	cfg.Hardening.AlertWebhookTokenFile = fixture.paths[identity.RoleReadOnly]
	if err := cfg.validateIdentityCredentialIsolation(); err == nil || !strings.Contains(err.Error(), "must not reuse") {
		t.Fatalf("identity/webhook credential collision was not rejected: %v", err)
	}
}

// ── Change lifecycle configuration ─────────────────────────────────────────

func TestLifecycleConfigurationIsDisabledByDefault(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")

	cfg := Default()
	if cfg.Lifecycle.Enabled {
		t.Fatal("the lifecycle must be disabled by default")
	}
	if cfg.Lifecycle.TaskQueue != DefaultLifecycleTaskQueue {
		t.Fatalf("default lifecycle queue = %q", cfg.Lifecycle.TaskQueue)
	}
	if cfg.Lifecycle.ApprovalTimeout.Std() != DefaultLifecycleApprovalTimeout {
		t.Fatalf("default approval timeout = %s", cfg.Lifecycle.ApprovalTimeout)
	}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "acknowledge_open_egress") {
		t.Fatalf("disabled lifecycle changed the default configuration contract: %v", err)
	}
	cfg.Hardening.AcknowledgeOpenEgress = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a disabled lifecycle section must not require lifecycle settings: %v", err)
	}
}

func TestLifecycleConfigValidation(t *testing.T) {
	t.Parallel()

	base := func() Config {
		return Config{
			Cube:     cube.Config{APIURL: "http://127.0.0.1:4000", TemplateID: "tpl", IdleTimeout: tomlx.FromStd(time.Minute), RequestTimeout: tomlx.FromStd(time.Minute)},
			Temporal: TemporalConfig{HostPort: "127.0.0.1:7233", TaskQueue: "factory"},
			Storage:  StorageConfig{DataDir: ".factory"},
			Harnesses: map[string]HarnessConfig{
				"a": {Type: "generic", Executable: "a", Timeout: tomlx.FromStd(time.Minute)},
			},
			Verification: defaultVerificationProfiles(),
			Limits:       LimitsConfig{AgentTimeout: tomlx.FromStd(time.Minute), TotalTimeout: tomlx.FromStd(time.Hour)},
			Hardening:    HardeningConfig{AcknowledgeOpenEgress: true},
			Lifecycle: LifecycleConfig{
				Enabled:           true,
				TaskQueue:         DefaultLifecycleTaskQueue,
				ApprovalTimeout:   tomlx.FromStd(DefaultLifecycleApprovalTimeout),
				CITimeout:         tomlx.FromStd(DefaultLifecycleCITimeout),
				DeployTimeout:     tomlx.FromStd(DefaultLifecycleDeployTimeout),
				MaxReworkAttempts: DefaultLifecycleMaxReworkAttempts,
			},
		}
	}
	cases := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{"valid", func(*Config) {}, ""},
		{"empty queue", func(c *Config) { c.Lifecycle.TaskQueue = " " }, "task_queue"},
		{"same queue as factory", func(c *Config) { c.Lifecycle.TaskQueue = c.Temporal.TaskQueue }, "task_queue"},
		{"zero approval timeout", func(c *Config) { c.Lifecycle.ApprovalTimeout = 0 }, "approval_timeout"},
		{"negative ci timeout", func(c *Config) { c.Lifecycle.CITimeout = tomlx.Duration(-time.Second) }, "ci_timeout"},
		{"zero deploy timeout", func(c *Config) { c.Lifecycle.DeployTimeout = 0 }, "deploy_timeout"},
		{"zero rework attempts", func(c *Config) { c.Lifecycle.MaxReworkAttempts = 0 }, "max_rework_attempts"},
		{"unbounded rework attempts", func(c *Config) { c.Lifecycle.MaxReworkAttempts = MaxLifecycleReworkAttempts + 1 }, "max_rework_attempts"},
		{"invalid settings are ignored while disabled", func(c *Config) {
			c.Lifecycle = LifecycleConfig{}
		}, ""},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := base()
			tc.mutate(&cfg)
			err := cfg.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("configuration rejected: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("%s accepted", tc.name)
			}
			if !strings.Contains(err.Error(), "lifecycle:") {
				t.Fatalf("error %q does not carry the lifecycle prefix", err)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestLoadConfigLifecycleSection(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")

	path := filepath.Join(t.TempDir(), "factory.toml")
	body := `schema_version = 1

[hardening]
acknowledge_open_egress = true

[lifecycle]
enabled             = true
task_queue          = "factory-lifecycle-custom"
approval_timeout    = "12h"
ci_timeout          = "20m"
deploy_timeout      = "45m"
max_rework_attempts = 2
dry_run             = true
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !cfg.Lifecycle.Enabled ||
		cfg.Lifecycle.TaskQueue != "factory-lifecycle-custom" ||
		cfg.Lifecycle.ApprovalTimeout.Std() != 12*time.Hour ||
		cfg.Lifecycle.CITimeout.Std() != 20*time.Minute ||
		cfg.Lifecycle.DeployTimeout.Std() != 45*time.Minute ||
		cfg.Lifecycle.MaxReworkAttempts != 2 ||
		!cfg.Lifecycle.DryRun {
		t.Fatalf("lifecycle section decoded incorrectly: %+v", cfg.Lifecycle)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("loaded lifecycle configuration is invalid: %v", err)
	}
}

func TestExampleConfigLifecycleSectionIsDisabled(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")

	path := filepath.Join(t.TempDir(), "factory.toml")
	if err := os.WriteFile(path, []byte(ExampleConfig()), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Lifecycle.Enabled {
		t.Fatal("the production example must ship the lifecycle disabled")
	}
	if cfg.Lifecycle.TaskQueue != DefaultLifecycleTaskQueue {
		t.Fatalf("example lifecycle queue = %q", cfg.Lifecycle.TaskQueue)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("example configuration is invalid: %v", err)
	}
}

// TestExampleConfigShippingSectionsAreDisabled pins the default-off contract
// for every surface that can mutate a forge, CI system, chat tenant or deploy
// target. The checked-in example is also the release-inventory input, so a
// section that accidentally ships enabled would change the product boundary.
func TestExampleConfigShippingSectionsAreDisabled(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")

	path := filepath.Join(t.TempDir(), "factory.toml")
	if err := os.WriteFile(path, []byte(ExampleConfig()), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Lifecycle.Enabled {
		t.Fatal("the production example must ship the lifecycle disabled")
	}
	if cfg.Forge.Enabled {
		t.Fatal("the production example must ship forge intake disabled")
	}
	adapters := map[string]bool{
		"forge.github":         cfg.ForgeConnector.GitHub.Enabled,
		"forge.ci":             cfg.ForgeConnector.CI.Enabled,
		"forge.outbox":         cfg.ForgeConnector.Outbox.Enabled,
		"forge.merge_executor": cfg.ForgeConnector.MergeExecutor.Enabled,
		"chat.teams":           cfg.Chat.Teams.Enabled,
		"evidence":             cfg.Evidence.Enabled,
	}
	for name, enabled := range adapters {
		if enabled {
			t.Fatalf("the production example ships %s enabled", name)
		}
	}
	if len(cfg.Policies) == 0 {
		t.Fatal("the production example must document a usable risk policy")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("example configuration is invalid: %v", err)
	}
}

// TestLoadConfigRejectsUnknownShippingFields covers the strict decoder for the
// lifecycle and shipping configuration the operator is most likely to edit.
// An unknown key must fail loudly instead of silently disabling a setting.
func TestLoadConfigRejectsUnknownShippingFields(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")

	sections := map[string]string{
		"lifecycle":    "[lifecycle]\nenabled = false\nunexpected_setting = true\n",
		"forge":        "[forge]\nenabled = false\nunexpected_setting = true\n",
		"forge.github": "[forge.github]\nenabled = false\nunexpected_setting = true\n",
		"deploy":       "[deploy.staging]\nenabled = false\nunexpected_setting = true\n",
		"evidence":     "[evidence]\nenabled = false\nunexpected_setting = true\n",
		"policies":     "[policies.standard]\nceiling = \"low\"\nunexpected_setting = true\n",
		"chat.teams":   "[chat.teams]\nenabled = false\nunexpected_setting = true\n",
	}
	for name, section := range sections {
		name, section := name, section
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "factory.toml")
			body := "schema_version = 1\n\n[hardening]\nacknowledge_open_egress = true\n\n" + section
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadConfig(path)
			if err == nil {
				t.Fatalf("an unknown %s field was accepted", name)
			}
			if !strings.Contains(err.Error(), "strict mode") {
				t.Fatalf("error %q does not report the strict decode failure", err)
			}
		})
	}
}

// ── Forge intake configuration ───────────────────────────────────────────────

func TestForgeConfigurationIsDisabledByDefault(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")
	cfg := Default()
	if cfg.Forge.Enabled {
		t.Fatal("forge intake must be disabled by default")
	}
	if cfg.Forge.Webhook.Bind != "127.0.0.1:8090" {
		t.Fatalf("default webhook bind = %q", cfg.Forge.Webhook.Bind)
	}
	if cfg.Forge.Webhook.MaxBodyBytes != forge.DefaultWebhookMaxBodyBytes {
		t.Fatalf("default body cap = %d", cfg.Forge.Webhook.MaxBodyBytes)
	}
	// A disabled section validates nothing and reads no file, even when a
	// configured path is impossible.
	cfg.Forge.Webhook.SecretFile = "/nonexistent/forge-secret"
	cfg.Hardening.AcknowledgeOpenEgress = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a disabled forge section changed the default configuration contract: %v", err)
	}
}

func forgeTestConfig(t *testing.T) Config {
	t.Helper()
	cfg := Config{
		Cube:     cube.Config{APIURL: "http://127.0.0.1:4000", TemplateID: "tpl", IdleTimeout: tomlx.FromStd(time.Minute), RequestTimeout: tomlx.FromStd(time.Minute)},
		Temporal: TemporalConfig{HostPort: "127.0.0.1:7233", TaskQueue: "factory"},
		Storage:  StorageConfig{DataDir: ".factory"},
		Harnesses: map[string]HarnessConfig{
			"opencode2": {Type: "generic", Executable: "a", Timeout: tomlx.FromStd(time.Minute)},
		},
		Verification: defaultVerificationProfiles(),
		Limits:       LimitsConfig{AgentTimeout: tomlx.FromStd(time.Minute), TotalTimeout: tomlx.FromStd(time.Hour)},
		Hardening:    HardeningConfig{AcknowledgeOpenEgress: true},
		Repositories: RepositoriesConfig{Allowed: []string{"https://github.com/acme"}},
		Scopes:       map[string]ScopeConfig{DefaultScope: {}},
		Lifecycle: LifecycleConfig{
			Enabled:           true,
			TaskQueue:         DefaultLifecycleTaskQueue,
			ApprovalTimeout:   tomlx.FromStd(DefaultLifecycleApprovalTimeout),
			CITimeout:         tomlx.FromStd(DefaultLifecycleCITimeout),
			DeployTimeout:     tomlx.FromStd(DefaultLifecycleDeployTimeout),
			MaxReworkAttempts: DefaultLifecycleMaxReworkAttempts,
		},
	}
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "forge-webhook.secret")
	if err := os.WriteFile(secretPath, []byte(strings.Repeat("s", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Forge = forge.Config{
		Enabled: true,
		Webhook: forge.WebhookConfig{
			Source:            "github",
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
			Scope:               DefaultScope,
			RiskPolicy:          "default",
			Sponsor:             "platform-owner",
		},
		Sources: map[string]forge.SourceConfig{"github": {Kind: "github"}},
	}
	return cfg
}

func TestForgeConfigRequiresLifecycleAndDeclaredResources(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{"valid", func(*Config) {}, ""},
		{"lifecycle disabled", func(c *Config) { c.Lifecycle.Enabled = false }, "lifecycle.enabled"},
		{"repository outside allowlist", func(c *Config) { c.Repositories.Allowed = nil }, "repositories.allowed"},
		{"unknown harness", func(c *Config) { c.Forge.Mapping.Harness = "missing" }, "harness"},
		{"unknown verification profile", func(c *Config) { c.Forge.Mapping.VerificationProfile = "missing" }, "verification_profile"},
		{"unknown scope", func(c *Config) { c.Forge.Mapping.Scope = "missing" }, "scope"},
		{"non-loopback plaintext bind", func(c *Config) { c.Forge.Webhook.Bind = "0.0.0.0:8090" }, "TLS"},
		{"missing sponsor", func(c *Config) { c.Forge.Mapping.Sponsor = "" }, "sponsor"},
		{"free-form sponsor", func(c *Config) { c.Forge.Mapping.Sponsor = "Platform Owner <owner@example.org>" }, "provider account identifier"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			cfg := forgeTestConfig(t)
			tc.mutate(&cfg)
			err := cfg.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("configuration rejected: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("%s accepted", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestForgeSecretsCannotReuseIdentityTokenFiles(t *testing.T) {
	cfg := forgeTestConfig(t)
	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "operator.token")
	if err := os.WriteFile(tokenPath, []byte(strings.Repeat("t", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Identity = IdentityConfig{
		Enabled:           true,
		OperatorTokenFile: tokenPath,
		AutomationSponsor: "platform-owner",
	}
	cfg.Forge.Webhook.SecretFile = tokenPath
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "webhook secret") {
		t.Fatalf("identity token reuse as webhook secret: %v", err)
	}

	cfg = forgeTestConfig(t)
	cfg.Identity = IdentityConfig{
		Enabled:           true,
		OperatorTokenFile: tokenPath,
		AutomationSponsor: "platform-owner",
	}
	cfg.Forge.Webhook.ReadOnlyCloneCredentialFile = tokenPath
	cfg.Forge.Webhook.SecretFile = writeIdentityToken(t, dir, "webhook.secret")
	err = cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "clone credential") {
		t.Fatalf("identity token reuse as clone credential: %v", err)
	}
}

func writeIdentityToken(t *testing.T, dir, name string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(strings.Repeat("s", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadConfigForgeSection(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")
	dir := t.TempDir()
	secret := filepath.Join(dir, "webhook.secret")
	if err := os.WriteFile(secret, []byte(strings.Repeat("s", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "factory.toml")
	body := `schema_version = 1

[hardening]
acknowledge_open_egress = true

[lifecycle]
enabled = true

[repositories]
allowed = ["https://github.com/acme"]

[forge]
enabled = true
repository_slug = "acme/service"

[forge.webhook]
source = "github"
bind = "127.0.0.1:8090"
secret_file = "` + secret + `"
replay_window = "5m"
max_body_bytes = 65536
requests_per_minute = 30

[forge.mapping]
repository = "https://github.com/acme/service"
base_branch = "main"
revision = "` + strings.Repeat("a", 40) + `"
harness = "opencode2"
verification_profile = "default"
scope = "default"
risk_policy = "default"
sponsor = "platform-owner"

[forge.sources.github]
kind = "github"
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !cfg.Forge.Enabled || cfg.Forge.Mapping.Repository != "https://github.com/acme/service" ||
		cfg.Forge.Webhook.MaxBodyBytes != 65536 || cfg.Forge.Sources["github"].Kind != "github" ||
		cfg.ForgeConnector.RepositorySlug != "acme/service" {
		t.Fatalf("forge section decoded incorrectly: %+v", cfg.Forge)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("loaded forge configuration is invalid: %v", err)
	}
}

func TestExampleConfigForgeSectionIsDisabled(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")
	path := filepath.Join(t.TempDir(), "factory.toml")
	if err := os.WriteFile(path, []byte(ExampleConfig()), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Forge.Enabled {
		t.Fatal("the production example must ship forge intake disabled")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("example configuration is invalid: %v", err)
	}
}

func TestLoadConfigRejectsUnknownForgeFields(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")
	path := filepath.Join(t.TempDir(), "factory.toml")
	body := `schema_version = 1

[hardening]
acknowledge_open_egress = true

[forge]
enabled = false
unexpected_setting = true
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("an unknown forge field was accepted")
	} else if !strings.Contains(err.Error(), "strict mode") {
		t.Fatalf("error %q does not report the strict decode failure", err)
	}
}

// ── Risk policy configuration ───────────────────────────────────────────────

func riskPolicyValidPolicy() RiskPolicy {
	return RiskPolicy{
		Ceiling:       "low",
		Approvals:     map[string]int{"low": 0, "human-approval": 1, "high": 2},
		AutoMerge:     []string{"low"},
		DocsAllowlist: []string{"docs/"},
		TestAllowlist: []string{"*_test.go"},
		WorkTypes: map[string]WorkTypeRisk{
			"docs":        {Tier: "low"},
			"feature":     {Tier: "human-approval", RequiresSpec: true},
			"high-risk":   {Tier: "high", RequiresSpec: true},
			"maintenance": {Tier: "low"},
		},
		Scopes: map[string]ScopeRisk{DefaultScope: {Ceiling: "low"}},
	}
}

func riskPolicyEnabledConfig() Config {
	return Config{
		Cube:     cube.Config{APIURL: "http://127.0.0.1:4000", TemplateID: "tpl", IdleTimeout: tomlx.FromStd(time.Minute), RequestTimeout: tomlx.FromStd(time.Minute)},
		Temporal: TemporalConfig{HostPort: "127.0.0.1:7233", TaskQueue: "factory"},
		Storage:  StorageConfig{DataDir: ".factory"},
		Harnesses: map[string]HarnessConfig{
			"a": {Type: "generic", Executable: "a", Timeout: tomlx.FromStd(time.Minute)},
		},
		Verification: defaultVerificationProfiles(),
		Limits:       LimitsConfig{AgentTimeout: tomlx.FromStd(time.Minute), TotalTimeout: tomlx.FromStd(time.Hour)},
		Hardening:    HardeningConfig{AcknowledgeOpenEgress: true},
		Scopes:       map[string]ScopeConfig{DefaultScope: {}},
		Policies:     map[string]RiskPolicy{"standard": riskPolicyValidPolicy()},
		Lifecycle: LifecycleConfig{
			Enabled:           true,
			TaskQueue:         DefaultLifecycleTaskQueue,
			ApprovalTimeout:   tomlx.FromStd(DefaultLifecycleApprovalTimeout),
			CITimeout:         tomlx.FromStd(DefaultLifecycleCITimeout),
			DeployTimeout:     tomlx.FromStd(DefaultLifecycleDeployTimeout),
			MaxReworkAttempts: DefaultLifecycleMaxReworkAttempts,
		},
	}
}

func TestRiskPolicyIsValidatedOnlyWhileTheLifecycleIsEnabled(t *testing.T) {
	t.Parallel()

	cfg := riskPolicyEnabledConfig()
	cfg.Policies["standard"] = RiskPolicy{Ceiling: "critical"}
	cfg.Lifecycle = LifecycleConfig{Enabled: false}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a disabled lifecycle validated risk policy configuration: %v", err)
	}
	cfg = riskPolicyEnabledConfig()
	cfg.Policies["standard"] = RiskPolicy{Ceiling: "critical"}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("an invalid policy was accepted while the lifecycle is enabled")
	}
	if !strings.Contains(err.Error(), "unknown risk tier") {
		t.Fatalf("error %q does not name the invalid policy tier", err)
	}

	if err := riskPolicyEnabledConfig().Validate(); err != nil {
		t.Fatalf("a valid risk policy configuration was rejected: %v", err)
	}
}

func TestRiskPolicyScopeOverridesMustNameAConfiguredScope(t *testing.T) {
	t.Parallel()

	cfg := riskPolicyEnabledConfig()
	policy := riskPolicyValidPolicy()
	policy.Scopes = map[string]ScopeRisk{"payments": {Ceiling: "low"}}
	cfg.Policies["standard"] = policy
	err := cfg.Validate()
	if err == nil {
		t.Fatal("a policy scope override for an undeclared scope was accepted")
	}
	if !strings.Contains(err.Error(), "scope is not configured") {
		t.Fatalf("error %q does not name the undeclared scope", err)
	}
}

func TestLoadConfigPoliciesSection(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")

	path := filepath.Join(t.TempDir(), "factory.toml")
	body := `schema_version = 1

[hardening]
acknowledge_open_egress = true

[lifecycle]
enabled             = true
task_queue          = "factory-lifecycle"
approval_timeout    = "12h"
ci_timeout          = "20m"
deploy_timeout      = "45m"
max_rework_attempts = 2

[policies.standard]
ceiling             = "low"
approvals           = { low = 0, human-approval = 1, high = 2 }
auto_merge          = ["low"]
auto_deploy         = []
docs_allowlist      = ["docs/"]
test_allowlist      = ["*_test.go"]
required_permission = "maintain"
approval_lifetime   = "8h"

[policies.standard.work_types.docs]
tier = "low"

[policies.standard.work_types.feature]
tier          = "human-approval"
requires_spec = true

[policies.standard.scopes.default]
ceiling = "low"
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	policy, ok := cfg.Policies["standard"]
	if !ok {
		t.Fatalf("policies section did not decode: %+v", cfg.Policies)
	}
	if policy.Ceiling != "low" || policy.Approvals["high"] != 2 || policy.RequiredPermission != "maintain" {
		t.Fatalf("decoded policy = %+v", policy)
	}
	if policy.ApprovalLifetime.Std() != 8*time.Hour {
		t.Fatalf("approval lifetime = %s", policy.ApprovalLifetime)
	}
	if len(policy.AutoMerge) != 1 || policy.AutoMerge[0] != "low" {
		t.Fatalf("auto_merge = %v", policy.AutoMerge)
	}
	if policy.WorkTypes["feature"].Tier != "human-approval" || !policy.WorkTypes["feature"].RequiresSpec {
		t.Fatalf("work types = %+v", policy.WorkTypes)
	}
	if policy.Scopes[DefaultScope].Ceiling != "low" {
		t.Fatalf("scope overrides = %+v", policy.Scopes)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("loaded risk policy configuration is invalid: %v", err)
	}
}

func TestExampleConfigCarriesAUsableRiskPolicy(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")

	path := filepath.Join(t.TempDir(), "factory.toml")
	if err := os.WriteFile(path, []byte(ExampleConfig()), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	policy, ok := cfg.Policies["standard"]
	if !ok {
		t.Fatalf("the example carries no standard policy: %+v", cfg.Policies)
	}
	if policy.Ceiling != "low" || len(policy.WorkTypes) == 0 {
		t.Fatalf("example policy = %+v", policy)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the example configuration is invalid: %v", err)
	}
	// The example policy must also be valid when the operator enables the
	// lifecycle, which is when it is actually read.
	cfg.Lifecycle.Enabled = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the example policy is invalid with the lifecycle enabled: %v", err)
	}
}

// ── Forge delivery adapter configuration (U6c) ──────────────────────────────

func TestForgeDeliveryAdaptersAreDisabledByDefault(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")

	cfg := Default()
	if cfg.ForgeConnector.GitHub.Enabled {
		t.Fatal("forge.github must be disabled by default")
	}
	if cfg.ForgeConnector.CI.Enabled {
		t.Fatal("forge.ci must be disabled by default")
	}
	if cfg.ForgeConnector.Outbox.Enabled {
		t.Fatal("forge.outbox must be disabled by default")
	}
	if cfg.Chat.Teams.Enabled {
		t.Fatal("chat.teams must be disabled by default")
	}
	if cfg.Lifecycle.DecisionPollInterval.Std() != DefaultLifecycleDecisionPollInterval {
		t.Fatalf("default decision poll interval = %s", cfg.Lifecycle.DecisionPollInterval.Std())
	}
	// A disabled adapter reads no credential file: impossible paths must not
	// change the default configuration contract.
	cfg.ForgeConnector.GitHub.TokenFile = "/nonexistent/github.token"
	cfg.ForgeConnector.CI.SigningKeyFile = "/nonexistent/ci.key"
	cfg.Chat.Teams.SigningKeyFile = "/nonexistent/teams.key"
	cfg.Hardening.AcknowledgeOpenEgress = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a disabled delivery section changed the default contract: %v", err)
	}
}

func TestForgeDeliveryConfigDecodesDisabledSectionsWithoutReadingFiles(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")
	path := filepath.Join(t.TempDir(), "factory.toml")
	body := `schema_version = 1

[hardening]
acknowledge_open_egress = true

[forge]
enabled = false

[forge.github]
enabled        = false
token_file     = "/nonexistent/github.token"
status_context = "esf/example"

[forge.ci]
enabled          = false
provider         = "github-actions"
check_context    = "esf/verified"
signing_key_file = "/nonexistent/ci.key"

[forge.outbox]
enabled      = false
max_attempts = 7
base_backoff = "2s"
max_backoff  = "20s"

[chat.teams]
enabled         = false
tenant_id       = "00000000-0000-0000-0000-000000000000"
conversation_id = "19:example@thread.tacv2"
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Forge.Enabled {
		t.Fatal("the [forge] table did not decode into the connector value")
	}
	if cfg.ForgeConnector.GitHub.StatusContext != "esf/example" {
		t.Fatalf("forge.github did not decode: %+v", cfg.ForgeConnector.GitHub)
	}
	if cfg.ForgeConnector.Outbox.MaxAttempts != 7 {
		t.Fatalf("forge.outbox did not decode: %+v", cfg.ForgeConnector.Outbox)
	}
	if cfg.Chat.Teams.ConversationID != "19:example@thread.tacv2" {
		t.Fatalf("chat.teams did not decode: %+v", cfg.Chat.Teams)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("disabled delivery sections must not read or validate files: %v", err)
	}
}

func writeDeliveryTestFile(t *testing.T, name, value string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestForgeDeliveryValidationRequiresLifecycleForgeAndOutbox(t *testing.T) {
	cfg := forgeTestConfig(t)
	cfg.ForgeConnector = defaultForgeConnectorConfig(cfg.Forge)
	cfg.ForgeConnector.GitHub.Enabled = true
	cfg.ForgeConnector.GitHub.TokenFile = writeDeliveryTestFile(t, "github.token", strings.Repeat("t", 40))

	// GitHub publication needs the durable status outbox.
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "forge.outbox.enabled must be true") {
		t.Fatalf("github without the durable outbox was accepted: %v", err)
	}
	cfg.ForgeConnector.Outbox.Enabled = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid delivery configuration was rejected: %v", err)
	}

	// Every delivery adapter requires the lifecycle, and intake requires it
	// too: enabling a surface with the lifecycle off must fail closed without
	// reading the credential.
	cfg.Lifecycle.Enabled = false
	cfg.ForgeConnector.GitHub.TokenFile = "/nonexistent/github.token"
	err = cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "lifecycle.enabled") {
		t.Fatalf("delivery enabled with the lifecycle off was accepted: %v", err)
	}
	if strings.Contains(err.Error(), "/nonexistent/github.token") {
		t.Fatalf("a disabled lifecycle read the delivery credential: %v", err)
	}
}

func TestForgeCIDeliveryRequiresGitHubAndACheckContext(t *testing.T) {
	cfg := forgeTestConfig(t)
	cfg.ForgeConnector = defaultForgeConnectorConfig(cfg.Forge)
	cfg.ForgeConnector.Outbox.Enabled = true
	cfg.ForgeConnector.CI.Enabled = true
	cfg.ForgeConnector.CI.Provider = "github-actions"
	cfg.ForgeConnector.CI.CheckContext = "esf/verified"
	cfg.ForgeConnector.CI.SigningKeyFile = writeDeliveryTestFile(t, "ci.key", strings.Repeat("k", 40))

	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "forge.ci requires forge.github") {
		t.Fatalf("CI ingestion without the forge adapter was accepted: %v", err)
	}

	cfg.ForgeConnector.GitHub.Enabled = true
	cfg.ForgeConnector.GitHub.TokenFile = writeDeliveryTestFile(t, "github.token", strings.Repeat("t", 40))
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid CI delivery configuration was rejected: %v", err)
	}

	cfg.ForgeConnector.CI.CheckContext = ""
	err = cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "check_context") {
		t.Fatalf("CI ingestion without a check context was accepted: %v", err)
	}
}

func TestTeamsDeliveryRequiresTheForgeAdapter(t *testing.T) {
	cfg := forgeTestConfig(t)
	cfg.ForgeConnector = defaultForgeConnectorConfig(cfg.Forge)
	cfg.ForgeConnector.Outbox.Enabled = true
	cfg.Chat.Teams.Enabled = true
	cfg.Chat.Teams.ConversationID = "19:example@thread.tacv2"

	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "chat.teams requires forge.github") {
		t.Fatalf("Teams without the forge adapter was accepted: %v", err)
	}
}

// ── U6c remediation: repository identity, drain and credential separation ───

func TestForgeDeliveryEnabledAdaptersResolveTheMappedRepository(t *testing.T) {
	cfg := forgeTestConfig(t)
	cfg.ForgeConnector = defaultForgeConnectorConfig(cfg.Forge)
	cfg.ForgeConnector.GitHub.Enabled = true
	cfg.ForgeConnector.GitHub.TokenFile = writeDeliveryTestFile(t, "github.token", strings.Repeat("t", 40))
	cfg.ForgeConnector.Outbox.Enabled = true

	if err := cfg.Validate(); err != nil {
		t.Fatalf("a valid enabled delivery configuration was rejected: %v", err)
	}
	resolver, err := forge.NewGitHubRepositoryResolver(cfg.ForgeConnector.GitHub.APIBaseURL, cfg.ForgeConnector.RepositorySlug)
	if err != nil {
		t.Fatalf("NewGitHubRepositoryResolver: %v", err)
	}
	identity, err := resolver.ResolveRepository(cfg.Forge.Mapping.Repository)
	if err != nil {
		t.Fatalf("ResolveRepository: %v", err)
	}
	if identity.Repository != "acme/service" || identity.Host != "github.com" {
		t.Fatalf("resolved repository identity = %+v", identity)
	}

	// The built lifecycle delivery carries the real adapters, the host-side
	// commit publisher and the repository resolver.
	delivery, err := lifecycleDeliveryFromConfig(cfg, t.TempDir())
	if err != nil {
		t.Fatalf("lifecycleDeliveryFromConfig: %v", err)
	}
	if delivery.Forge == nil || delivery.CommitPublisher == nil || delivery.Repositories == nil || delivery.Outbox == nil {
		t.Fatalf("enabled delivery adapters were not built: %+v", delivery)
	}
}

func TestForgeDeliveryConfigRefusesARepositoryFromAnotherProviderHost(t *testing.T) {
	cfg := forgeTestConfig(t)
	cfg.ForgeConnector = defaultForgeConnectorConfig(cfg.Forge)
	cfg.ForgeConnector.GitHub.Enabled = true
	cfg.ForgeConnector.GitHub.TokenFile = writeDeliveryTestFile(t, "github.token", strings.Repeat("t", 40))
	cfg.ForgeConnector.Outbox.Enabled = true
	cfg.Repositories.Allowed = []string{"https://gitlab.com/acme"}
	cfg.Forge.Mapping.Repository = "https://gitlab.com/acme/service"

	err := cfg.Validate()
	if err == nil {
		t.Fatal("a mapping for another provider host was accepted")
	}
	if !strings.Contains(err.Error(), "configured provider host") {
		t.Fatalf("error %q does not name the host cross-check", err)
	}
}

func TestForgeDeliveryConfigCrossChecksTheExplicitRepositorySlug(t *testing.T) {
	cfg := forgeTestConfig(t)
	cfg.ForgeConnector = defaultForgeConnectorConfig(cfg.Forge)
	cfg.ForgeConnector.GitHub.Enabled = true
	cfg.ForgeConnector.GitHub.TokenFile = writeDeliveryTestFile(t, "github.token", strings.Repeat("t", 40))
	cfg.ForgeConnector.Outbox.Enabled = true

	cfg.ForgeConnector.RepositorySlug = "acme/service"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a repository_slug that agrees with the mapping was rejected: %v", err)
	}
	cfg.ForgeConnector.RepositorySlug = "acme/other"
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "repository_slug") {
		t.Fatalf("a contradicting repository_slug was accepted: %v", err)
	}
}

func TestForgeOutboxDrainIntervalDefaultsAndValidation(t *testing.T) {
	cfg := forgeTestConfig(t)
	cfg.ForgeConnector = defaultForgeConnectorConfig(cfg.Forge)
	if interval := cfg.ForgeConnector.Outbox.drainInterval(); interval != DefaultForgeOutboxDrainInterval {
		t.Fatalf("default drain interval = %s, want %s", interval, DefaultForgeOutboxDrainInterval)
	}
	cfg.ForgeConnector.GitHub.Enabled = true
	cfg.ForgeConnector.GitHub.TokenFile = writeDeliveryTestFile(t, "github.token", strings.Repeat("t", 40))
	cfg.ForgeConnector.Outbox.Enabled = true
	cfg.ForgeConnector.Outbox.DrainInterval = tomlx.FromStd(5 * time.Second)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a valid custom drain interval was rejected: %v", err)
	}
	if interval := cfg.ForgeConnector.Outbox.drainInterval(); interval != 5*time.Second {
		t.Fatalf("custom drain interval = %s", interval)
	}
	cfg.ForgeConnector.Outbox.DrainInterval = tomlx.FromStd(2 * time.Hour)
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "drain_interval") {
		t.Fatalf("an out-of-range drain interval was accepted: %v", err)
	}
	// Zero/unset means the default; a negative value is a configuration error,
	// not a request for the default.
	cfg.ForgeConnector.Outbox.DrainInterval = 0
	if err := cfg.Validate(); err != nil {
		t.Fatalf("an unset drain interval was rejected: %v", err)
	}
	if interval := cfg.ForgeConnector.Outbox.drainInterval(); interval != DefaultForgeOutboxDrainInterval {
		t.Fatalf("unset drain interval = %s, want the default %s", interval, DefaultForgeOutboxDrainInterval)
	}
	cfg.ForgeConnector.Outbox.DrainInterval = tomlx.FromStd(-5 * time.Second)
	err = cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "drain_interval must not be negative") {
		t.Fatalf("a negative drain interval was silently defaulted: %v", err)
	}
}

func TestForgeDeliveryCredentialsMustStaySeparated(t *testing.T) {
	shared := writeDeliveryTestFile(t, "shared.credential", strings.Repeat("s", 40))

	// The forge-write token must not double as the CI signing key.
	cfg := forgeTestConfig(t)
	cfg.ForgeConnector = defaultForgeConnectorConfig(cfg.Forge)
	cfg.ForgeConnector.GitHub.Enabled = true
	cfg.ForgeConnector.Outbox.Enabled = true
	cfg.ForgeConnector.CI.Enabled = true
	cfg.ForgeConnector.CI.Provider = "github-actions"
	cfg.ForgeConnector.CI.CheckContext = "esf/verified"
	cfg.ForgeConnector.GitHub.TokenFile = shared
	cfg.ForgeConnector.CI.SigningKeyFile = shared
	err := cfg.Validate()
	if err == nil {
		t.Fatal("one file was accepted as both the forge-write and CI credential")
	}
	if !strings.Contains(err.Error(), "must not reuse") {
		t.Fatalf("credential reuse error = %v", err)
	}
	if strings.Contains(err.Error(), "ssssssss") {
		t.Fatalf("credential separation error leaked the credential: %v", err)
	}

	// The forge-write token must not double as the read-only clone credential.
	cfg = forgeTestConfig(t)
	cfg.ForgeConnector = defaultForgeConnectorConfig(cfg.Forge)
	cfg.ForgeConnector.GitHub.Enabled = true
	cfg.ForgeConnector.GitHub.TokenFile = shared
	cfg.ForgeConnector.Outbox.Enabled = true
	cfg.Forge.Webhook.ReadOnlyCloneCredentialFile = shared
	err = cfg.Validate()
	if err == nil {
		t.Fatal("one file was accepted as both the forge-write and read-only clone credential")
	}
	if !strings.Contains(err.Error(), "must not reuse") {
		t.Fatalf("credential reuse error = %v", err)
	}
}

// ── Signed merge executor configuration (U7 M2) ─────────────────────────────

// TestForgeMergeExecutorIsDisabledByDefaultAndReadsNoKey proves the new
// [forge.merge_executor] section ships off and that a disabled section is
// validated without reading a signing key.
func TestForgeMergeExecutorIsDisabledByDefaultAndReadsNoKey(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")
	cfg := Default()
	if cfg.ForgeConnector.MergeExecutor.Enabled {
		t.Fatal("forge.merge_executor must be disabled by default")
	}
	cfg.ForgeConnector.MergeExecutor.Endpoint = "not-an-absolute-url"
	cfg.ForgeConnector.MergeExecutor.SigningKeyFile = "/nonexistent/merge-executor.key"
	if err := cfg.ForgeConnector.MergeExecutor.Validate(); err != nil {
		t.Fatalf("a disabled merge executor validated or read its settings: %v", err)
	}
}

// TestForgeMergeExecutorConfigDecodes proves the operator fields decode from
// the [forge.merge_executor] table.
func TestForgeMergeExecutorConfigDecodes(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")
	path := filepath.Join(t.TempDir(), "factory.toml")
	body := `schema_version = 1

[hardening]
acknowledge_open_egress = true

[forge.merge_executor]
enabled          = true
endpoint         = "https://executor.example.com"
signing_key_file = "/run/credentials/factory-worker.service/merge-executor.key"
request_timeout  = "45s"
max_attempts     = 4
retry_base_backoff = "2s"
retry_max_backoff  = "30s"
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	executor := cfg.ForgeConnector.MergeExecutor
	if !executor.Enabled ||
		executor.Endpoint != "https://executor.example.com" ||
		executor.SigningKeyFile != "/run/credentials/factory-worker.service/merge-executor.key" ||
		executor.RequestTimeout.Std() != 45*time.Second ||
		executor.MaxAttempts != 4 ||
		executor.RetryBaseBackoff.Std() != 2*time.Second ||
		executor.RetryMaxBackoff.Std() != 30*time.Second {
		t.Fatalf("forge.merge_executor decoded incorrectly: %+v", executor)
	}
}

// TestForgeMergeExecutorRequiresLifecycleForgeAndGitHub proves an enabled
// executor is gated exactly like the other delivery adapters.
func TestForgeMergeExecutorRequiresLifecycleForgeAndGitHub(t *testing.T) {
	cfg := forgeTestConfig(t)
	cfg.ForgeConnector = defaultForgeConnectorConfig(cfg.Forge)
	cfg.ForgeConnector.MergeExecutor = forge.MergeExecutorConfig{
		Enabled:        true,
		Endpoint:       "https://executor.example.com",
		SigningKeyFile: writeDeliveryTestFile(t, "merge-executor.key", strings.Repeat("m", 40)),
	}

	// The lifecycle is required because intake starts the workflow.
	cfg.Lifecycle.Enabled = false
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "lifecycle.enabled") {
		t.Fatalf("merge executor enabled with the lifecycle off was accepted: %v", err)
	}

	// The first-party adapter is required for the gate's candidate read.
	cfg.Lifecycle.Enabled = true
	cfg.ForgeConnector.GitHub.Enabled = false
	err = cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "forge.merge_executor requires forge.github") {
		t.Fatalf("merge executor without the first-party adapter was accepted: %v", err)
	}
}

// TestMergeExecutorConfigBuildsTheSignedWorkerPath proves the worker
// construction wraps the first-party forge with SignedMergeAdapter and the
// signed HTTP executor: dispatch signs the request and validates the receipt.
func TestMergeExecutorConfigBuildsTheSignedWorkerPath(t *testing.T) {
	key := []byte(strings.Repeat("k", 40))
	keyPath := writeDeliveryTestFile(t, "merge-executor.key", string(key))
	head := strings.Repeat("a", 40)

	received := make(chan forge.SignedMergeRequest, 1)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/merge" {
			http.Error(writer, "unexpected path", http.StatusNotFound)
			return
		}
		var signed forge.SignedMergeRequest
		if err := json.NewDecoder(request.Body).Decode(&signed); err != nil {
			http.Error(writer, "invalid request", http.StatusBadRequest)
			return
		}
		if err := forge.VerifySignedMergeRequest(key, signed); err != nil {
			http.Error(writer, "signature", http.StatusUnauthorized)
			return
		}
		received <- signed
		_ = json.NewEncoder(writer).Encode(forge.MergeReceipt{
			Provider:       signed.Request.PullRequest.Provider,
			OperationID:    signed.Request.OperationID,
			ChangeID:       signed.Request.ChangeID,
			PullRequest:    signed.Request.PullRequest,
			MergeCommit:    strings.Repeat("c", 40),
			ObservedHead:   signed.Request.ApprovedHead,
			MergedAt:       time.Now().UTC(),
			Verified:       true,
			Verification:   "executor-readback",
			ArtifactDigest: signed.Request.ArtifactDigest,
			PolicyDigest:   signed.Request.PolicyDigest,
		})
	}))
	defer server.Close()

	cfg := forgeTestConfig(t)
	cfg.ForgeConnector = defaultForgeConnectorConfig(cfg.Forge)
	cfg.ForgeConnector.GitHub.Enabled = true
	cfg.ForgeConnector.GitHub.TokenFile = writeDeliveryTestFile(t, "github.token", strings.Repeat("t", 40))
	cfg.ForgeConnector.Outbox.Enabled = true
	cfg.ForgeConnector.MergeExecutor = forge.MergeExecutorConfig{
		Enabled:        true,
		Endpoint:       server.URL,
		SigningKeyFile: keyPath,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid merge executor configuration was rejected: %v", err)
	}
	delivery, err := lifecycleDeliveryFromConfig(cfg, t.TempDir())
	if err != nil {
		t.Fatalf("lifecycleDeliveryFromConfig: %v", err)
	}
	if delivery.Forge == nil {
		t.Fatal("the merge executor did not build a forge")
	}
	request := forge.MergeRequest{
		ChangeID:       "change-merge-executor",
		ArtifactDigest: "sha256:" + strings.Repeat("a", 64),
		ApprovedHead:   head,
		PolicyDigest:   "sha256:" + strings.Repeat("b", 64),
		OperationID:    "merge-0123456789abcdef",
		PullRequest: forge.PullRequestIdentity{
			Provider: forge.ProviderGitHub, Repository: "acme/service", Number: 41,
			Branch: "esf/change-merge-executor", BaseBranch: "main", HeadSHA: head,
		},
		Nonce:    "nonce-1",
		IssuedAt: time.Now().UTC(),
	}
	receipt, err := delivery.Forge.Merge(context.Background(), request)
	if err != nil {
		t.Fatalf("merge through the constructed signed path: %v", err)
	}
	if receipt.OperationID != request.OperationID || !receipt.Verified {
		t.Fatalf("constructed-path receipt = %+v", receipt)
	}
	select {
	case signed := <-received:
		if signed.Request.OperationID != request.OperationID {
			t.Fatalf("signed request = %+v", signed.Request)
		}
	case <-time.After(time.Second):
		t.Fatal("the constructed signed merge path never reached the executor")
	}
}

// ── Deploy configuration (U8) ───────────────────────────────────────────────

func TestDeployConfigDecodesAndBuildsTheTarget(t *testing.T) {
	cfg := forgeTestConfig(t)
	cfg.Forge.Mapping.DeployTarget = "staging"
	cfg.Forge.Mapping.Environment = "staging"
	tokenFile := filepath.Join(t.TempDir(), "deploy.token")
	if err := os.WriteFile(tokenFile, []byte(strings.Repeat("d", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Deploy = map[string]DeployTargetConfig{"staging": {
		Enabled:          true,
		Environment:      "staging",
		CompletionClass:  string(deploy.CompletionDeployedAndVerified),
		RollbackClass:    string(deploy.RollbackSafe),
		PriorRevision:    strings.Repeat("a", 40),
		PriorGeneration:  7,
		Endpoint:         "https://deploy.example.com",
		DeployPath:       "/v1/deploy",
		StatusPath:       "/v1/status",
		RollbackPath:     "/v1/rollback",
		TokenFile:        tokenFile,
		RequestTimeout:   tomlx.FromStd(5 * time.Second),
		MaxAttempts:      2,
		RetryBaseBackoff: tomlx.FromStd(10 * time.Millisecond),
		RetryMaxBackoff:  tomlx.FromStd(50 * time.Millisecond),
		MaxResponseBytes: 4096,
		PollInterval:     tomlx.FromStd(10 * time.Millisecond),
		PollTimeout:      tomlx.FromStd(100 * time.Millisecond),
		Capabilities: DeployCapabilitiesConfig{
			IdempotencyKey:         true,
			OperationStatus:        true,
			PostDeployVerification: true,
			Rollback:               true,
		},
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid deploy configuration was rejected: %v", err)
	}
	delivery, err := lifecycleDeliveryFromConfig(cfg, t.TempDir())
	if err != nil {
		t.Fatalf("lifecycleDeliveryFromConfig: %v", err)
	}
	if delivery.Deploy == nil {
		t.Fatal("an enabled deploy target built no deploy surface")
	}
	binding, ok := delivery.Deploy.Targets["staging"]
	if !ok {
		t.Fatalf("deploy targets = %+v", delivery.Deploy.Targets)
	}
	if binding.Target.Environment != "staging" || binding.Target.RollbackClass != deploy.RollbackSafe {
		t.Fatalf("deploy binding = %+v", binding)
	}
	if binding.Baseline.Revision != strings.Repeat("a", 40) || binding.Baseline.Generation != 7 {
		t.Fatalf("deploy baseline = %+v", binding.Baseline)
	}
	if binding.Deployer == nil || !binding.Deployer.Capabilities().Enabled() {
		t.Fatalf("deploy adapter = %+v", binding.Deployer)
	}
	if delivery.Deploy.Store == nil {
		t.Fatal("the deploy surface has no durable receipt store")
	}
}

// deployTargetConfigForTest builds a valid deploy-step target so credential
// separation tests exercise the real configuration surface.
func deployTargetConfigForTest(tokenFile string) DeployTargetConfig {
	return DeployTargetConfig{
		Enabled:          true,
		Environment:      "staging",
		CompletionClass:  string(deploy.CompletionDeployedAndVerified),
		RollbackClass:    string(deploy.RollbackSafe),
		PriorRevision:    strings.Repeat("a", 40),
		PriorGeneration:  7,
		Endpoint:         "https://deploy.example.com",
		DeployPath:       "/v1/deploy",
		StatusPath:       "/v1/status",
		RollbackPath:     "/v1/rollback",
		TokenFile:        tokenFile,
		RequestTimeout:   tomlx.FromStd(5 * time.Second),
		MaxAttempts:      2,
		RetryBaseBackoff: tomlx.FromStd(10 * time.Millisecond),
		RetryMaxBackoff:  tomlx.FromStd(50 * time.Millisecond),
		MaxResponseBytes: 4096,
		PollInterval:     tomlx.FromStd(10 * time.Millisecond),
		PollTimeout:      tomlx.FromStd(100 * time.Millisecond),
		Capabilities: DeployCapabilitiesConfig{
			IdempotencyKey:         true,
			OperationStatus:        true,
			PostDeployVerification: true,
			Rollback:               true,
		},
	}
}

// TestDeployCredentialMustNotReuseAnotherAuthority proves a deploy token is a
// separate authority surface: it cannot be the forge-write token, the CI or
// Teams credential, the evidence signing key, another deploy target's token or
// an identity token.
func TestDeployCredentialMustNotReuseAnotherAuthority(t *testing.T) {
	shared := writeDeliveryTestFile(t, "shared.credential", strings.Repeat("s", 40))

	cases := []struct {
		name   string
		mutate func(cfg *Config)
		want   string
	}{
		{
			name: "second deploy target",
			mutate: func(cfg *Config) {
				cfg.Deploy["production"] = deployTargetConfigForTest(shared)
			},
		},
		{
			name: "forge github token",
			mutate: func(cfg *Config) {
				cfg.ForgeConnector = defaultForgeConnectorConfig(cfg.Forge)
				cfg.ForgeConnector.GitHub.Enabled = true
				cfg.ForgeConnector.GitHub.TokenFile = shared
			},
		},
		{
			name: "forge ci signing key",
			mutate: func(cfg *Config) {
				cfg.ForgeConnector = defaultForgeConnectorConfig(cfg.Forge)
				cfg.ForgeConnector.GitHub.Enabled = true
				cfg.ForgeConnector.CI.Enabled = true
				cfg.ForgeConnector.CI.CheckContext = "esf/verified"
				cfg.ForgeConnector.CI.SigningKeyFile = shared
			},
		},
		{
			name: "teams credential",
			mutate: func(cfg *Config) {
				cfg.Chat.Teams.Enabled = true
				cfg.Chat.Teams.CredentialFile = shared
			},
		},
		{
			name: "evidence signing key",
			mutate: func(cfg *Config) {
				cfg.Evidence.Enabled = true
				cfg.Evidence.SigningKeyFile = shared
			},
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			cfg := deployConfigWithOneTarget(t, shared)
			tc.mutate(&cfg)
			problems := cfg.validateDeliveryCredentialSeparation()
			if len(problems) == 0 {
				t.Fatalf("a deploy token reused as %s was accepted", tc.name)
			}
			found := false
			for _, problem := range problems {
				if strings.Contains(problem, "must not reuse") &&
					strings.Contains(problem, "deploy.staging.token_file") {
					found = true
				}
			}
			if !found {
				t.Fatalf("credential separation problems = %v, want the deploy token named", problems)
			}
			for _, problem := range problems {
				if strings.Contains(problem, strings.Repeat("s", 32)) {
					t.Fatalf("a separation error leaked credential material: %v", problem)
				}
			}
		})
	}

	t.Run("identity operator token", func(t *testing.T) {
		fixture := newIdentityTestFixture(t)
		cfg := fixture.config
		cfg.Lifecycle.Enabled = true
		cfg.Deploy = map[string]DeployTargetConfig{
			"staging": deployTargetConfigForTest(fixture.paths[identity.RoleOperator]),
		}
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "must not reuse") ||
			!strings.Contains(err.Error(), "deploy.staging.token_file") {
			t.Fatalf("a deploy token reused as the identity operator token was accepted: %v", err)
		}
	})
}

// deployConfigWithOneTarget builds a lifecycle-enabled configuration whose only
// credential-bearing surface is one enabled deploy target.
func deployConfigWithOneTarget(t *testing.T, tokenFile string) Config {
	t.Helper()
	cfg := hardenedDefaults()
	cfg.Lifecycle.Enabled = true
	cfg.Deploy = map[string]DeployTargetConfig{"staging": deployTargetConfigForTest(tokenFile)}
	return cfg
}

func TestDeployDisabledTargetReadsNoCredential(t *testing.T) {
	cfg := forgeTestConfig(t)
	cfg.Deploy = map[string]DeployTargetConfig{"staging": {
		Enabled:         false,
		Environment:     "staging",
		CompletionClass: string(deploy.CompletionDeployedAndVerified),
		RollbackClass:   string(deploy.RollbackSafe),
		PriorRevision:   strings.Repeat("a", 40),
		TokenFile:       "/nonexistent/deploy.token",
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a disabled deploy target changed validation: %v", err)
	}
	delivery, err := lifecycleDeliveryFromConfig(cfg, t.TempDir())
	if err != nil {
		t.Fatalf("lifecycleDeliveryFromConfig: %v", err)
	}
	if delivery.Deploy != nil {
		t.Fatalf("a disabled deploy target built a surface: %+v", delivery.Deploy)
	}
}

func TestDeployEnabledTargetRequiresAnOwnerOnlyCredential(t *testing.T) {
	cfg := forgeTestConfig(t)
	cfg.Forge.Mapping.DeployTarget = "staging"
	cfg.Forge.Mapping.Environment = "staging"
	tokenFile := filepath.Join(t.TempDir(), "deploy.token")
	if err := os.WriteFile(tokenFile, []byte(strings.Repeat("d", 32)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg.Deploy = map[string]DeployTargetConfig{"staging": {
		Enabled:          true,
		Environment:      "staging",
		CompletionClass:  string(deploy.CompletionDeployedAndVerified),
		RollbackClass:    string(deploy.RollbackSafe),
		PriorRevision:    strings.Repeat("a", 40),
		Endpoint:         "https://deploy.example.com",
		DeployPath:       "/v1/deploy",
		StatusPath:       "/v1/status",
		RollbackPath:     "/v1/rollback",
		TokenFile:        tokenFile,
		RequestTimeout:   tomlx.FromStd(5 * time.Second),
		RetryBaseBackoff: tomlx.FromStd(10 * time.Millisecond),
		RetryMaxBackoff:  tomlx.FromStd(50 * time.Millisecond),
		MaxResponseBytes: 4096,
		PollInterval:     tomlx.FromStd(10 * time.Millisecond),
		PollTimeout:      tomlx.FromStd(100 * time.Millisecond),
		Capabilities: DeployCapabilitiesConfig{
			IdempotencyKey: true, OperationStatus: true, PostDeployVerification: true, Rollback: true,
		},
	}}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("a world-readable deploy credential was accepted")
	}
	if !strings.Contains(err.Error(), "permissions") && !strings.Contains(err.Error(), "chmod") {
		t.Fatalf("error %q does not name the unsafe permissions", err)
	}
}

func TestDeployCollectSecretsSeedsTheCredential(t *testing.T) {
	cfg := forgeTestConfig(t)
	tokenFile := filepath.Join(t.TempDir(), "deploy.token")
	token := strings.Repeat("d", 32)
	if err := os.WriteFile(tokenFile, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Deploy = map[string]DeployTargetConfig{"staging": {
		Enabled:         true,
		Environment:     "staging",
		CompletionClass: string(deploy.CompletionDeployedAndVerified),
		RollbackClass:   string(deploy.RollbackSafe),
		PriorRevision:   strings.Repeat("a", 40),
		TokenFile:       tokenFile,
	}}
	secrets := collectSecrets(cfg, nil)
	for _, secret := range secrets {
		if secret == token {
			return
		}
	}
	t.Fatalf("the deploy credential was not seeded into the redactor: %v", secrets)
}

func TestExampleConfigDeploySectionIsDisabled(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")

	path := filepath.Join(t.TempDir(), "factory.toml")
	if err := os.WriteFile(path, []byte(ExampleConfig()), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, target := range cfg.Deploy {
		if target.Enabled {
			t.Fatalf("the production example ships deploy target %q enabled", name)
		}
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("example configuration is invalid: %v", err)
	}
}

// ── Signed change evidence configuration (U9) ───────────────────────────────

func TestEvidenceConfigurationIsDisabledByDefault(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")

	cfg := Default()
	if cfg.Evidence.Enabled {
		t.Fatal("evidence must be disabled by default")
	}
	if cfg.Evidence.RetentionDays != DefaultEvidenceRetentionDays {
		t.Fatalf("default evidence retention = %d, want %d", cfg.Evidence.RetentionDays, DefaultEvidenceRetentionDays)
	}
	// A disabled section reads no key file: impossible paths must not change
	// the default configuration contract.
	cfg.Evidence.SigningKeyFile = "/nonexistent/evidence-signing-key.pem"
	cfg.Evidence.PublicKeyFiles = []string{"/nonexistent/evidence-public-keys.pem"}
	cfg.Evidence.RetentionDays = -1
	cfg.Hardening.AcknowledgeOpenEgress = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a disabled evidence section changed the default contract: %v", err)
	}
	delivery, err := lifecycleDeliveryFromConfig(cfg, t.TempDir())
	if err != nil {
		t.Fatalf("disabled lifecycle built an evidence surface: %v", err)
	}
	if delivery.Evidence != nil {
		t.Fatalf("disabled evidence built a surface: %+v", delivery.Evidence)
	}
}

func TestEvidenceConfigDecodesDisabledSectionWithoutReadingFiles(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")
	path := filepath.Join(t.TempDir(), "factory.toml")
	body := `schema_version = 1

[hardening]
acknowledge_open_egress = true

[evidence]
enabled               = false
signing_key_file      = "/nonexistent/evidence-signing-key.pem"
key_ref               = "factory-evidence-example"
public_key_files      = ["/nonexistent/evidence-public-keys.pem"]
verification_key_file = "/nonexistent/evidence-verification.pem"
retention_days        = 400
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Evidence.Enabled || cfg.Evidence.RetentionDays != 400 || cfg.Evidence.KeyRef != "factory-evidence-example" {
		t.Fatalf("evidence section did not decode: %+v", cfg.Evidence)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a disabled evidence section read a key file: %v", err)
	}
}

func TestEvidenceConfigRequiresTheLifecycleAndAUsableKey(t *testing.T) {
	cfg := forgeTestConfig(t)
	cfg.Evidence = EvidenceConfig{
		Enabled:        true,
		SigningKeyFile: "/nonexistent/evidence-signing-key.pem",
		RetentionDays:  DefaultEvidenceRetentionDays,
	}

	// Evidence without the lifecycle can never take effect.
	cfg.Lifecycle.Enabled = false
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "lifecycle.enabled") {
		t.Fatalf("evidence without the lifecycle was accepted: %v", err)
	}

	cfg.Lifecycle.Enabled = true
	err = cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "signing") {
		t.Fatalf("an unreadable signing key was accepted: %v", err)
	}

	// A key file with the wrong mode is refused by the shared secret loader.
	privatePath, publicPath := writeLifecycleEvidenceKeyPair(t)
	if err := os.Chmod(privatePath, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg.Evidence = EvidenceConfig{
		Enabled:        true,
		SigningKeyFile: privatePath,
		KeyRef:         "factory-evidence-test",
		PublicKeyFiles: []string{publicPath},
		RetentionDays:  DefaultEvidenceRetentionDays,
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("a group-readable signing key was accepted")
	}

	if err := os.Chmod(privatePath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid evidence configuration was rejected: %v", err)
	}
}

func TestEvidenceConfigValidatesRetentionKeyReferenceAndRing(t *testing.T) {
	privatePath, publicPath := writeLifecycleEvidenceKeyPair(t)
	base := func() Config {
		cfg := forgeTestConfig(t)
		cfg.Evidence = EvidenceConfig{
			Enabled:        true,
			SigningKeyFile: privatePath,
			KeyRef:         "factory-evidence-test",
			PublicKeyFiles: []string{publicPath},
			RetentionDays:  DefaultEvidenceRetentionDays,
		}
		return cfg
	}
	cases := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{"retention too small", func(c *Config) { c.Evidence.RetentionDays = 1 }, "retention_days"},
		{"retention negative", func(c *Config) { c.Evidence.RetentionDays = -1 }, "retention_days"},
		{"retention too large", func(c *Config) { c.Evidence.RetentionDays = MaxEvidenceRetentionDays + 1 }, "retention_days"},
		{"relative key path", func(c *Config) {
			c.Evidence.SigningKeyFile = "evidence-signing-key.pem"
		}, "absolute"},
		{"unstable key reference", func(c *Config) { c.Evidence.KeyRef = "key with spaces" }, "key_ref"},
		{"ring without the signing key", func(c *Config) {
			_, otherPublic := writeLifecycleEvidenceKeyPair(t)
			c.Evidence.PublicKeyFiles = []string{otherPublic}
		}, "do not contain the configured signing key"},
		{"relative verification key", func(c *Config) {
			c.Evidence.VerificationKeyFile = "verification.pem"
		}, "absolute"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			cfg := base()
			tc.mutate(&cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("%s was accepted", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestEvidenceDeliveryBuilderFailsClosedOnAnUnusableKey(t *testing.T) {
	cfg := forgeTestConfig(t)
	cfg.Evidence = EvidenceConfig{
		Enabled:        true,
		SigningKeyFile: "/nonexistent/evidence-signing-key.pem",
		RetentionDays:  DefaultEvidenceRetentionDays,
	}
	if _, err := buildLifecycleEvidenceOptions(cfg, t.TempDir()); err == nil || !strings.Contains(strings.ToLower(err.Error()), "signing key") {
		t.Fatalf("the lifecycle worker accepted an unusable evidence key: %v", err)
	}

	privatePath, publicPath := writeLifecycleEvidenceKeyPair(t)
	cfg.Evidence.SigningKeyFile = privatePath
	cfg.Evidence.PublicKeyFiles = []string{publicPath}
	root := t.TempDir()
	options, err := buildLifecycleEvidenceOptions(cfg, root)
	if err != nil {
		t.Fatalf("buildLifecycleEvidenceOptions: %v", err)
	}
	if options == nil || options.SigningKeyFile != privatePath || options.Directory == "" || options.RetentionDays != DefaultEvidenceRetentionDays {
		t.Fatalf("evidence options = %+v", options)
	}
	if info, err := os.Stat(options.Directory); err != nil || !info.IsDir() {
		t.Fatalf("evidence bundle directory was not created: %v", err)
	}

	// A disabled lifecycle builds no evidence surface at all, even with a
	// fully usable evidence section: the direct run path stays unchanged.
	cfg.Lifecycle.Enabled = false
	disabled, err := buildLifecycleEvidenceOptions(cfg, root)
	if err != nil {
		t.Fatalf("disabled lifecycle built an evidence surface: %v", err)
	}
	if disabled != nil {
		t.Fatalf("disabled lifecycle evidence surface = %+v", disabled)
	}
}

// ── V2 activation and worker configuration ──────────────────────────────────

func TestV2ConfigDefaultIsInactive(t *testing.T) {
	cfg := Default()
	row, err := V2ActivationRowFor(cfg.Orders.V2Mode)
	if err != nil || row.Mode != V2Disabled || row.Enabled || row.AcceptsNewOrders || row.ProtectedDispatch {
		t.Fatalf("default V2 activation = %+v, %v", row, err)
	}
	if err = cfg.ValidateV2Activation(); err != nil {
		t.Fatalf("default V2 activation was rejected: %v", err)
	}
	queues, err := cfg.V2Queues()
	if err != nil || queues != (V2QueueSet{}) {
		t.Fatalf("default V2 queues = %+v, %v", queues, err)
	}
	if err = cfg.ValidateV2Worker(V2RoleCoordinator); err == nil {
		t.Fatal("disabled V2 accepted a worker role")
	}
}

func TestV2ActivationMatrix(t *testing.T) {
	rows := V2ActivationMatrix()
	if len(rows) != 4 {
		t.Fatalf("activation matrix has %d rows", len(rows))
	}
	want := map[string]V2ActivationRow{
		V2Disabled:  {Mode: V2Disabled},
		V2Shadow:    {Mode: V2Shadow, Enabled: true, AcceptsNewOrders: true, ServesDecisions: true, WritesJournal: true},
		V2Protected: {Mode: V2Protected, Enabled: true, AcceptsNewOrders: true, ProtectedDispatch: true, ServesDecisions: true, WritesJournal: true},
		V2Drain:     {Mode: V2Drain, Enabled: true, ServesDecisions: true, WritesJournal: true},
	}
	for _, row := range rows {
		expected, ok := want[row.Mode]
		if !ok {
			t.Fatalf("unknown matrix row %q", row.Mode)
		}
		expected.Summary = row.Summary
		if row != expected || row.Summary == "" {
			t.Fatalf("matrix row %q = %+v", row.Mode, row)
		}
	}
	if row, err := V2ActivationRowFor(""); err != nil || row.Mode != V2Disabled {
		t.Fatalf("empty mode = %+v, %v", row, err)
	}
	if _, err := V2ActivationRowFor("enabled"); err == nil {
		t.Fatal("unknown activation mode was accepted")
	}
	rows[0].Mode = "mutated"
	if V2ActivationMatrix()[0].Mode != V2Disabled {
		t.Fatal("activation matrix returned shared mutable state")
	}
}

func TestV2ActivationDerivedQueues(t *testing.T) {
	_, cfg := v2TestDesk(t)
	for _, mode := range []string{V2Shadow, V2Protected, V2Drain} {
		enabled := cfg
		enabled.Orders.V2Mode = mode
		queues, err := enabled.V2Queues()
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		if queues.Coordinator != "orders-v2" || queues.Execution != "orders-v2-execution" || queues.Verification != "orders-v2-verification" {
			t.Fatalf("%s: unexpected queues %+v", mode, queues)
		}
		custom := enabled
		custom.Orders.V2VerificationQueue = "orders-v2-verify"
		if queues, err = custom.V2Queues(); err != nil || queues.Coordinator != "orders-v2" || queues.Execution != "orders-v2-execution" || queues.Verification != "orders-v2-verify" {
			t.Fatalf("%s: custom verification queue %+v, %v", mode, queues, err)
		}
		if err = enabled.ValidateV2Activation(); err != nil {
			t.Fatalf("%s: valid activation rejected: %v", mode, err)
		}
	}
}

func TestV2ActivationDerivesCoordinatorQueue(t *testing.T) {
	_, cfg := v2TestDesk(t)
	cfg.Orders.Queue = "protected"
	cfg.Orders.V2Queue = ""
	cfg.Orders.V2ExecutionQueue = ""
	cfg.Orders.V2VerificationQueue = ""
	want := V2QueueSet{Coordinator: "protected-v2", Execution: "protected-v2-execution", Verification: "protected-v2-verification"}
	for _, mode := range []string{V2Shadow, V2Protected, V2Drain} {
		enabled := cfg
		enabled.Orders.V2Mode = mode
		queues, err := enabled.V2Queues()
		if err != nil || queues != want {
			t.Fatalf("%s: derived queues = %+v, %v; want %+v", mode, queues, err, want)
		}
		if err = enabled.ValidateV2Activation(); err != nil {
			t.Fatalf("%s: derived activation rejected: %v", mode, err)
		}
		if err = validateV2Orders(enabled); err != nil {
			t.Fatalf("%s: derived order validation rejected the configuration: %v", mode, err)
		}
	}
	protected := cfg
	protected.Orders.V2Mode = V2Protected
	if err := protected.ValidateV2Worker(V2RoleCoordinator); err != nil {
		t.Fatalf("coordinator rejected with derived queues: %v", err)
	}
	execution := v2ExecutionWorkerConfig(protected)
	if err := execution.ValidateV2Worker(V2RoleExecution); err != nil {
		t.Fatalf("execution rejected with derived queues: %v", err)
	}
	// Explicit overrides win over the derived names.
	overrides := protected
	overrides.Orders.V2Queue = "custom-v2"
	overrides.Orders.V2ExecutionQueue = "custom-exec"
	overrides.Orders.V2VerificationQueue = "custom-verify"
	if queues, err := overrides.V2Queues(); err != nil || queues != (V2QueueSet{Coordinator: "custom-v2", Execution: "custom-exec", Verification: "custom-verify"}) {
		t.Fatalf("explicit queue overrides = %+v, %v", queues, err)
	}
	partial := protected
	partial.Orders.V2ExecutionQueue = "custom-exec"
	partial.Orders.V2VerificationQueue = "custom-verify"
	if queues, err := partial.V2Queues(); err != nil || queues != (V2QueueSet{Coordinator: "protected-v2", Execution: "custom-exec", Verification: "custom-verify"}) {
		t.Fatalf("partial queue overrides = %+v, %v", queues, err)
	}
	// Derived names still reject collisions with V1, factory and lifecycle queues.
	for name, mutate := range map[string]func(*Config){
		"derived coordinator collides temporal":      func(c *Config) { c.Temporal.TaskQueue = "protected-v2" },
		"derived coordinator collides lifecycle":     func(c *Config) { c.Lifecycle.TaskQueue = "protected-v2" },
		"derived execution collides coordinator":     func(c *Config) { c.Orders.V2ExecutionQueue = "protected-v2" },
		"derived execution collides temporal":        func(c *Config) { c.Temporal.TaskQueue = "protected-v2-execution" },
		"derived verification collides V1 execution": func(c *Config) { c.Orders.V2VerificationQueue = "protected-execution" },
		"explicit coordinator collides V1 base":      func(c *Config) { c.Orders.V2Queue = "protected" },
	} {
		bad := protected
		mutate(&bad)
		if err := bad.ValidateV2Activation(); err == nil {
			t.Fatalf("%s: derived collision accepted", name)
		}
		if err := validateV2Orders(bad); err == nil {
			t.Fatalf("%s: derived collision accepted by order validation", name)
		}
	}
	// An empty V1 base queue cannot derive a usable coordinator name.
	underived := protected
	underived.Orders.Queue = ""
	if _, err := underived.V2Queues(); err == nil {
		t.Fatal("empty V1 queue accepted as a derived coordinator source")
	}
}

func TestV2ActivationRejectsUnsafeConfiguration(t *testing.T) {
	_, cfg := v2TestDesk(t)
	if err := cfg.ValidateV2Activation(); err != nil {
		t.Fatalf("valid V2 activation was rejected: %v", err)
	}
	for name, mutate := range map[string]func(*Config){
		"unknown mode":                           func(c *Config) { c.Orders.V2Mode = "enabled" },
		"no enrollment":                          func(c *Config) { c.Orders.Repositories = nil },
		"no policy":                              func(c *Config) { c.Orders.PolicyFile = "" },
		"no trust root":                          func(c *Config) { c.Orders.PublicKey = "" },
		"relative root":                          func(c *Config) { c.Orders.Root = "relative/orders" },
		"relative audit root":                    func(c *Config) { c.Orders.AuditRoot = "relative/audit" },
		"shared roots":                           func(c *Config) { c.Orders.AuditRoot = c.Orders.Root },
		"empty V1 and derived coordinator queue": func(c *Config) { c.Orders.V2Queue = "" },
		"bad coordinator queue":                  func(c *Config) { c.Orders.V2Queue = "bad queue!" },
		"derived coordinator collides temporal": func(c *Config) {
			c.Orders.Queue = "orders"
			c.Orders.V2Queue = ""
			c.Temporal.TaskQueue = "orders-v2"
		},
		"derived coordinator collides lifecycle": func(c *Config) {
			c.Orders.Queue = "orders"
			c.Orders.V2Queue = ""
			c.Lifecycle.TaskQueue = "orders-v2"
		},
		"derived execution collides coordinator": func(c *Config) {
			c.Orders.Queue = "orders"
			c.Orders.V2Queue = ""
			c.Orders.V2ExecutionQueue = "orders-v2"
		},
		"derived verification collides V1 execution": func(c *Config) {
			c.Orders.Queue = "orders"
			c.Orders.V2Queue = ""
			c.Orders.V2VerificationQueue = "orders-execution"
		},
		"coordinator collides V1": func(c *Config) { c.Orders.Queue = "orders-v2" },
		"coordinator collides temporal": func(c *Config) {
			c.Temporal.TaskQueue = "orders-v2"
		},
		"coordinator collides lifecycle": func(c *Config) {
			c.Lifecycle.TaskQueue = "orders-v2"
		},
		"execution collides coordinator": func(c *Config) { c.Orders.V2ExecutionQueue = c.Orders.V2Queue },
		"verification collides execution": func(c *Config) {
			c.Orders.V2VerificationQueue = c.Orders.V2ExecutionQueue
		},
		"verification collides V1 execution": func(c *Config) {
			c.Orders.Queue = "reserved"
			c.Orders.V2VerificationQueue = "reserved-execution"
		},
		"execution collides factory": func(c *Config) { c.Temporal.TaskQueue = "orders-v2-execution" },
		"verification collides lifecycle": func(c *Config) {
			c.Lifecycle.TaskQueue = "orders-v2-verification"
		},
	} {
		bad := cfg
		mutate(&bad)
		if err := bad.ValidateV2Activation(); err == nil {
			t.Fatalf("%s: unsafe V2 activation was accepted", name)
		}
	}
}

func TestV2ActivationWorkerCredentials(t *testing.T) {
	_, cfg := v2TestDesk(t)
	if err := cfg.ValidateV2Worker(V2RoleCoordinator); err != nil {
		t.Fatalf("valid coordinator rejected: %v", err)
	}
	for name, mutate := range map[string]func(*Config){
		"coordinator without key":  func(c *Config) { c.Orders.KeyFile = "" },
		"coordinator key is token": func(c *Config) { c.Orders.PermissionTokenFile = c.Orders.KeyFile },
		"coordinator key is public": func(c *Config) {
			c.Orders.KeyFile = c.Orders.PublicKey
		},
		"execution with key":   func(c *Config) { c.Orders.KeyFile = cfg.Orders.KeyFile },
		"execution with token": func(c *Config) { c.Orders.KeyFile = ""; c.Orders.PermissionTokenFile = "permission.token" },
		"verification with key": func(c *Config) {
			c.Orders.KeyFile = cfg.Orders.KeyFile
		},
		"verification with token": func(c *Config) {
			c.Orders.KeyFile = ""
			c.Orders.PermissionTokenFile = "permission.token"
		},
		"verification with harness": func(c *Config) {
			c.Orders.KeyFile = ""
			c.Orders.PermissionTokenFile = ""
			c.Harnesses = map[string]HarnessConfig{"agent": {Type: "generic", Executable: "/opt/esf/agent"}}
		},
		"verification with forge": func(c *Config) {
			c.Orders.KeyFile = ""
			c.Orders.PermissionTokenFile = ""
			c.ForgeConnector.Enabled = true
		},
		"verification with github": func(c *Config) {
			c.Orders.KeyFile = ""
			c.Orders.PermissionTokenFile = ""
			c.ForgeConnector.GitHub.Enabled = true
		},
		"verification with policy": func(c *Config) {
			c.Orders.KeyFile = ""
			c.Orders.PermissionTokenFile = ""
		},
	} {
		bad := cfg
		mutate(&bad)
		role := V2RoleCoordinator
		if strings.HasPrefix(name, "execution") || strings.HasPrefix(name, "verification") {
			role = strings.Fields(name)[0]
		}
		if err := bad.ValidateV2Worker(role); err == nil {
			t.Fatalf("%s: unsafe V2 worker was accepted", name)
		}
	}
	execution := v2ExecutionWorkerConfig(cfg)
	if err := execution.ValidateV2Worker(V2RoleExecution); err != nil {
		t.Fatalf("valid execution worker rejected: %v", err)
	}
	for name, mutate := range map[string]func(*Config){
		"policy":           func(c *Config) { c.Orders.PolicyFile = cfg.Orders.PolicyFile },
		"journal":          func(c *Config) { c.Orders.Root = cfg.Orders.Root },
		"trust":            func(c *Config) { c.Orders.PublicKey = cfg.Orders.PublicKey },
		"enrollment":       func(c *Config) { c.Orders.Repositories = cfg.Orders.Repositories },
		"profile":          func(c *Config) { c.Orders.V2ProfileFile = "/etc/esf/v2-profile.json" },
		"command socket":   func(c *Config) { c.Orders.V2CommandSocket = "/run/esf/command.sock" },
		"admission socket": func(c *Config) { c.Orders.V2AdmissionSocket = "/run/esf/admission.sock" },
		"trial socket":     func(c *Config) { c.Orders.V2TrialSocket = "/run/esf/trial.sock" },
		"trial relay":      func(c *Config) { c.Orders.V2TrialRelay = "relay.example:7443" },
		"v1 mode":          func(c *Config) { c.Orders.Mode = "protected" },
	} {
		bad := v2ExecutionWorkerConfig(cfg)
		mutate(&bad)
		if err := bad.ValidateV2Worker(V2RoleExecution); err == nil {
			t.Fatalf("execution worker accepted %s authority", name)
		}
	}
	// Verification rejects the shared policy/model/gateway authority that the
	// coordinator configuration carries.
	if err := cfg.ValidateV2Worker(V2RoleVerification); err == nil || !strings.Contains(err.Error(), "policy authority") {
		t.Fatalf("verification accepted the shared policy file: %v", err)
	}
	if err := execution.ValidateV2Worker(V2RoleVerification); err == nil || !strings.Contains(err.Error(), "V2 verification") {
		t.Fatalf("credential-free verification without its dedicated role config was accepted: %v", err)
	}
	if err := execution.ValidateV2Worker("staging"); err == nil {
		t.Fatal("journal worker accepted a non-worker role")
	}
	disabled := cfg
	disabled.Orders.V2Mode = V2Disabled
	if err := disabled.ValidateV2Worker(V2RoleCoordinator); err == nil {
		t.Fatal("disabled V2 accepted a worker role")
	}
}

func TestV2ActivationDisabledKeepsEnrollment(t *testing.T) {
	cfg := Default()
	cfg.Orders.Repositories = []string{"https://github.com/acme/api.git"}
	for _, mode := range []string{"", V2Disabled} {
		cfg.Orders.V2Mode = mode
		if err := cfg.ValidateV2Activation(); err != nil {
			t.Fatalf("%q: disabled activation was rejected: %v", mode, err)
		}
		if err := cfg.AllowLegacy("https://github.com/acme/api.git", ""); err == nil {
			t.Fatalf("%q: disabling admission returned an enrolled repository to automatic publication", mode)
		}
	}
	_, enrolled := v2TestDesk(t)
	enrolled.Orders.V2Mode = V2Drain
	if err := enrolled.ValidateV2Activation(); err != nil {
		t.Fatalf("drain activation was rejected: %v", err)
	}
	if err := enrolled.AllowLegacy(enrolled.Orders.Repositories[0], ""); err == nil {
		t.Fatal("drain returned an enrolled repository to automatic publication")
	}
}

func TestV2ConfigValidateWiresActivation(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")
	cfg := Default()
	cfg.Hardening.AcknowledgeOpenEgress = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("baseline configuration: %v", err)
	}
	// A V2 row without enrollment, policy or trust roots must fail the same
	// configuration validation that guards the direct worker.
	cfg.Orders.V2Mode = V2Protected
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "V2 orders enabled") {
		t.Fatalf("Validate accepted V2 without enrollment: %v", err)
	}
	cfg.Orders.Repositories = []string{"https://github.com/acme/api.git"}
	cfg.Orders.PolicyFile = "/etc/esf/policy.json"
	cfg.Orders.PublicKey = "/etc/esf/orders.pub"
	cfg.Orders.Root = "/var/lib/esf/orders/private"
	cfg.Orders.AuditRoot = "/var/lib/esf/order-audit/private"
	cfg.Orders.V2Queue = "factory" // collides with temporal.task_queue
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "colliding V2") {
		t.Fatalf("Validate accepted a colliding V2 queue: %v", err)
	}
	cfg.Orders.V2Queue = "orders-v2"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate rejected a valid V2 activation: %v", err)
	}
	// Empty v2_queue entries match the chart default and derive from the V1
	// order queue through the validation wired into Config.Validate.
	cfg.Orders.Queue = "protected"
	cfg.Orders.V2Queue = ""
	cfg.Orders.V2ExecutionQueue = ""
	cfg.Orders.V2VerificationQueue = ""
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate rejected derived V2 queues: %v", err)
	}
	if queues, err := cfg.V2Queues(); err != nil || queues != (V2QueueSet{Coordinator: "protected-v2", Execution: "protected-v2-execution", Verification: "protected-v2-verification"}) {
		t.Fatalf("derived V2 queues = %+v, %v", queues, err)
	}
	// The empty/disabled row keeps existing installations valid.
	disabled := cfg
	disabled.Orders.V2Mode = ""
	if err := disabled.Validate(); err != nil {
		t.Fatalf("Validate rejected a disabled V2 row: %v", err)
	}
}

func TestV2WorkerEntrypointsValidateUnsafeConfigBeforeStart(t *testing.T) {
	ctx := context.Background()
	_, cfg := v2TestDesk(t)
	// A verification role with the shared policy authority fails closed before
	// any Temporal client or poller exists. The credential-free role config and
	// activity registration arrive with the verification unit.
	sharedPolicy := cfg
	sharedPolicy.Orders.KeyFile = ""
	sharedPolicy.Orders.PermissionTokenFile = ""
	if err := RunV2OrderWorker(ctx, sharedPolicy, V2RoleVerification); err == nil || !strings.Contains(err.Error(), "policy authority") {
		t.Fatalf("verification accepted shared policy authority: %v", err)
	}
	credentialFree := cfg
	credentialFree.Orders.KeyFile = ""
	credentialFree.Orders.PermissionTokenFile = ""
	credentialFree.Orders.PolicyFile = ""
	credentialFree.Orders.PublicKey = ""
	if err := RunV2OrderWorker(ctx, credentialFree, V2RoleVerification); err == nil ||
		!strings.Contains(err.Error(), "V2 verification") {
		t.Fatalf("verification did not fail closed on its missing config/profile seam: %v", err)
	}
	// Delivery capabilities are refused before the Temporal dial.
	delivery := cfg
	delivery.Lifecycle.Enabled = true
	if err := RunV2OrderWorker(ctx, delivery, V2RoleCoordinator); err == nil || !strings.Contains(err.Error(), "delivery capabilities") {
		t.Fatalf("V2 worker accepted delivery capabilities: %v", err)
	}
	// Expected mode/queue/project checks fail before a worker is created.
	t.Setenv("ESF_EXPECT_V2_MODE", V2Drain)
	if err := RunV2OrderWorker(ctx, cfg, V2RoleCoordinator); err == nil || !strings.Contains(err.Error(), "unexpected V2 orders mode") {
		t.Fatalf("V2 worker did not check ESF_EXPECT_V2_MODE: %v", err)
	}
	t.Setenv("ESF_EXPECT_V2_MODE", cfg.Orders.V2Mode)
	t.Setenv("ESF_EXPECT_ORDER_PROJECT", "other")
	if err := RunV2OrderWorker(ctx, cfg, V2RoleCoordinator); err == nil || !strings.Contains(err.Error(), "unexpected order project") {
		t.Fatalf("V2 worker did not check ESF_EXPECT_ORDER_PROJECT: %v", err)
	}
	// V1 behavior is unchanged: disabled V2 routes to the V1 role checks and
	// never reports the V2 lifecycle seam error.
	disabled := cfg
	disabled.Orders.V2Mode = V2Disabled
	if err := RunOrderWorkerGroup(ctx, disabled, "verification"); err == nil || errors.Is(err, ErrV2LifecycleUnavailable) {
		t.Fatalf("disabled V2 did not take the V1 path: %v", err)
	}
	if err := RunOrderWorkerGroup(ctx, disabled, "coordinator"); err == nil || strings.Contains(err.Error(), "V2 ") {
		t.Fatalf("disabled V2 coordinator did not take the V1 path: %v", err)
	}
}

// ── U3: explicit proof key mode and strict policy decoding ──────────────────

func TestOrderApprovalsProofKeyResolution(t *testing.T) {
	readPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	proofPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		approvals OrderApprovals
		want      ed25519.PublicKey
		wantErr   string
	}{
		{
			name:      "dedicated",
			approvals: OrderApprovals{ProofKeyMode: ProofKeyModeDedicated, ProofKey: proofPub},
			want:      proofPub,
		},
		{
			name:      "legacy-read",
			approvals: OrderApprovals{ProofKeyMode: ProofKeyModeLegacyRead},
			want:      readPub,
		},
		{
			name:      "unset",
			approvals: OrderApprovals{},
			wantErr:   "explicitly dedicated",
		},
		{
			name:      "invalid mode",
			approvals: OrderApprovals{ProofKeyMode: "read"},
			wantErr:   "explicitly dedicated",
		},
		{
			name:      "dedicated without key even with read key",
			approvals: OrderApprovals{ProofKeyMode: ProofKeyModeDedicated},
			wantErr:   "dedicated proof key is missing",
		},
		{
			name:      "dedicated malformed key",
			approvals: OrderApprovals{ProofKeyMode: ProofKeyModeDedicated, ProofKey: []byte("short")},
			wantErr:   "dedicated proof key has length",
		},
		{
			name:      "dedicated reuses read key",
			approvals: OrderApprovals{ProofKeyMode: ProofKeyModeDedicated, ProofKey: readPub},
			wantErr:   "must differ from the read key",
		},
		{
			name:      "dedicated with another key",
			approvals: OrderApprovals{ProofKeyMode: ProofKeyModeDedicated, ProofKey: otherPub},
			want:      otherPub,
		},
		{
			name:      "legacy-read pins proof key",
			approvals: OrderApprovals{ProofKeyMode: ProofKeyModeLegacyRead, ProofKey: proofPub},
			wantErr:   "must not pin a dedicated proof key",
		},
		{
			name:      "legacy-read without read key",
			approvals: OrderApprovals{ProofKeyMode: ProofKeyModeLegacyRead},
			want:      readPub,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.approvals.ProofVerificationKey(readPub)
			if tc.name == "legacy-read without read key" {
				got, err = tc.approvals.ProofVerificationKey(nil)
				if err == nil || !strings.Contains(err.Error(), "needs a valid read public key") {
					t.Fatalf("legacy-read without read key = %v", err)
				}
				return
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("ProofVerificationKey = %v, want error containing %q", err, tc.wantErr)
				}
				if got != nil {
					t.Fatalf("failed resolution returned a key")
				}
				return
			}
			if err != nil || !bytes.Equal(got, tc.want) {
				t.Fatalf("ProofVerificationKey = %x, %v; want %x", got, err, tc.want)
			}
			clone := ed25519.PublicKey(tc.approvals.ProofKey)
			if tc.approvals.ProofKeyMode == ProofKeyModeLegacyRead {
				clone = readPub
			}
			got[0] ^= 0xff
			if bytes.Equal(got, clone) {
				t.Fatal("resolved proof key was not cloned")
			}
		})
	}
	// A dedicated policy must not accept read-key reuse even though a valid read
	// key exists; policy-level validation enforces the same rule.
	policy := OrderPolicy{
		Project: "power", ReadPublicKey: readPub,
		Approvals: OrderApprovals{ProofKeyMode: ProofKeyModeDedicated, ProofKey: readPub},
	}
	if err := policy.ValidateDedicatedProofPolicy(); err == nil || !strings.Contains(err.Error(), "must differ from the read key") {
		t.Fatalf("dedicated policy reused the read key: %v", err)
	}
	policy.Approvals.ProofKey = proofPub
	if err := policy.ValidateDedicatedProofPolicy(); err != nil {
		t.Fatalf("dedicated policy with a distinct proof key: %v", err)
	}
	policy.Approvals.ProofKeyMode = ProofKeyModeLegacyRead
	policy.Approvals.ProofKey = nil
	if err := policy.ValidateDedicatedProofPolicy(); err == nil || !strings.Contains(err.Error(), "requires proof key mode dedicated") {
		t.Fatalf("legacy-read policy passed dedicated validation: %v", err)
	}
	policy.Approvals.ProofKeyMode = ""
	if err := policy.ValidateDedicatedProofPolicy(); err == nil {
		t.Fatal("unset proof key mode passed dedicated validation")
	}
}

func TestOrderPolicyProofKeyJSONDecodeIsStrict(t *testing.T) {
	readPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	proofPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	readB64 := base64.StdEncoding.EncodeToString(readPub)
	proofB64 := base64.StdEncoding.EncodeToString(proofPub)
	people := `"People":{"ana":{"Teams":"ana-teams","GitHub":"ana-gh","Roles":["reviewer"]}}`
	raw := func(proofFields string) []byte {
		return []byte(`{"Project":"power","ReadPublicKey":"` + readB64 + `","Approvals":{"Tenant":"11111111-1234-4321-8123-123456789012",` + people + proofFields + `}}`)
	}
	decode := func(t *testing.T, body []byte) (OrderPolicy, error) {
		t.Helper()
		var policy OrderPolicy
		err := decodeOrder(body, &policy)
		return policy, err
	}
	// Both documented snake_case names and Go field names are accepted.
	for _, tc := range []struct {
		name        string
		proofFields string
		wantMode    string
		wantKey     []byte
	}{
		{"snake case", `,"proof_key":"` + proofB64 + `","proof_key_mode":"dedicated"`, ProofKeyModeDedicated, proofPub},
		{"go field names", `,"ProofKey":"` + proofB64 + `","ProofKeyMode":"dedicated"`, ProofKeyModeDedicated, proofPub},
		{"legacy read", `,"proof_key_mode":"legacy-read"`, ProofKeyModeLegacyRead, nil},
		{"unset legacy policy", ``, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy, err := decode(t, raw(tc.proofFields))
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if policy.Approvals.ProofKeyMode != tc.wantMode || !bytes.Equal(policy.Approvals.ProofKey, tc.wantKey) {
				t.Fatalf("decoded proof settings = %q %x, want %q %x", policy.Approvals.ProofKeyMode, policy.Approvals.ProofKey, tc.wantMode, tc.wantKey)
			}
			if policy.Project != "power" || !bytes.Equal(policy.ReadPublicKey, readPub) || policy.Approvals.People["ana"].GitHub != "ana-gh" {
				t.Fatalf("decode lost existing policy fields: %+v", policy)
			}
		})
	}
	// JSON marshaling uses the documented proof_key/proof_key_mode names and
	// round-trips through the strict decoder.
	encoded, err := json.Marshal(OrderPolicy{
		Project: "power", ReadPublicKey: readPub,
		Approvals: OrderApprovals{
			ProofKey: proofPub, ProofKeyMode: ProofKeyModeDedicated,
			People: map[string]OrderPerson{"ana": {Teams: "ana-teams", GitHub: "ana-gh", Roles: []string{"reviewer"}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"proof_key"`) || !strings.Contains(string(encoded), `"proof_key_mode":"dedicated"`) {
		t.Fatalf("marshaled policy does not use proof_key names: %s", encoded)
	}
	roundTrip, err := decode(t, encoded)
	if err != nil || !bytes.Equal(roundTrip.Approvals.ProofKey, proofPub) || roundTrip.Approvals.ProofKeyMode != ProofKeyModeDedicated {
		t.Fatalf("proof policy round-trip = %+v, %v", roundTrip.Approvals, err)
	}
	for _, tc := range []struct {
		name        string
		proofFields string
		wantErr     string
	}{
		{"dedicated missing key even with read key", `,"proof_key_mode":"dedicated"`, "dedicated proof key is missing"},
		{"dedicated malformed key", `,"proof_key":"` + base64.StdEncoding.EncodeToString([]byte("short")) + `","proof_key_mode":"dedicated"`, "dedicated proof key has length"},
		{"dedicated read-key reuse", `,"proof_key":"` + readB64 + `","proof_key_mode":"dedicated"`, "must differ from the read key"},
		{"legacy-read pins proof key", `,"proof_key":"` + proofB64 + `","proof_key_mode":"legacy-read"`, "must not pin a dedicated proof key"},
		{"unset mode with proof key", `,"proof_key":"` + proofB64 + `"`, "requires the dedicated proof key mode"},
		{"invalid mode", `,"proof_key_mode":"read"`, "must be dedicated or legacy-read"},
		{"unknown proof field", `,"proof_key_mod":"dedicated"`, "unknown field"},
		{"duplicate proof key names", `,"proof_key":"` + proofB64 + `","ProofKey":"` + proofB64 + `"`, "duplicate order approval proof field"},
		{"unknown approval field", `,"proof_socket":"/run/proof.sock"`, "unknown field"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := decode(t, raw(tc.proofFields)); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("strict policy decode = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}
