package factory

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/tomlx"
)

func TestRuntimeNetworkForUnrealKeepsCredentialAtEgress(t *testing.T) {
	t.Setenv("TEST_MODEL_KEY", "provider-secret")
	cfg := Config{
		Sandbox: SandboxConfig{RuntimeAllowOut: []string{"proxy.golang.org"}},
		Harnesses: map[string]HarnessConfig{
			"unreal": {
				Type: "unreal", Provider: "openrouter",
				BaseURL: "https://openrouter.ai/api/v1", APIKeyEnv: "TEST_MODEL_KEY",
				CredentialMode: cubeEgressCredentialMode,
			},
		},
	}
	network, applies, err := cfg.runtimeNetworkForHarness("unreal")
	if err != nil {
		t.Fatalf("runtimeNetworkForHarness: %v", err)
	}
	if !applies || network.AllowInternet == nil || *network.AllowInternet {
		t.Fatalf("network is not default-deny: %+v", network)
	}
	if len(network.AllowOut) != 1 || network.AllowOut[0] != "proxy.golang.org" {
		t.Fatalf("allow out = %v", network.AllowOut)
	}
	if len(network.Rules) != 1 {
		t.Fatalf("rules = %d", len(network.Rules))
	}
	rule := network.Rules[0]
	if rule.Match.Host != "openrouter.ai" || rule.Match.SNI != "openrouter.ai" || rule.Match.Scheme != "https" || rule.Match.Path != "/api/v1/*" {
		t.Fatalf("match = %+v", rule.Match)
	}
	if len(rule.Action.Inject) != 1 || rule.Action.Inject[0].Secret != "provider-secret" || rule.Action.Inject[0].Format != "Bearer ${SECRET}" {
		t.Fatalf("inject = %+v", rule.Action.Inject)
	}
}

func TestRuntimeNetworkReadsOwnerOnlyCredentialFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "provider-key")
	if err := os.WriteFile(path, []byte("file-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Harnesses: map[string]HarnessConfig{
		"unreal": {
			Type: "unreal", Provider: "openai", BaseURL: "https://api.openai.com/v1",
			APIKeyFile: path, CredentialMode: cubeEgressCredentialMode,
		},
	}}
	network, applies, err := cfg.runtimeNetworkForHarness("unreal")
	if err != nil {
		t.Fatalf("runtimeNetworkForHarness: %v", err)
	}
	if !applies || network.Rules[0].Action.Inject[0].Secret != "file-secret" {
		t.Fatalf("credential file was not resolved")
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := cfg.runtimeNetworkForHarness("unreal"); err == nil || !strings.Contains(err.Error(), "permissions") {
		t.Fatalf("world-readable credential accepted: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "provider-key-link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	cfg.Harnesses["unreal"] = HarnessConfig{
		Type: "unreal", Provider: "openai", BaseURL: "https://api.openai.com/v1",
		APIKeyFile: link, CredentialMode: cubeEgressCredentialMode,
	}
	if _, _, err := cfg.runtimeNetworkForHarness("unreal"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink credential accepted: %v", err)
	}
}

func TestApplyRuntimeNetworkUsesProviderUpdater(t *testing.T) {
	t.Setenv("TEST_MODEL_KEY", "provider-secret")
	provider := sandbox.NewFake()
	sb, err := provider.Create(context.Background(), sandbox.Spec{})
	if err != nil {
		t.Fatal(err)
	}
	telemetry, err := NewTelemetry(context.Background(), ObservabilityConfig{})
	if err != nil {
		t.Fatalf("NewTelemetry: %v", err)
	}
	acts := &Activities{
		provider: provider,
		cfg: Config{Harnesses: map[string]HarnessConfig{
			"unreal": {
				Type: "unreal", Provider: "openai", BaseURL: "https://api.openai.com/v1",
				APIKeyEnv: "TEST_MODEL_KEY", CredentialMode: cubeEgressCredentialMode,
				Timeout: tomlx.FromStd(time.Minute),
			},
		}},
		telemetry: telemetry,
		log:       slog.New(slog.DiscardHandler),
	}
	out, err := acts.ApplyRuntimeNetwork(context.Background(), ApplyRuntimeNetworkInput{
		RunID: "run", SandboxID: sb.ID(), Harness: "unreal",
	})
	if err != nil {
		t.Fatalf("ApplyRuntimeNetwork: %v", err)
	}
	if !out.Applied || len(provider.Networks(sb.ID())) != 1 {
		t.Fatalf("output=%+v networks=%v", out, provider.Networks(sb.ID()))
	}
}

func TestApplyRuntimeNetworkAppliesDenyPolicyForEnvironmentHarness(t *testing.T) {
	probeDisabled := false
	provider := sandbox.NewFake()
	sb, err := provider.Create(context.Background(), sandbox.Spec{})
	if err != nil {
		t.Fatal(err)
	}
	telemetry, err := NewTelemetry(context.Background(), ObservabilityConfig{})
	if err != nil {
		t.Fatal(err)
	}
	acts := &Activities{
		provider:  provider,
		telemetry: telemetry,
		log:       slog.New(slog.DiscardHandler),
		cfg: Config{
			Hardening: HardeningConfig{EgressProbe: &probeDisabled},
			Harnesses: map[string]HarnessConfig{
				"local": {Type: "generic", Executable: "/bin/true", CredentialMode: "environment", Timeout: tomlx.FromStd(time.Minute)},
			},
		},
	}
	deny := false
	out, err := acts.ApplyRuntimeNetwork(context.Background(), ApplyRuntimeNetworkInput{
		RunID: "run", SandboxID: sb.ID(), Harness: "local", ExpectDeny: true, Policy: "local-ap",
		Network: sandbox.Network{AllowInternet: &deny, AllowOut: []string{"192.168.0.14"}},
	})
	if err != nil {
		t.Fatalf("ApplyRuntimeNetwork: %v", err)
	}
	if !out.Applied {
		t.Fatal("a default-deny policy must be applied even without cube_egress credentials")
	}
	networks := provider.Networks(sb.ID())
	if len(networks) != 1 {
		t.Fatalf("networks = %v", networks)
	}
	if networks[0].AllowInternet == nil || *networks[0].AllowInternet {
		t.Fatalf("runtime network did not deny internet: %+v", networks[0])
	}
	if len(networks[0].AllowOut) != 1 || networks[0].AllowOut[0] != "192.168.0.14" {
		t.Fatalf("allow out = %v", networks[0].AllowOut)
	}
}

func TestApplyRuntimeNetworkMergesCredentialRulesWithPolicy(t *testing.T) {
	t.Setenv("TEST_MODEL_KEY", "provider-secret")
	probeDisabled := false
	provider := sandbox.NewFake()
	sb, err := provider.Create(context.Background(), sandbox.Spec{})
	if err != nil {
		t.Fatal(err)
	}
	telemetry, err := NewTelemetry(context.Background(), ObservabilityConfig{})
	if err != nil {
		t.Fatal(err)
	}
	acts := &Activities{
		provider:  provider,
		telemetry: telemetry,
		log:       slog.New(slog.DiscardHandler),
		cfg: Config{
			Sandbox:   SandboxConfig{RuntimeAllowOut: []string{"proxy.golang.org"}},
			Hardening: HardeningConfig{EgressProbe: &probeDisabled},
			Harnesses: map[string]HarnessConfig{
				"unreal": {
					Type: "unreal", Provider: "openai", BaseURL: "https://api.openai.com/v1",
					APIKeyEnv: "TEST_MODEL_KEY", CredentialMode: cubeEgressCredentialMode,
					Timeout: tomlx.FromStd(time.Minute),
				},
			},
		},
	}
	deny := false
	out, err := acts.ApplyRuntimeNetwork(context.Background(), ApplyRuntimeNetworkInput{
		RunID: "run", SandboxID: sb.ID(), Harness: "unreal", ExpectDeny: true, Policy: "local-model",
		Network: sandbox.Network{AllowInternet: &deny, AllowOut: []string{"192.168.0.14"}},
	})
	if err != nil {
		t.Fatalf("ApplyRuntimeNetwork: %v", err)
	}
	if !out.Applied {
		t.Fatal("expected the merged network to be applied")
	}
	networks := provider.Networks(sb.ID())
	if len(networks) != 1 {
		t.Fatalf("networks = %v", networks)
	}
	got := networks[0]
	if len(got.AllowOut) != 2 || got.AllowOut[0] != "192.168.0.14" || got.AllowOut[1] != "proxy.golang.org" {
		t.Fatalf("allow out = %v", got.AllowOut)
	}
	if len(got.Rules) != 1 || len(got.Rules[0].Action.Inject) != 1 || got.Rules[0].Action.Inject[0].Secret != "provider-secret" {
		t.Fatalf("credential rule missing: %+v", got.Rules)
	}
}

func TestCubeEgressConfigRejectsUnsafeEndpoint(t *testing.T) {
	cfg := testValidConfigForCredentialPolicy()
	cfg.Harnesses["unreal"] = HarnessConfig{
		Type: "unreal", Provider: "openai", BaseURL: "http://api.openai.com/v1",
		APIKeyEnv: "OPENAI_API_KEY", CredentialMode: cubeEgressCredentialMode,
		Binary: "/host/runner", BinarySHA256: strings.Repeat("a", 64), Model: "model",
		Timeout: tomlx.FromStd(time.Minute),
	}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "requires an https base_url") {
		t.Fatalf("Validate error = %v", err)
	}
}

func TestCubeEgressConfigRejectsPlaintextRemoteControlPlane(t *testing.T) {
	cfg := testValidConfigForCredentialPolicy()
	cfg.Cube.APIURL = "http://cube.example.com:4000"
	cfg.Harnesses["unreal"] = HarnessConfig{
		Type: "unreal", Provider: "openai", BaseURL: "https://api.openai.com/v1",
		APIKeyEnv: "OPENAI_API_KEY", CredentialMode: cubeEgressCredentialMode,
		Binary: "/host/runner", BinarySHA256: strings.Repeat("a", 64), Model: "model",
		Timeout: tomlx.FromStd(time.Minute),
	}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "requires HTTPS") {
		t.Fatalf("Validate error = %v", err)
	}
}

func TestOpenCodeCubeEgressInjectsCredentialOnlyInProxy(t *testing.T) {
	const secret = "provider-secret-must-stay-in-proxy"
	t.Setenv("TEST_ESF_OPENCODE_KEY", secret)
	cfg := testValidConfigForCredentialPolicy()
	cfg.Harnesses["opencode"] = HarnessConfig{
		Type: "opencode", BaseURL: "https://gateway.example/v1", Model: "gateway/model",
		APIKeyEnv: "TEST_ESF_OPENCODE_KEY", CredentialMode: cubeEgressCredentialMode,
		Binary: "/host/opencode", BinarySHA256: strings.Repeat("a", 64), Timeout: tomlx.FromStd(time.Minute),
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("config: %v", err)
	}
	network, applies, err := cfg.runtimeNetworkForHarness("opencode")
	if err != nil || !applies {
		t.Fatalf("policy: applies=%v error=%v", applies, err)
	}
	if got := network.Rules[0].Action.Inject[0].Secret; got != secret {
		t.Fatalf("proxy secret = %q", got)
	}
	if len(network.Rules) != 1 || network.Rules[0].Match.Host != "gateway.example" || *network.AllowInternet {
		t.Fatalf("unsafe policy: %+v", network)
	}
	if _, err := cfg.BuildHarnesses(); err != nil {
		t.Fatalf("harness: %v", err)
	}
	unsafe := cfg.Harnesses["opencode"]
	unsafe.PassEnv = []string{"TEST_ESF_OPENCODE_KEY"}
	cfg.Harnesses["opencode"] = unsafe
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "forbids pass_env") {
		t.Fatalf("config accepted agent-readable host credential: %v", err)
	}
	if _, err := cfg.BuildHarnesses(); err == nil {
		t.Fatal("accepted agent-readable host credential")
	}
}

func TestOpenCodeGoCredentialFileScopesEgressToChatAPI(t *testing.T) {
	key := filepath.Join(t.TempDir(), "opencode-go.key")
	if err := os.WriteFile(key, []byte("test-go-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := testValidConfigForCredentialPolicy()
	cfg.Harnesses["opencode-go"] = HarnessConfig{
		Type: "opencode", BaseURL: "https://opencode.ai/zen/go/v1",
		Model: "opencode-go/deepseek-v4.1-flash", APIKeyFile: key,
		CredentialMode: cubeEgressCredentialMode, Binary: "/host/opencode",
		BinarySHA256: strings.Repeat("a", 64), Timeout: tomlx.FromStd(time.Minute),
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	network, applies, err := cfg.runtimeNetworkForHarness("opencode-go")
	if err != nil || !applies {
		t.Fatalf("policy: applies=%v error=%v", applies, err)
	}
	if len(network.Rules) != 1 || len(network.Rules[0].Action.Inject) != 1 {
		t.Fatalf("unexpected network policy: %+v", network)
	}
	rule := network.Rules[0]
	if rule.Match.Host != "opencode.ai" || rule.Match.SNI != "opencode.ai" ||
		rule.Match.Path != "/zen/go/v1/*" || len(rule.Match.Method) != 1 ||
		rule.Match.Method[0] != "POST" || rule.Action.Inject[0].Secret != "test-go-key" ||
		*network.AllowInternet {
		t.Fatalf("unsafe OpenCode Go rule: %+v", rule)
	}
}

func testValidConfigForCredentialPolicy() Config {
	cfg := hardenedDefaults()
	cfg.Cube.APIURL = "http://127.0.0.1:4000"
	cfg.Cube.TemplateID = "tpl"
	return cfg
}
