package agentharness

import (
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/sandbox"
)

var testPrimeSHA256 = strings.Repeat("a", 64)

const testPrimeKernel = "/opt/esf/agents/prime-agent/kernel/bin/python"

func TestPrimeHarnessRunsHeadlessWithStdinPrompt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h, err := NewPrime(PrimeOptions{
		Binary:        "/opt/esf/agents/prime-agent/prime-agent",
		BinarySHA256:  testPrimeSHA256,
		Preinstalled:  true,
		Provider:      "opencode-go",
		BaseURL:       "https://opencode.ai/zen/go/v1",
		Model:         "deepseek-v4.1-flash",
		APIKeyEnv:     "OPENCODE_GO_KEY",
		EgressManaged: true,
		ThinkingLevel: "high",
		Timeout:       time.Minute,
		KernelPython:  testPrimeKernel,
		AgentDir:      "/workspace/.factory/prime/agent",
	})
	if err != nil {
		t.Fatalf("NewPrime: %v", err)
	}
	fake := sandbox.NewFake()
	fake.ExecuteFunc = func(cmd sandbox.Command) (sandbox.Execution, error) {
		if cmd.Argv[0] == testPrimeKernel {
			return sandbox.Execution{Stdout: "agent_end\n"}, nil
		}
		if cmd.Argv[0] == "tail" {
			if strings.HasSuffix(cmd.Argv[len(cmd.Argv)-1], "stderr.log") {
				return sandbox.Execution{ExitCode: 0}, nil
			}
			return sandbox.Execution{ExitCode: 0, Stdout: "{\"type\":\"agent_end\"}\n"}, nil
		}
		return sandbox.Execution{ExitCode: 0}, nil
	}
	sb, err := fake.Create(ctx, sandbox.Spec{})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	const prompt = `Change "hello"; rm -rf / && $(whoami)`
	result, err := h.Run(ctx, sb, Task{
		RunID: "run-123", Prompt: prompt,
		RepositoryDir: "/workspace/repository",
		Env: map[string]string{
			"UNRELATED_SECRET":             "must-stay",
			"OPENCODE_API_KEY":             "attacker-key",
			"PRIME_AGENT_KERNEL_PYTHON":    "/attacker/python",
			"PRIME_AGENT_CODING_AGENT_DIR": "/attacker/agent",
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.ExitCode != 0 || result.Model != "deepseek-v4.1-flash" || result.Executable != "/opt/esf/agents/prime-agent/prime-agent" {
		t.Fatalf("result = %+v", result)
	}
	if !strings.Contains(result.Stdout, "agent_end") {
		t.Fatalf("bounded stdout = %q", result.Stdout)
	}
	if strings.Contains(result.CommandLine, prompt) || strings.Contains(result.CommandLine, "rm -rf") {
		t.Fatalf("prompt leaked into the command line: %q", result.CommandLine)
	}

	commands := fake.Commands(sb.ID())
	if len(commands) != 4 {
		t.Fatalf("commands = %d, want 4", len(commands))
	}
	command := commands[0]
	wantArgv := []string{
		"/bin/sh",
		"/workspace/.factory/prime/run.sh",
		"/opt/esf/agents/prime-agent/prime-agent",
		"--model", "deepseek-v4.1-flash",
	}
	if strings.Join(command.Argv, "\x00") != strings.Join(wantArgv, "\x00") {
		t.Fatalf("argv = %v, want %v", command.Argv, wantArgv)
	}
	if command.Env["OPENCODE_API_KEY"] != primeEgressPlaceholder {
		t.Fatalf("credential placeholder = %q", command.Env["OPENCODE_API_KEY"])
	}
	if command.Env["PRIME_AGENT_KERNEL_PYTHON"] != "/opt/esf/agents/prime-agent/kernel/bin/python" {
		t.Fatalf("kernel python = %q", command.Env["PRIME_AGENT_KERNEL_PYTHON"])
	}
	if command.Env["PRIME_AGENT_CODING_AGENT_DIR"] != "/workspace/.factory/prime/agent" {
		t.Fatalf("agent dir = %q", command.Env["PRIME_AGENT_CODING_AGENT_DIR"])
	}
	if _, ok := command.Env["PRIME_AGENT_INSTALL_UV"]; ok {
		t.Fatal("PRIME_AGENT_INSTALL_UV is not a Prime control and must not be set")
	}
	if command.Env["UNRELATED_SECRET"] != "must-stay" {
		t.Fatal("operator-provided unrelated environment was lost")
	}
	wrapper := h.Spec().Provision.Files[primeWrapperPath]
	for _, want := range []string{"--print", "--mode json", "--offline", "--no-session", "--provider 'opencode-go'", "--thinking 'high'", primeStdoutPath, primeStderrPath} {
		if !strings.Contains(wrapper, want) {
			t.Fatalf("wrapper missing %q:\n%s", want, wrapper)
		}
	}
	written, err := sb.ReadFile(ctx, command.StdinPath)
	if err != nil {
		t.Fatalf("read prompt file: %v", err)
	}
	if string(written) != prompt {
		t.Fatalf("prompt file = %q", written)
	}
}

func TestPrimeHarnessWritesModelEndpointOverride(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h, err := NewPrime(PrimeOptions{
		Binary: "/opt/esf/agents/prime-agent/prime-agent", BinarySHA256: testPrimeSHA256,
		Preinstalled: true, Provider: "opencode-go",
		BaseURL: "https://opencode.ai/zen/go/v1", Model: "deepseek-v4.1-flash",
		APIKeyEnv: "OPENCODE_GO_KEY", EgressManaged: true, Timeout: time.Minute,
		KernelPython: testPrimeKernel,
	})
	if err != nil {
		t.Fatalf("NewPrime: %v", err)
	}
	fake := sandbox.NewFake()
	fake.ExecuteFunc = func(cmd sandbox.Command) (sandbox.Execution, error) {
		return sandbox.Execution{ExitCode: 0, Stdout: testPrimeSHA256 + "  /opt/esf/agents/prime-agent/prime-agent\n"}, nil
	}
	sb, _ := fake.Create(ctx, sandbox.Spec{})
	if err := h.Provision(ctx, sb); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if err := h.ConfigureModelEndpoint(ctx, sb, ModelEndpoint{Provider: "opencode-go", BaseURL: "https://opencode.ai/zen/go/v1", Model: "deepseek-v4.1-flash"}); err != nil {
		t.Fatalf("ConfigureModelEndpoint: %v", err)
	}
	data, err := sb.ReadFile(ctx, PrimeAgentDirectory+"/models.json")
	if err != nil {
		t.Fatalf("read models.json: %v", err)
	}
	var payload struct {
		Providers map[string]struct {
			BaseURL string `json:"baseUrl"`
		} `json:"providers"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatalf("decode models.json: %v", err)
	}
	if payload.Providers["opencode-go"].BaseURL != "https://opencode.ai/zen/go/v1" {
		t.Fatalf("models.json = %s", data)
	}
}

func TestPrimeHarnessRequiresCredentialBeforeExecution(t *testing.T) {
	t.Parallel()
	h, err := NewPrime(PrimeOptions{
		Binary: "/opt/esf/agents/prime-agent/prime-agent", BinarySHA256: testPrimeSHA256,
		Preinstalled: true, Provider: "opencode-go", Model: "deepseek-v4.1-flash",
		APIKeyEnv: "MISSING_KEY", Timeout: time.Minute,
		KernelPython: testPrimeKernel,
		LookupEnv:    func(string) (string, bool) { return "", false },
	})
	if err != nil {
		t.Fatalf("NewPrime: %v", err)
	}
	fake := sandbox.NewFake()
	sb, _ := fake.Create(context.Background(), sandbox.Spec{})
	if _, err := h.Run(context.Background(), sb, Task{Prompt: "task", RepositoryDir: "/repo"}); err == nil || !strings.Contains(err.Error(), "MISSING_KEY") {
		t.Fatalf("Run error = %v, want missing credential", err)
	}
	if got := len(fake.Commands(sb.ID())); got != 0 {
		t.Fatalf("executed %d commands without a credential", got)
	}
}

func TestNewPrimeTrimsCredentialName(t *testing.T) {
	t.Parallel()
	h, err := NewPrime(PrimeOptions{
		Binary: "/opt/esf/agents/prime-agent/prime-agent", BinarySHA256: testPrimeSHA256,
		Preinstalled: true, Provider: "opencode-go", Model: "deepseek-v4.1-flash",
		APIKeyEnv: "  OPENCODE_GO_KEY  ", Timeout: time.Minute,
		KernelPython: testPrimeKernel,
	})
	if err != nil {
		t.Fatalf("NewPrime: %v", err)
	}
	if h.opts.APIKeyEnv != "OPENCODE_GO_KEY" {
		t.Fatalf("APIKeyEnv = %q, want the trimmed name", h.opts.APIKeyEnv)
	}
}

func TestPrimeVersionUsesBinaryDigest(t *testing.T) {
	t.Parallel()
	h, err := NewPrime(PrimeOptions{
		Binary: "/opt/esf/agents/prime-agent/prime-agent", BinarySHA256: testPrimeSHA256,
		Preinstalled: true, Provider: "opencode-go", Model: "deepseek-v4.1-flash",
		APIKeyEnv: "OPENCODE_GO_KEY", EgressManaged: true,
		BaseURL: "https://opencode.ai/zen/go/v1", Timeout: time.Minute,
		KernelPython: testPrimeKernel,
	})
	if err != nil {
		t.Fatalf("NewPrime: %v", err)
	}
	fake := sandbox.NewFake()
	fake.ExecuteFunc = func(cmd sandbox.Command) (sandbox.Execution, error) {
		return sandbox.Execution{ExitCode: 0, Stdout: strings.Repeat("b", 64) + "  /opt/esf/agents/prime-agent/prime-agent\n"}, nil
	}
	sb, _ := fake.Create(context.Background(), sandbox.Spec{})
	if got := h.Version(context.Background(), sb); got != "sha256:"+strings.Repeat("b", 64) {
		t.Fatalf("Version() = %q", got)
	}
}

func TestNewPrimeValidatesSecuritySensitiveOptions(t *testing.T) {
	t.Parallel()
	base := PrimeOptions{
		Binary: "/opt/esf/agents/prime-agent/prime-agent", BinarySHA256: testPrimeSHA256,
		Preinstalled: true, Provider: "opencode-go", BaseURL: "https://opencode.ai/zen/go/v1",
		Model: "deepseek-v4.1-flash", APIKeyEnv: "OPENCODE_GO_KEY", ThinkingLevel: "low",
		Timeout: time.Minute, KernelPython: testPrimeKernel,
	}
	cases := []struct {
		name   string
		mutate func(*PrimeOptions)
	}{
		{"relative binary", func(o *PrimeOptions) { o.Binary = "prime-agent" }},
		{"missing digest", func(o *PrimeOptions) { o.BinarySHA256 = "" }},
		{"unknown provider", func(o *PrimeOptions) { o.Provider = "other" }},
		{"missing model", func(o *PrimeOptions) { o.Model = "" }},
		{"model newline", func(o *PrimeOptions) { o.Model = "safe\ninjected" }},
		{"URL userinfo", func(o *PrimeOptions) { o.BaseURL = "https://secret@example.com/v1" }},
		{"bad URL scheme", func(o *PrimeOptions) { o.BaseURL = "file:///tmp/socket" }},
		{"missing key name", func(o *PrimeOptions) { o.APIKeyEnv = "" }},
		{"invalid key name", func(o *PrimeOptions) { o.APIKeyEnv = "KEY;echo" }},
		{"invalid thinking", func(o *PrimeOptions) { o.ThinkingLevel = "extreme" }},
		{"egress requires https", func(o *PrimeOptions) { o.EgressManaged = true; o.BaseURL = "http://example.com/v1" }},
		{"egress requires base URL", func(o *PrimeOptions) { o.EgressManaged = true; o.BaseURL = "" }},
		{"relative agent dir", func(o *PrimeOptions) { o.AgentDir = "relative" }},
		{"missing kernel python", func(o *PrimeOptions) { o.KernelPython = "" }},
		{"relative kernel python", func(o *PrimeOptions) { o.KernelPython = "python3" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := base
			tc.mutate(&opts)
			if _, err := NewPrime(opts); err == nil {
				t.Fatal("expected options to be rejected")
			}
		})
	}
}

func TestPrimeHarnessAllowsOperatorModelOverride(t *testing.T) {
	t.Parallel()
	h, err := NewPrime(PrimeOptions{
		Binary: "/opt/esf/agents/prime-agent/prime-agent", BinarySHA256: testPrimeSHA256,
		Preinstalled: true, Provider: "opencode-go", Model: "deepseek-v4.1-flash",
		APIKeyEnv: "OPENCODE_GO_KEY", EgressManaged: true,
		BaseURL: "https://opencode.ai/zen/go/v1", Timeout: time.Minute,
		KernelPython: testPrimeKernel,
	})
	if err != nil {
		t.Fatalf("NewPrime: %v", err)
	}
	if err := h.ValidateModel("opencode-go/another-model"); err != nil {
		t.Fatalf("expected a model with a slash in the model ID to remain valid: %v", err)
	}
	if err := h.ValidateModel("bad model"); err == nil {
		t.Fatal("expected a model with spaces to be rejected")
	}
}

func TestPrimeRejectsMismatchedEndpointCredential(t *testing.T) {
	t.Parallel()
	h, err := NewPrime(PrimeOptions{
		Binary: "/opt/esf/agents/prime-agent/prime-agent", BinarySHA256: testPrimeSHA256,
		Preinstalled: true, Provider: "opencode-go", Model: "deepseek-v4.1-flash",
		APIKeyEnv: "OPENCODE_GO_KEY", EgressManaged: true,
		BaseURL: "https://opencode.ai/zen/go/v1", Timeout: time.Minute,
		KernelPython: testPrimeKernel,
	})
	if err != nil {
		t.Fatalf("NewPrime: %v", err)
	}
	if err := h.ValidateModelEndpoint(ModelEndpoint{APIKeyEnv: "OTHER_KEY"}); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("ValidateModelEndpoint error = %v", err)
	}
	if err := h.ValidateModelEndpoint(ModelEndpoint{APIKeyEnv: "OPENCODE_GO_KEY"}); err != nil {
		t.Fatalf("matching credential rejected: %v", err)
	}

	fileBacked, err := NewPrime(PrimeOptions{
		Binary: "/opt/esf/agents/prime-agent/prime-agent", BinarySHA256: testPrimeSHA256,
		Preinstalled: true, Provider: "opencode-go", Model: "deepseek-v4.1-flash",
		EgressManaged: true, BaseURL: "https://opencode.ai/zen/go/v1",
		KernelPython: testPrimeKernel, Timeout: time.Minute,
	})
	if err != nil {
		t.Fatalf("NewPrime file-backed: %v", err)
	}
	if err := fileBacked.ValidateModelEndpoint(ModelEndpoint{APIKeyEnv: "RESOURCE_KEY"}); err != nil {
		t.Fatalf("file-backed endpoint rejected: %v", err)
	}
}

func TestPrimeSucceededRequiresTerminalEvent(t *testing.T) {
	t.Parallel()
	h, err := NewPrime(PrimeOptions{
		BinarySHA256: testPrimeSHA256, Preinstalled: true,
		Model: "deepseek-v4.1-flash", KernelPython: testPrimeKernel,
		BaseURL: "https://opencode.ai/zen/go/v1", EgressManaged: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	const terminal = "{\"type\":\"agent_end\"}\n"
	const prefix = `{"type":"message_update","text":"`
	const suffix = "\"}\n" + terminal
	// Align the diagnostic tail exactly with the start of a valid event.
	aligned := prefix + strings.Repeat("x", primeTailBytes-len(prefix)-len(suffix)) + suffix
	cases := []struct {
		name   string
		output string
		want   bool
	}{
		{"terminal event", terminal, true},
		{"tail starts mid-event", prefix + strings.Repeat("x", primeTailBytes) + suffix, true},
		{"error before tail", "{\"type\":\"error\"}\n" + aligned, false},
		{"partial event after terminal", terminal + `{"type":`, false},
		{"missing event type", terminal + `{}`, false},
		{"blank event type", terminal + `{"type":" "}`, false},
		{"malformed retry", "{\"type\":\"auto_retry_end\",\"success\":\"false\"}\n" + terminal, false},
		{"invalid JSON number", terminal + `{"value":NaN}`, false},
		{"empty output", "", false},
		{"truncated output", "{\"type\":\"agent_start\"}\n{\"type\":", false},
		{"error event", "{\"type\":\"error\"}\n", false},
		{"aborted terminal", "{\"type\":\"agent_end\",\"aborted\":true}\n", false},
		{"aborted message", "{\"type\":\"message_end\",\"message\":{\"stopReason\":\"aborted\"}}\n{\"type\":\"agent_end\"}\n", false},
		{"retry failure", "{\"type\":\"auto_retry_end\",\"success\":false}\n{\"type\":\"agent_end\"}\n", false},
		{"message error", "{\"type\":\"message_end\",\"message\":{\"stopReason\":\"error\"}}\n{\"type\":\"agent_end\"}\n", false},
		{"message error text", "{\"type\":\"message_end\",\"message\":{\"role\":\"assistant\",\"errorMessage\":\"provider failed\"}}\n{\"type\":\"agent_end\"}\n", false},
		{"tool error text", "{\"type\":\"message_end\",\"message\":{\"role\":\"toolResult\",\"errorMessage\":\"command failed\"}}\n{\"type\":\"agent_end\"}\n", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tail := tc.output[max(0, len(tc.output)-primeTailBytes):]
			fake := sandbox.NewFake()
			fake.ExecuteFunc = func(cmd sandbox.Command) (sandbox.Execution, error) {
				switch cmd.Argv[0] {
				case "tail":
					if cmd.Argv[len(cmd.Argv)-1] == primeStdoutPath {
						return sandbox.Execution{Stdout: tail}, nil
					}
				case testPrimeKernel:
					if cmd.StdinPath != primeStdoutPath {
						t.Fatalf("validator stdin = %q", cmd.StdinPath)
					}
					check := exec.CommandContext(t.Context(), "python3", cmd.Argv[1:]...)
					check.Stdin = strings.NewReader(tc.output)
					out, err := check.Output()
					if err != nil && check.ProcessState == nil {
						t.Fatal(err)
					}
					return sandbox.Execution{Stdout: string(out), ExitCode: check.ProcessState.ExitCode()}, nil
				}
				return sandbox.Execution{}, nil
			}
			sb, err := fake.Create(t.Context(), sandbox.Spec{})
			if err != nil {
				t.Fatal(err)
			}
			result, err := h.Run(t.Context(), sb, Task{Prompt: "task", RepositoryDir: "/repo"})
			if err != nil {
				t.Fatal(err)
			}
			if result.Stdout != tail {
				t.Errorf("stdout did not retain the last %d diagnostic bytes", len(tail))
			}
			if (result.ExitCode == 0) != tc.want {
				t.Fatalf("exit code = %d, want success = %v", result.ExitCode, tc.want)
			}
		})
	}
}

func TestPrimeZeroExitWithoutTerminalEventFails(t *testing.T) {
	t.Parallel()
	h, err := NewPrime(PrimeOptions{
		Binary: "/opt/esf/agents/prime-agent/prime-agent", BinarySHA256: testPrimeSHA256,
		Preinstalled: true, Provider: "opencode-go", Model: "deepseek-v4.1-flash",
		APIKeyEnv: "OPENCODE_GO_KEY", EgressManaged: true,
		BaseURL: "https://opencode.ai/zen/go/v1", Timeout: time.Minute,
		KernelPython: testPrimeKernel,
	})
	if err != nil {
		t.Fatalf("NewPrime: %v", err)
	}
	fake := sandbox.NewFake()
	sb, _ := fake.Create(context.Background(), sandbox.Spec{})
	result, err := h.Run(context.Background(), sb, Task{Prompt: "task", RepositoryDir: "/repo"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.ExitCode == 0 {
		t.Fatal("zero exit without a terminal event must fail closed")
	}
}
