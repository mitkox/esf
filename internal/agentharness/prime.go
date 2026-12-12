package agentharness

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/sandbox"
)

// Prime harness defaults.
//
// Prime Agent is executed in its headless print mode. The prompt is delivered
// on stdin, the model and provider are operator configuration, and the real
// provider credential stays outside the microVM in cube_egress mode.
const (
	DefaultPrimeBinary   = "/opt/esf/agents/prime-agent/prime-agent"
	PrimeAgentDirectory  = "/workspace/.factory/prime/agent"
	DefaultPrimeTimeout  = 30 * time.Minute
	DefaultPrimeProvider = "opencode-go"

	primeEgressPlaceholder = "cube-egress-managed-placeholder"
	primeWrapperPath       = "/workspace/.factory/prime/run.sh"
	primeStdoutPath        = "/workspace/.factory/prime/stdout.jsonl"
	primeStderrPath        = "/workspace/.factory/prime/stderr.log"
	primeTailBytes         = 256 << 10
)

// primeProviderEnv maps a Prime Agent provider to the environment variable its
// catalog reads. These are the providers that use a Bearer token, which is the
// shape CubeEgress injects for non-Anthropic harnesses.
var primeProviderEnv = map[string]string{
	"cerebras":        "CEREBRAS_API_KEY",
	"deepseek":        "DEEPSEEK_API_KEY",
	"fireworks":       "FIREWORKS_API_KEY",
	"groq":            "GROQ_API_KEY",
	"mistral":         "MISTRAL_API_KEY",
	"opencode":        "OPENCODE_API_KEY",
	"opencode-go":     "OPENCODE_API_KEY",
	"openai":          "OPENAI_API_KEY",
	"openrouter":      "OPENROUTER_API_KEY",
	"prime-inference": "PRIME_API_KEY",
	"xai":             "XAI_API_KEY",
	"zai":             "ZAI_API_KEY",
}

var primeModelPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+\-]{0,255}$`)

var supportedPrimeThinkingLevels = map[string]bool{
	"off": true, "minimal": true, "low": true,
	"medium": true, "high": true, "xhigh": true, "max": true,
}

// PrimeOptions configures the standalone Prime Agent CLI. ESF depends only on
// the CLI contract; the Prime source tree is never imported.
type PrimeOptions struct {
	Name          string
	Binary        string
	Preinstalled  bool
	BinarySHA256  string
	Provider      string
	BaseURL       string
	Model         string
	APIKeyEnv     string
	EgressManaged bool
	ThinkingLevel string
	Timeout       time.Duration
	KernelPython  string
	AgentDir      string
	Packages      []string
	ReadFile      func(string) ([]byte, error)
	LookupEnv     func(string) (string, bool)
}

// PrimeHarness runs Prime Agent headlessly. It wraps the generic command
// harness so the adapter can also reject a zero exit that carried no successful
// JSON terminal event.
type PrimeHarness struct {
	*GenericCommandHarness
	opts       PrimeOptions
	provider   string
	keyEnv     string
	executable string
}

// NewPrime constructs a production-safe Prime Agent harness.
func NewPrime(opts PrimeOptions) (*PrimeHarness, error) {
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = "prime-agent"
	}
	binary := strings.TrimSpace(opts.Binary)
	if binary == "" {
		binary = DefaultPrimeBinary
	}
	opts.Binary = binary
	if !path.IsAbs(binary) {
		return nil, fmt.Errorf("agentharness: prime binary must be an absolute path")
	}
	binarySHA256 := strings.TrimSpace(opts.BinarySHA256)
	if binarySHA256 == "" {
		return nil, fmt.Errorf("agentharness: prime binary_sha256 is required")
	}
	provider := strings.ToLower(strings.TrimSpace(opts.Provider))
	if provider == "" {
		provider = DefaultPrimeProvider
	}
	opts.Provider = provider
	keyEnv, ok := primeProviderEnv[provider]
	if !ok {
		return nil, fmt.Errorf("agentharness: prime provider %q is unsupported", opts.Provider)
	}
	model := strings.TrimSpace(opts.Model)
	if model == "" {
		return nil, fmt.Errorf("agentharness: prime model is required")
	}
	if err := validateModelIdentifier(model); err != nil {
		return nil, err
	}
	opts.Model = model
	baseURL := strings.TrimSpace(opts.BaseURL)
	opts.BaseURL = baseURL
	if baseURL != "" {
		parsed, err := url.Parse(baseURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return nil, fmt.Errorf("agentharness: prime base_url must be an http(s) URL without credentials, query, or fragment")
		}
		if opts.EgressManaged && parsed.Scheme != "https" {
			return nil, fmt.Errorf("agentharness: prime cube_egress requires an https base_url")
		}
	}
	if opts.EgressManaged && baseURL == "" {
		return nil, fmt.Errorf("agentharness: prime cube_egress requires a base_url")
	}
	apiKeyEnv := strings.TrimSpace(opts.APIKeyEnv)
	opts.APIKeyEnv = apiKeyEnv
	if apiKeyEnv != "" {
		if err := ValidateEnvironmentName(apiKeyEnv); err != nil {
			return nil, fmt.Errorf("agentharness: prime api_key_env: %w", err)
		}
	}
	if !opts.EgressManaged && apiKeyEnv == "" {
		return nil, fmt.Errorf("agentharness: prime api_key_env is required outside cube_egress mode")
	}
	thinkingLevel := strings.ToLower(strings.TrimSpace(opts.ThinkingLevel))
	if thinkingLevel == "" {
		thinkingLevel = "low"
	}
	if !supportedPrimeThinkingLevels[thinkingLevel] {
		return nil, fmt.Errorf("agentharness: prime thinking_level must be one of off, minimal, low, medium, high, xhigh, max")
	}
	opts.ThinkingLevel = thinkingLevel
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultPrimeTimeout
	}
	agentDir := strings.TrimSpace(opts.AgentDir)
	if agentDir == "" {
		agentDir = PrimeAgentDirectory
	}
	if !path.IsAbs(agentDir) {
		return nil, fmt.Errorf("agentharness: prime agent_dir must be an absolute in-sandbox path")
	}
	opts.AgentDir = agentDir
	kernelPython := strings.TrimSpace(opts.KernelPython)
	if kernelPython == "" {
		return nil, fmt.Errorf("agentharness: prime kernel_python is required")
	}
	if !path.IsAbs(kernelPython) {
		return nil, fmt.Errorf("agentharness: prime kernel_python must be an absolute in-sandbox path")
	}
	opts.KernelPython = kernelPython
	readFile := opts.ReadFile
	if readFile == nil {
		readFile = os.ReadFile
	}

	executable := "/usr/local/bin/prime-agent"
	binarySource := binary
	if opts.Preinstalled {
		executable = binary
		binarySource = ""
	}
	provision := Provision{
		Packages:     opts.Packages,
		BinarySource: binarySource,
		BinaryDest:   executable,
		Preinstalled: opts.Preinstalled,
		BinarySHA256: binarySHA256,
		VerifyArgs:   []string{executable, "--version"},
	}
	files := map[string]string{
		primeWrapperPath: primeWrapperScript(provider, thinkingLevel),
	}
	if baseURL != "" {
		models, err := primeModelsFile(provider, baseURL)
		if err != nil {
			return nil, err
		}
		files[path.Join(agentDir, "models.json")] = models
	}
	provision.Files = files
	generic, err := NewGeneric(Spec{
		Name:       name,
		Executable: "/bin/sh",
		Args: []string{
			primeWrapperPath,
			executable,
			ModelArgsPlaceholder,
		},
		ModelFlag:  "--model",
		Model:      model,
		Timeout:    timeout,
		PromptMode: PromptStdinFile,
		Provision:  provision,
	})
	if err != nil {
		return nil, err
	}
	generic.readFile = readFile
	generic.version = func(ctx context.Context, sb sandbox.Sandbox) string {
		return primeVersion(ctx, sb, executable, binarySHA256)
	}
	generic.validateModel = func(candidate string) error {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			return nil
		}
		return validateModelIdentifier(candidate)
	}
	h := &PrimeHarness{
		GenericCommandHarness: generic,
		opts:                  opts,
		provider:              provider,
		keyEnv:                keyEnv,
		executable:            executable,
	}
	generic.transformTask = h.transformTask
	generic.configureModelEndpoint = h.configureModelEndpoint
	return h, nil
}

func (h *PrimeHarness) transformTask(task Task) (Task, error) {
	model := strings.TrimSpace(task.Model)
	if model == "" {
		model = h.Model()
	}
	if err := h.ValidateModel(model); err != nil {
		return Task{}, err
	}
	env := make(map[string]string, len(task.Env)+6)
	for name, value := range task.Env {
		env[name] = value
	}
	// These names are owned by the adapter. Per-run activity input cannot
	// redirect the provider, replace the operator-approved credential, or point
	// the kernel at a different interpreter.
	for _, name := range []string{
		h.keyEnv,
		"PRIME_AGENT_CODING_AGENT_DIR",
		"PRIME_AGENT_KERNEL_PYTHON",
	} {
		delete(env, name)
	}
	agentDir := strings.TrimSpace(h.opts.AgentDir)
	if agentDir == "" {
		agentDir = PrimeAgentDirectory
	}
	env["PRIME_AGENT_CODING_AGENT_DIR"] = agentDir
	if kernel := strings.TrimSpace(h.opts.KernelPython); kernel != "" {
		env["PRIME_AGENT_KERNEL_PYTHON"] = kernel
	}
	if h.opts.EgressManaged {
		env[h.keyEnv] = primeEgressPlaceholder
	} else {
		lookupEnv := h.opts.LookupEnv
		if lookupEnv == nil {
			lookupEnv = os.LookupEnv
		}
		value, ok := lookupEnv(h.opts.APIKeyEnv)
		if !ok || strings.TrimSpace(value) == "" {
			return Task{}, fmt.Errorf("%s: credential environment variable %s is empty", h.Name(), h.opts.APIKeyEnv)
		}
		env[h.keyEnv] = value
	}
	task.Model = model
	task.Env = env
	return task, nil
}

func (h *PrimeHarness) ValidateModelEndpoint(endpoint ModelEndpoint) error {
	if endpoint.Provider != "" && !strings.EqualFold(endpoint.Provider, h.provider) {
		return fmt.Errorf("%s: model provider %q does not match the configured provider %q", h.Name(), endpoint.Provider, h.provider)
	}
	if endpoint.BaseURL != "" {
		if h.opts.EgressManaged && endpoint.BaseURL != strings.TrimSpace(h.opts.BaseURL) {
			return fmt.Errorf("%s: resolved model endpoint must match the cube_egress base_url", h.Name())
		}
		parsed, err := url.Parse(endpoint.BaseURL)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return fmt.Errorf("%s: model base_url must be HTTP(S) without credentials, query, or fragment", h.Name())
		}
		if h.opts.EgressManaged && parsed.Scheme != "https" {
			return fmt.Errorf("%s: cube_egress requires HTTPS", h.Name())
		}
	}
	if endpoint.APIKeyEnv != "" {
		if err := ValidateEnvironmentName(endpoint.APIKeyEnv); err != nil {
			return err
		}
		if h.opts.APIKeyEnv != "" && endpoint.APIKeyEnv != h.opts.APIKeyEnv {
			return fmt.Errorf("%s: resolved credential source %q does not match the configured api_key_env %q", h.Name(), endpoint.APIKeyEnv, h.opts.APIKeyEnv)
		}
	}
	return h.ValidateModel(endpoint.Model)
}

func (h *PrimeHarness) configureModelEndpoint(ctx context.Context, sb sandbox.Sandbox, endpoint ModelEndpoint) error {
	if err := h.ValidateModelEndpoint(endpoint); err != nil {
		return err
	}
	baseURL := strings.TrimSpace(endpoint.BaseURL)
	if baseURL == "" {
		baseURL = strings.TrimSpace(h.opts.BaseURL)
	}
	if baseURL == "" {
		return nil
	}
	data, err := primeModelsFile(h.provider, baseURL)
	if err != nil {
		return err
	}
	agentDir := strings.TrimSpace(h.opts.AgentDir)
	if agentDir == "" {
		agentDir = PrimeAgentDirectory
	}
	if err := sb.WriteFile(ctx, path.Join(agentDir, "models.json"), []byte(data)); err != nil {
		return fmt.Errorf("%s: write prime model configuration: %w", h.Name(), err)
	}
	return nil
}

func (h *PrimeHarness) Run(ctx context.Context, sb sandbox.Sandbox, task Task) (Result, error) {
	result, err := h.GenericCommandHarness.Run(ctx, sb, task)
	if err != nil {
		return result, err
	}
	result.Stdout = primeReadTail(ctx, sb, primeStdoutPath)
	if stderr := primeReadTail(ctx, sb, primeStderrPath); stderr != "" {
		result.Stderr = stderr
	}
	result.Executable = h.executable
	if result.ExitCode == 0 && !result.TimedOut && !h.primeSucceeded(ctx, sb) {
		result.ExitCode = 1
	}
	return result, nil
}

func primeReadTail(ctx context.Context, sb sandbox.Sandbox, path string) string {
	exec, err := sb.Execute(ctx, sandbox.Command{
		Argv:        []string{"tail", "-c", strconv.Itoa(primeTailBytes), path},
		Timeout:     30 * time.Second,
		Description: "read bounded prime-agent output",
	})
	if err != nil || !exec.Succeeded() {
		return ""
	}
	return exec.Stdout
}

func primeWrapperScript(provider, thinkingLevel string) string {
	return "#!/bin/sh\n" +
		"set -eu\n" +
		"bin=\"$1\"\n" +
		"shift\n" +
		"exec \"$bin\" --print --mode json --offline --no-session " +
		"--provider " + shellQuote(provider) + " " +
		"--thinking " + shellQuote(thinkingLevel) + " \"$@\" " +
		">" + shellQuote(primeStdoutPath) + " 2>" + shellQuote(primeStderrPath) + "\n"
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func primeModelsFile(provider, baseURL string) (string, error) {
	provider = strings.TrimSpace(provider)
	baseURL = strings.TrimSpace(baseURL)
	if provider == "" || baseURL == "" {
		return "", fmt.Errorf("agentharness: prime model configuration requires provider and base_url")
	}
	payload := map[string]any{
		"providers": map[string]any{
			provider: map[string]any{"baseUrl": baseURL},
		},
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return "", fmt.Errorf("agentharness: encode prime model configuration: %w", err)
	}
	return string(data), nil
}

func primeVersion(ctx context.Context, sb sandbox.Sandbox, executable, configuredDigest string) string {
	exec, err := sb.Execute(ctx, sandbox.Command{
		Argv:        []string{"sha256sum", executable},
		Timeout:     30 * time.Second,
		Description: "read prime-agent binary digest",
	})
	if err == nil && exec.Succeeded() {
		if fields := strings.Fields(exec.Stdout); len(fields) != 0 {
			return "sha256:" + strings.ToLower(fields[0])
		}
	}
	if configuredDigest != "" {
		return "sha256:" + strings.ToLower(strings.TrimSpace(configuredDigest))
	}
	return ""
}

func validateModelIdentifier(model string) error {
	model = strings.TrimSpace(model)
	if model == "" {
		return fmt.Errorf("agentharness: model is required")
	}
	if !primeModelPattern.MatchString(model) {
		return fmt.Errorf("agentharness: model %q contains unsupported characters or exceeds 256 bytes", model)
	}
	return nil
}

// A diagnostic tail may split an event or omit an earlier failure. Use the
// required kernel interpreter to check the file in place, keeping the full
// stream out of the sandbox command pipe and the worker's memory.
func (h *PrimeHarness) primeSucceeded(ctx context.Context, sb sandbox.Sandbox) bool {
	check, err := sb.Execute(ctx, sandbox.Command{
		Argv:        []string{h.opts.KernelPython, "-I", "-S", "-c", primeCheckEvents},
		StdinPath:   primeStdoutPath,
		Timeout:     30 * time.Second,
		Description: "verify prime-agent event stream",
	})
	return err == nil && check.Succeeded() && strings.TrimSpace(check.Stdout) == "agent_end"
}

// Bound each JSONL record independently. Only report success at EOF, since
// even a complete agent_end can be followed by an error or partial record.
const primeCheckEvents = `import json, sys

def reject_nonfinite(value):
    sys.exit(1)

max_event = 16 << 20
fields = {"type": str, "success": bool, "finalError": str, "aborted": bool}
terminal = False
for line in iter(lambda: sys.stdin.buffer.readline(max_event + 1), b""):
    if len(line) > max_event:
        sys.exit(1)
    if line.isspace():
        continue
    event = json.loads(line.decode("utf-8"), parse_constant=reject_nonfinite)
    for key, expected in fields.items():
        if event.get(key) is not None and not isinstance(event[key], expected):
            sys.exit(1)
    kind = event.get("type")
    if not kind or not kind.strip():
        sys.exit(1)
    if kind == "agent_end":
        if event.get("aborted"):
            sys.exit(1)
        terminal = True
    elif kind == "error":
        sys.exit(1)
    elif kind == "auto_retry_end":
        if event.get("success") is False or (event.get("finalError") or "").strip():
            sys.exit(1)
    elif kind == "message_end":
        message = event.get("message") or {}
        if message.get("stopReason") in ("error", "aborted"):
            sys.exit(1)
        if message.get("role") == "assistant" and (message.get("errorMessage") or "").strip():
            sys.exit(1)
if terminal:
    print("agent_end")
`

var _ Harness = (*PrimeHarness)(nil)
var _ ModelEndpointConfigurer = (*PrimeHarness)(nil)
var _ ModelEndpointValidator = (*PrimeHarness)(nil)
