package cube

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	cubesandbox "github.com/tencentcloud/CubeSandbox/sdk/go"

	"github.com/mitkox/esf/internal/sandbox"
)

// ProviderName is the identifier recorded in evidence.
const ProviderName = "cubesandbox"

// Provider is a sandbox.Provider backed by an existing CubeSandbox deployment.
type Provider struct {
	cfg    Config
	client *cubesandbox.Client
	log    *slog.Logger
	guard  CreateGuard
}

// Option customizes a Provider.
type Option func(*Provider)

// CreateGuard authorizes one guest creation before the provider call. The V2
// creation adapter installs it so a direct Create cannot bypass first-use
// admission. It must complete before the provider call: a journal lock is never
// held while the API request is in flight.
type CreateGuard func(context.Context, sandbox.Spec) error

// WithLogger sets the structured logger.
func WithLogger(log *slog.Logger) Option {
	return func(p *Provider) {
		if log != nil {
			p.log = log
		}
	}
}

// WithCreateGuard installs an admission check for every Create call.
func WithCreateGuard(guard CreateGuard) Option {
	return func(p *Provider) {
		if guard != nil {
			p.guard = guard
		}
	}
}

// New validates the configuration and returns a provider.
//
// The provider does not connect until first use; call Ping to verify
// reachability during startup.
func New(cfg Config, opts ...Option) (*Provider, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	p := &Provider{
		cfg: cfg,
		log: slog.New(slog.DiscardHandler),
	}
	for _, opt := range opts {
		opt(p)
	}

	sdkCfg := cubesandbox.NewConfigFromEnv()
	sdkCfg.APIURL = cfg.APIURL
	sdkCfg.APIKey = cfg.APIKey
	sdkCfg.TemplateID = cfg.TemplateID
	sdkCfg.ProxyNodeIP = cfg.ProxyNodeIP
	sdkCfg.ProxyPortHTTP = cfg.ProxyPortHTTP
	if cfg.ProxyScheme != "" {
		sdkCfg.ProxyScheme = cfg.ProxyScheme
	}
	if cfg.SandboxDomain != "" {
		sdkCfg.SandboxDomain = cfg.SandboxDomain
	}
	if cfg.RequestTimeout > 0 {
		sdkCfg.RequestTimeout = cfg.RequestTimeout.Std()
	}
	p.client = cubesandbox.NewClient(sdkCfg)
	return p, nil
}

func (p *Provider) Name() string { return ProviderName }

// Capabilities reports the optional features this provider exposes.
//
// Snapshots and clones exist in the Cube SDK but are not wired into the factory
// yet, so they stay false until the factory implements and tests the Phase 2
// seams. Suspend, resume and preview ARE implemented here and are advertised,
// because the factory's review gate and operator tooling depend on knowing
// whether the capability is real.
func (p *Provider) Capabilities() sandbox.Capabilities {
	return sandbox.Capabilities{
		Snapshot:      false,
		Clone:         false,
		Rollback:      false,
		CloneMultiple: false,
		Suspend:       true,
		Resume:        true,
		Preview:       true,
	}
}

// Suspend checkpoints a sandbox so it can be resumed instead of rebuilt.
//
// The call waits for the sandbox to reach the paused state, because the
// factory's cost-control claim is only true once the checkpoint exists; a
// fire-and-forget pause would report success while the microVM is still live.
func (p *Provider) Suspend(ctx context.Context, sandboxID string) error {
	if strings.TrimSpace(sandboxID) == "" {
		return fmt.Errorf("%w: empty sandbox id", ErrInvalidSpec)
	}
	sb, err := p.client.Connect(ctx, sandboxID)
	if err != nil {
		return fmt.Errorf("connect to sandbox %s for suspend: %w", sandboxID, classify(err))
	}
	wait := true
	if err := sb.Pause(ctx, cubesandbox.PauseOptions{
		Wait:    &wait,
		Timeout: p.cfg.RequestTimeout.Std(),
	}); err != nil {
		return fmt.Errorf("suspend sandbox %s: %w", sandboxID, classify(err))
	}
	p.log.InfoContext(ctx, "cube sandbox suspended", slog.String("sandbox.id", sandboxID))
	return nil
}

// Resume brings a suspended sandbox back to running.
func (p *Provider) Resume(ctx context.Context, sandboxID string) error {
	if strings.TrimSpace(sandboxID) == "" {
		return fmt.Errorf("%w: empty sandbox id", ErrInvalidSpec)
	}
	sb, err := p.client.Connect(ctx, sandboxID)
	if err != nil {
		return fmt.Errorf("connect to sandbox %s for resume: %w", sandboxID, classify(err))
	}
	// Client.Connect auto-resumes a paused sandbox, and CubeMaster rejects an
	// explicit resume of a sandbox that is already running with "no pause
	// snapshot" (130400). Issuing that second call would turn a successful
	// resume into an infrastructure failure, so it is reserved for deployments
	// where Connect leaves the sandbox paused.
	//
	// The timeout is left to the server (nil): the factory's own wall-clock and
	// its verified cleanup are the real bounds on a run, and imposing the
	// configured idle timeout here would let a long run's sandbox expire
	// mid-flight after a review.
	info, err := sb.GetInfo(ctx)
	if err != nil {
		return fmt.Errorf("inspect sandbox %s for resume: %w", sandboxID, classify(err))
	}
	if info.State == sandbox.StatePaused {
		if err := sb.Resume(ctx, nil); err != nil {
			return fmt.Errorf("resume sandbox %s: %w", sandboxID, classify(err))
		}
	}
	p.log.InfoContext(ctx, "cube sandbox resumed", slog.String("sandbox.id", sandboxID))
	return nil
}

// PreviewURL returns the ingress URL for a port inside a sandbox.
//
// It refuses to invent an address: a deployment without a sandbox domain has no
// routable hostname, and returning a malformed URL would be worse than
// reporting that preview is unavailable.
func (p *Provider) PreviewURL(ctx context.Context, sandboxID string, port int) (string, error) {
	if strings.TrimSpace(sandboxID) == "" {
		return "", fmt.Errorf("%w: empty sandbox id", ErrInvalidSpec)
	}
	if port <= 0 || port > 65535 {
		return "", fmt.Errorf("%w: port %d out of range", ErrInvalidSpec, port)
	}
	// Refuse to preview a checkpointed sandbox. The Cube SDK auto-resumes on
	// connect, which would make "show me the app" silently resume a sandbox the
	// operator had deliberately suspended. Waking a sandbox must be an explicit
	// decision, so the state is checked through the read-only list path first.
	state, err := p.SandboxState(ctx, sandboxID)
	if err != nil {
		return "", err
	}
	if state == sandbox.StatePaused {
		return "", fmt.Errorf("sandbox %s is suspended; resume it first (factory resume %s)", sandboxID, sandboxID)
	}
	sb, err := p.client.Connect(ctx, sandboxID)
	if err != nil {
		return "", fmt.Errorf("connect to sandbox %s for preview: %w", sandboxID, classify(err))
	}
	host := sb.GetHost(port)
	if !strings.Contains(host, ".") {
		return "", fmt.Errorf("%w: deployment has no sandbox domain; preview URLs are unavailable", ErrNotConfigured)
	}
	scheme := "http"
	if strings.EqualFold(p.cfg.ProxyScheme, "https") {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s", scheme, host), nil
}

// SandboxState reports a sandbox's lifecycle state without transitioning it.
//
// It reads through the list endpoint rather than connecting, because connecting
// to a suspended sandbox resumes it in the Cube SDK.
func (p *Provider) SandboxState(ctx context.Context, sandboxID string) (string, error) {
	infos, err := p.client.List(ctx)
	if err != nil {
		return "", fmt.Errorf("list sandboxes: %w", classify(err))
	}
	for _, info := range infos {
		if info.SandboxID == sandboxID {
			return info.State, nil
		}
	}
	return "", fmt.Errorf("sandbox %s: %w", sandboxID, cubesandbox.ErrSandboxNotFound)
}

// Close releases idle HTTP connections. It does not destroy any sandbox.
func (p *Provider) Close() error { return p.client.Close() }

// Config returns a copy of the provider configuration.
func (p *Provider) Config() Config { return p.cfg }

// Ping verifies the Cube API is reachable and the configured template exists.
func (p *Provider) Ping(ctx context.Context) error {
	if _, err := p.client.Health(ctx); err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if _, err := p.client.GetTemplate(ctx, p.cfg.TemplateID); err != nil {
		return fmt.Errorf("template %s: %w", p.cfg.TemplateID, classify(err))
	}
	return nil
}

// Create starts a sandbox from the configured template.
//
// Only operator-derived values are sent. The factory never requests a network
// policy that would weaken the deployment's defaults, so Spec.Network is
// intentionally ignored unless it sets something explicitly.
func (p *Provider) Create(ctx context.Context, spec sandbox.Spec) (sandbox.Sandbox, error) {
	templateID := spec.Template
	if templateID == "" {
		templateID = p.cfg.TemplateID
	}
	if templateID == "" {
		return nil, fmt.Errorf("%w: no template configured", ErrNotConfigured)
	}

	idle := spec.IdleTimeout
	if idle <= 0 {
		idle = p.cfg.IdleTimeout.Std()
	}

	opts := cubesandbox.CreateOptions{
		TemplateID: templateID,
		Timeout:    cubesandbox.DurationPtr(idle),
	}
	if len(spec.Metadata) > 0 {
		opts.Metadata = spec.Metadata
	}
	if len(spec.Env) > 0 {
		opts.EnvVars = spec.Env
	}
	// Network is only applied when the caller explicitly asked for something.
	// A zero-value Network leaves the deployment default untouched.
	if len(spec.Network.AllowOut) > 0 {
		opts.Network.AllowOut = normalizeCubeAllowOut(spec.Network.AllowOut)
	}
	if len(spec.Network.DenyOut) > 0 {
		opts.Network.DenyOut = spec.Network.DenyOut
	}
	if spec.Network.AllowInternet != nil {
		opts.AllowInternetAccess = spec.Network.AllowInternet
		if !*spec.Network.AllowInternet && len(opts.Network.DenyOut) == 0 {
			opts.Network.DenyOut = []string{"0.0.0.0/0"}
		}
	}
	opts.Network.Rules = cubeNetworkRules(spec.Network.Rules)
	opts = ApplyCreateCompatibility(opts)

	if p.guard != nil {
		if err := p.guard(ctx, spec); err != nil {
			return nil, fmt.Errorf("guest creation refused: %w", err)
		}
	}
	started := time.Now()
	created, err := p.client.Create(ctx, opts)
	if err != nil {
		return nil, fmt.Errorf("create sandbox from template %s: %w", templateID, classify(err))
	}
	p.log.InfoContext(ctx, "cube sandbox created",
		slog.String("sandbox.id", created.SandboxID),
		slog.String("sandbox.template", created.TemplateID),
		slog.Duration("duration", time.Since(started)))

	return &cubeSandbox{
		id:          created.SandboxID,
		template:    created.TemplateID,
		sb:          created,
		log:         p.log,
		outputLimit: p.commandOutputLimit(),
	}, nil
}

// Reattach returns a handle to an existing sandbox so later activities in a
// durable workflow can keep using it.
func (p *Provider) Reattach(ctx context.Context, sandboxID string) (sandbox.Sandbox, error) {
	if strings.TrimSpace(sandboxID) == "" {
		return nil, fmt.Errorf("%w: empty sandbox id", ErrInvalidSpec)
	}
	sb, err := p.client.Connect(ctx, sandboxID)
	if err != nil {
		return nil, fmt.Errorf("reattach to sandbox %s: %w", sandboxID, classify(err))
	}
	return &cubeSandbox{
		id:          sb.SandboxID,
		template:    sb.TemplateID,
		sb:          sb,
		log:         p.log,
		outputLimit: p.commandOutputLimit(),
	}, nil
}

// Destroy terminates a sandbox. It is idempotent: a sandbox that is already
// gone is reported as success, because cleanup must never mask the real
// outcome of a run.
func (p *Provider) Destroy(ctx context.Context, sandboxID string) error {
	if sandboxID == "" {
		return nil
	}
	sb, err := p.client.Connect(ctx, sandboxID)
	if err != nil {
		if errors.Is(err, cubesandbox.ErrSandboxNotFound) {
			p.log.InfoContext(ctx, "cube sandbox already gone", slog.String("sandbox.id", sandboxID))
			return nil
		}
		return fmt.Errorf("connect to sandbox %s for destroy: %w", sandboxID, classify(err))
	}
	if err := sb.Kill(ctx); err != nil {
		if errors.Is(err, cubesandbox.ErrSandboxNotFound) {
			return nil
		}
		return fmt.Errorf("destroy sandbox %s: %w", sandboxID, classify(err))
	}
	return nil
}

// List returns live sandboxes, used for leak detection and cleanup checks.
func (p *Provider) List(ctx context.Context) ([]sandbox.Info, error) {
	infos, err := p.client.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list sandboxes: %w", classify(err))
	}
	out := make([]sandbox.Info, 0, len(infos))
	for _, info := range infos {
		out = append(out, sandbox.Info{
			ID:         info.SandboxID,
			Template:   info.TemplateID,
			State:      info.State,
			StartedAt:  info.StartedAt,
			Metadata:   info.Metadata,
			ProviderID: ProviderName,
		})
	}
	return out, nil
}

// cubeSandbox adapts one CubeSandbox instance to sandbox.Sandbox.
type cubeSandbox struct {
	id          string
	template    string
	sb          *cubesandbox.Sandbox
	log         *slog.Logger
	outputLimit int64
}

func (p *Provider) commandOutputLimit() int64 {
	if p.cfg.CommandOutputBytes > 0 {
		return p.cfg.CommandOutputBytes
	}
	return DefaultCommandOutputBytes
}

// RelayNetwork returns the egress policy for a disposable trial browser.
//
// A trial guest may reach exactly one allowlisted relay and no public
// internet. Refusing ambiguous addresses keeps a caller from turning the
// relay route into a wildcard, URL, path or additional destination. The
// returned network is explicit: a nil AllowInternet would leave the
// deployment default (public egress) in place.
func RelayNetwork(relay string) (sandbox.Network, error) {
	if relay == "" || strings.TrimSpace(relay) != relay || strings.Contains(relay, "://") {
		return sandbox.Network{}, fmt.Errorf("%w: invalid relay address", ErrInvalidSpec)
	}
	host, port, err := net.SplitHostPort(relay)
	if err != nil || host == "" || strings.ContainsAny(host, "*/@\\?#[]") {
		return sandbox.Network{}, fmt.Errorf("%w: invalid relay address", ErrInvalidSpec)
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 || net.JoinHostPort(host, strconv.Itoa(number)) != relay {
		return sandbox.Network{}, fmt.Errorf("%w: invalid relay port", ErrInvalidSpec)
	}
	deny := false
	return sandbox.Network{AllowInternet: &deny, AllowOut: []string{relay}}, nil
}

// GuestNetwork returns the deny-by-default egress policy for one V2 guest
// class. Unlike RelayNetwork it carries every approved destination, still
// explicitly denying public internet. Wildcard, URL, path, scoped-protocol and
// malformed entries are refused so an operator typo cannot widen the boundary.
func GuestNetwork(allowOut []string) (sandbox.Network, error) {
	if err := ValidateAllowOut(allowOut); err != nil {
		return sandbox.Network{}, err
	}
	deny := false
	return sandbox.Network{AllowInternet: &deny, AllowOut: append([]string(nil), allowOut...)}, nil
}

// ValidateAllowOut checks an outbound allowlist entry by entry. The list must
// be non-empty and bounded; exact duplicate entries are refused. Entries that
// name the same host on different ports stay valid because Cube normalizes
// them to one host-granular rule (the power lab profile lists both the proxy
// and relay ports on one host).
func ValidateAllowOut(entries []string) error {
	if len(entries) == 0 || len(entries) > 64 {
		return fmt.Errorf("%w: allowlist must have one to sixty-four destinations", ErrInvalidSpec)
	}
	seen := map[string]bool{}
	for _, raw := range entries {
		if _, err := AllowOutHost(raw); err != nil {
			return err
		}
		if seen[raw] {
			return fmt.Errorf("%w: allowlist repeats destination %q", ErrInvalidSpec, raw)
		}
		seen[raw] = true
	}
	return nil
}

// AllowOutHost validates one outbound destination and returns the host
// granularity CubeSandbox enforces for it. Cube normalizes host:port entries to
// their host, so host-port pairs compare equal; IPv4 host and /32 forms compare
// equal and hostnames are case-folded. The key is used only for comparison, not
// as a Cube destination by itself.
func AllowOutHost(raw string) (string, error) {
	if raw == "" || strings.TrimSpace(raw) != raw || len(raw) > 512 ||
		strings.ContainsAny(raw, " \t\r\n\x00*?@\\#") || strings.Contains(raw, "://") {
		return "", fmt.Errorf("%w: invalid outbound destination %q", ErrInvalidSpec, raw)
	}
	// CIDR ranges are accepted only in canonical form and never as a default or
	// unspecified route.
	if strings.Contains(raw, "/") {
		ip, network, err := net.ParseCIDR(raw)
		if err != nil || network.String() != raw || ip.IsUnspecified() {
			return "", fmt.Errorf("%w: invalid outbound destination %q", ErrInvalidSpec, raw)
		}
		ones, bits := network.Mask.Size()
		if ones < 1 || bits == 0 {
			return "", fmt.Errorf("%w: wildcard outbound destination %q", ErrInvalidSpec, raw)
		}
		if ones == bits {
			return allowOutIPKey(ip), nil
		}
		return network.String(), nil
	}
	if ip := net.ParseIP(raw); ip != nil {
		if ip.IsUnspecified() {
			return "", fmt.Errorf("%w: wildcard outbound destination %q", ErrInvalidSpec, raw)
		}
		return allowOutIPKey(ip), nil
	}
	if host, port, err := net.SplitHostPort(raw); err == nil {
		if host == "" {
			return "", fmt.Errorf("%w: invalid outbound destination %q", ErrInvalidSpec, raw)
		}
		number, portErr := strconv.Atoi(port)
		if portErr != nil || number < 1 || number > 65535 || strconv.Itoa(number) != port {
			return "", fmt.Errorf("%w: invalid outbound destination port %q", ErrInvalidSpec, raw)
		}
		return allowOutHostKey(host, raw)
	}
	// Legacy Cube form host:port:tcp|udp keeps the host and validates the port.
	if parts := strings.Split(raw, ":"); len(parts) == 3 && (parts[2] == "tcp" || parts[2] == "udp") {
		number, portErr := strconv.Atoi(parts[1])
		if parts[0] == "" || portErr != nil || number < 1 || number > 65535 || strconv.Itoa(number) != parts[1] {
			return "", fmt.Errorf("%w: invalid outbound destination %q", ErrInvalidSpec, raw)
		}
		return allowOutHostKey(parts[0], raw)
	}
	return allowOutHostKey(raw, raw)
}

func allowOutHostKey(host, raw string) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsUnspecified() {
			return "", fmt.Errorf("%w: wildcard outbound destination %q", ErrInvalidSpec, raw)
		}
		return allowOutIPKey(ip), nil
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	if name == "" || len(name) > 253 || strings.ContainsAny(name, "*/@\\?#_") {
		return "", fmt.Errorf("%w: invalid outbound destination %q", ErrInvalidSpec, raw)
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("%w: invalid outbound destination %q", ErrInvalidSpec, raw)
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", fmt.Errorf("%w: invalid outbound destination %q", ErrInvalidSpec, raw)
			}
		}
	}
	return name, nil
}

// allowOutIPKey normalizes an IP destination to a canonical single-host key.
// IPv4 host and /32 forms compare as host/32; IPv6 host and /128 forms compare
// as host/128 so a full host key can be tested against a broader CIDR.
func allowOutIPKey(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String() + "/32"
	}
	return ip.String() + "/128"
}

// AllowOutHosts returns the sorted unique host-granular keys for an
// allowlist. A malformed destination fails the whole list.
func AllowOutHosts(entries []string) ([]string, error) {
	seen := map[string]bool{}
	out := make([]string, 0, len(entries))
	for _, raw := range entries {
		key, err := AllowOutHost(raw)
		if err != nil {
			return nil, err
		}
		if !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	sort.Strings(out)
	return out, nil
}

// AllowOutOverlap returns the sorted destinations that intersect at Cube's
// host granularity. CIDR containment counts as overlap because Cube would
// admit the more specific destination through the broader rule.
func AllowOutOverlap(left, right []string) ([]string, error) {
	leftKeys, err := AllowOutHosts(left)
	if err != nil {
		return nil, err
	}
	rightKeys, err := AllowOutHosts(right)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, a := range leftKeys {
		for _, b := range rightKeys {
			overlap := a == b
			if !overlap {
				overlap = allowOutKeysOverlap(a, b)
			}
			if !overlap {
				continue
			}
			key := a
			if len(b) < len(key) {
				key = b
			}
			seen[key] = true
		}
	}
	out := make([]string, 0, len(seen))
	for key := range seen {
		out = append(out, key)
	}
	sort.Strings(out)
	return out, nil
}

func allowOutKeysOverlap(left, right string) bool {
	_, leftNet, leftErr := net.ParseCIDR(left)
	_, rightNet, rightErr := net.ParseCIDR(right)
	if leftErr != nil || rightErr != nil {
		return false
	}
	return leftNet.Contains(rightNet.IP) || rightNet.Contains(leftNet.IP)
}

func (s *cubeSandbox) ID() string       { return s.id }
func (s *cubeSandbox) Template() string { return s.template }

// UpdateNetwork atomically replaces the live sandbox's egress policy.
func (s *cubeSandbox) UpdateNetwork(ctx context.Context, network sandbox.Network) error {
	denyOut := network.DenyOut
	if network.AllowInternet != nil && !*network.AllowInternet && len(denyOut) == 0 {
		denyOut = []string{"0.0.0.0/0"}
	}
	err := s.sb.UpdateNetwork(ctx, cubesandbox.UpdateNetworkOptions{
		AllowInternetAccess: network.AllowInternet,
		NetworkOptions: cubesandbox.NetworkOptions{
			AllowOut: normalizeCubeAllowOut(network.AllowOut),
			DenyOut:  denyOut,
			Rules:    cubeNetworkRules(network.Rules),
		},
	})
	if err != nil {
		return fmt.Errorf("update network for sandbox %s: %w", s.id, classify(err))
	}
	return nil
}

// normalizeCubeAllowOut maps operator endpoint entries to Cube's network
// allowlist syntax. ESF profiles name outbound endpoints as host:port (for
// example an allowlisted trial relay) and may also carry plain IPs or
// port-scoped host:port:tcp entries; Cube 0.8 accepts IP/CIDR and domain
// targets without ports. A bare IPv4 endpoint becomes /32 and a host:port
// endpoint keeps its host. Entries already in Cube form pass through.
func normalizeCubeAllowOut(entries []string) []string {
	out := make([]string, 0, len(entries))
	seen := map[string]bool{}
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if ip := net.ParseIP(entry); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				entry = ip4.String() + "/32"
			}
		} else if strings.HasSuffix(entry, ":tcp") || strings.HasSuffix(entry, ":udp") {
			parts := strings.Split(entry, ":")
			if len(parts) == 3 && parts[0] != "" && parts[1] != "" {
				entry = parts[0]
				if ip := net.ParseIP(entry); ip != nil && ip.To4() != nil {
					entry = ip.To4().String() + "/32"
				}
			}
		} else if host, _, err := net.SplitHostPort(entry); err == nil && host != "" {
			entry = host
			if ip := net.ParseIP(entry); ip != nil && ip.To4() != nil {
				entry = ip.To4().String() + "/32"
			}
		}
		if entry == "" || seen[entry] {
			continue
		}
		seen[entry] = true
		out = append(out, entry)
	}
	return out
}

func cubeNetworkRules(rules []sandbox.NetworkRule) []cubesandbox.Rule {
	if len(rules) == 0 {
		return nil
	}
	out := make([]cubesandbox.Rule, 0, len(rules))
	for _, rule := range rules {
		inject := make([]cubesandbox.Inject, 0, len(rule.Action.Inject))
		for _, item := range rule.Action.Inject {
			inject = append(inject, cubesandbox.Inject{
				Header: item.Header,
				Secret: item.Secret,
				Format: item.Format,
			})
		}
		out = append(out, cubesandbox.Rule{
			Name: rule.Name,
			Match: cubesandbox.Match{
				SNI: rule.Match.SNI, Host: rule.Match.Host,
				Method: rule.Match.Method, Path: rule.Match.Path,
				Scheme: rule.Match.Scheme, Port: rule.Match.Port,
			},
			Action: cubesandbox.Action{
				Allow: rule.Action.Allow, Audit: rule.Action.Audit, Inject: inject,
			},
		})
	}
	return out
}

// Execute runs one command.
//
// Argv is rendered through sandbox.CommandLine, which single-quotes every
// element, so no argument can become shell syntax. This matters because the
// task text and repository contents are untrusted.
//
// A non-zero exit code is returned in the Execution, not as an error: a failing
// build or test is a *result* the factory must record, not a transport failure.
func (s *cubeSandbox) Execute(ctx context.Context, cmd sandbox.Command) (sandbox.Execution, error) {
	line, err := sandbox.CommandLine(cmd)
	if err != nil {
		return sandbox.Execution{}, err
	}

	opts := cubesandbox.CommandOptions{
		Cwd:     cmd.Dir,
		Timeout: cmd.Timeout,
	}
	if len(cmd.Env) > 0 {
		opts.Envs = cmd.Env
	}

	started := time.Now().UTC()
	result, err := s.sb.Commands().Run(ctx, boundedCommandScript(line, s.outputLimit), opts)
	finished := time.Now().UTC()
	if err != nil {
		// Distinguish "the command could not run" from "the command ran and
		// failed". A context deadline means the sandbox is still fine.
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return sandbox.Execution{
				ExitCode:    -1,
				StartedAt:   started,
				CompletedAt: finished,
				Duration:    finished.Sub(started),
				TimedOut:    true,
				Stderr:      "command timed out",
			}, nil
		}
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return sandbox.Execution{
				ExitCode:    -1,
				StartedAt:   started,
				CompletedAt: finished,
				Duration:    finished.Sub(started),
				Stderr:      "command cancelled",
			}, nil
		}
		return sandbox.Execution{}, fmt.Errorf("execute in sandbox %s: %w", s.id, classify(err))
	}

	return sandbox.Execution{
		ExitCode:    result.ExitCode,
		Stdout:      result.Stdout,
		Stderr:      result.Stderr,
		StartedAt:   started,
		CompletedAt: finished,
		Duration:    finished.Sub(started),
	}, nil
}

// WriteFile writes data into the sandbox, creating parent directories first.
func (s *cubeSandbox) WriteFile(ctx context.Context, path string, data []byte) error {
	if path == "" {
		return fmt.Errorf("write file: empty path")
	}
	// envd's files API does not create parent directories, so do it explicitly
	// with a structured argv (no shell interpretation of the path beyond the
	// provider's careful quoting).
	dir := parentDir(path)
	if dir != "" && dir != "/" {
		exec, err := s.Execute(ctx, sandbox.Command{
			Argv:        []string{"mkdir", "-p", dir},
			Description: "create parent directory",
		})
		if err != nil {
			return fmt.Errorf("create parent directory %s: %w", dir, err)
		}
		if !exec.Succeeded() {
			return fmt.Errorf("create parent directory %s: exit %d: %s", dir, exec.ExitCode, exec.Stderr)
		}
	}
	if err := s.sb.Files().Write(ctx, path, data); err != nil {
		return fmt.Errorf("write %s in sandbox %s: %w", path, s.id, classify(err))
	}
	return nil
}

// ReadFile reads a file from the sandbox.
func (s *cubeSandbox) ReadFile(ctx context.Context, path string) ([]byte, error) {
	content, err := s.sb.Files().Read(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("read %s in sandbox %s: %w", path, s.id, classify(err))
	}
	return []byte(content), nil
}

// Destroy terminates this sandbox. It is idempotent.
func (s *cubeSandbox) Destroy(ctx context.Context) error {
	if err := s.sb.Kill(ctx); err != nil {
		if errors.Is(err, cubesandbox.ErrSandboxNotFound) {
			return nil
		}
		return fmt.Errorf("destroy sandbox %s: %w", s.id, classify(err))
	}
	return nil
}

// parentDir returns the directory portion of an absolute POSIX path.
func parentDir(path string) string {
	for i := len(path) - 1; i > 0; i-- {
		if path[i] == '/' {
			return path[:i]
		}
	}
	return ""
}

// compile-time assertions that the adapter satisfies the factory interfaces.
var (
	_ sandbox.Provider = (*Provider)(nil)
	_ sandbox.Sandbox  = (*cubeSandbox)(nil)
)
