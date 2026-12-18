package factory

// Dedicated journal-free V2 verification worker configuration.
//
// The coordinator keeps the policy, journal signing key, profile and delivery
// authority. The verification role reads only this minimal owner-only config,
// the shared read-only V2 profile (no operator/provider/coordinator/journal or
// gateway credentials; the optional bounded trial.identity lab test credential
// is its only exception) and its digest-addressed input mount, and
// writes only its separate output staging directory. It refuses every shared
// credential or authority field before a Temporal poller is registered.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/mitkox/esf/internal/sandbox/cube"
	"github.com/mitkox/esf/internal/secretfile"
)

const (
	// OrderV2VerificationConfigSchema versions the dedicated verification
	// worker role configuration file.
	OrderV2VerificationConfigSchema = "esf/order/verification/config/v2"
	// OrderV2VerificationConfigVersion is the supported role config version.
	OrderV2VerificationConfigVersion = 1
	// OrderV2VerificationConfigMaxBytes caps the role configuration file.
	OrderV2VerificationConfigMaxBytes = 512 << 10
)

// OrderV2VerificationCube carries the Cube control-plane endpoint and its
// credential for the verification worker alone. The worker never receives the
// coordinator journal key, permission token, gateway or proof key.
type OrderV2VerificationCube struct {
	APIURL        string `json:"api_url"`
	APIKey        string `json:"api_key,omitempty"`
	TemplateID    string `json:"template_id,omitempty"`
	ProxyNodeIP   string `json:"proxy_node_ip,omitempty"`
	ProxyPortHTTP int    `json:"proxy_port_http,omitempty"`
	ProxyScheme   string `json:"proxy_scheme,omitempty"`
	SandboxDomain string `json:"sandbox_domain,omitempty"`
}

// OrderV2VerificationConfig is the minimal role config U10 charts for the
// verification Deployment. It intentionally has no policy file, model/harness
// registry, gateway/proof key or socket, journal key/socket, permission token,
// lifecycle, forge or delivery capability.
type OrderV2VerificationConfig struct {
	Schema         string   `json:"schema"`
	Version        int      `json:"version"`
	Project        string   `json:"project"`
	Queue          string   `json:"queue"`
	Template       string   `json:"template"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	AllowOut       []string `json:"allow_out"`
	// Sources lists optional read-only approved source mirrors. They never
	// overlap the input mount, output staging or coordinator roots.
	Sources         []string `json:"sources,omitempty"`
	ObserverSocket  string   `json:"observer_socket"`
	AdmissionSocket string   `json:"admission_socket"`
	// ProfileFile optionally names the shared read-only V2 profile. When empty
	// the worker uses orders.v2_profile_file from the host config; both must
	// point at the same file when both are set.
	ProfileFile string                  `json:"profile_file,omitempty"`
	InputDir    string                  `json:"input_dir"`
	OutputDir   string                  `json:"output_dir"`
	Cube        OrderV2VerificationCube `json:"cube"`
}

// LoadOrderV2VerificationConfig reads one strict owner-only role config file.
func LoadOrderV2VerificationConfig(file string) (OrderV2VerificationConfig, error) {
	var cfg OrderV2VerificationConfig
	if strings.TrimSpace(file) == "" {
		return cfg, errors.New("V2 verification config file is not configured")
	}
	raw, err := secretfile.Read(file, OrderV2VerificationConfigMaxBytes)
	if err != nil {
		return cfg, fmt.Errorf("V2 verification config: %w", err)
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&cfg); err != nil {
		return OrderV2VerificationConfig{}, fmt.Errorf("V2 verification config: invalid or unknown field: %w", err)
	}
	if err = decoder.Decode(new(any)); err != io.EOF {
		return OrderV2VerificationConfig{}, errors.New("V2 verification config: trailing data")
	}
	if err = cfg.Validate(); err != nil {
		return OrderV2VerificationConfig{}, fmt.Errorf("V2 verification config: %w", err)
	}
	return cfg, nil
}

// v2PrivateSocketPath validates a private local socket path without requiring
// the socket itself to exist yet.
func v2PrivateSocketPath(name, socket string) error {
	if socket == "" || !filepath.IsAbs(socket) || filepath.Clean(socket) != socket ||
		len(socket) > 4096 || strings.ContainsAny(socket, "\x00\r\n") {
		return fmt.Errorf("V2 verification %s must be an absolute canonical path", name)
	}
	dir := filepath.Dir(socket)
	if dir == "" || dir == string(filepath.Separator) {
		return fmt.Errorf("V2 verification %s needs a private directory", name)
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir {
		return fmt.Errorf("V2 verification %s needs a canonical directory", name)
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("V2 verification %s needs a private directory", name)
	}
	if _, err = os.Lstat(socket); err == nil {
		info, statErr := os.Lstat(socket)
		if statErr != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm()&0077 != 0 {
			return fmt.Errorf("V2 verification %s must be a private socket or absent", name)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("V2 verification %s cannot be inspected", name)
	}
	return nil
}

// v2PrivateDir validates one canonical existing directory with an expected
// permission shape. readOnly additionally refuses any write bit for group or
// others and a writable mount is validated by the worker I/O boundary itself.
func v2PrivateDir(name, dir string, writable bool) error {
	if dir == "" || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir ||
		len(dir) > 4096 || strings.ContainsAny(dir, "\x00\r\n") {
		return fmt.Errorf("V2 verification %s must be an absolute canonical path", name)
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir {
		return fmt.Errorf("V2 verification %s needs a canonical directory", name)
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return fmt.Errorf("V2 verification %s is unavailable", name)
	}
	if info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("V2 verification %s must not be group or world writable", name)
	}
	if writable && info.Mode().Perm()&0200 == 0 {
		return fmt.Errorf("V2 verification %s is not writable", name)
	}
	return nil
}

// writablePathOverlap reports whether either canonical path contains the other.
func writablePathOverlap(left, right string) bool {
	rel, err := filepath.Rel(left, right)
	if err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))) {
		return true
	}
	rel, err = filepath.Rel(right, left)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// Validate checks the role config entirely on its own.
func (c OrderV2VerificationConfig) Validate() error {
	if c.Schema != OrderV2VerificationConfigSchema {
		return errors.New("unknown schema")
	}
	if c.Version != OrderV2VerificationConfigVersion {
		return errors.New("unsupported version")
	}
	if !orderName.MatchString(c.Project) {
		return errors.New("invalid project")
	}
	if !orderName.MatchString(c.Queue) {
		return errors.New("invalid queue")
	}
	if strings.TrimSpace(c.Template) == "" || strings.TrimSpace(c.Template) != c.Template ||
		len(c.Template) > 256 || strings.ContainsAny(c.Template, " \t\r\n\x00") {
		return errors.New("invalid template")
	}
	if c.TimeoutSeconds < 1 || c.TimeoutSeconds > 7200 {
		return errors.New("invalid timeout_seconds")
	}
	if err := cube.ValidateAllowOut(c.AllowOut); err != nil {
		return fmt.Errorf("invalid allow_out: %w", err)
	}
	if err := v2PrivateSocketPath("observer_socket", c.ObserverSocket); err != nil {
		return err
	}
	if err := v2PrivateSocketPath("admission_socket", c.AdmissionSocket); err != nil {
		return err
	}
	if c.ObserverSocket == c.AdmissionSocket {
		return errors.New("observer and admission sockets must differ")
	}
	if c.ProfileFile != "" && (!filepath.IsAbs(c.ProfileFile) || filepath.Clean(c.ProfileFile) != c.ProfileFile) {
		return errors.New("profile_file must be an absolute canonical path")
	}
	if err := v2PrivateDir("input_dir", c.InputDir, false); err != nil {
		return err
	}
	if err := v2PrivateDir("output_dir", c.OutputDir, true); err != nil {
		return err
	}
	if writablePathOverlap(c.InputDir, c.OutputDir) {
		return errors.New("input and output directories must be separate")
	}
	seenSource := map[string]bool{}
	for _, source := range c.Sources {
		if err := v2PrivateDir("source", source, false); err != nil {
			return err
		}
		if seenSource[source] || writablePathOverlap(source, c.InputDir) || writablePathOverlap(source, c.OutputDir) {
			return errors.New("verification sources overlap or repeat")
		}
		seenSource[source] = true
	}
	// Cube settings validate through the same rules the provider applies.
	cubeCfg := cube.Config{
		APIURL: c.Cube.APIURL, APIKey: c.Cube.APIKey, TemplateID: c.Cube.TemplateID,
		ProxyNodeIP: c.Cube.ProxyNodeIP, ProxyPortHTTP: c.Cube.ProxyPortHTTP,
		ProxyScheme: c.Cube.ProxyScheme, SandboxDomain: c.Cube.SandboxDomain,
	}
	if cubeCfg.TemplateID == "" {
		cubeCfg.TemplateID = c.Template
	} else if cubeCfg.TemplateID != c.Template {
		return errors.New("cube template_id differs from the approved template")
	}
	if err := cubeCfg.Validate(); err != nil {
		return err
	}
	return nil
}

// Needs stores the public fields the verification worker compares on reload.
func (c OrderV2VerificationConfig) digest() string { return digestOf(c) }

// v2ProfileQualifyPins derives the qualification pins from the profile alone.
// Profile validation already checked each pin and the trial template contract;
// this helper refuses a missing or malformed pin rather than falling back to a
// legacy runtime value.
func v2ProfileQualifyPins(profile OrderV2Profile) (OrderV2QualifyPins, error) {
	if err := profile.Validate(); err != nil {
		return OrderV2QualifyPins{}, err
	}
	if err := profile.ValidateTrialContract(); err != nil {
		return OrderV2QualifyPins{}, err
	}
	programs := profile.Programs
	for name, pin := range map[string]OrderV2ProgramPin{
		"builder": programs.Builder, "installer": programs.Installer, "verifier": programs.Verifier,
		"observer": programs.Observer, "sanitizer": programs.Sanitizer,
		"trial_client": programs.TrialClient, "trial_browser": programs.TrialBrowser,
	} {
		if err := pin.pinnedProgram(); err != nil {
			return OrderV2QualifyPins{}, fmt.Errorf("profile %s pin: %w", name, err)
		}
	}
	pins := OrderV2QualifyPins{
		Template: profile.Trial.Template, TimeoutSeconds: profile.Trial.TimeoutSeconds,
		AllowOut: profile.QualificationAllowOut(),
		Builder:  programs.Builder.program(), Installer: programs.Installer.program(),
		Verifier: programs.Verifier.program(), Observer: programs.Observer.program(),
		Sanitizer: programs.Sanitizer.program(),
	}
	if profile.Trial.egressSplitConfigured() {
		fixtureHosts, err := cube.AllowOutHosts(profile.Trial.FixtureAllowOut)
		if err != nil {
			return OrderV2QualifyPins{}, fmt.Errorf("profile fixture allowlist: %w", err)
		}
		fixtureSet := map[string]bool{}
		for _, host := range fixtureHosts {
			fixtureSet[host] = true
		}
		baseAllowOut := make([]string, 0, len(pins.AllowOut))
		for _, entry := range pins.AllowOut {
			host, err := cube.AllowOutHost(entry)
			if err != nil {
				return OrderV2QualifyPins{}, fmt.Errorf("profile qualification allowlist: %w", err)
			}
			if fixtureSet[host] {
				continue
			}
			baseAllowOut = append(baseAllowOut, entry)
		}
		if len(baseAllowOut) == 0 {
			return OrderV2QualifyPins{}, errors.New("profile qualification allowlist has no non-fixture destination for builder and target guests")
		}
		pins.BaseAllowOut = baseAllowOut
	}
	if err := pins.validate(); err != nil {
		return OrderV2QualifyPins{}, err
	}
	return pins, nil
}

// validateV2VerificationConfigProfile cross-checks the dedicated role config
// against the shared read-only profile and the host queue assertions.
func validateV2VerificationConfigProfile(cfg OrderV2VerificationConfig, profile OrderV2Profile, expected QueueCheck) error {
	if profile.Project != cfg.Project {
		return errors.New("V2 verification project differs from the profile")
	}
	if cfg.Template != profile.Trial.Template || cfg.TimeoutSeconds != profile.Trial.TimeoutSeconds {
		return errors.New("V2 verification template contract differs from the profile")
	}
	// The verification role's allowlist mirrors the qualification/capture
	// guest list. Legacy profiles without the split fall back to trial.allow_out.
	left, right := slices.Clone(cfg.AllowOut), profile.QualificationAllowOut()
	slices.Sort(left)
	slices.Sort(right)
	if !slices.Equal(left, right) {
		return errors.New("V2 verification allowlist differs from the profile qualification allowlist")
	}
	pins, err := v2ProfileQualifyPins(profile)
	if err != nil {
		return fmt.Errorf("V2 verification profile pins: %w", err)
	}
	if err = pins.validate(); err != nil {
		return fmt.Errorf("V2 verification pins: %w", err)
	}
	if expected.queue != "" && cfg.Queue != expected.queue {
		return errors.New("V2 verification queue differs from the dedicated verification queue")
	}
	if expected.project != "" && cfg.Project != expected.project {
		return errors.New("V2 verification project differs from the expected project")
	}
	return nil
}

// QueueCheck names the host-derived identity assertions for one verification
// role configuration. Empty values skip only that assertion in unit helpers.
type QueueCheck struct {
	queue   string
	project string
}

// v2VerificationProfilePath resolves the profile source shared between the
// role config and the host config. Two different paths fail closed.
func v2VerificationProfilePath(cfg Config, role OrderV2VerificationConfig) (string, error) {
	main := strings.TrimSpace(cfg.Orders.V2ProfileFile)
	own := strings.TrimSpace(role.ProfileFile)
	switch {
	case main != "" && own != "":
		if main != own {
			return "", errors.New("V2 verification profile path differs from orders.v2_profile_file")
		}
		return own, nil
	case own != "":
		return own, nil
	case main != "":
		return main, nil
	default:
		return "", errors.New("V2 verification requires a V2 operator profile file")
	}
}

// v2VerificationForbidden checks the main factory configuration for every
// authority the verification role must not carry. Credential paths, policy,
// journal roots, trust keys, model/harness registries, gateway/proof sockets,
// lifecycle/evidence/forge/delivery capabilities and personal identity are all
// refused. The role's own Cube credentials stay in the dedicated role file.
func v2VerificationForbidden(c Config) error {
	o := c.Orders
	if o.PolicyFile != "" {
		return errors.New("V2 verification must not carry policy authority")
	}
	if o.KeyFile != "" || o.PermissionTokenFile != "" || o.PublicKey != "" {
		return errors.New("V2 verification must not carry signing, permission or proof credentials")
	}
	if o.Root != "" || o.AuditRoot != "" || len(o.Repositories) != 0 {
		return errors.New("V2 verification must not carry journal roots or policy enrollment")
	}
	if o.V2CommandSocket != "" || o.V2AdmissionSocket != "" || o.V2TrialSocket != "" || o.V2TrialRelay != "" {
		return errors.New("V2 verification must not carry coordinator gateway, admission or trial authority")
	}
	if o.Mode != "" && o.Mode != "disabled" {
		return errors.New("V2 verification must not carry V1 order authority")
	}
	if o.Queue != "" {
		return errors.New("V2 verification must not carry a V1 order worker queue")
	}
	if len(c.Harnesses) != 0 || len(c.Models) != 0 {
		return errors.New("V2 verification must not carry model or harness authority")
	}
	if c.Forge.Enabled || c.ForgeConnector.Enabled || c.ForgeConnector.GitHub.Enabled || c.ForgeConnector.CI.Enabled ||
		c.ForgeConnector.Outbox.Enabled || c.ForgeConnector.MergeExecutor.Enabled || c.ForgeConnector.RepositorySlug != "" {
		return errors.New("V2 verification must not carry forge or delivery authority")
	}
	if c.Lifecycle.Enabled || c.Evidence.Enabled || c.Evidence.SigningKeyFile != "" ||
		len(c.Evidence.PublicKeyFiles) != 0 || c.Evidence.VerificationKeyFile != "" {
		return errors.New("V2 verification must not carry lifecycle or evidence authority")
	}
	if c.Identity.Enabled || c.Identity.OperatorTokenFile != "" || c.Identity.PipelineTokenFile != "" ||
		c.Identity.ReadOnlyTokenFile != "" || c.Identity.AutomationSponsor != "" {
		return errors.New("V2 verification must not carry identity credentials")
	}
	if c.Chat.Teams.Enabled || c.Chat.Teams.CredentialFile != "" || c.Chat.Teams.InboundCredentialFile != "" ||
		c.Chat.Teams.SigningKeyFile != "" || c.Chat.Teams.LinksFile != "" {
		return errors.New("V2 verification must not carry gateway credentials")
	}
	for name, target := range c.Deploy {
		if target.Enabled || target.TokenFile != "" {
			return fmt.Errorf("V2 verification must not carry deploy authority (%s)", name)
		}
	}
	if c.Intake.Enabled || c.Intake.KeyFile != "" || c.Intake.Model != "" || c.Intake.ProgramPath != "" {
		return errors.New("V2 verification must not carry intake authority")
	}
	return nil
}

// LoadV2VerificationRole loads and cross-checks the dedicated verification
// worker config and its shared operator profile (no operator/provider/
// coordinator credentials; the optional bounded trial.identity test credential
// is the only exception). It is called at
// startup and before every verification activity.
func (c Config) LoadV2VerificationRole() (OrderV2VerificationConfig, OrderV2Profile, error) {
	if err := v2VerificationForbidden(c); err != nil {
		return OrderV2VerificationConfig{}, OrderV2Profile{}, err
	}
	row, err := V2ActivationRowFor(c.Orders.V2Mode)
	if err != nil {
		return OrderV2VerificationConfig{}, OrderV2Profile{}, err
	}
	if !row.Enabled {
		return OrderV2VerificationConfig{}, OrderV2Profile{}, errors.New("V2 work orders are disabled")
	}
	queues, err := c.V2Queues()
	if err != nil {
		return OrderV2VerificationConfig{}, OrderV2Profile{}, err
	}
	configFile := strings.TrimSpace(c.Orders.V2VerificationConfigFile)
	if configFile == "" {
		return OrderV2VerificationConfig{}, OrderV2Profile{}, errors.New("V2 verification worker requires orders.v2_verification_config_file")
	}
	role, err := LoadOrderV2VerificationConfig(configFile)
	if err != nil {
		return OrderV2VerificationConfig{}, OrderV2Profile{}, err
	}
	profilePath, err := v2VerificationProfilePath(c, role)
	if err != nil {
		return OrderV2VerificationConfig{}, OrderV2Profile{}, err
	}
	profile, err := LoadOrderV2Profile(profilePath)
	if err != nil {
		return OrderV2VerificationConfig{}, OrderV2Profile{}, err
	}
	if err = validateV2VerificationConfigProfile(role, profile, QueueCheck{queue: queues.Verification, project: profile.Project}); err != nil {
		return OrderV2VerificationConfig{}, OrderV2Profile{}, err
	}
	if expected := strings.TrimSpace(os.Getenv("ESF_EXPECT_ORDER_PROJECT")); expected != "" && expected != profile.Project {
		return OrderV2VerificationConfig{}, OrderV2Profile{}, errors.New("unexpected order project")
	}
	if expected := strings.TrimSpace(os.Getenv("ESF_EXPECT_V2_VERIFICATION_QUEUE")); expected != "" && expected != queues.Verification {
		return OrderV2VerificationConfig{}, OrderV2Profile{}, errors.New("unexpected V2 verification queue")
	}
	return role, profile, nil
}

// CubeConfig converts the minimal role config into the Cube provider config.
func (c OrderV2VerificationConfig) CubeConfig() cube.Config {
	templateID := c.Cube.TemplateID
	if templateID == "" {
		templateID = c.Template
	}
	return cube.Config{
		APIURL: c.Cube.APIURL, APIKey: c.Cube.APIKey, TemplateID: templateID,
		ProxyNodeIP: c.Cube.ProxyNodeIP, ProxyPortHTTP: c.Cube.ProxyPortHTTP,
		ProxyScheme: c.Cube.ProxyScheme, SandboxDomain: c.Cube.SandboxDomain,
	}
}
