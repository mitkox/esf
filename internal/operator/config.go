package operator

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/httpsecurity"
	"github.com/mitkox/esf/internal/secretfile"
)

const (
	// operatorRegistrySchema pins the owner-only operator registry document.
	operatorRegistrySchema = "esf/operator/registry/v1"

	gatewayConfigMaxBytes int64 = 256 << 10
	registryMaxBytes      int64 = 1 << 20
	consoleBearerMaxBytes int64 = 4 << 10
	gatewayTLSMaxBytes    int64 = 1 << 20

	defaultSessionTTL   = 30 * time.Minute
	defaultBootstrapTTL = 60 * time.Second
	maxSessionTTL       = 24 * time.Hour
	maxBootstrapTTL     = 10 * time.Minute

	// operatorGatewayTokenMin is the minimum console bearer length accepted.
	// httpsecurity.ValidServiceToken enforces the shared service token grammar.
	gatewayReadMaxLifetime = 60 * time.Second

	proofConfigMaxBytes int64 = 64 << 10
)

var (
	gatewayProjectPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,95}$`)
	gatewayOrderIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,95}$`)
	gatewayHeadPattern    = regexp.MustCompile(`^h2-[A-Za-z0-9_-]{24,64}$`)
	gatewayDigestPattern  = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	gatewayArtifactName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// Config is the owner-only local operator gateway configuration. Paths and
// policy facts are JSON fields; loaded private material stays unexported so it
// is never marshaled, logged or printed by a CLI command.
type Config struct {
	Project              string `json:"project"`
	ConsoleURL           string `json:"console_url"`
	ConsoleBearerFile    string `json:"console_bearer_file"`
	ListenAddress        string `json:"listen_address"`
	TLSCertFile          string `json:"tls_cert_file,omitempty"`
	TLSKeyFile           string `json:"tls_key_file,omitempty"`
	Socket               string `json:"socket"`
	OperatorGID          uint32 `json:"operator_gid"`
	OperatorRegistryFile string `json:"operator_registry_file"`
	CoordinatorSocket    string `json:"coordinator_socket"`
	IntakeKeyFile        string `json:"intake_key_file"`
	DecisionKeyFile      string `json:"decision_key_file"`
	ReadKeyFile          string `json:"read_key_file"`
	// TenantID, Team and ConversationID fill the policy envelope a local
	// operator action is signed for. They are optional for session/console-only
	// gateways and required before any signed operator action is emitted.
	TenantID            string `json:"tenant_id,omitempty"`
	Team                string `json:"team,omitempty"`
	Sponsor             string `json:"sponsor,omitempty"`
	ConversationID      string `json:"conversation_id,omitempty"`
	SessionTTLSeconds   int    `json:"session_ttl_seconds,omitempty"`
	BootstrapTTLSeconds int    `json:"bootstrap_ttl_seconds,omitempty"`
	// TrialSocket is the coordinator's private trial-check/control socket
	// under orders.hostSocketRoot/trial (for example
	// /run/esf-v2/trial/trial.sock). Optional; trial begin/end return
	// unavailable when empty.
	TrialSocket string `json:"trial_socket,omitempty"`
	// CoordinatorPublicKeyFile optionally pins the coordinator journal public
	// key so the gateway verifies the signed trial grant and viewer assertion
	// before serving the reviewer viewer.
	CoordinatorPublicKeyFile string `json:"coordinator_public_key_file,omitempty"`
	// TrialRelayCAFile optionally supplies the private CA bundle used when
	// the gateway dials the non-loopback TLS trial relay.
	TrialRelayCAFile string `json:"trial_relay_ca_file,omitempty"`

	loaded          bool
	consoleURL      *url.URL
	consoleToken    string
	registry        operatorRegistry
	intakeKey       ed25519.PrivateKey
	decisionKey     ed25519.PrivateKey
	readKey         ed25519.PrivateKey
	tlsConfig       *tls.Config
	sessionTTL      time.Duration
	bootstrapTTL    time.Duration
	coordinatorPub  ed25519.PublicKey
	trialRelayRoots *x509.CertPool
}

// LoadConfig reads and validates one owner-only gateway config file and every
// file it names: operator registry, console bearer, signing keys and optional
// TLS material. World-readable or symlinked files, a non-private socket
// directory, a missing project or key, or a registry entry for another project
// fail closed before any listener is opened.
func LoadConfig(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" || strings.TrimSpace(path) != path {
		return nil, errors.New("operator gateway config path is required")
	}
	raw, err := secretfile.Read(path, gatewayConfigMaxBytes)
	if err != nil {
		return nil, fmt.Errorf("operator gateway config: %w", err)
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(raw, &fields); err != nil {
		return nil, errors.New("invalid operator gateway config: expected a JSON object")
	}
	for _, required := range []string{
		"project", "console_url", "console_bearer_file", "listen_address",
		"socket", "operator_gid", "operator_registry_file", "coordinator_socket",
		"intake_key_file", "decision_key_file", "read_key_file",
	} {
		value, present := fields[required]
		if !present || len(value) == 0 || string(value) == "null" {
			return nil, fmt.Errorf("operator gateway config is missing %s", required)
		}
	}
	var cfg Config
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&cfg); err != nil {
		return nil, errors.New("invalid operator gateway config fields")
	}
	if err = ensureJSONEnd(decoder); err != nil {
		return nil, errors.New("invalid operator gateway config: trailing data")
	}
	if err = cfg.load(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func ensureJSONEnd(decoder *json.Decoder) error {
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("unexpected trailing data")
	}
	return nil
}

func (c *Config) load() error {
	if !gatewayProjectPattern.MatchString(c.Project) {
		return errors.New("operator gateway config needs a valid project")
	}
	if err := c.loadConsole(); err != nil {
		return err
	}
	if err := c.loadListen(); err != nil {
		return err
	}
	if err := validateOperatorSocketPath(c.Socket); err != nil {
		return err
	}
	if err := validateCoordinatorSocketPath(c.CoordinatorSocket); err != nil {
		return err
	}
	if c.TrialSocket != "" {
		if err := validateCoordinatorSocketPath(c.TrialSocket); err != nil {
			return fmt.Errorf("operator gateway trial_socket: %w", err)
		}
		if strings.TrimSpace(c.CoordinatorPublicKeyFile) == "" {
			return errors.New("operator gateway trial_socket requires coordinator_public_key_file")
		}
	}
	if err := c.loadTrialTrust(); err != nil {
		return err
	}
	if err := c.loadRegistry(); err != nil {
		return err
	}
	if err := c.loadKeys(); err != nil {
		return err
	}
	for name, value := range map[string]string{
		"tenant_id": c.TenantID, "team": c.Team, "sponsor": c.Sponsor, "conversation_id": c.ConversationID,
	} {
		if value == "" {
			continue
		}
		if strings.TrimSpace(value) != value || !validPerson(value) {
			return fmt.Errorf("operator gateway %s is invalid", name)
		}
	}
	c.sessionTTL = defaultSessionTTL
	if c.SessionTTLSeconds != 0 {
		if c.SessionTTLSeconds < 1 || c.SessionTTLSeconds > int(maxSessionTTL/time.Second) {
			return errors.New("operator gateway session_ttl_seconds is outside the allowed range")
		}
		c.sessionTTL = time.Duration(c.SessionTTLSeconds) * time.Second
	}
	c.bootstrapTTL = defaultBootstrapTTL
	if c.BootstrapTTLSeconds != 0 {
		if c.BootstrapTTLSeconds < 1 || c.BootstrapTTLSeconds > int(maxBootstrapTTL/time.Second) {
			return errors.New("operator gateway bootstrap_ttl_seconds is outside the allowed range")
		}
		c.bootstrapTTL = time.Duration(c.BootstrapTTLSeconds) * time.Second
	}
	c.loaded = true
	return nil
}

func (c *Config) loadConsole() error {
	if strings.TrimSpace(c.ConsoleURL) == "" {
		return errors.New("operator gateway config needs a console URL")
	}
	parsed, err := url.Parse(c.ConsoleURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" ||
		(parsed.Path != "" && parsed.Path != "/") || strings.TrimSpace(c.ConsoleURL) != c.ConsoleURL {
		return errors.New("operator gateway console URL is invalid")
	}
	switch parsed.Scheme {
	case "https":
	case "http":
		if !loopbackHost(parsed.Hostname()) {
			return errors.New("operator gateway console URL must use HTTPS unless it is loopback")
		}
	default:
		return errors.New("operator gateway console URL must use HTTP or HTTPS")
	}
	parsed.Path = strings.TrimSuffix(parsed.Path, "/")
	c.consoleURL = parsed
	if strings.TrimSpace(c.ConsoleBearerFile) == "" {
		return errors.New("operator gateway config needs a console bearer file")
	}
	token, err := secretfile.Read(c.ConsoleBearerFile, consoleBearerMaxBytes)
	if err != nil {
		return fmt.Errorf("operator gateway console bearer: %w", err)
	}
	tokenText := strings.TrimSpace(string(token))
	if !httpsecurity.ValidServiceToken(tokenText) {
		return errors.New("operator gateway console bearer is unusable")
	}
	c.consoleToken = tokenText
	return nil
}

func (c *Config) loadListen() error {
	if strings.TrimSpace(c.ListenAddress) == "" || strings.TrimSpace(c.ListenAddress) != c.ListenAddress {
		return errors.New("operator gateway config needs a listen address")
	}
	certSet := strings.TrimSpace(c.TLSCertFile) != ""
	keySet := strings.TrimSpace(c.TLSKeyFile) != ""
	if certSet != keySet {
		return errors.New("operator gateway TLS needs both a certificate and a key file")
	}
	if err := httpsecurity.ValidateListen(c.ListenAddress, certSet && keySet); err != nil {
		return fmt.Errorf("operator gateway listen address: %w", err)
	}
	if !certSet {
		return nil
	}
	certPEM, err := secretfile.Read(c.TLSCertFile, gatewayTLSMaxBytes)
	if err != nil {
		return fmt.Errorf("operator gateway TLS certificate: %w", err)
	}
	keyPEM, err := secretfile.Read(c.TLSKeyFile, gatewayTLSMaxBytes)
	if err != nil {
		return fmt.Errorf("operator gateway TLS key: %w", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return errors.New("operator gateway TLS certificate and key are unusable")
	}
	c.tlsConfig = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	return nil
}

func (c *Config) loadTrialTrust() error {
	if c.CoordinatorPublicKeyFile != "" {
		if info, statErr := os.Lstat(c.CoordinatorPublicKeyFile); statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return errors.New("operator gateway coordinator public key file must be an owner-only regular file")
		}
		keys, err := evidence.LoadPublicKeys(c.CoordinatorPublicKeyFile)
		if err != nil || len(keys) != 1 || len(keys[0]) != ed25519.PublicKeySize {
			return errors.New("operator gateway coordinator public key is unusable")
		}
		c.coordinatorPub = ed25519.PublicKey(append([]byte(nil), keys[0]...))
	}
	if c.TrialRelayCAFile != "" {
		raw, err := secretfile.Read(c.TrialRelayCAFile, 1<<20)
		if err != nil {
			return errors.New("operator gateway trial relay CA file is unreadable")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(raw) {
			return errors.New("operator gateway trial relay CA file has no certificates")
		}
		c.trialRelayRoots = pool
	}
	return nil
}

func (c *Config) loadRegistry() error {
	if strings.TrimSpace(c.OperatorRegistryFile) == "" {
		return errors.New("operator gateway config needs an operator registry file")
	}
	raw, err := secretfile.Read(c.OperatorRegistryFile, registryMaxBytes)
	if err != nil {
		return fmt.Errorf("operator registry: %w", err)
	}
	var envelope struct {
		Schema     string            `json:"schema"`
		Principals []json.RawMessage `json:"principals"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&envelope); err != nil {
		return errors.New("invalid operator registry")
	}
	if err = ensureJSONEnd(decoder); err != nil {
		return errors.New("invalid operator registry: trailing data")
	}
	if envelope.Schema != operatorRegistrySchema {
		return errors.New("operator registry schema is unsupported")
	}
	if len(envelope.Principals) == 0 || len(envelope.Principals) > 1024 {
		return errors.New("operator registry needs one or more principals")
	}
	doc := OperatorRegistry{Schema: envelope.Schema}
	for _, rawPrincipal := range envelope.Principals {
		var fields map[string]json.RawMessage
		if json.Unmarshal(rawPrincipal, &fields) != nil {
			return errors.New("invalid operator registry principal")
		}
		for _, required := range []string{"uid", "person", "project", "roles"} {
			if value, present := fields[required]; !present || len(value) == 0 || string(value) == "null" {
				return errors.New("operator registry principal is missing " + required)
			}
		}
		var principal OperatorPrincipal
		principalDecoder := json.NewDecoder(bytes.NewReader(rawPrincipal))
		principalDecoder.DisallowUnknownFields()
		if err := principalDecoder.Decode(&principal); err != nil {
			return errors.New("invalid operator registry principal fields")
		}
		doc.Principals = append(doc.Principals, principal)
	}
	registry, err := newOperatorRegistry(doc, c.Project)
	if err != nil {
		return err
	}
	c.registry = registry
	return nil
}

func newOperatorRegistry(doc OperatorRegistry, project string) (operatorRegistry, error) {
	registry := operatorRegistry{byUID: map[uint32]OperatorPrincipal{}}
	if doc.Schema != operatorRegistrySchema {
		return operatorRegistry{}, errors.New("operator registry schema is unsupported")
	}
	if len(doc.Principals) == 0 || len(doc.Principals) > 1024 {
		return operatorRegistry{}, errors.New("operator registry needs one or more principals")
	}
	seenPeople := map[string]bool{}
	for _, principal := range doc.Principals {
		if _, duplicate := registry.byUID[principal.UID]; duplicate {
			return operatorRegistry{}, errors.New("operator registry maps one UID to more than one principal")
		}
		if !validPerson(principal.Person) {
			return operatorRegistry{}, errors.New("operator registry principal has an invalid person")
		}
		if principal.TeamsUserID != "" &&
			(strings.TrimSpace(principal.TeamsUserID) != principal.TeamsUserID || !validPerson(principal.TeamsUserID)) {
			return operatorRegistry{}, errors.New("operator registry principal has an invalid Teams identity")
		}
		if seenPeople[principal.Person] {
			return operatorRegistry{}, errors.New("operator registry maps one person to more than one principal")
		}
		if principal.Project != project {
			return operatorRegistry{}, errors.New("operator registry principal names another project")
		}
		if len(principal.Roles) == 0 || len(principal.Roles) > 4 {
			return operatorRegistry{}, errors.New("operator registry principal needs one or more role classes")
		}
		seenRoles := map[string]bool{}
		for _, role := range principal.Roles {
			if !validReadRole(role) || seenRoles[role] {
				return operatorRegistry{}, errors.New("operator registry principal has an invalid or repeated role class")
			}
			seenRoles[role] = true
		}
		principal.Roles = append([]string(nil), principal.Roles...)
		registry.byUID[principal.UID] = principal
		seenPeople[principal.Person] = true
	}
	return registry, nil
}

func (c *Config) loadKeys() error {
	for label, path := range map[string]string{
		"intake": c.IntakeKeyFile, "decision": c.DecisionKeyFile, "read": c.ReadKeyFile,
	} {
		if strings.TrimSpace(path) == "" {
			return fmt.Errorf("operator gateway config needs an owner-only %s key file", label)
		}
	}
	var err error
	if c.intakeKey, err = loadGatewayKey(c.IntakeKeyFile, "intake"); err != nil {
		return err
	}
	if c.decisionKey, err = loadGatewayKey(c.DecisionKeyFile, "decision"); err != nil {
		return err
	}
	if c.readKey, err = loadGatewayKey(c.ReadKeyFile, "read"); err != nil {
		return err
	}
	intakePub := c.intakeKey.Public().(ed25519.PublicKey)
	decisionPub := c.decisionKey.Public().(ed25519.PublicKey)
	readPub := c.readKey.Public().(ed25519.PublicKey)
	if bytes.Equal(intakePub, decisionPub) || bytes.Equal(intakePub, readPub) || bytes.Equal(decisionPub, readPub) {
		return errors.New("operator gateway intake, decision and read keys must be distinct")
	}
	return nil
}

func loadGatewayKey(path, label string) (ed25519.PrivateKey, error) {
	if strings.TrimSpace(path) == "" || strings.TrimSpace(path) != path {
		return nil, fmt.Errorf("operator gateway %s key file is required", label)
	}
	key, err := evidence.LoadSigningKey(path)
	if err != nil {
		return nil, fmt.Errorf("operator gateway %s key: %w", label, err)
	}
	return key, nil
}

// validateOperatorSocketPath requires an absolute canonical socket path in a
// directory that is not world-accessible or group-writable. Group read/traverse
// access is allowed because the human operator socket is group-owned; the
// kernel peer check and registry still authenticate every connection.
func validateOperatorSocketPath(socket string) error {
	if socket == "" {
		return errors.New("operator gateway config needs an operator socket path")
	}
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return errors.New("operator socket must be an absolute canonical path")
	}
	dir := filepath.Dir(socket)
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir {
		return errors.New("operator socket needs a canonical directory")
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0007 != 0 || info.Mode().Perm()&0020 != 0 {
		return errors.New("operator socket needs a private directory")
	}
	if _, err := os.Lstat(socket); !errors.Is(err, os.ErrNotExist) {
		return errors.New("operator socket path already exists")
	}
	return nil
}

// validateCoordinatorSocketPath validates the private coordinator command
// socket path the gateway will use for signed service operations. The
// coordinator owns the socket; the gateway only checks the shared layout.
func validateCoordinatorSocketPath(socket string) error {
	if strings.TrimSpace(socket) == "" {
		return errors.New("operator gateway config needs a coordinator command socket path")
	}
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return errors.New("coordinator command socket must be an absolute canonical path")
	}
	dir := filepath.Dir(socket)
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir {
		return errors.New("coordinator command socket needs a canonical directory")
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("coordinator command socket needs a private directory")
	}
	return nil
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(strings.TrimSpace(host), "[]"))
	return ip != nil && ip.IsLoopback()
}

// String redacts every private or path field so formatting a Config by
// accident cannot print the console bearer or key paths.
func (c Config) String() string {
	return "operator.Config{project=" + c.Project + "}"
}

// LogValue keeps the same allowlist when a Config is passed to slog.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(slog.String("project", c.Project))
}

// ProofConfig is the owner-only local proof service configuration. The proof
// private key is loaded into unexported state and is never marshaled, logged
// or printed by a CLI command. The service reads the V2 journal and audit
// roots without a journal signing key.
type ProofConfig struct {
	Project       string `json:"project"`
	PolicyFile    string `json:"policy_file"`
	PublicKeyFile string `json:"public_key_file"`
	JournalRoot   string `json:"journal_root"`
	AuditRoot     string `json:"audit_root"`
	ProofKeyFile  string `json:"proof_key_file"`
	Socket        string `json:"socket"`
	ProfileFile   string `json:"profile_file,omitempty"`

	loaded   bool
	proofKey ed25519.PrivateKey
	reader   factory.V2ProofReaderConfig
}

// LoadProofConfig reads and validates one owner-only proof service config
// file, its proof private key, the order policy, the trusted journal public
// key and the read-only V2 journal roots. The policy must explicitly select
// the dedicated proof key mode with a proof key distinct from the read key and
// matching the loaded proof key file. Missing, mismatched, legacy-read or
// malformed settings fail closed before any listener opens.
func LoadProofConfig(path string) (*ProofConfig, error) {
	if strings.TrimSpace(path) == "" || strings.TrimSpace(path) != path {
		return nil, errors.New("proof service config path is required")
	}
	raw, err := secretfile.Read(path, proofConfigMaxBytes)
	if err != nil {
		return nil, fmt.Errorf("proof service config: %w", err)
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(raw, &fields); err != nil {
		return nil, errors.New("invalid proof service config: expected a JSON object")
	}
	for _, required := range []string{
		"project", "policy_file", "public_key_file", "journal_root",
		"audit_root", "proof_key_file", "socket",
	} {
		value, present := fields[required]
		if !present || len(value) == 0 || string(value) == "null" {
			return nil, fmt.Errorf("proof service config is missing %s", required)
		}
	}
	var cfg ProofConfig
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&cfg); err != nil {
		return nil, errors.New("invalid proof service config fields")
	}
	if err = ensureJSONEnd(decoder); err != nil {
		return nil, errors.New("invalid proof service config: trailing data")
	}
	if err = cfg.load(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *ProofConfig) load() error {
	if !gatewayProjectPattern.MatchString(c.Project) {
		return errors.New("proof service config needs a valid project")
	}
	if err := validateProofSocketPath(c.Socket); err != nil {
		return err
	}
	key, err := evidence.LoadSigningKey(c.ProofKeyFile)
	if err != nil {
		return fmt.Errorf("proof service key: %w", err)
	}
	public, ok := key.Public().(ed25519.PublicKey)
	if !ok || len(public) != ed25519.PublicKeySize {
		return errors.New("proof service key is unusable")
	}
	reader := factory.V2ProofReaderConfig{
		Project: c.Project, PolicyFile: c.PolicyFile, PublicKeyFile: c.PublicKeyFile,
		JournalRoot: c.JournalRoot, AuditRoot: c.AuditRoot, ProfileFile: c.ProfileFile,
	}
	desk, err := factory.OpenV2ProofDesk(reader)
	if err != nil {
		return fmt.Errorf("proof service reader: %w", err)
	}
	policy := desk.Policy()
	if err = policy.ValidateDedicatedProofPolicy(); err != nil {
		return fmt.Errorf("proof service policy: %w", err)
	}
	proofKey, err := policy.Approvals.ProofVerificationKey(policy.ReadPublicKey)
	if err != nil {
		return fmt.Errorf("proof service policy: %w", err)
	}
	if !proofKey.Equal(public) {
		return errors.New("proof service key file does not match the policy proof key")
	}
	c.proofKey = key
	c.reader = reader
	c.loaded = true
	return nil
}

// validateProofSocketPath requires an absolute canonical socket path in an
// owner-only canonical directory. The proof socket is restricted to the
// coordinator's own service UID, so no group or world access is allowed.
func validateProofSocketPath(socket string) error {
	if socket == "" {
		return errors.New("proof service config needs a socket path")
	}
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return errors.New("proof socket must be an absolute canonical path")
	}
	dir := filepath.Dir(socket)
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir {
		return errors.New("proof socket needs a canonical directory")
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("proof socket needs a private directory")
	}
	if _, err := os.Lstat(socket); !errors.Is(err, os.ErrNotExist) {
		return errors.New("proof socket path already exists")
	}
	return nil
}

// String redacts every private or path field so formatting a ProofConfig by
// accident cannot print key paths or policy material.
func (c ProofConfig) String() string {
	return "operator.ProofConfig{project=" + c.Project + "}"
}

// LogValue keeps the same allowlist when a ProofConfig is passed to slog.
func (c ProofConfig) LogValue() slog.Value {
	return slog.GroupValue(slog.String("project", c.Project))
}
