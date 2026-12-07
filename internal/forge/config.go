package forge

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/httpsecurity"
	"github.com/mitkox/esf/internal/secretfile"
	"github.com/mitkox/esf/internal/tomlx"
)

// Config is the operator's forge connector configuration. It is disabled by
// default, and a disabled section validates nothing and reads no file.
type Config struct {
	// Enabled turns the forge intake on. It requires the lifecycle workflow to
	// be enabled as well, because intake starts a lifecycle workflow.
	Enabled bool `toml:"enabled"`
	// Webhook is the signed ingress.
	Webhook WebhookConfig `toml:"webhook"`
	// Mapping resolves every execution resource for a work item. No payload
	// field can select one.
	Mapping Mapping `toml:"mapping"`
	// Sources are the configured provider adapters keyed by source name.
	Sources map[string]SourceConfig `toml:"sources"`
}

// WebhookConfig is the signed ingress configuration.
type WebhookConfig struct {
	// Source is the configured source key whose adapter resolves actors. The
	// listener serves exactly one source; a request cannot select another.
	Source string `toml:"source"`
	// Bind is the listener host:port. A non-loopback bind requires TLS.
	Bind string `toml:"bind"`
	// SecretFile is the HMAC key file. It is read through the shared private
	// file reader and is never printed.
	SecretFile string `toml:"secret_file"`
	// TLS requires TLS on the listener.
	TLS bool `toml:"tls"`
	// TLSCertFile and TLSKeyFile are the certificate pair when TLS is enabled.
	TLSCertFile string `toml:"tls_cert_file"`
	TLSKeyFile  string `toml:"tls_key_file"`
	// ReplayWindow bounds how old or future-dated a signed timestamp may be.
	ReplayWindow tomlx.Duration `toml:"replay_window"`
	// MaxBodyBytes caps the raw webhook body before decode.
	MaxBodyBytes int64 `toml:"max_body_bytes"`
	// RequestsPerMinute bounds one source's request rate.
	RequestsPerMinute int `toml:"requests_per_minute"`
	// ReadOnlyCloneCredentialFile is a read-only credential used only for
	// private repository preparation. It is deliberately separate from any
	// merge or deploy credential and is never staged into a sandbox.
	ReadOnlyCloneCredentialFile string `toml:"read_only_clone_credential_file"`
}

// DefaultConfig returns the disabled operator defaults.
func DefaultConfig() Config {
	return Config{
		Enabled: false,
		Webhook: WebhookConfig{
			Bind:              "127.0.0.1:8090",
			ReplayWindow:      tomlx.FromStd(DefaultWebhookReplayWindow),
			MaxBodyBytes:      DefaultWebhookMaxBodyBytes,
			RequestsPerMinute: DefaultWebhookRequestsPerMin,
		},
		Sources: map[string]SourceConfig{},
	}
}

// Validate checks a forge section. A disabled section is always valid and
// reads no secret file, so an upgrade that keeps forge intake off cannot fail
// on settings it does not use.
func (c Config) Validate() error {
	if !c.Enabled {
		return nil
	}
	var problems []string
	if err := c.Webhook.validate(); err != nil {
		problems = append(problems, err.Error())
	}
	if err := c.Mapping.Validate(); err != nil {
		problems = append(problems, err.Error())
	}
	if len(c.Sources) == 0 {
		problems = append(problems, "sources: at least one source key is required")
	}
	for name, source := range c.Sources {
		if err := source.validate(name); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if source := strings.TrimSpace(c.Webhook.Source); source != "" {
		if _, ok := c.Sources[source]; !ok {
			problems = append(problems, fmt.Sprintf("webhook.source %q is not a configured source key", source))
		}
	}
	if len(problems) > 0 {
		return errors.New("forge: " + strings.Join(problems, "; "))
	}
	return nil
}

func (w WebhookConfig) validate() error {
	var problems []string
	if strings.TrimSpace(w.Source) == "" {
		problems = append(problems, "webhook.source is required")
	}
	if strings.TrimSpace(w.Bind) == "" {
		problems = append(problems, "webhook.bind is required")
	} else if err := ValidateWebhookListen(w.Bind, w.TLS); err != nil {
		problems = append(problems, "webhook.bind: "+err.Error())
	}
	if strings.TrimSpace(w.SecretFile) == "" {
		problems = append(problems, "webhook.secret_file is required")
	} else if _, err := LoadWebhookSecret(w.SecretFile); err != nil {
		problems = append(problems, "webhook.secret_file: "+err.Error())
	}
	if w.TLS {
		// The certificate pair is loaded through the same shared loader used to
		// serve TLS: the private key must be an owner-only file (no symlink),
		// the pair must parse together, and the certificate must be current.
		certFile := strings.TrimSpace(w.TLSCertFile)
		keyFile := strings.TrimSpace(w.TLSKeyFile)
		var pairProblems []string
		for _, pair := range [][2]string{{"webhook.tls_cert_file", certFile}, {"webhook.tls_key_file", keyFile}} {
			field, path := pair[0], pair[1]
			if path == "" {
				pairProblems = append(pairProblems, field+" is required when tls = true")
				continue
			}
			if !filepath.IsAbs(path) {
				pairProblems = append(pairProblems, field+" must be an absolute path")
			}
		}
		if len(pairProblems) == 0 {
			if _, err := httpsecurity.LoadTLSConfig(certFile, keyFile); err != nil {
				pairProblems = append(pairProblems, "webhook.tls_cert_file/webhook.tls_key_file: "+err.Error())
			}
		}
		problems = append(problems, pairProblems...)
	} else if strings.TrimSpace(w.TLSCertFile) != "" || strings.TrimSpace(w.TLSKeyFile) != "" {
		problems = append(problems, "webhook.tls_cert_file and webhook.tls_key_file require tls = true")
	}
	window := w.ReplayWindow.Std()
	if window < time.Second || window > time.Hour {
		problems = append(problems, "webhook.replay_window must be between 1s and 1h")
	}
	if w.MaxBodyBytes < 1024 || w.MaxBodyBytes > MaxWebhookBodyBytes {
		problems = append(problems, fmt.Sprintf("webhook.max_body_bytes must be between 1024 and %d", MaxWebhookBodyBytes))
	}
	if w.RequestsPerMinute < 1 || w.RequestsPerMinute > 100000 {
		problems = append(problems, "webhook.requests_per_minute must be between 1 and 100000")
	}
	if clone := strings.TrimSpace(w.ReadOnlyCloneCredentialFile); clone != "" {
		if seen, _ := LoadReadOnlyCloneCredential(clone); !seen.Configured() {
			problems = append(problems, "webhook.read_only_clone_credential_file must be a readable owner-only file")
		}
		if filepath.Clean(clone) == filepath.Clean(strings.TrimSpace(w.SecretFile)) {
			problems = append(problems, "webhook.read_only_clone_credential_file must differ from webhook.secret_file")
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func (s SourceConfig) validate(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("sources: source key is required")
	}
	if strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return fmt.Errorf("sources.%s: source key must be a plain name", name)
	}
	if strings.TrimSpace(s.Kind) == "" {
		return fmt.Errorf("sources.%s: kind is required", name)
	}
	if path := strings.TrimSpace(s.APIKeyFile); path != "" {
		if !filepath.IsAbs(path) {
			return fmt.Errorf("sources.%s: api_key_file must be an absolute path", name)
		}
		if _, err := secretfile.Read(path, maxForgeSecretBytes); err != nil {
			return fmt.Errorf("sources.%s: api_key_file: %w", name, err)
		}
	}
	if _, err := ValidateSelectorValue("repository_permission", defaultPermission(s.RepositoryPermission)); err != nil {
		return fmt.Errorf("sources.%s: %w", name, err)
	}
	return nil
}

func defaultPermission(permission string) string {
	if strings.TrimSpace(permission) == "" {
		return "write"
	}
	return permission
}

const maxForgeSecretBytes int64 = 4096

// LoadWebhookSecret reads the HMAC key through the shared bounded, owner-only
// reader. The value is returned to the caller and is never stored on Config.
func LoadWebhookSecret(path string) ([]byte, error) {
	body, err := readForgeSecret(path, "webhook secret")
	if err != nil {
		return nil, err
	}
	secret := strings.TrimSpace(string(body))
	if len(secret) < httpsecurity.ServiceTokenMinLength {
		return nil, fmt.Errorf("webhook secret must be at least %d bytes", httpsecurity.ServiceTokenMinLength)
	}
	if strings.ContainsAny(secret, " \t\r\n") {
		return nil, errors.New("webhook secret must not contain whitespace")
	}
	return []byte(secret), nil
}

// readForgeSecret is the single private-file path for forge secrets.
func readForgeSecret(path, field string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%s file path is required", field)
	}
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%s file path must be absolute", field)
	}
	body, err := secretfile.Read(path, maxForgeSecretBytes)
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil, fmt.Errorf("%s file is empty", field)
	}
	return body, nil
}

// SecretStatus reports whether the webhook secret is configured and loadable,
// without returning its value.
type SecretStatus struct {
	Configured bool
	Valid      bool
	Problem    string
}

// WebhookSecretStatus reports the configured webhook secret's state safely for
// operator output.
func (c Config) WebhookSecretStatus() SecretStatus {
	status := SecretStatus{Configured: strings.TrimSpace(c.Webhook.SecretFile) != ""}
	if !status.Configured {
		return status
	}
	if _, err := LoadWebhookSecret(c.Webhook.SecretFile); err != nil {
		status.Problem = err.Error()
		return status
	}
	status.Valid = true
	return status
}

// CloneCredentialStatus reports the configured read-only clone credential's
// state without returning its value.
func (c Config) CloneCredentialStatus() SecretStatus {
	path := strings.TrimSpace(c.Webhook.ReadOnlyCloneCredentialFile)
	status := SecretStatus{Configured: path != ""}
	if !status.Configured {
		return status
	}
	if _, err := LoadReadOnlyCloneCredential(path); err != nil {
		status.Problem = err.Error()
		return status
	}
	status.Valid = true
	return status
}
