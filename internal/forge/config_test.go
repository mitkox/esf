package forge

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/tomlx"
)

func writeSecretFile(t *testing.T, dir, name, value string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(value+"\n"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}
	return path
}

// writeTLSKeyPairAt writes a self-signed certificate and its owner-only key
// valid for the given window.
func writeTLSKeyPairAt(t *testing.T, dir string, notBefore, notAfter time.Time) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "forge-webhook-test"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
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
	certPath = filepath.Join(dir, "tls.crt")
	keyPath = filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func writeTLSKeyPair(t *testing.T, dir string) (certPath, keyPath string) {
	t.Helper()
	return writeTLSKeyPairAt(t, dir, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
}

func validForgeConfig(t *testing.T) Config {
	t.Helper()
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Webhook.Source = "github"
	cfg.Webhook.Bind = "127.0.0.1:8090"
	cfg.Webhook.SecretFile = writeSecretFile(t, dir, "webhook.secret", strings.Repeat("s", 32))
	cfg.Webhook.ReplayWindow = tomlx.FromStd(5 * time.Minute)
	cfg.Webhook.MaxBodyBytes = 1 << 16
	cfg.Webhook.RequestsPerMinute = 30
	cfg.Mapping = Mapping{
		Repository:          "https://github.com/acme/service",
		BaseBranch:          "main",
		Revision:            "abc123",
		Harness:             "opencode2",
		VerificationProfile: "default",
		Scope:               "default",
		DeployTarget:        "staging",
		Environment:         "staging",
		RiskPolicy:          "default",
		Sponsor:             "platform-owner@example.org",
	}
	cfg.Sources = map[string]SourceConfig{"github": {Kind: "github"}}
	return cfg
}

func TestForgeConfigIsDisabledByDefaultAndReadsNoFiles(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Enabled {
		t.Fatal("forge intake must be disabled by default")
	}
	// Even an impossible secret path must not be read while disabled.
	cfg.Webhook.SecretFile = "/nonexistent/forge-secret"
	cfg.Mapping = Mapping{}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a disabled forge section must not validate its settings: %v", err)
	}
}

func TestForgeConfigValidation(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Config, string)
		wantErr string
	}{
		{"valid", func(*Config, string) {}, ""},
		{"loopback plaintext is allowed", func(c *Config, _ string) { c.Webhook.Bind = "127.0.0.1:8091" }, ""},
		{"non-loopback plaintext refused", func(c *Config, _ string) { c.Webhook.Bind = "0.0.0.0:8090" }, "TLS"},
		{"non-loopback TLS allowed", func(c *Config, dir string) {
			c.Webhook.TLS = true
			c.Webhook.TLSCertFile, c.Webhook.TLSKeyFile = writeTLSKeyPair(t, dir)
		}, ""},
		{"tls files without tls", func(c *Config, dir string) {
			c.Webhook.TLSCertFile = writeSecretFile(t, dir, "tls.crt", "cert")
		}, "tls = true"},
		{"missing secret", func(c *Config, _ string) { c.Webhook.SecretFile = "" }, "secret_file"},
		{"missing secret file", func(c *Config, _ string) { c.Webhook.SecretFile = "/nonexistent/secret" }, "secret_file"},
		{"short secret", func(c *Config, dir string) {
			c.Webhook.SecretFile = writeSecretFile(t, dir, "short.secret", "short")
		}, "at least"},
		{"missing mapping repository", func(c *Config, _ string) { c.Mapping.Repository = "" }, "repository"},
		{"missing sponsor", func(c *Config, _ string) { c.Mapping.Sponsor = "" }, "sponsor"},
		{"missing source key", func(c *Config, _ string) { c.Sources = nil }, "source"},
		{"webhook source not configured", func(c *Config, _ string) { c.Webhook.Source = "gitlab" }, "not a configured source"},
		{"bad replay window", func(c *Config, _ string) { c.Webhook.ReplayWindow = tomlx.FromStd(time.Millisecond) }, "replay_window"},
		{"bad body cap", func(c *Config, _ string) { c.Webhook.MaxBodyBytes = 10 }, "max_body_bytes"},
		{"bad rate", func(c *Config, _ string) { c.Webhook.RequestsPerMinute = 0 }, "requests_per_minute"},
		{"clone credential same as webhook secret", func(c *Config, _ string) {
			c.Webhook.ReadOnlyCloneCredentialFile = c.Webhook.SecretFile
		}, "differ"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			cfg := validForgeConfig(t)
			dir := t.TempDir()
			tc.mutate(&cfg, dir)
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
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantErr)) {
				t.Fatalf("error %q does not mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestWebhookSecretStatusNeverReturnsTheValue(t *testing.T) {
	cfg := validForgeConfig(t)
	secret, err := LoadWebhookSecret(cfg.Webhook.SecretFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(secret) != 32 {
		t.Fatalf("secret length = %d", len(secret))
	}
	status := cfg.WebhookSecretStatus()
	if !status.Configured || !status.Valid || status.Problem != "" {
		t.Fatalf("status = %+v", status)
	}
	if strings.Contains(status.Problem, strings.TrimSpace(string(secret))) {
		t.Fatal("secret status leaked the secret value")
	}
}

// TestForgeConfigValidatesTLSMaterialThroughSharedLoader proves the webhook TLS
// settings go through httpsecurity.LoadTLSConfig rather than a bare os.Stat:
// the private key is an owner-only non-symlink file, the pair must parse
// together, and the certificate must be current.
func TestForgeConfigValidatesTLSMaterialThroughSharedLoader(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(t *testing.T, dir string, cfg *Config)
		want   string
	}{
		{
			name: "pair must parse",
			mutate: func(t *testing.T, dir string, cfg *Config) {
				cfg.Webhook.TLSCertFile = writeSecretFile(t, dir, "bad.crt", "not a certificate")
				cfg.Webhook.TLSKeyFile = writeSecretFile(t, dir, "bad.key", "not a key")
			},
			want: "TLS",
		},
		{
			name: "private key must be owner-only",
			mutate: func(t *testing.T, dir string, cfg *Config) {
				certPath, keyPath := writeTLSKeyPair(t, dir)
				if err := os.Chmod(keyPath, 0o644); err != nil {
					t.Fatal(err)
				}
				cfg.Webhook.TLSCertFile = certPath
				cfg.Webhook.TLSKeyFile = keyPath
			},
			want: "private key",
		},
		{
			name: "private key must not be a symlink",
			mutate: func(t *testing.T, dir string, cfg *Config) {
				certPath, keyPath := writeTLSKeyPair(t, dir)
				linkPath := filepath.Join(dir, "tls-link.key")
				if err := os.Symlink(keyPath, linkPath); err != nil {
					t.Fatal(err)
				}
				cfg.Webhook.TLSCertFile = certPath
				cfg.Webhook.TLSKeyFile = linkPath
			},
			want: "symlink",
		},
		{
			name: "certificate and key must match",
			mutate: func(t *testing.T, _ string, cfg *Config) {
				certPath, _ := writeTLSKeyPair(t, t.TempDir())
				_, otherKey := writeTLSKeyPair(t, t.TempDir())
				cfg.Webhook.TLSCertFile = certPath
				cfg.Webhook.TLSKeyFile = otherKey
			},
			want: "TLS",
		},
		{
			name: "certificate must be current",
			mutate: func(t *testing.T, dir string, cfg *Config) {
				certPath, keyPath := writeTLSKeyPairAt(t, dir,
					time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
				cfg.Webhook.TLSCertFile = certPath
				cfg.Webhook.TLSKeyFile = keyPath
			},
			want: "expired",
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			cfg := validForgeConfig(t)
			cfg.Webhook.Bind = "0.0.0.0:8090"
			cfg.Webhook.TLS = true
			tc.mutate(t, t.TempDir(), &cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("%s was accepted", tc.name)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestCloneCredentialIsReadOnlyAndNotMergeOrDeploy(t *testing.T) {
	dir := t.TempDir()
	value := "read-only-clone-credential-" + strings.Repeat("x", 16)
	path := writeSecretFile(t, dir, "clone.credential", value)
	credential, err := LoadReadOnlyCloneCredential(path)
	if err != nil {
		t.Fatalf("LoadReadOnlyCloneCredential: %v", err)
	}
	if !credential.Configured() || credential.Role() != CredentialCloneReadOnly {
		t.Fatalf("credential = %+v", credential)
	}
	if credential.Reveal() != value {
		t.Fatal("credential value was not loaded")
	}
	if strings.Contains(credential.String(), value) || strings.Contains(credential.GoString(), value) {
		t.Fatal("clone credential string formatting leaked the value")
	}
	set := IntakeCredentials{Clone: credential}
	if set.MergeOrDeployReachable() {
		t.Fatal("merge or deploy credential is reachable from intake")
	}
	if !set.HasRole(CredentialCloneReadOnly) || set.HasRole(CredentialMerge) || set.HasRole(CredentialDeploy) {
		t.Fatalf("roles = %v", set.Roles())
	}
	if strings.Contains(set.String(), value) {
		t.Fatal("intake credential set formatting leaked the value")
	}
}

func TestCloneCredentialRejectsUnsafeFiles(t *testing.T) {
	dir := t.TempDir()
	path := writeSecretFile(t, dir, "clone.credential", "secret-value")
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadReadOnlyCloneCredential(path); err == nil {
		t.Fatal("a group-readable clone credential file was accepted")
	}
	if _, err := LoadReadOnlyCloneCredential(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("a missing clone credential file was accepted")
	}
	if credential, err := LoadReadOnlyCloneCredential(""); err != nil || credential.Configured() {
		t.Fatalf("empty path = %+v, %v", credential, err)
	}
}
