package chat

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/mitkox/esf/internal/tomlx"
)

const (
	testTenant        = "11111111-1111-1111-1111-111111111111"
	testOtherTenant   = "44444444-4444-4444-4444-444444444444"
	testAppID         = "22222222-2222-2222-2222-222222222222"
	testUserID        = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	testOtherUserID   = "99999999-8888-7777-6666-555555555555"
	testGitHubLogin   = "octocat"
	testBotToken      = "bot-token-0123456789abcdef0123456789abcdef"
	testIngressToken  = "ingress-token-0123456789abcdef0123456789abcdef"
	testSigningSecret = "esf-teams-test-signing-key-0123456789abcdef"
)

// writeTestFile writes a private operator file with an explicit mode.
func writeTestFile(t *testing.T, dir, name, content string, perm os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), perm); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	if err := os.Chmod(path, perm); err != nil {
		t.Fatalf("chmod %s: %v", name, err)
	}
	return path
}

// linkFileJSON renders a link file with the supported schema.
func linkFileJSON(links ...UserLink) string {
	body, err := json.Marshal(LinkFile{Version: 1, Links: links})
	if err != nil {
		panic(err)
	}
	return string(body)
}

// validTeamsConfig returns an enabled Teams configuration whose private files
// exist and are owner-only.
func validTeamsConfig(t *testing.T) TeamsConfig {
	t.Helper()
	dir := t.TempDir()
	return TeamsConfig{
		Enabled:               true,
		TenantID:              testTenant,
		AppID:                 testAppID,
		Endpoint:              "https://smba.example.test/teams",
		CredentialFile:        writeTestFile(t, dir, "bot-credential", testBotToken+"\n", 0o600),
		InboundCredentialFile: writeTestFile(t, dir, "ingress-credential", testIngressToken+"\n", 0o600),
		SigningKeyFile:        writeTestFile(t, dir, "signing-key", testSigningSecret+"\n", 0o600),
		LinksFile:             writeTestFile(t, dir, "links.json", linkFileJSON(UserLink{TenantID: testTenant, UserID: testUserID, GitHubLogin: testGitHubLogin}), 0o600),
		ReplayWindow:          tomlx.FromStd(DefaultReplayWindow),
		CardExpiry:            tomlx.FromStd(DefaultCardExpiry),
		NonceStoreDir:         filepath.Join(dir, "nonces"),
	}
}

func TestDefaultConfigIsDisabled(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Teams.Enabled {
		t.Fatal("chat teams must be disabled by default")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("disabled default config must validate: %v", err)
	}
	if got := cfg.Teams.EffectiveCapabilities(); !got.SendApprovalRequest || !got.ReadDecision || !got.VerifyCardAction {
		t.Fatalf("default capabilities = %+v, want all enabled", got)
	}
}

func TestDisabledTeamsConfigReadsNoFile(t *testing.T) {
	cfg := TeamsConfig{
		Enabled:        false,
		TenantID:       "not-a-guid",
		AppID:          "also-not-a-guid",
		Endpoint:       "http://remote.invalid",
		CredentialFile: "/does/not/exist",
		LinksFile:      "relative.json",
		ReplayWindow:   tomlx.FromStd(time.Millisecond),
		CardExpiry:     tomlx.FromStd(10 * time.Hour),
		Capabilities:   &CapabilitiesConfig{},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("disabled section must validate without reading files: %v", err)
	}
}

func TestChatConfigTOMLSchema(t *testing.T) {
	dir := t.TempDir()
	cfg := validTeamsConfigWithDir(t, dir)
	sample := fmt.Sprintf(`
[chat.teams]
enabled = true
tenant_id = %q
app_id = %q
endpoint = %q
credential_file = %q
inbound_credential_file = %q
signing_key_file = %q
links_file = %q
replay_window = "5m"
card_expiry = "1h"
nonce_store_dir = %q

[chat.teams.capabilities]
send_approval_request = true
read_decision = true
verify_card_action = true
`, cfg.TenantID, cfg.AppID, cfg.Endpoint, cfg.CredentialFile, cfg.InboundCredentialFile, cfg.SigningKeyFile, cfg.LinksFile, cfg.NonceStoreDir)

	decoder := toml.NewDecoder(strings.NewReader(sample))
	decoder.DisallowUnknownFields()
	var decoded struct {
		Chat Config `toml:"chat"`
	}
	if err := decoder.Decode(&decoded); err != nil {
		t.Fatalf("decode chat config: %v", err)
	}
	if err := decoded.Chat.Validate(); err != nil {
		t.Fatalf("decoded config must validate: %v", err)
	}
	if !decoded.Chat.Teams.Enabled || decoded.Chat.Teams.TenantID != testTenant || decoded.Chat.Teams.ReplayWindow.Std() != 5*time.Minute {
		t.Fatalf("decoded config lost fields: %+v", decoded.Chat.Teams)
	}
	if decoded.Chat.Teams.Capabilities == nil || !decoded.Chat.Teams.Capabilities.VerifyCardAction {
		t.Fatalf("decoded capabilities lost: %+v", decoded.Chat.Teams.Capabilities)
	}
}

func TestChatConfigTOMLRejectsUnknownField(t *testing.T) {
	sample := `
[chat.teams]
enabled = false
tenant_idd = "typo"
`
	decoder := toml.NewDecoder(strings.NewReader(sample))
	decoder.DisallowUnknownFields()
	var decoded struct {
		Chat Config `toml:"chat"`
	}
	if err := decoder.Decode(&decoded); err == nil {
		t.Fatal("unknown chat.teams field must fail to decode")
	}
}

// validTeamsConfigWithDir is validTeamsConfig but with private files placed in
// the supplied directory.
func validTeamsConfigWithDir(t *testing.T, dir string) TeamsConfig {
	t.Helper()
	return TeamsConfig{
		Enabled:               true,
		TenantID:              testTenant,
		AppID:                 testAppID,
		Endpoint:              "https://smba.example.test/teams",
		CredentialFile:        writeTestFile(t, dir, "bot-credential", testBotToken+"\n", 0o600),
		InboundCredentialFile: writeTestFile(t, dir, "ingress-credential", testIngressToken+"\n", 0o600),
		SigningKeyFile:        writeTestFile(t, dir, "signing-key", testSigningSecret+"\n", 0o600),
		LinksFile:             writeTestFile(t, dir, "links.json", linkFileJSON(UserLink{TenantID: testTenant, UserID: testUserID, GitHubLogin: testGitHubLogin}), 0o600),
		ReplayWindow:          tomlx.FromStd(DefaultReplayWindow),
		CardExpiry:            tomlx.FromStd(DefaultCardExpiry),
		NonceStoreDir:         filepath.Join(dir, "nonces"),
	}
}

func TestTeamsConfigValidateAcceptsCompleteConfiguration(t *testing.T) {
	cfg := validTeamsConfig(t)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("complete config refused: %v", err)
	}
	if cfg.EffectiveReplayWindow() != DefaultReplayWindow || cfg.EffectiveCardExpiry() != DefaultCardExpiry {
		t.Fatalf("effective defaults = %v/%v", cfg.EffectiveReplayWindow(), cfg.EffectiveCardExpiry())
	}
}

func TestTeamsConfigValidateRefusesUnsafeOrIncompleteSettings(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(t *testing.T, cfg *TeamsConfig, dir string)
	}{
		{"missing tenant", func(_ *testing.T, c *TeamsConfig, _ string) { c.TenantID = "" }},
		{"tenant not a guid", func(_ *testing.T, c *TeamsConfig, _ string) { c.TenantID = "tenant" }},
		{"missing app id", func(_ *testing.T, c *TeamsConfig, _ string) { c.AppID = "" }},
		{"app id not a guid", func(_ *testing.T, c *TeamsConfig, _ string) { c.AppID = "app" }},
		{"missing endpoint", func(_ *testing.T, c *TeamsConfig, _ string) { c.Endpoint = "" }},
		{"plaintext remote endpoint", func(_ *testing.T, c *TeamsConfig, _ string) { c.Endpoint = "http://smba.example.test" }},
		{"endpoint userinfo", func(_ *testing.T, c *TeamsConfig, _ string) { c.Endpoint = "https://user:pass@smba.example.test" }},
		{"endpoint query", func(_ *testing.T, c *TeamsConfig, _ string) { c.Endpoint = "https://smba.example.test/?x=1" }},
		{"credential relative", func(_ *testing.T, c *TeamsConfig, _ string) { c.CredentialFile = "bot-credential" }},
		{"credential missing", func(_ *testing.T, c *TeamsConfig, _ string) { c.CredentialFile = "/does/not/exist" }},
		{"inbound credential relative", func(_ *testing.T, c *TeamsConfig, _ string) { c.InboundCredentialFile = "ingress" }},
		{"inbound credential missing", func(_ *testing.T, c *TeamsConfig, _ string) { c.InboundCredentialFile = "/does/not/exist" }},
		{"signing key relative", func(_ *testing.T, c *TeamsConfig, _ string) { c.SigningKeyFile = "signing-key" }},
		{"signing key too short", func(t *testing.T, c *TeamsConfig, dir string) {
			c.SigningKeyFile = writeTestFile(t, dir, "short-key", "short\n", 0o600)
		}},
		{"signing key missing", func(_ *testing.T, c *TeamsConfig, _ string) { c.SigningKeyFile = "/does/not/exist" }},
		{"links relative", func(_ *testing.T, c *TeamsConfig, _ string) { c.LinksFile = "links.json" }},
		{"links missing", func(_ *testing.T, c *TeamsConfig, _ string) { c.LinksFile = "/does/not/exist" }},
		{"replay window too small", func(_ *testing.T, c *TeamsConfig, _ string) { c.ReplayWindow = tomlx.FromStd(time.Millisecond) }},
		{"replay window too large", func(_ *testing.T, c *TeamsConfig, _ string) { c.ReplayWindow = tomlx.FromStd(2 * time.Hour) }},
		{"card expiry too small", func(_ *testing.T, c *TeamsConfig, _ string) { c.CardExpiry = tomlx.FromStd(time.Second) }},
		{"card expiry too large", func(_ *testing.T, c *TeamsConfig, _ string) { c.CardExpiry = tomlx.FromStd(8 * 24 * time.Hour) }},
		{"nonce dir relative", func(_ *testing.T, c *TeamsConfig, _ string) { c.NonceStoreDir = "nonces" }},
		{"capabilities all false", func(_ *testing.T, c *TeamsConfig, _ string) {
			c.Capabilities = &CapabilitiesConfig{}
		}},
		{"read without verify", func(_ *testing.T, c *TeamsConfig, _ string) {
			c.Capabilities = &CapabilitiesConfig{SendApprovalRequest: true, ReadDecision: true}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := validTeamsConfigWithDir(t, dir)
			tc.mutate(t, &cfg, dir)
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("unsafe configuration accepted: %+v", cfg)
			}
			for _, secret := range []string{testBotToken, testIngressToken, testSigningSecret} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("validation error leaked secret material: %v", err)
				}
			}
		})
	}
}

func TestTeamsConfigWorldReadableCredentialIsRefused(t *testing.T) {
	dir := t.TempDir()
	cfg := validTeamsConfigWithDir(t, dir)
	cfg.CredentialFile = writeTestFile(t, dir, "world-readable", testBotToken+"\n", 0o644)
	if err := cfg.Validate(); err == nil {
		t.Fatal("world-readable credential file must be refused")
	}
}

func TestTeamsConfigWorldReadableLinksFileIsRefused(t *testing.T) {
	dir := t.TempDir()
	cfg := validTeamsConfigWithDir(t, dir)
	cfg.LinksFile = writeTestFile(t, dir, "links.json", linkFileJSON(UserLink{TenantID: testTenant, UserID: testUserID, GitHubLogin: testGitHubLogin}), 0o644)
	if err := cfg.Validate(); err == nil {
		t.Fatal("world-readable links file must be refused")
	}
}

func TestTeamsConfigCapabilityNarrowing(t *testing.T) {
	cfg := validTeamsConfig(t)

	cfg.Capabilities = &CapabilitiesConfig{SendApprovalRequest: false, ReadDecision: true, VerifyCardAction: true}
	cfg.Endpoint = ""
	cfg.CredentialFile = ""
	if err := cfg.Validate(); err != nil {
		t.Fatalf("send-disabled config must not need the outbound endpoint: %v", err)
	}

	cfg = validTeamsConfig(t)
	cfg.Capabilities = &CapabilitiesConfig{SendApprovalRequest: true, ReadDecision: false, VerifyCardAction: false}
	cfg.InboundCredentialFile = ""
	cfg.LinksFile = ""
	cfg.NonceStoreDir = ""
	if err := cfg.Validate(); err != nil {
		t.Fatalf("read-disabled config must not need inbound files but still needs the signing key: %v", err)
	}
}

func TestTeamsConfigRejectsInvalidLinkFiles(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"invalid json":    `{`,
		"unknown field":   `{"version":1,"links":[{"tenant_id":"` + testTenant + `","user_id":"` + testUserID + `","github_login":"` + testGitHubLogin + `","admin":true}]}`,
		"wrong version":   linkFileJSON() + ` `,
		"empty links":     `{"version":1,"links":[]}`,
		"invalid tenant":  linkFileJSON(UserLink{TenantID: "tenant", UserID: testUserID, GitHubLogin: testGitHubLogin}),
		"invalid login":   linkFileJSON(UserLink{TenantID: testTenant, UserID: testUserID, GitHubLogin: "not a login"}),
		"duplicate user":  linkFileJSON(UserLink{TenantID: testTenant, UserID: testUserID, GitHubLogin: "octocat"}, UserLink{TenantID: testTenant, UserID: testUserID, GitHubLogin: "hubot"}),
		"duplicate login": linkFileJSON(UserLink{TenantID: testTenant, UserID: testUserID, GitHubLogin: "octocat"}, UserLink{TenantID: testTenant, UserID: testOtherUserID, GitHubLogin: "octocat"}),
	}
	// "wrong version" is a valid empty-link file; replace it with an explicit
	// version-two document below.
	delete(cases, "wrong version")
	cases["wrong version"] = `{"version":2,"links":[]}`
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			path := writeTestFile(t, dir, strings.ReplaceAll(name, " ", "-")+".json", body, 0o600)
			if _, err := LoadLinksFile(path); err == nil {
				t.Fatalf("invalid link file accepted: %s", body)
			}
		})
	}
}

func TestLoadLinksFileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	link := UserLink{TenantID: testTenant, UserID: testUserID, UserPrincipalName: "octo@example.test", GitHubLogin: testGitHubLogin}
	path := writeTestFile(t, dir, "links.json", linkFileJSON(link), 0o600)
	links, err := LoadLinksFile(path)
	if err != nil {
		t.Fatalf("load links: %v", err)
	}
	if len(links) != 1 || links[0] != link {
		t.Fatalf("loaded links = %+v, want %+v", links, link)
	}
	if err := link.Validate(); err != nil {
		t.Fatalf("valid link refused: %v", err)
	}
}

func TestLoadLinksFileRequiresPrivateAbsolutePath(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadLinksFile("links.json"); err == nil {
		t.Fatal("relative links path must be refused")
	}
	path := writeTestFile(t, dir, "links.json", linkFileJSON(UserLink{TenantID: testTenant, UserID: testUserID, GitHubLogin: testGitHubLogin}), 0o644)
	if _, err := LoadLinksFile(path); err == nil {
		t.Fatal("world-readable links file must be refused")
	}
}

func TestTeamsConfigWorldReadableNonceDirIsRefused(t *testing.T) {
	dir := t.TempDir()
	cfg := validTeamsConfigWithDir(t, dir)
	nonceDir := filepath.Join(dir, "world-readable-nonces")
	if err := os.Mkdir(nonceDir, 0o755); err != nil {
		t.Fatalf("mkdir nonce dir: %v", err)
	}
	if err := os.Chmod(nonceDir, 0o755); err != nil {
		t.Fatalf("chmod nonce dir: %v", err)
	}
	cfg.NonceStoreDir = nonceDir
	if err := cfg.Validate(); err == nil {
		t.Fatal("world-readable nonce store directory must be refused")
	}
}
