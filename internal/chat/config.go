package chat

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/httpsecurity"
	"github.com/mitkox/esf/internal/secretfile"
	"github.com/mitkox/esf/internal/tomlx"
)

// Config is the chat-approval configuration. It is disabled by default and a
// disabled section reads no file and validates no secret.
type Config struct {
	Teams TeamsConfig `toml:"teams"`
}

// TeamsConfig is the Microsoft Teams chat-approval adapter configuration.
type TeamsConfig struct {
	// Enabled turns the Teams adapter on. A disabled section validates nothing
	// and reads no credential, signing key or link file.
	Enabled bool `toml:"enabled"`
	// TenantID is the expected Azure AD tenant. Every inbound action must carry
	// exactly this tenant.
	TenantID string `toml:"tenant_id"`
	// AppID is the Teams application id, recorded for audit.
	AppID string `toml:"app_id"`
	// Endpoint is the Bot Framework service base URL. It must be https unless
	// it is an explicit loopback endpoint.
	Endpoint string `toml:"endpoint"`
	// CredentialFile is the owner-only bot credential used as the outbound
	// bearer token. It is never printed or stored.
	CredentialFile string `toml:"credential_file"`
	// InboundCredentialFile is the owner-only bearer credential the trusted
	// Teams ingress presents on inbound card actions.
	InboundCredentialFile string `toml:"inbound_credential_file"`
	// SigningKeyFile is the owner-only HMAC key used to sign and verify card
	// actions. It is read through the shared private-file reader.
	SigningKeyFile string `toml:"signing_key_file"`
	// LinksFile is the owner-only, absolute tenant-user-to-GitHub link file.
	LinksFile string `toml:"links_file"`
	// ReplayWindow bounds how old or future-dated a signed action may be.
	ReplayWindow tomlx.Duration `toml:"replay_window"`
	// CardExpiry bounds how long one approval card is valid.
	CardExpiry tomlx.Duration `toml:"card_expiry"`
	// NonceStoreDir is an optional owner-only directory for durable single-use
	// nonce tracking. When empty the adapter uses a process-local store.
	NonceStoreDir string `toml:"nonce_store_dir"`
	// Capabilities optionally narrows the adapter's operations. Nil means all
	// supported operations are enabled.
	Capabilities *CapabilitiesConfig `toml:"capabilities"`
}

// CapabilitiesConfig lets the operator switch off an individual adapter
// operation explicitly.
type CapabilitiesConfig struct {
	SendApprovalRequest bool `toml:"send_approval_request"`
	ReadDecision        bool `toml:"read_decision"`
	VerifyCardAction    bool `toml:"verify_card_action"`
}

// Private-file bounds. A credential or link file is a short operator record,
// not a document.
const (
	maxChatSecretBytes int64 = 8192
	maxLinksFileBytes  int64 = 1 << 20
	maxLinks                 = 10000
)

var (
	tenantIDPattern    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	githubLoginPattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$`)
)

// DefaultConfig returns the disabled chat defaults.
func DefaultConfig() Config {
	return Config{Teams: DefaultTeamsConfig()}
}

// DefaultTeamsConfig returns the Teams defaults.
func DefaultTeamsConfig() TeamsConfig {
	return TeamsConfig{
		Enabled:      false,
		ReplayWindow: tomlx.FromStd(DefaultReplayWindow),
		CardExpiry:   tomlx.FromStd(DefaultCardExpiry),
	}
}

// Validate checks a chat configuration. A disabled section is always valid and
// reads no file.
func (c Config) Validate() error {
	if err := c.Teams.Validate(); err != nil {
		return fmt.Errorf("chat: teams: %w", err)
	}
	return nil
}

// Validate checks the Teams section. It never prints or embeds a secret value;
// every private file is read through the shared bounded, owner-only reader.
func (c TeamsConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	caps := c.EffectiveCapabilities()
	var problems []string
	if c.Capabilities != nil {
		if !caps.SendApprovalRequest && !caps.ReadDecision && !caps.VerifyCardAction {
			problems = append(problems, "capabilities: at least one operation must be enabled")
		}
		if caps.ReadDecision && !caps.VerifyCardAction {
			problems = append(problems, "capabilities.read_decision requires verify_card_action: this adapter reads only signed card actions")
		}
		if caps.VerifyCardAction && !caps.ReadDecision {
			problems = append(problems, "capabilities.verify_card_action requires read_decision")
		}
	}

	tenantID := strings.TrimSpace(c.TenantID)
	if !tenantIDPattern.MatchString(tenantID) {
		problems = append(problems, "tenant_id must be an Azure AD tenant GUID")
	}
	if !tenantIDPattern.MatchString(strings.TrimSpace(c.AppID)) {
		problems = append(problems, "app_id must be an application GUID")
	}

	if caps.SendApprovalRequest {
		if err := validateTeamsEndpoint(c.Endpoint); err != nil {
			problems = append(problems, "endpoint: "+err.Error())
		}
		if err := validateBearerFile(c.CredentialFile, "credential_file"); err != nil {
			problems = append(problems, err.Error())
		}
	} else {
		if strings.TrimSpace(c.Endpoint) != "" {
			problems = append(problems, "endpoint is configured while send_approval_request is disabled")
		}
		if strings.TrimSpace(c.CredentialFile) != "" {
			problems = append(problems, "credential_file is configured while send_approval_request is disabled")
		}
	}

	if caps.SendApprovalRequest || caps.ReadDecision {
		if err := validateSigningKeyFile(c.SigningKeyFile); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if caps.ReadDecision {
		if err := validateBearerFile(c.InboundCredentialFile, "inbound_credential_file"); err != nil {
			problems = append(problems, err.Error())
		}
		if links, err := LoadLinksFile(c.LinksFile); err != nil {
			problems = append(problems, err.Error())
		} else if tenantID != "" {
			found := false
			for _, link := range links {
				if strings.EqualFold(strings.TrimSpace(link.TenantID), tenantID) {
					found = true
					break
				}
			}
			if !found {
				problems = append(problems, "links_file has no link for the configured tenant_id")
			}
		}
	} else {
		for field, value := range map[string]string{
			"inbound_credential_file": c.InboundCredentialFile,
			"links_file":              c.LinksFile,
		} {
			if strings.TrimSpace(value) != "" {
				problems = append(problems, field+" is configured while read_decision is disabled")
			}
		}
	}

	if raw := c.ReplayWindow.Std(); raw != 0 && (raw < MinReplayWindow || raw > MaxReplayWindow) {
		problems = append(problems, fmt.Sprintf("replay_window must be between %s and %s", MinReplayWindow, MaxReplayWindow))
	}
	if raw := c.CardExpiry.Std(); raw != 0 && (raw < MinCardExpiry || raw > MaxCardExpiry) {
		problems = append(problems, fmt.Sprintf("card_expiry must be between %s and %s", MinCardExpiry, MaxCardExpiry))
	}
	if err := validateNonceStoreDir(c.NonceStoreDir); err != nil {
		problems = append(problems, err.Error())
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// EffectiveCapabilities maps the optional capability table onto the adapter
// contract. A nil table means every operation is supported.
func (c TeamsConfig) EffectiveCapabilities() Capabilities {
	if c.Capabilities == nil {
		return Capabilities{SendApprovalRequest: true, ReadDecision: true, VerifyCardAction: true}
	}
	return Capabilities{
		SendApprovalRequest: c.Capabilities.SendApprovalRequest,
		ReadDecision:        c.Capabilities.ReadDecision,
		VerifyCardAction:    c.Capabilities.VerifyCardAction,
	}
}

// EffectiveReplayWindow returns the configured replay window or the default.
func (c TeamsConfig) EffectiveReplayWindow() time.Duration {
	if c.ReplayWindow.Std() <= 0 {
		return DefaultReplayWindow
	}
	return c.ReplayWindow.Std()
}

// EffectiveCardExpiry returns the configured card expiry or the default.
func (c TeamsConfig) EffectiveCardExpiry() time.Duration {
	if c.CardExpiry.Std() <= 0 {
		return DefaultCardExpiry
	}
	return c.CardExpiry.Std()
}

// validateTeamsEndpoint enforces the credential-safety rule for the outbound
// bot endpoint: https, or plaintext only on an explicit loopback address.
func validateTeamsEndpoint(endpoint string) error {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return errors.New("is required")
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return errors.New("must be a valid URL")
	}
	if u.Host == "" {
		return errors.New("must include a host")
	}
	if u.User != nil {
		return errors.New("must not contain userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("must not contain a query or fragment")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !httpsecurity.Loopback(u.Host) {
			return errors.New("a plaintext endpoint requires an explicit loopback host")
		}
	default:
		return errors.New("must use https (or http on loopback)")
	}
	return nil
}

// validateBearerFile reads one owner-only bearer credential file.
func validateBearerFile(path, field string) error {
	value, err := readPrivateValue(path, field, maxChatSecretBytes)
	if err != nil {
		return err
	}
	if !httpsecurity.ValidServiceToken(value) {
		return fmt.Errorf("%s must contain a bearer credential of at least %d valid characters", field, httpsecurity.ServiceTokenMinLength)
	}
	return nil
}

// validateSigningKeyFile reads one owner-only HMAC key file.
func validateSigningKeyFile(path string) error {
	value, err := readPrivateValue(path, "signing_key_file", maxChatSecretBytes)
	if err != nil {
		return err
	}
	if len(value) < httpsecurity.ServiceTokenMinLength {
		return fmt.Errorf("signing_key_file must contain at least %d bytes", httpsecurity.ServiceTokenMinLength)
	}
	if strings.ContainsAny(value, " \t") {
		return errors.New("signing_key_file must not contain whitespace")
	}
	return nil
}

// readPrivateValue reads a bounded owner-only operator file and trims the
// surrounding newline. It never includes the file contents in an error.
func readPrivateValue(path, field string, limit int64) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%s must be an absolute path", field)
	}
	body, err := secretfile.Read(path, limit)
	if err != nil {
		return "", fmt.Errorf("%s: %w", field, err)
	}
	value := strings.TrimSpace(string(body))
	if value == "" {
		return "", fmt.Errorf("%s is empty", field)
	}
	return value, nil
}

// validateNonceStoreDir checks an optional durable nonce directory.
func validateNonceStoreDir(dir string) error {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil
	}
	if !filepath.IsAbs(dir) {
		return errors.New("nonce_store_dir must be an absolute path")
	}
	info, err := os.Stat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("nonce_store_dir: %w", err)
	}
	if !info.IsDir() {
		return errors.New("nonce_store_dir must be a directory")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("nonce_store_dir mode %04o is accessible outside its owner", info.Mode().Perm())
	}
	return nil
}

// LoadLinksFile reads and validates the operator-managed link file through the
// shared private-file reader. The file is owner-only, absolute and bounded.
func LoadLinksFile(path string) ([]UserLink, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("chat: links file path is required")
	}
	if !filepath.IsAbs(path) {
		return nil, errors.New("chat: links file must be an absolute path")
	}
	body, err := secretfile.Read(path, maxLinksFileBytes)
	if err != nil {
		return nil, fmt.Errorf("chat: links file: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var file LinkFile
	if err := decoder.Decode(&file); err != nil {
		return nil, errors.New("chat: links file is not a valid link document")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, errors.New("chat: links file must contain one JSON object")
	}
	if file.Version != 1 {
		return nil, fmt.Errorf("chat: links file version %d is not supported (want 1)", file.Version)
	}
	if len(file.Links) == 0 {
		return nil, errors.New("chat: links file must contain at least one link")
	}
	if len(file.Links) > maxLinks {
		return nil, fmt.Errorf("chat: links file exceeds %d links", maxLinks)
	}
	seenUsers := make(map[string]struct{}, len(file.Links))
	seenLogins := make(map[string]struct{}, len(file.Links))
	for index, link := range file.Links {
		if err := link.Validate(); err != nil {
			return nil, fmt.Errorf("chat: links file link %d: %w", index+1, err)
		}
		userKey := strings.ToLower(link.TenantID) + "/" + strings.ToLower(link.UserID)
		if _, ok := seenUsers[userKey]; ok {
			return nil, fmt.Errorf("chat: links file: Teams user %q is linked more than once", link.UserID)
		}
		seenUsers[userKey] = struct{}{}
		loginKey := strings.ToLower(link.TenantID) + "/" + strings.ToLower(link.GitHubLogin)
		if _, ok := seenLogins[loginKey]; ok {
			return nil, fmt.Errorf("chat: links file: GitHub login %q is linked more than once in one tenant", link.GitHubLogin)
		}
		seenLogins[loginKey] = struct{}{}
	}
	return file.Links, nil
}

// linkKey is the case-insensitive lookup key for a Teams user.
func linkKey(tenantID, userID string) string {
	return strings.ToLower(strings.TrimSpace(tenantID)) + "/" + strings.ToLower(strings.TrimSpace(userID))
}
