package forge

// Repository identity normalization.
//
// The intake connector's mapping stores a repository clone URL, because that is
// what repository preparation needs. Every forge contract call (branch, pull
// request, status, comment, review, permission, evidence, merge) addresses the
// provider's owner/name identifier instead. This file is the one conversion
// between the two: a clone URL and an optional explicit operator slug resolve to
// one provider identity.
//
// Resolution fails closed. A URL that cannot be parsed as a provider repository,
// a slug override that contradicts the URL, and a URL whose host does not match
// the configured provider endpoint are all refused. The clone URL stays the
// preparation input; only the slug reaches a forge call.

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/mitkox/esf/internal/httpsecurity"
)

// RepositoryIdentity is the normalized provider identity of the mapped
// repository.
type RepositoryIdentity struct {
	// CloneURL is the intake value kept for repository preparation.
	CloneURL string `json:"clone_url"`
	// Host is the provider web host the clone URL belongs to, for example
	// github.com.
	Host string `json:"host"`
	// Repository is the owner/name identifier every forge contract call uses.
	Repository string `json:"repository"`
	// Override reports that the operator supplied the slug explicitly.
	Override bool `json:"override,omitempty"`
}

// Validate checks that the identity can address one provider repository.
func (i RepositoryIdentity) Validate() error {
	var problems []string
	if _, err := ValidateSelectorValue("clone url", i.CloneURL); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := ValidateSelectorValue("repository host", i.Host); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := validateRepositoryIdentitySlug(i.Repository); err != nil {
		problems = append(problems, err.Error())
	}
	if len(problems) > 0 {
		return errors.New("forge: repository identity: " + strings.Join(problems, "; "))
	}
	return nil
}

// validateRepositoryIdentitySlug applies the provider slug shape and the
// refusals a path-like identifier needs. A provider repository identifier is
// used as a path component and a contract selector, so a dot segment or an
// encoded separator would let a value address something other than the
// repository it names.
func validateRepositoryIdentitySlug(value string) (string, error) {
	trimmed, err := validateRepository(value)
	if err != nil {
		return "", err
	}
	for _, segment := range strings.Split(trimmed, "/") {
		switch segment {
		case ".", "..":
			return "", fmt.Errorf("repository %q must not contain dot path segments", value)
		}
	}
	return trimmed, nil
}

// hasEncodedPathSeparator reports whether a URL path carries a percent-encoded
// path separator. The decoded path can look like a normal owner/name slug while
// the provider reads a different path, so such a URL is not a repository
// identity.
func hasEncodedPathSeparator(rawPath string) bool {
	lower := strings.ToLower(rawPath)
	return strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c")
}

// ErrRepositoryIdentity reports a mapped repository that cannot be resolved to
// one provider identity.
var ErrRepositoryIdentity = errors.New("forge: repository identity cannot be resolved")

// ProviderRepositoryHost maps a configured API base URL to the provider web
// host its repositories belong to. GitHub's public API host maps to github.com;
// a GitHub Enterprise API host is the web host itself.
func ProviderRepositoryHost(apiBaseURL string) (string, error) {
	raw := strings.TrimSpace(apiBaseURL)
	if raw == "" {
		raw = "https://api.github.com"
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("forge: repository host: invalid api base url: %w", err)
	}
	if parsed.Scheme == "" || parsed.Host == "" {
		return "", errors.New("forge: repository host: api base url must be absolute")
	}
	if parsed.User != nil {
		return "", errors.New("forge: repository host: api base url must not embed credentials")
	}
	if parsed.Host == "api.github.com" {
		return "github.com", nil
	}
	return parsed.Host, nil
}

// ParseProviderCloneURL splits one provider clone URL into its web host and
// owner/name slug. It accepts https, loopback http, ssh and scp-like syntax, and reports
// false for a value that is not a provider repository URL (a local path, for
// example).
func ParseProviderCloneURL(raw string) (host, slug string, ok bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", false
	}
	// scp-like syntax: git@github.com:owner/name.git
	if scheme := strings.Index(trimmed, "://"); scheme < 0 {
		if at := strings.Index(trimmed, "@"); at > 0 {
			rest := trimmed[at+1:]
			if colon := strings.Index(rest, ":"); colon > 0 {
				host = rest[:colon]
				path := rest[colon+1:]
				return host, cleanRepositorySlug(path), host != "" && cleanRepositorySlug(path) != ""
			}
		}
		return "", "", false
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return "", "", false
	}
	if hasEncodedPathSeparator(parsed.RawPath) || strings.ContainsAny(parsed.Path, "\\") {
		return "", "", false
	}
	switch parsed.Scheme {
	case "https", "http":
		// An http(s) URL never carries user info: that would embed a
		// credential in a value that is recorded as a repository identity.
		if parsed.User != nil || (parsed.Scheme == "http" && !httpsecurity.Loopback(parsed.Host)) {
			return "", "", false
		}
	case "ssh", "git":
		// An ssh URL legitimately names the transport login (usually git).
	default:
		return "", "", false
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", "", false
	}
	slug = cleanRepositorySlug(parsed.Path)
	if slug == "" {
		return "", "", false
	}
	return parsed.Host, slug, true
}

// cleanRepositorySlug trims the clone URL path into an owner/name slug. It
// returns an empty string for anything that is not exactly two path segments.
func cleanRepositorySlug(rawPath string) string {
	path := strings.Trim(strings.TrimSpace(rawPath), "/")
	path = strings.TrimSuffix(path, ".git")
	if path == "" {
		return ""
	}
	segments := strings.Split(path, "/")
	if len(segments) != 2 || segments[0] == "" || segments[1] == "" {
		return ""
	}
	slug := segments[0] + "/" + segments[1]
	if _, err := validateRepositoryIdentitySlug(slug); err != nil {
		return ""
	}
	return slug
}

// IsLocalClonePath recognizes absolute mirror paths and local file URLs.
// Neither transport may receive a provider credential.
func IsLocalClonePath(value string) bool {
	return strings.HasPrefix(value, "/") || strings.HasPrefix(value, "file:///")
}

// ResolveRepositoryIdentity converts a mapped clone URL into the provider
// identity forge calls use.
//
// providerHost is the host the configured forge endpoint belongs to (from
// ProviderRepositoryHost). A non-empty override is the operator's explicit
// owner/name slug; when the clone URL also names a provider repository the two
// must agree, and either way the URL host must be the configured provider host.
func ResolveRepositoryIdentity(cloneURL, override, providerHost string) (RepositoryIdentity, error) {
	cloneURL = strings.TrimSpace(cloneURL)
	if cloneURL == "" {
		return RepositoryIdentity{}, fmt.Errorf("%w: the change has no repository", ErrRepositoryIdentity)
	}
	urlHost, derived, hasProviderURL := ParseProviderCloneURL(cloneURL)
	override = strings.TrimSpace(override)
	if override != "" {
		if _, err := validateRepositoryIdentitySlug(override); err != nil {
			return RepositoryIdentity{}, fmt.Errorf("%w: repository_slug: %v", ErrRepositoryIdentity, err)
		}
		if !hasProviderURL && !IsLocalClonePath(cloneURL) {
			return RepositoryIdentity{}, fmt.Errorf("%w: repository_slug cannot identify an unverified remote", ErrRepositoryIdentity)
		}
		if hasProviderURL {
			if providerHost != "" && !strings.EqualFold(urlHost, providerHost) {
				return RepositoryIdentity{}, fmt.Errorf(
					"%w: clone url host %q is not the configured provider host %q", ErrRepositoryIdentity, urlHost, providerHost)
			}
			if derived != override {
				return RepositoryIdentity{}, fmt.Errorf(
					"%w: repository_slug %q contradicts the clone url's %q", ErrRepositoryIdentity, override, derived)
			}
		}
		// The URL host is the provider host when the URL is a provider URL;
		// otherwise the configured host is the only trustworthy answer.
		host := providerHost
		if host == "" {
			host = urlHost
		}
		identity := RepositoryIdentity{CloneURL: cloneURL, Host: host, Repository: override, Override: true}
		if err := identity.Validate(); err != nil {
			return RepositoryIdentity{}, err
		}
		return identity, nil
	}
	if !hasProviderURL {
		return RepositoryIdentity{}, fmt.Errorf(
			"%w: expected a provider URL or a local mirror with repository_slug", ErrRepositoryIdentity)
	}
	if providerHost != "" && !strings.EqualFold(urlHost, providerHost) {
		return RepositoryIdentity{}, fmt.Errorf(
			"%w: clone url host %q is not the configured provider host %q", ErrRepositoryIdentity, urlHost, providerHost)
	}
	identity := RepositoryIdentity{CloneURL: cloneURL, Host: urlHost, Repository: derived}
	if err := identity.Validate(); err != nil {
		return RepositoryIdentity{}, err
	}
	return identity, nil
}

// RepositoryResolver resolves one mapped clone URL to its provider identity.
// The lifecycle publication fails closed when no resolver is configured.
type RepositoryResolver interface {
	ResolveRepository(cloneURL string) (RepositoryIdentity, error)
}

// GitHubRepositoryResolver resolves clone URLs against the configured GitHub
// endpoint. It reads no token.
type GitHubRepositoryResolver struct {
	providerHost string
	override     string
}

// NewGitHubRepositoryResolver builds the resolver for one GitHub endpoint. An
// empty API base URL selects the public github.com endpoint.
func NewGitHubRepositoryResolver(apiBaseURL, repositorySlug string) (*GitHubRepositoryResolver, error) {
	host, err := ProviderRepositoryHost(apiBaseURL)
	if err != nil {
		return nil, err
	}
	override := strings.TrimSpace(repositorySlug)
	if override != "" {
		if _, err := validateRepositoryIdentitySlug(override); err != nil {
			return nil, fmt.Errorf("forge: repository_slug: %w", err)
		}
	}
	return &GitHubRepositoryResolver{providerHost: host, override: override}, nil
}

// ResolveRepository converts one clone URL to the provider identity.
func (r *GitHubRepositoryResolver) ResolveRepository(cloneURL string) (RepositoryIdentity, error) {
	if r == nil {
		return RepositoryIdentity{}, fmt.Errorf("%w: no repository resolver is configured", ErrRepositoryIdentity)
	}
	return ResolveRepositoryIdentity(cloneURL, r.override, r.providerHost)
}

// ReviewBranchName is the deterministic review branch for one change and
// revision. A retried publication converges on it; a new revision produces a
// new branch rather than moving a published one.
func ReviewBranchName(changeID, revision string) (string, error) {
	return deterministicBranchName(changeID, revision)
}

// LoadGitHubWriteToken reads the forge-write credential from its owner-only
// private file. The value is returned to the caller and is never stored on a
// config value, logged or written to evidence.
func LoadGitHubWriteToken(path string) (string, error) {
	return readGitHubToken(path)
}
