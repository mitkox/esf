package forge

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseProviderCloneURLNormalizesEverySupportedForm(t *testing.T) {
	cases := []struct {
		name string
		url  string
		host string
		slug string
		ok   bool
	}{
		{name: "https", url: "https://github.com/acme/service", host: "github.com", slug: "acme/service", ok: true},
		{name: "https git suffix", url: "https://github.com/acme/service.git", host: "github.com", slug: "acme/service", ok: true},
		{name: "https trailing slash", url: "https://github.com/acme/service/", host: "github.com", slug: "acme/service", ok: true},
		{name: "enterprise host", url: "https://ghe.example.com/acme/service", host: "ghe.example.com", slug: "acme/service", ok: true},
		{name: "ssh url", url: "ssh://git@github.com/acme/service.git", host: "github.com", slug: "acme/service", ok: true},
		{name: "scp like", url: "git@github.com:acme/service.git", host: "github.com", slug: "acme/service", ok: true},
		{name: "local path", url: "/home/operator/repositories/service", ok: false},
		{name: "relative path", url: "repositories/service", ok: false},
		{name: "single segment", url: "https://github.com/service", ok: false},
		{name: "extra segment", url: "https://github.com/acme/service/tree/main", ok: false},
		{name: "embedded credential", url: "https://user:token@github.com/acme/service", ok: false},
		{name: "query", url: "https://github.com/acme/service?ref=main", ok: false},
		{name: "fragment", url: "https://github.com/acme/service#readme", ok: false},
		{name: "file url", url: "file:///tmp/service", ok: false},
		{name: "empty", url: "   ", ok: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host, slug, ok := ParseProviderCloneURL(tc.url)
			if ok != tc.ok {
				t.Fatalf("ParseProviderCloneURL(%q) ok = %v, want %v", tc.url, ok, tc.ok)
			}
			if ok && (host != tc.host || slug != tc.slug) {
				t.Fatalf("ParseProviderCloneURL(%q) = %q, %q, want %q, %q", tc.url, host, slug, tc.host, tc.slug)
			}
		})
	}
}

func TestProviderRepositoryHostMapsTheConfiguredEndpoint(t *testing.T) {
	cases := []struct {
		base string
		want string
	}{
		{base: "", want: "github.com"},
		{base: "https://api.github.com", want: "github.com"},
		{base: "https://ghe.example.com/api/v3", want: "ghe.example.com"},
		{base: "http://127.0.0.1:9090", want: "127.0.0.1:9090"},
	}
	for _, tc := range cases {
		host, err := ProviderRepositoryHost(tc.base)
		if err != nil {
			t.Fatalf("ProviderRepositoryHost(%q): %v", tc.base, err)
		}
		if host != tc.want {
			t.Fatalf("ProviderRepositoryHost(%q) = %q, want %q", tc.base, host, tc.want)
		}
	}
	for _, invalid := range []string{"not a url", "https://user:secret@github.com"} {
		if _, err := ProviderRepositoryHost(invalid); err == nil {
			t.Fatalf("ProviderRepositoryHost(%q) accepted an invalid endpoint", invalid)
		}
	}
}

func TestResolveRepositoryIdentityFromTheIntakeCloneURL(t *testing.T) {
	identity, err := ResolveRepositoryIdentity("https://github.com/acme/service.git", "", "github.com")
	if err != nil {
		t.Fatalf("ResolveRepositoryIdentity: %v", err)
	}
	if identity.Repository != "acme/service" || identity.Host != "github.com" ||
		identity.CloneURL != "https://github.com/acme/service.git" || identity.Override {
		t.Fatalf("resolved identity = %+v", identity)
	}
	if err := identity.Validate(); err != nil {
		t.Fatalf("resolved identity failed validation: %v", err)
	}
}

func TestResolveRepositoryIdentityRejectsAHostMismatch(t *testing.T) {
	_, err := ResolveRepositoryIdentity("https://git-mirror.internal/acme/service", "", "github.com")
	if err == nil || !errors.Is(err, ErrRepositoryIdentity) {
		t.Fatalf("host mismatch error = %v", err)
	}
	if !strings.Contains(err.Error(), "configured provider host") {
		t.Fatalf("host mismatch error does not name the configured host: %v", err)
	}
}

func TestResolveRepositoryIdentityAppliesAnExplicitSlug(t *testing.T) {
	// A local preparation path cannot be derived, so the operator's explicit
	// slug is the only source; the configured host is recorded.
	identity, err := ResolveRepositoryIdentity("/srv/mirrors/service", "acme/service", "github.com")
	if err != nil {
		t.Fatalf("ResolveRepositoryIdentity with an override: %v", err)
	}
	if identity.Repository != "acme/service" || identity.Host != "github.com" || !identity.Override {
		t.Fatalf("override identity = %+v", identity)
	}

	// An override that contradicts a derivable URL is a configuration error.
	if _, err := ResolveRepositoryIdentity("https://github.com/acme/service", "acme/other", "github.com"); err == nil {
		t.Fatal("a contradicting repository_slug was accepted")
	}
	// An override on a URL from another host is refused.
	if _, err := ResolveRepositoryIdentity("https://git.example.com/acme/service", "acme/service", "github.com"); err == nil {
		t.Fatal("a repository_slug for a foreign host was accepted")
	}
}

func TestResolveRepositoryIdentityRefusesAnUnderivableValueWithoutOverride(t *testing.T) {
	_, err := ResolveRepositoryIdentity("/srv/mirrors/service", "", "github.com")
	if err == nil || !errors.Is(err, ErrRepositoryIdentity) {
		t.Fatalf("underivable value error = %v", err)
	}
	if !strings.Contains(err.Error(), "repository_slug") {
		t.Fatalf("the refusal does not name the missing override: %v", err)
	}
}

func TestRepositoryOverrideCannotRelabelARemote(t *testing.T) {
	for _, remote := range []string{
		"https://mirror.example/mirrors/acme/service.git",
		"https://github.com/acme/service?redirect=mirror",
		"https://github.com/acme%2Fservice",
		"git@mirror.example:mirrors/acme/service.git",
		"file://mirror.example/srv/mirrors/service",
		"http://github.com/acme/service",
	} {
		if _, err := ResolveRepositoryIdentity(remote, "acme/service", "github.com"); !errors.Is(err, ErrRepositoryIdentity) {
			t.Errorf("remote %q accepted with an explicit slug, error = %v", remote, err)
		}
	}
}

func TestRepositoryIdentityRejectsDotAndEncodedPathSegments(t *testing.T) {
	// A clone URL whose decoded path contains a dot segment or an encoded
	// separator does not name provider owner/name, even when the decoded value
	// looks like two segments.
	for _, value := range []string{
		"https://github.com/acme/..",
		"https://github.com/../service",
		"https://github.com/./service",
		"https://github.com/acme%2F..",
		"https://github.com/acme%2fservice",
		"https://github.com/acme%5Cservice",
		"https://github.com/acme\\service",
		"ssh://git@github.com/acme/..",
		"git@github.com:acme/..",
		"git@github.com:acme/.",
	} {
		if _, _, ok := ParseProviderCloneURL(value); ok {
			t.Fatalf("ParseProviderCloneURL(%q) accepted a path-escaping identity", value)
		}
		if _, err := ResolveRepositoryIdentity(value, "", "github.com"); err == nil {
			t.Fatalf("ResolveRepositoryIdentity(%q) accepted a path-escaping identity", value)
		}
	}

	// An explicit override is an identity too, so it gets the same refusals.
	for _, override := range []string{"..", "acme/..", "../service", "acme/.", "acme%2Fservice", "acme\\service"} {
		if _, err := NewGitHubRepositoryResolver("", override); err == nil {
			t.Fatalf("NewGitHubRepositoryResolver accepted the dot/encoded slug %q", override)
		}
		if _, err := ResolveRepositoryIdentity("/srv/mirrors/service", override, "github.com"); err == nil {
			t.Fatalf("ResolveRepositoryIdentity accepted the dot/encoded override %q", override)
		}
	}
	identity := RepositoryIdentity{
		CloneURL: "https://github.com/acme/service", Host: "github.com", Repository: "acme/..",
	}
	if err := identity.Validate(); err == nil {
		t.Fatal("a repository identity with a dot segment was accepted")
	}
}

func TestGitHubRepositoryResolverHonorsTheEndpointAndOverride(t *testing.T) {
	resolver, err := NewGitHubRepositoryResolver("https://ghe.example.com/api/v3", "")
	if err != nil {
		t.Fatalf("NewGitHubRepositoryResolver: %v", err)
	}
	identity, err := resolver.ResolveRepository("https://ghe.example.com/acme/service")
	if err != nil {
		t.Fatalf("ResolveRepository: %v", err)
	}
	if identity.Host != "ghe.example.com" || identity.Repository != "acme/service" {
		t.Fatalf("enterprise identity = %+v", identity)
	}
	if _, err := resolver.ResolveRepository("https://github.com/acme/service"); err == nil {
		t.Fatal("the resolver accepted a clone URL from another host")
	}

	resolver, err = NewGitHubRepositoryResolver("https://api.github.com", "acme/service")
	if err != nil {
		t.Fatalf("NewGitHubRepositoryResolver with override: %v", err)
	}
	identity, err = resolver.ResolveRepository("/srv/mirrors/service")
	if err != nil {
		t.Fatalf("ResolveRepository with override: %v", err)
	}
	if identity.Repository != "acme/service" || !identity.Override {
		t.Fatalf("override identity = %+v", identity)
	}
	if _, err := NewGitHubRepositoryResolver("https://api.github.com", "not-a-slug"); err == nil {
		t.Fatal("an invalid repository_slug was accepted")
	}
}

func TestReviewBranchNameIsDeterministicPerRevision(t *testing.T) {
	first, err := ReviewBranchName("change-1", "revision-a")
	if err != nil {
		t.Fatalf("ReviewBranchName: %v", err)
	}
	again, err := ReviewBranchName("change-1", "revision-a")
	if err != nil {
		t.Fatalf("ReviewBranchName: %v", err)
	}
	other, err := ReviewBranchName("change-1", "revision-b")
	if err != nil {
		t.Fatalf("ReviewBranchName: %v", err)
	}
	if first != again {
		t.Fatalf("the same change and revision produced %q and %q", first, again)
	}
	if first == other {
		t.Fatalf("a new revision reused the published branch %q", first)
	}
	if _, err := ReviewBranchName("", "revision-a"); err == nil {
		t.Fatal("ReviewBranchName accepted an empty change id")
	}
}

func TestLoadGitHubWriteTokenRefusesAnInsecureFile(t *testing.T) {
	dir := t.TempDir()
	ownerOnly := filepath.Join(dir, "write.token")
	if err := os.WriteFile(ownerOnly, []byte(strings.Repeat("t", 40)), 0o600); err != nil {
		t.Fatal(err)
	}
	token, err := LoadGitHubWriteToken(ownerOnly)
	if err != nil {
		t.Fatalf("LoadGitHubWriteToken: %v", err)
	}
	if token != strings.Repeat("t", 40) {
		t.Fatalf("token = %q", token)
	}

	worldReadable := filepath.Join(dir, "world.token")
	if err := os.WriteFile(worldReadable, []byte(strings.Repeat("t", 40)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadGitHubWriteToken(worldReadable); err == nil {
		t.Fatal("a world-readable forge-write credential was accepted")
	}
	if _, err := LoadGitHubWriteToken(filepath.Join(dir, "missing.token")); err == nil {
		t.Fatal("a missing forge-write credential was accepted")
	}
}
