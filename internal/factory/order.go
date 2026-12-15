package factory

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"strings"

	"github.com/mitkox/esf/internal/forge"
)

// Recheck the persisted identity on resumed legacy activities. Those activity
// inputs predate work orders and carry only the run ID.
func (a *Activities) allowLegacyRun(runID string) error {
	if len(a.cfg.Orders.Repositories) == 0 {
		return nil
	}
	data, err := ReadArtifact(a.artifactFactory, runID, ArtifactTask)
	if err != nil {
		return err
	}
	var task struct{ Repository string }
	if err = json.Unmarshal(data, &task); err != nil {
		return err
	}
	return a.cfg.AllowLegacy(task.Repository, "")
}

func (a *ChangeLifecycleActivities) allowLegacyChange(id string) error {
	if len(a.cfg.Orders.Repositories) == 0 {
		return nil
	}
	_, err := a.loadChange(id)
	return err
}

// Enrollment is independent of the worker switch. Turning the worker off
// must never return a protected repository to automatic publication.
type OrderConfig struct {
	Repositories        []string `toml:"repositories"`
	Mode                string   `toml:"mode"`
	PolicyFile          string   `toml:"policy_file"`
	Root                string   `toml:"root"`
	AuditRoot           string   `toml:"audit_root"`
	KeyFile             string   `toml:"key_file"`
	PublicKey           string   `toml:"public_key"`
	Queue               string   `toml:"queue"`
	PermissionTokenFile string   `toml:"permission_token_file"`

	// V2 is a separate, opt-in path. Empty or "disabled" keeps every existing
	// installation on V1; the other values select the activation row in the
	// operator matrix. The queues are deliberately distinct from V1.
	V2Mode              string `toml:"v2_mode"`
	V2Queue             string `toml:"v2_queue"`
	V2ExecutionQueue    string `toml:"v2_execution_queue"`
	V2VerificationQueue string `toml:"v2_verification_queue"`
}

func orderRepository(source string) (string, error) {
	source = strings.TrimPrefix(strings.TrimPrefix(source, "local:"), "file://")
	if filepath.IsAbs(source) {
		resolved, err := filepath.EvalSymlinks(source)
		if err != nil {
			return "", err
		}
		return "local:" + resolved, nil
	}
	host, slug, ok := forge.ParseProviderCloneURL(source)
	if !ok {
		return "", errors.New("ambiguous repository identity")
	}
	if h, port, e := net.SplitHostPort(host); e == nil {
		if port != "443" && port != "22" && port != "80" {
			return "", errors.New("ambiguous repository port")
		}
		host = h
	}
	if u, err := url.Parse(source); err == nil && u.RawPath != "" {
		return "", errors.New("encoded repository path")
	}
	return strings.ToLower(strings.TrimSuffix(host, ".") + "/" + strings.TrimSuffix(strings.ToLower(slug), ".git")), nil
}

func (c Config) AllowLegacy(remote, local string) error {
	if len(c.Orders.Repositories) == 0 {
		return nil
	}
	if (local == "") == (remote == "") {
		return errors.New("need exactly one repository identity")
	}
	if local != "" {
		remote = local
	}
	if dir := strings.TrimPrefix(strings.TrimPrefix(remote, "local:"), "file://"); filepath.IsAbs(dir) {
		if !slices.Contains(c.Repositories.LocalPaths, dir) {
			return errors.New("unregistered local order source")
		}
	} else if parsed, err := url.Parse(remote); err == nil && oneOf(parsed.Scheme, "https", "ssh", "git") && parsed.Hostname() != "" {
		// Other providers may use nested namespaces or nonstandard ports.
		host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
		sameHost := false
		for _, registered := range c.Orders.Repositories {
			key, err := orderRepository(registered)
			if err != nil {
				return err
			}
			if strings.HasPrefix(key, host+"/") {
				sameHost = true
				break
			}
		}
		if !sameHost {
			return nil
		}
	}
	key, err := orderRepository(remote)
	if err != nil {
		return err
	}
	for _, registered := range c.Orders.Repositories {
		id, err := orderRepository(registered)
		if err != nil {
			return err
		}
		if id == key {
			return errors.New("protected repository requires a work order")
		}
	}
	return nil
}

func (c Config) validateOrders() error {
	o := c.Orders
	seen := map[string]bool{}
	for _, repo := range o.Repositories {
		k, err := orderRepository(repo)
		if err != nil || seen[k] {
			return fmt.Errorf("invalid or duplicate enrolled repository %q", repo)
		}
		seen[k] = true
	}
	if c.ForgeConnector.Enabled {
		if err := c.AllowLegacy(c.ForgeConnector.Mapping.Repository, ""); err != nil {
			return err
		}
		if len(seen) > 0 && c.ForgeConnector.RepositorySlug != "" {
			host, err := forge.ProviderRepositoryHost(c.ForgeConnector.GitHub.APIBaseURL)
			if err != nil || seen[strings.ToLower(host+"/"+c.ForgeConnector.RepositorySlug)] {
				return errors.New("protected forge mapping")
			}
		}
	}
	if o.Mode == "" || o.Mode == "disabled" {
		return nil
	}
	if (o.Mode != "shadow" && o.Mode != "protected") || len(seen) == 0 || o.PolicyFile == "" || o.PublicKey == "" || !filepath.IsAbs(o.Root) || !filepath.IsAbs(o.AuditRoot) || o.Root == o.AuditRoot || !orderName.MatchString(o.Queue) || o.Queue == c.Temporal.TaskQueue || o.Queue == c.Lifecycle.TaskQueue || o.Queue+"-execution" == c.Temporal.TaskQueue || o.Queue+"-execution" == c.Lifecycle.TaskQueue {
		return errors.New("invalid orders mode, enrollment, policy, trust roots or task queue")
	}
	return nil
}
