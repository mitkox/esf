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
	// V2CommandSocket is the private coordinator command socket served beside
	// the V2 coordinator worker. It stays restricted to the local gateway
	// service by peer credentials and never authenticates human operators
	// directly. Empty keeps coordinator startup unchanged; the standalone
	// `order v2 serve` command remains available.
	V2CommandSocket string `toml:"v2_command_socket"`
	// V2TrialSocket is the private coordinator trial-check/control socket
	// served beside the V2 coordinator worker. The local gateway and trial
	// relay use it for signed begin/end, Check and signed control frames;
	// journal-free verification workers only attach guests through it. Empty
	// keeps coordinator startup unchanged and trial callers fail closed.
	V2TrialSocket string `toml:"v2_trial_socket"`
	// V2TrialRelay is the allowlisted relay endpoint pinned into trial grants
	// and guest manifests. It must be listed in the profile trial contract's
	// AllowOut destinations.
	V2TrialRelay string `toml:"v2_trial_relay"`
	// V2AdmissionSocket is the private coordinator admission socket served
	// beside the V2 coordinator worker. Journal-free verification callers use
	// it for narrow first-use and signed-settlement primitives; the client
	// carries no journal signing key or writer desk. Empty keeps coordinator
	// startup unchanged and verification callers fail closed.
	V2AdmissionSocket string `toml:"v2_admission_socket"`
	// V2ProfileFile is the owner-only, read-only V2 operator profile. It carries
	// no operator, provider, coordinator, journal or gateway credentials; the
	// optional bounded trial.identity lab test credential is the only exception.
	// It is the sole source of truth for V2 program pins and the
	// production source of repositories, checks, people, limits, budget, risk
	// and the trial guest contract. Empty keeps legacy library seams usable;
	// production coordinator startup requires it.
	V2ProfileFile string `toml:"v2_profile_file"`
	// V2VerificationConfigFile is the coordinator-owned path to the dedicated
	// credential-free verification worker role configuration. U10 mounts it
	// only into the verification Deployment; it carries the minimal role
	// fields, Cube credentials, sockets and input/output directories.
	V2VerificationConfigFile string `toml:"v2_verification_config_file"`
	// V2VerificationInputDir and V2VerificationOutputDir are the coordinator's
	// views of the verification worker's digest-addressed read-only input
	// mount and separate output staging directory. The coordinator materializes
	// inputs there before dispatch and imports verified outputs from staging.
	V2VerificationInputDir  string `toml:"v2_verification_input_dir"`
	V2VerificationOutputDir string `toml:"v2_verification_output_dir"`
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
	if o.V2ProfileFile != "" {
		if _, err := LoadOrderV2Profile(o.V2ProfileFile); err != nil {
			return err
		}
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
