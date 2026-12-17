package factory

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/mitkox/esf/internal/agentharness"
	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/deploy"
	"github.com/mitkox/esf/internal/evidence"
	artifacts "github.com/mitkox/esf/internal/factoryartifacts"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/identity"
	"github.com/mitkox/esf/internal/repository"
	"github.com/mitkox/esf/internal/sandbox/cube"
	"github.com/mitkox/esf/internal/tomlx"
	"github.com/mitkox/esf/internal/verification"
)

// Version is the factory implementation version recorded in every run
// manifest. It is what makes "which factory produced this patch?" answerable.
var Version = "1.0.0"

// ConfigSchemaVersion changes only when the operator configuration format changes.
const ConfigSchemaVersion = 1

// Config is the operator configuration for the whole factory.
//
// Everything in this structure is OPERATOR policy. A task or API caller can
// choose only: the task text, an approved repository, and an approved revision.
type Config struct {
	Orders        OrderConfig `toml:"orders"`
	SchemaVersion int         `toml:"schema_version"`
	// FactoryVersion overrides Version in evidence when set.
	FactoryVersion string `toml:"factory_version"`

	Cube     cube.Config    `toml:"cube"`
	Temporal TemporalConfig `toml:"temporal"`
	Storage  StorageConfig  `toml:"storage"`
	Limits   LimitsConfig   `toml:"limits"`
	Sandbox  SandboxConfig  `toml:"sandbox"`

	// Harnesses are the agent registrations, keyed by harness name.
	Harnesses map[string]HarnessConfig `toml:"harnesses"`

	// Models are the named model endpoints a harness may use.
	Models map[string]ModelConfig `toml:"models"`

	// Egress holds the named network policies a run may execute under.
	Egress map[string]EgressPolicyConfig `toml:"egress"`

	// Workspaces are the named pre-warmed execution environments.
	Workspaces map[string]WorkspaceConfig `toml:"workspaces"`

	// Budgets are the named spending ceilings.
	Budgets map[string]BudgetConfig `toml:"budgets"`

	// Scopes are the tenancy boundaries. A caller names one; it can only
	// narrow the operator's global policy, never widen it.
	Scopes map[string]ScopeConfig `toml:"scopes"`

	// Hardening is the defense-in-depth policy: egress acknowledgement, the
	// per-run egress probe, behavior monitoring, gate self-modification and
	// security alerting.
	Hardening HardeningConfig `toml:"hardening"`

	// Review configures the human review gate.
	Review ReviewConfig `toml:"review"`
	// Intake is an optional host-side advisory, never an execution policy.
	Intake IntakeConfig `toml:"intake"`

	// Identity configures the scoped service credentials and the automation
	// sponsor. It is disabled by default, and a disabled section reads no file.
	Identity IdentityConfig `toml:"identity"`

	// Lifecycle configures the change lifecycle workflow and its separate
	// worker. It is disabled by default; enabling it starts a second Temporal
	// worker on its own task queue.
	Lifecycle LifecycleConfig `toml:"lifecycle"`

	// Deploy maps operator-configured deploy targets by name. Every target is
	// disabled by default; an enabled target requires the lifecycle worker, an
	// operator-recorded prior deployment and (unless it has no deploy step) an
	// owner-only credential file. A disabled target validates nothing and reads
	// no file, so an upgrade that leaves deploy off cannot fail on settings it
	// does not use. No target is ever enabled by this binary.
	Deploy map[string]DeployTargetConfig `toml:"deploy"`

	// Forge configures the signed work-item intake and its operator mapping. It
	// is decoded through ForgeConnector (the same TOML table) and copied here
	// after load, so readers keep one canonical connector value.
	Forge forge.Config `toml:"-"`
	// ForgeConnector decodes the complete [forge] table: the intake connector
	// plus the U6c delivery adapters. It is disabled by default; a disabled
	// section reads no secret file and adds no external surface.
	ForgeConnector ForgeConnectorConfig `toml:"forge"`

	// Chat configures the optional chat-approval surface. It decodes [chat]
	// and [chat.teams]; a disabled section reads no credential.
	Chat ChatApprovalConfig `toml:"chat"`

	// Evidence configures the signed change evidence bundle and its offline
	// verification keys. It is disabled by default; a disabled section reads no
	// key file and no bundle is written. Enabling it requires the lifecycle,
	// because the bundle is a lifecycle completion artifact.
	Evidence EvidenceConfig `toml:"evidence"`

	// Policies are the named, operator-owned risk policies a change selects by
	// name from its operator mapping. A missing or unknown policy fails closed
	// to the human-approval tier. The TOML section is always decoded, so a
	// malformed section is still a configuration error; only its semantic
	// validation and use are gated on the lifecycle being enabled.
	Policies map[string]RiskPolicy `toml:"policies"`

	// Verification holds the deterministic gate profiles.
	Verification map[string]verification.Profile `toml:"verification"`

	// Repositories constrains which remote and local repositories may be used.
	Repositories RepositoriesConfig `toml:"repositories"`

	Observability ObservabilityConfig `toml:"observability"`
}

// ForgeConnectorConfig is the decoded [forge] table. The connector contract is
// embedded so every pre-U6c setting keeps its meaning, and the delivery
// adapters are explicit sub-tables.
type ForgeConnectorConfig struct {
	forge.Config
	// RepositorySlug optionally supplies the provider owner/name the mapped
	// clone URL should resolve to. It exists for a preparation path that is not
	// itself a provider URL; when the mapped repository is a provider URL the
	// slug must agree with it, and either way its host must be the configured
	// forge host.
	RepositorySlug string `toml:"repository_slug"`
	// GitHub is the reference forge adapter that publishes and reads provider
	// facts.
	GitHub forge.GitHubConfig `toml:"github"`
	// CI is the authenticated CI result ingester.
	CI ForgeCIConfig `toml:"ci"`
	// Outbox is the durable status-writeback queue.
	Outbox ForgeOutboxConfig `toml:"outbox"`
	// MergeExecutor is the optional signed external merge transport. It is
	// disabled by default; when enabled, the lifecycle keeps the first-party
	// adapter for publication and the pre-merge candidate read and delegates
	// only the merge effect to the signed executor.
	MergeExecutor forge.MergeExecutorConfig `toml:"merge_executor"`
}

// ForgeCIConfig is the [forge.ci] section. The ingester configuration is
// embedded from internal/forge; only the enable switch and the required check
// context belong to the factory.
type ForgeCIConfig struct {
	Enabled bool `toml:"enabled"`
	// CheckContext is the required CI check this lifecycle accepts. It must be
	// configured when CI reading is enabled.
	CheckContext string `toml:"check_context"`
	forge.CIConfig
}

// ForgeOutboxConfig is the [forge.outbox] section. The queue itself is built
// by internal/forge from these bounded retry settings.
type ForgeOutboxConfig struct {
	Enabled     bool           `toml:"enabled"`
	MaxAttempts int            `toml:"max_attempts"`
	BaseBackoff tomlx.Duration `toml:"base_backoff"`
	MaxBackoff  tomlx.Duration `toml:"max_backoff"`
	// DrainInterval bounds how often the lifecycle worker retries pending
	// status writebacks on its own, so a failed write is not stranded until the
	// next publication. Zero selects DefaultForgeOutboxDrainInterval.
	DrainInterval tomlx.Duration `toml:"drain_interval"`
}

// DefaultForgeOutboxDrainInterval is the conservative scheduled drain
// interval. It is slower than the first retry backoff so a transient provider
// failure is normally retried by the in-line delivery first.
const DefaultForgeOutboxDrainInterval = 30 * time.Second

// MaxForgeOutboxDrainInterval is the largest operator-configurable drain
// interval.
const MaxForgeOutboxDrainInterval = time.Hour

// drainInterval returns the configured scheduled-drain interval. It is the
// runtime accessor; Validate rejects a negative value instead of letting this
// method silently replace a misconfiguration with the default.
func (c ForgeOutboxConfig) drainInterval() time.Duration {
	if interval := c.DrainInterval.Std(); interval > 0 {
		return interval
	}
	return DefaultForgeOutboxDrainInterval
}

// validateDrainInterval distinguishes an unset/zero interval (the default)
// from a negative one, which is a configuration error rather than a request for
// the default.
func (c ForgeOutboxConfig) validateDrainInterval() (time.Duration, error) {
	interval := c.DrainInterval.Std()
	if interval < 0 {
		return 0, errors.New("drain_interval must not be negative")
	}
	if interval == 0 {
		return DefaultForgeOutboxDrainInterval, nil
	}
	if interval < time.Second || interval > MaxForgeOutboxDrainInterval {
		return 0, fmt.Errorf("drain_interval must be between 1s and %s", MaxForgeOutboxDrainInterval)
	}
	return interval, nil
}

// retryPolicy returns the configured bounds with operator defaults.
func (c ForgeOutboxConfig) retryPolicy() forge.RetryPolicy {
	policy := forge.DefaultRetryPolicy()
	if c.MaxAttempts > 0 {
		policy.MaxAttempts = c.MaxAttempts
	}
	if c.BaseBackoff.Std() > 0 {
		policy.BaseBackoff = c.BaseBackoff.Std()
	}
	if c.MaxBackoff.Std() > 0 {
		policy.MaxBackoff = c.MaxBackoff.Std()
	}
	return policy
}

// forgeConfig builds the adapter configuration for one provider.
func (c ForgeOutboxConfig) forgeConfig(provider, artifactRoot string) forge.OutboxConfig {
	return forge.OutboxConfig{Provider: provider, ArtifactRoot: artifactRoot, Policy: c.retryPolicy()}
}

// ChatApprovalConfig is the [chat] table. Only the Microsoft Teams adapter
// exists in this phase.
type ChatApprovalConfig struct {
	Teams TeamsApprovalConfig `toml:"teams"`
}

// TeamsApprovalConfig is the [chat.teams] section: the adapter contract plus
// the operator-configured destination conversation.
type TeamsApprovalConfig struct {
	chat.TeamsConfig
	// ConversationID is the operator-configured Teams conversation the approval
	// card is sent to. It is configuration, never read from a payload.
	ConversationID string `toml:"conversation_id"`
}

// resolveForgeConnector fills Forge from the decoded [forge] table. LoadConfig
// calls it after decode; Config values constructed in code keep working because
// their Forge field is set directly.
func (c *Config) resolveForgeConnector() {
	if c == nil {
		return
	}
	c.Forge = c.ForgeConnector.Config
}

// Defaults for the change lifecycle. They are named here so the worker, the
// workflow and the operator documentation cannot drift.
const (
	// DefaultLifecycleTaskQueue is the lifecycle worker's queue. It must stay
	// disjoint from temporal.task_queue: lifecycle decisions and implementation
	// activities never share a poller.
	DefaultLifecycleTaskQueue = "factory-lifecycle"
	// DefaultLifecycleApprovalTimeout bounds the wait for a verified review
	// action. Expiry is recorded as NEEDS_HUMAN, never as approval.
	DefaultLifecycleApprovalTimeout = 24 * time.Hour
	// DefaultLifecycleCITimeout bounds external CI ingestion once the shipping
	// path uses it.
	DefaultLifecycleCITimeout = 30 * time.Minute
	// DefaultLifecycleDecisionPollInterval is how often the lifecycle workflow
	// polls the provider decision surface while it waits at REVIEW. The durable
	// approval store is still the authority; the poll only discovers a
	// provider-verified decision that was written after the last signal.
	DefaultLifecycleDecisionPollInterval = 30 * time.Second
	// MaxLifecycleDecisionPollInterval is the largest operator-configurable
	// poll interval.
	MaxLifecycleDecisionPollInterval = time.Hour
	// DefaultLifecycleDeployTimeout bounds a deploy once the shipping path uses
	// it.
	DefaultLifecycleDeployTimeout = 30 * time.Minute
	// DefaultLifecycleMaxReworkAttempts bounds automated rework activations.
	DefaultLifecycleMaxReworkAttempts = 3
	// MaxLifecycleReworkAttempts is the largest operator-configurable bound.
	// A larger value is a configuration error rather than an accepted retry
	// loop.
	MaxLifecycleReworkAttempts = 10
	// DefaultEvidenceRetentionDays is how long a signed change evidence bundle
	// is retained before the operator's retention policy lists it as expired.
	// Retention never deletes a bundle without an explicit `factory retention
	// apply` with the preview's plan digest.
	DefaultEvidenceRetentionDays = 365
	// MaxEvidenceRetentionDays bounds the operator-configurable retention age.
	MaxEvidenceRetentionDays = 36500
)

// LifecycleConfig configures the change lifecycle workflow and its separate
// worker.
//
// The section is disabled by default. While it is disabled the factory starts
// no lifecycle worker and skips the section's semantic validation, so the
// direct run path is unchanged. The TOML section is still decoded, so a
// malformed value is still a configuration error.
type LifecycleConfig struct {
	// Enabled starts the second worker and admits lifecycle workflows.
	Enabled bool `toml:"enabled"`
	// TaskQueue is the lifecycle worker's Temporal queue. It must differ from
	// temporal.task_queue.
	TaskQueue string `toml:"task_queue"`
	// ApprovalTimeout bounds the wait for a verified approval, rejection or
	// cancellation action. An expiry records NEEDS_HUMAN, never success.
	ApprovalTimeout tomlx.Duration `toml:"approval_timeout"`
	// CITimeout bounds external CI result ingestion.
	CITimeout tomlx.Duration `toml:"ci_timeout"`
	// DecisionPollInterval bounds how often the workflow polls the provider
	// decision surface. Empty defaults to DefaultLifecycleDecisionPollInterval.
	DecisionPollInterval tomlx.Duration `toml:"decision_poll_interval"`
	// DeployTimeout bounds a deploy.
	DeployTimeout tomlx.Duration `toml:"deploy_timeout"`
	// MaxReworkAttempts bounds automated rework activations.
	MaxReworkAttempts int `toml:"max_rework_attempts"`
	// DryRun records the merge operation the lifecycle intended to dispatch and
	// performs no external mutation: no provider merge call, no required-status
	// success and no merge alert. Merging therefore requires both
	// enabled = true and dry_run = false; dry_run also applies to future deploy
	// activations.
	DryRun bool `toml:"dry_run"`
}

// Validate checks a lifecycle section. A disabled section is always valid and
// reads no setting, so an upgrade that keeps the lifecycle off cannot fail on
// fields it does not use.
func (c LifecycleConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	var problems []string
	if strings.TrimSpace(c.TaskQueue) == "" {
		problems = append(problems, "task_queue is required")
	}
	if c.ApprovalTimeout <= 0 {
		problems = append(problems, "approval_timeout must be positive")
	}
	if c.CITimeout <= 0 {
		problems = append(problems, "ci_timeout must be positive")
	}
	if c.DecisionPollInterval < 0 || (c.DecisionPollInterval > 0 && (c.DecisionPollInterval.Std() < time.Second || c.DecisionPollInterval.Std() > MaxLifecycleDecisionPollInterval)) {
		problems = append(problems, fmt.Sprintf("decision_poll_interval must be between 1s and %s", MaxLifecycleDecisionPollInterval))
	}
	if c.DeployTimeout <= 0 {
		problems = append(problems, "deploy_timeout must be positive")
	}
	if c.MaxReworkAttempts < 1 || c.MaxReworkAttempts > MaxLifecycleReworkAttempts {
		problems = append(problems, fmt.Sprintf("max_rework_attempts must be between 1 and %d", MaxLifecycleReworkAttempts))
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// EvidenceConfig is the [evidence] operator section: the factory-held Ed25519
// signing key, its stable key reference, the retained verification-key ring and
// the retention age.
//
// The section is disabled by default. While it is disabled the factory writes
// no bundle, reads no key and changes no lifecycle behavior. A bundle is a
// lifecycle completion artifact, so enabling evidence requires the lifecycle.
type EvidenceConfig struct {
	// Enabled turns on signed change evidence. A change started while it is
	// disabled completes without a bundle.
	Enabled bool `toml:"enabled"`
	// SigningKeyFile is the absolute, owner-only Ed25519 PKCS#8 PEM private
	// key. It is read through internal/secretfile; the value is never printed,
	// stored in a bundle or placed in a workflow payload.
	SigningKeyFile string `toml:"signing_key_file"`
	// KeyRef is the operator's stable label for the signing key, recorded in
	// every signature block. Empty defaults to the key id at signing time; set
	// it to make rotation legible (for example "factory-evidence-2027-01").
	KeyRef string `toml:"key_ref"`
	// PublicKeyFiles are the retained verification-key files. A rotated key
	// and every old key whose bundles are still retained belong here. Each
	// file may hold several PKIX PEM blocks or OpenSSH ssh-ed25519 lines.
	PublicKeyFiles []string `toml:"public_key_files"`
	// VerificationKeyFile is the optional single key the console and operator
	// tooling use when no explicit public-key path is supplied.
	VerificationKeyFile string `toml:"verification_key_file"`
	// RetentionDays is the age after which a signed bundle is listed as
	// expired by `factory retention preview --kind change-evidence`. It never
	// deletes without `apply` and the preview plan digest.
	RetentionDays int `toml:"retention_days"`
}

// Validate checks an evidence section. A disabled section is always valid and
// reads no key file, so an upgrade that leaves evidence off cannot fail on
// fields it does not use.
func (c EvidenceConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	var problems []string
	if strings.TrimSpace(c.SigningKeyFile) == "" {
		problems = append(problems, "signing_key_file is required when evidence is enabled")
	} else {
		signingKey, err := evidence.LoadSigningKey(c.SigningKeyFile)
		if err != nil {
			problems = append(problems, fmt.Sprintf("signing_key_file: %v", err))
		} else {
			ring, ringProblems := c.verificationKeys()
			problems = append(problems, ringProblems...)
			if pub, ok := signingKey.Public().(ed25519.PublicKey); ok && len(ring) > 0 && !containsEvidenceKeyID(ring, evidence.KeyID(pub)) {
				problems = append(problems, "public_key_files/verification_key_file do not contain the configured signing key; retain the public half of the signing key so bundles verify offline")
			}
		}
	}
	if strings.TrimSpace(c.KeyRef) != "" && !evidenceKeyRefPattern.MatchString(strings.TrimSpace(c.KeyRef)) {
		problems = append(problems, "key_ref must be a stable operator label (letters, digits, '.', '_', ':' and '-')")
	}
	// A configured key reference must not contain credential-shaped text; the
	// signer refuses it, so configuration validation reports it at startup
	// instead of at the first completion.
	if evidence.RedactText(c.KeyRef) != c.KeyRef {
		problems = append(problems, "key_ref contains a credential-shaped value; choose a stable operator label")
	}
	if c.RetentionDays < 7 || c.RetentionDays > MaxEvidenceRetentionDays {
		problems = append(problems, fmt.Sprintf("retention_days must be between 7 and %d", MaxEvidenceRetentionDays))
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// evidenceKeyRefPattern mirrors the signer's key-reference grammar. It is
// duplicated rather than exported from internal/evidence so configuration
// validation stays a pure read of the value.
var evidenceKeyRefPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@#-]{0,127}$`)

// verificationKeys loads every configured public verification key. A malformed
// or unreadable key file is a configuration error when evidence is enabled.
func (c EvidenceConfig) verificationKeys() ([]ed25519.PublicKey, []string) {
	var keys []ed25519.PublicKey
	var problems []string
	paths := append([]string(nil), c.PublicKeyFiles...)
	if path := strings.TrimSpace(c.VerificationKeyFile); path != "" {
		paths = append(paths, path)
	}
	for _, path := range paths {
		if strings.TrimSpace(path) != path || path == "" || !filepath.IsAbs(path) {
			problems = append(problems, fmt.Sprintf("verification key path %q must be absolute", path))
			continue
		}
		loaded, err := evidence.LoadPublicKeys(path)
		if err != nil {
			problems = append(problems, fmt.Sprintf("verification key %s: %v", path, err))
			continue
		}
		keys = append(keys, loaded...)
	}
	return keys, problems
}

func containsEvidenceKeyID(keys []ed25519.PublicKey, id string) bool {
	for _, key := range keys {
		if evidence.KeyID(key) == id {
			return true
		}
	}
	return false
}

// validateEvidence cross-checks the evidence section with the lifecycle. The
// bundle is written at lifecycle completion, so evidence without the lifecycle
// is a configuration that can never take effect.
func (c Config) validateEvidence() []string {
	if !c.Evidence.Enabled {
		return nil
	}
	var problems []string
	if !c.Lifecycle.Enabled {
		problems = append(problems, "evidence.enabled requires lifecycle.enabled = true: a bundle is a lifecycle completion artifact")
	}
	if err := c.Evidence.Validate(); err != nil {
		problems = append(problems, "evidence: "+err.Error())
	}
	return problems
}

// DeployCapabilitiesConfig is the [deploy.<target>.capabilities] section.
//
// The generic HTTP adapter cannot infer provider semantics, so the operator
// declares what the configured endpoint guarantees. A target with a deploy step
// is not enabled unless the adapter declares idempotency-key acceptance, an
// operation-status query and an independent post-deploy observation (R13/R34).
// A target whose rollback class permits automatic rollback must also declare
// the rollback capability.
type DeployCapabilitiesConfig struct {
	// IdempotencyKey reports that the target accepts the deterministic
	// operation id as its idempotency key.
	IdempotencyKey bool `toml:"idempotency_key"`
	// OperationStatus reports that the target can answer an operation-status
	// query after dispatch.
	OperationStatus bool `toml:"operation_status"`
	// PostDeployVerification reports that the status read is an independent
	// observation of the deployed revision, generation and health.
	PostDeployVerification bool `toml:"post_deploy_verification"`
	// Rollback reports that the target can restore a prior revision and
	// generation.
	Rollback bool `toml:"rollback"`
}

// capabilities maps the configuration onto the deploy contract's declaration.
func (c DeployCapabilitiesConfig) capabilities() deploy.Capabilities {
	return deploy.Capabilities{
		IdempotencyKey:         c.IdempotencyKey,
		OperationStatus:        c.OperationStatus,
		PostDeployVerification: c.PostDeployVerification,
		Rollback:               c.Rollback,
	}
}

// DeployTargetConfig is one operator-configured deploy target under
// [deploy.<name>].
//
// The target name is the TOML table key: it is the stable identifier the forge
// mapping selects, never a hostname or an endpoint. A provider payload can
// never select a target or an environment.
type DeployTargetConfig struct {
	// Enabled turns the target on. A disabled target validates nothing and
	// reads no credential file.
	Enabled bool `toml:"enabled"`
	// Environment is the configured environment this target deploys into. It is
	// cross-checked against the forge mapping so a change can never deploy into
	// an environment the mapping did not name.
	Environment string `toml:"environment"`
	// CompletionClass declares how a change to this target completes. It is
	// required and explicit: deployed-and-verified has a deploy step,
	// merged-with-no-deploy-step never dispatches to the target.
	CompletionClass string `toml:"completion_class"`
	// RollbackClass is the target's declared migration semantics. It is
	// required for a target with a deploy step.
	RollbackClass string `toml:"rollback_class"`
	// PriorRevision and PriorGeneration are the operator-recorded current
	// deployment the first deploy replaces (R37). They are the rollback
	// baseline; a target with a deploy step and no recorded prior deployment is
	// refused before dispatch.
	PriorRevision   string `toml:"prior_revision"`
	PriorGeneration int64  `toml:"prior_generation"`

	// Endpoint, DeployPath, StatusPath and RollbackPath address the deploy
	// surface. They are required only for a target with a deploy step.
	Endpoint     string `toml:"endpoint"`
	DeployPath   string `toml:"deploy_path"`
	StatusPath   string `toml:"status_path"`
	RollbackPath string `toml:"rollback_path"`
	// TokenFile is the absolute, owner-only deploy credential file. It is read
	// through the shared private-file reader and is never stored in
	// configuration or evidence.
	TokenFile string `toml:"token_file"`
	// AuthHeader and AuthScheme shape the credential header.
	AuthHeader string `toml:"auth_header"`
	AuthScheme string `toml:"auth_scheme"`
	// RequestTimeout bounds one HTTP attempt.
	RequestTimeout tomlx.Duration `toml:"request_timeout"`
	// MaxAttempts bounds retries for 429/408/5xx.
	MaxAttempts int `toml:"max_attempts"`
	// RetryBaseBackoff and RetryMaxBackoff bound the retry delay.
	RetryBaseBackoff tomlx.Duration `toml:"retry_base_backoff"`
	RetryMaxBackoff  tomlx.Duration `toml:"retry_max_backoff"`
	// MaxResponseBytes bounds one response body.
	MaxResponseBytes int64 `toml:"max_response_bytes"`
	// PollInterval is the delay between independent status reads.
	PollInterval tomlx.Duration `toml:"poll_interval"`
	// PollTimeout bounds the observation window after a dispatch.
	PollTimeout tomlx.Duration `toml:"poll_timeout"`
	// Capabilities declares what the configured endpoint guarantees.
	Capabilities DeployCapabilitiesConfig `toml:"capabilities"`
}

// target maps a configured target onto the deploy contract's target value.
func (c DeployTargetConfig) target(name string) (deploy.Target, error) {
	return deploy.Target{
		Name:            strings.TrimSpace(name),
		Environment:     strings.TrimSpace(c.Environment),
		CompletionClass: deploy.CompletionClass(strings.TrimSpace(c.CompletionClass)),
		RollbackClass:   deploy.RollbackClass(strings.TrimSpace(c.RollbackClass)),
	}, nil
}

// baseline returns the operator-recorded prior deployment.
func (c DeployTargetConfig) baseline() deploy.DeploymentBaseline {
	return deploy.DeploymentBaseline{
		Revision:   strings.TrimSpace(c.PriorRevision),
		Generation: c.PriorGeneration,
	}
}

// httpConfig maps the target onto the generic HTTP adapter configuration. A
// target with no deploy step is never dispatched to, so it has no adapter.
func (c DeployTargetConfig) httpConfig() deploy.HTTPConfig {
	return deploy.HTTPConfig{
		Enabled:          c.Enabled,
		Endpoint:         strings.TrimSpace(c.Endpoint),
		DeployPath:       strings.TrimSpace(c.DeployPath),
		StatusPath:       strings.TrimSpace(c.StatusPath),
		RollbackPath:     strings.TrimSpace(c.RollbackPath),
		TokenFile:        strings.TrimSpace(c.TokenFile),
		AuthHeader:       strings.TrimSpace(c.AuthHeader),
		AuthScheme:       strings.TrimSpace(c.AuthScheme),
		RequestTimeout:   c.RequestTimeout.Std(),
		MaxAttempts:      c.MaxAttempts,
		RetryBaseBackoff: c.RetryBaseBackoff.Std(),
		RetryMaxBackoff:  c.RetryMaxBackoff.Std(),
		MaxResponseBytes: c.MaxResponseBytes,
		PollInterval:     c.PollInterval.Std(),
		PollTimeout:      c.PollTimeout.Std(),
		Capabilities:     c.Capabilities.capabilities(),
	}
}

// hasHTTPSettings reports whether any deploy-transport setting is present. A
// target with no deploy step must not configure one.
func (c DeployTargetConfig) hasHTTPSettings() bool {
	return strings.TrimSpace(c.Endpoint) != "" ||
		strings.TrimSpace(c.DeployPath) != "" ||
		strings.TrimSpace(c.StatusPath) != "" ||
		strings.TrimSpace(c.RollbackPath) != "" ||
		strings.TrimSpace(c.TokenFile) != "" ||
		strings.TrimSpace(c.AuthHeader) != "" ||
		strings.TrimSpace(c.AuthScheme) != "" ||
		c.RequestTimeout != 0 ||
		c.MaxAttempts != 0 ||
		c.RetryBaseBackoff != 0 ||
		c.RetryMaxBackoff != 0 ||
		c.MaxResponseBytes != 0 ||
		c.PollInterval != 0 ||
		c.PollTimeout != 0 ||
		c.Capabilities != (DeployCapabilitiesConfig{})
}

// Validate checks one deploy target. A disabled target is always valid and
// reads no file, so an operator can stage a section before enabling it.
func (c DeployTargetConfig) Validate(name string) error {
	if !c.Enabled {
		return nil
	}
	var problems []string
	target, err := c.target(name)
	if err != nil {
		problems = append(problems, err.Error())
	} else if err := target.Validate(); err != nil {
		problems = append(problems, err.Error())
	}
	if !target.HasDeployStep() {
		if c.hasHTTPSettings() {
			problems = append(problems, fmt.Sprintf(
				"target %q declares completion_class %q: a target with no deploy step must not configure a deploy endpoint, credential or capability",
				name, target.CompletionClass))
		}
		if len(problems) > 0 {
			return fmt.Errorf("deploy target %q: %s", name, strings.Join(problems, "; "))
		}
		return nil
	}
	if err := c.baseline().Validate(); err != nil {
		problems = append(problems, "the operator-recorded prior deployment is required: "+err.Error())
	}
	httpConfig := c.httpConfig()
	if err := httpConfig.Validate(); err != nil {
		problems = append(problems, "http: "+err.Error())
	}
	caps := c.Capabilities.capabilities()
	if target.RollbackClass.AllowsAutomaticRollback() && !caps.Rollback {
		problems = append(problems, "capabilities.rollback is required for a target whose rollback_class permits automatic rollback")
	}
	if err := caps.ValidateForTarget(target); err != nil {
		problems = append(problems, err.Error())
	}
	if len(problems) > 0 {
		return fmt.Errorf("deploy target %q: %s", name, strings.Join(problems, "; "))
	}
	return nil
}

// validateDeployTargets checks every configured deploy target and the operator
// mapping's deploy cross-reference.
func (c Config) validateDeployTargets() []string {
	if len(c.Deploy) == 0 {
		return nil
	}
	var problems []string
	for name, target := range c.Deploy {
		if err := target.Validate(name); err != nil {
			problems = append(problems, err.Error())
		}
		if target.Enabled && !c.Lifecycle.Enabled {
			problems = append(problems, fmt.Sprintf("deploy target %q requires lifecycle.enabled = true", name))
		}
	}
	// The forge mapping is the only authority that selects a target for a work
	// item. A mapped target must exist, be enabled and name the same
	// environment; a target the mapping never selects is simply never used.
	mapped := strings.TrimSpace(c.Forge.Mapping.DeployTarget)
	if mapped == "" {
		return problems
	}
	target, ok := c.Deploy[mapped]
	if !ok {
		problems = append(problems, fmt.Sprintf(
			"forge.mapping.deploy_target %q is not a configured [deploy.%s] section", mapped, mapped))
		return problems
	}
	if !target.Enabled {
		problems = append(problems, fmt.Sprintf(
			"forge.mapping.deploy_target %q names a disabled deploy target", mapped))
	}
	if environment := strings.TrimSpace(c.Forge.Mapping.Environment); environment != "" &&
		environment != strings.TrimSpace(target.Environment) {
		problems = append(problems, fmt.Sprintf(
			"forge.mapping.environment %q does not match deploy target %q environment %q",
			environment, mapped, strings.TrimSpace(target.Environment)))
	}
	return problems
}

// IdentityConfig configures the factory's scoped service identities.
//
// A token's role is decided by the configuration slot it occupies; the file
// supplies only the secret. Paths must be absolute, distinct, owner-only
// regular files read through the shared private-file reader.
type IdentityConfig struct {
	// Enabled turns service-token attribution on. When false the factory reads
	// no identity file and the direct-run review path keeps its current local
	// OS-actor behavior. The section is still decoded.
	Enabled bool `toml:"enabled"`
	// OperatorTokenFile holds the operator-role token. A token file path is
	// configuration; the token value is never part of configuration.
	OperatorTokenFile string `toml:"operator_token_file"`
	// PipelineTokenFile holds the pipeline-role token.
	PipelineTokenFile string `toml:"pipeline_token_file"`
	// ReadOnlyTokenFile holds the read-only-role token.
	ReadOnlyTokenFile string `toml:"read_only_token_file"`
	// AutomationSponsor is the operator-configured owner recorded as the
	// sponsor for scheduled and automation intake. A sponsor is an owner
	// recorded at intake, never an approval.
	AutomationSponsor string `toml:"automation_sponsor"`
}

// CredentialFiles returns the configured role slots in canonical role order.
// Empty paths are included so validation can name the missing slot.
func (c IdentityConfig) CredentialFiles() []identity.CredentialFile {
	return []identity.CredentialFile{
		{Role: identity.RoleOperator, Path: c.OperatorTokenFile},
		{Role: identity.RolePipeline, Path: c.PipelineTokenFile},
		{Role: identity.RoleReadOnly, Path: c.ReadOnlyTokenFile},
	}
}

// CredentialStatus reports each configured role token file's validity without
// returning token material. A disabled identity section reports no roles
// because it is not required to have any file.
func (c IdentityConfig) CredentialStatus() []identity.CredentialStatus {
	if !c.Enabled {
		return nil
	}
	return identity.CheckCredentials(c.CredentialFiles())
}

// LoadCredentials validates the identity section and loads its role tokens.
// It returns nil credentials for a disabled section.
func (c IdentityConfig) LoadCredentials() (*identity.Credentials, error) {
	if !c.Enabled {
		return nil, nil
	}
	credentials, problems := c.load()
	if len(problems) > 0 {
		return nil, fmt.Errorf("identity: %s", strings.Join(problems, "; "))
	}
	return credentials, nil
}

// Validate checks the identity section. A disabled section requires nothing.
func (c IdentityConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	_, problems := c.load()
	if len(problems) > 0 {
		return fmt.Errorf("identity: %s", strings.Join(problems, "; "))
	}
	return nil
}

// load is the single validation path used by Validate and LoadCredentials, so
// the two can never disagree about what a valid identity section is.
func (c IdentityConfig) load() (*identity.Credentials, []string) {
	var problems []string
	credentials, err := identity.LoadCredentials(c.CredentialFiles())
	if err != nil {
		problems = append(problems, strings.TrimPrefix(err.Error(), "identity: "))
	}
	if strings.TrimSpace(c.AutomationSponsor) == "" {
		problems = append(problems, "automation_sponsor is required when identity is enabled")
	} else if err := validateProviderAccountIdentifier("automation_sponsor", c.AutomationSponsor); err != nil {
		problems = append(problems, err.Error())
	}
	return credentials, problems
}

// SandboxConfig controls factory-owned sandbox preparation.
type SandboxConfig struct {
	// BasePackages are installed in EVERY sandbox before the agent harness is
	// provisioned.
	//
	// These belong to the factory, not to a harness: repository preparation
	// needs git regardless of which agent runs, so making the requirement a
	// harness detail would leave the factory unable to clone for any harness
	// that forgot to declare it.
	BasePackages []string `toml:"base_packages"`

	// SetupScript is factory-owned shell code run after BasePackages and before
	// the agent harness is provisioned.
	//
	// It exists for toolchains a package manager cannot provide — a language
	// runtime's dependencies, for example. It is OPERATOR configuration and
	// must never contain task-derived text. It runs before the repository is
	// cloned, so it can only prepare the image, not the checkout.
	SetupScript string `toml:"setup_script"`

	// AllowAttach permits `factory attach`, which executes an operator-supplied
	// command inside a run's sandbox. It is DEFAULT CLOSED for the same reason a
	// debug port is: attach is remote code execution with the factory's
	// credentials, and it must be an explicit operator decision, never a
	// caller's. Every attach is audited in the run's evidence directory.
	AllowAttach bool `toml:"allow_attach"`

	// AllowPreview permits `factory preview`, which publishes a port from a
	// run's sandbox through the deployment ingress. Default closed.
	AllowPreview bool `toml:"allow_preview"`

	// RuntimeAllowOut adds destinations for egress-managed harnesses. The
	// selected policy's allow_out remains in force after repository setup,
	// even when this list is empty. The model uses a separate injection rule.
	RuntimeAllowOut []string `toml:"runtime_allow_out"`
}

// TemporalConfig locates the Temporal cluster.
type TemporalConfig struct {
	HostPort  string `toml:"host_port"`
	Namespace string `toml:"namespace"`
	TaskQueue string `toml:"task_queue"`
	// IdentityPrefix identifies this factory worker in Temporal.
	IdentityPrefix string `toml:"identity_prefix"`
	PayloadKeyring string `toml:"payload_keyring"`
	TLS            bool   `toml:"tls"`
	ServerName     string `toml:"server_name"`
	CAFile         string `toml:"ca_file"`
	CertFile       string `toml:"cert_file"`
	KeyFile        string `toml:"key_file"`
	APIKeyEnv      string `toml:"api_key_env"`
}

// StorageConfig controls durable artifact storage.
type StorageConfig struct {
	// DataDir is the artifact root. It must be durable and must NOT be inside a
	// sandbox.
	DataDir string `toml:"data_dir"`
}

// LimitsConfig holds per-run resource ceilings.
type LimitsConfig struct {
	CommandOutputBytes  int64          `toml:"command_output_bytes"`
	ArtifactBytes       int64          `toml:"artifact_bytes"`
	WorkerConcurrency   int            `toml:"worker_concurrency"`
	WorkerStopTimeout   tomlx.Duration `toml:"worker_stop_timeout"`
	AgentTimeout        tomlx.Duration `toml:"agent_timeout"`
	VerificationTimeout tomlx.Duration `toml:"verification_timeout"`
	TotalTimeout        tomlx.Duration `toml:"total_timeout"`
	SandboxIdleTimeout  tomlx.Duration `toml:"sandbox_idle_timeout"`
	CPUMilli            int            `toml:"cpu_milli"`
	MemoryMiB           int            `toml:"memory_mib"`
	DiskMiB             int            `toml:"disk_mib"`
}

// RepositoriesConfig constrains remote and host repository access.
type RepositoriesConfig struct {
	// Allowed is the allowlist of git URL prefixes. Empty disallows all remote
	// repositories.
	Allowed []string `toml:"allowed"`
	// LocalPaths registers exact canonical host repository directories. Empty
	// disables local sources; this never grants descendant or prefix access.
	LocalPaths []string `toml:"local_paths"`
}

// ObservabilityConfig configures trace export.
type ObservabilityConfig struct {
	// OTLPEndpoint, when set, enables OTLP trace export. Empty disables it and
	// the factory uses no-op tracers, so no collector is required to run.
	OTLPEndpoint string `toml:"otel_endpoint"`
	// OTLPCAFile adds a trusted CA for a TLS-protected OTLP endpoint.
	OTLPCAFile string `toml:"otel_ca_file"`
	// ServiceName identifies the factory in traces.
	ServiceName string `toml:"service_name"`
}

// HarnessConfig is the operator declaration of an agent harness.
//
// A caller names one of these keys. It can never supply an executable.
type HarnessConfig struct {
	// Type selects "opencode", "pi", "prime", "claude", "codex", or "generic".
	Type string `toml:"type"`
	// Pi runs a pinned Node interpreter and a bundled runner, with an explicit
	// OpenAI-compatible protocol and bounded in-sandbox process recovery.
	RuntimeBinary      string `toml:"runtime_binary"`
	RuntimeSHA256      string `toml:"runtime_sha256"`
	API                string `toml:"api"`
	MaxProcessRestarts *int   `toml:"max_process_restarts"`
	// Executable is the agent program (generic harness only).
	Executable string `toml:"executable"`
	// Args is the fixed argument vector (generic harness only).
	Args []string `toml:"args"`
	// ModelFlag, when set, inserts "<flag> <model>" before Args.
	ModelFlag string `toml:"model_flag"`
	// Model is the default model.
	Model string `toml:"model"`
	// Provider selects the model provider for harnesses with a native provider
	// abstraction (Pi and Prime).
	Provider string `toml:"provider"`
	// ThinkingLevel controls reasoning effort for Pi and Prime.
	ThinkingLevel string `toml:"thinking_level"`
	// KernelPython is an absolute in-sandbox interpreter path for Prime's
	// persistent Python kernel. It must already contain prime-agent-runtime.
	KernelPython string `toml:"kernel_python"`
	// AgentDir is the in-sandbox Prime Agent state directory. Empty uses the
	// harness default.
	AgentDir string `toml:"agent_dir"`
	// Timeout bounds one agent run.
	Timeout tomlx.Duration `toml:"timeout"`
	// Binary is a host path in staging mode, or a sandbox path when preinstalled.
	Binary string `toml:"binary"`
	// Preinstalled verifies and runs the binary from the versioned Cube template.
	Preinstalled bool `toml:"preinstalled"`
	// BinarySHA256 pins the expected content of a staged standalone binary.
	BinarySHA256 string `toml:"binary_sha256"`
	// Packages are OS packages installed in the sandbox before the agent runs.
	Packages []string `toml:"packages"`
	// PassEnv names host environment variables allowed through to the agent.
	// Everything else is dropped, so unrelated host secrets cannot leak.
	PassEnv []string `toml:"pass_env"`
	// PromptMode selects prompt delivery ("stdin_file" or "argv").
	PromptMode string `toml:"prompt_mode"`
	// BaseURL points the agent at a protocol-compatible model gateway.
	BaseURL string `toml:"base_url"`
	// APIKeyEnv names the host environment variable holding the provider
	// credential. Its value is never persisted.
	APIKeyEnv string `toml:"api_key_env"`
	// APIKeyFile is an absolute, owner-only credential file used by
	// cube_egress mode. It is suitable for systemd credentials or Vault Agent.
	APIKeyFile string `toml:"api_key_file"`
	// CredentialMode controls where the provider credential is exposed.
	// "cube_egress" keeps it in CubeEgress and gives the agent only a harmless
	// placeholder; "environment" preserves the legacy in-process behavior.
	CredentialMode string `toml:"credential_mode"`
	// CatalogCache is a host path to the agent's model-catalog cache, staged
	// into the sandbox so model resolution does not depend on the network.
	CatalogCache string `toml:"catalog_cache"`
	// ProviderFiles maps an in-sandbox path to a host file holding the agent's
	// provider session state. Empty provisions nothing.
	//
	// SECURITY: opt-in operator configuration. The state becomes readable by the
	// agent inside the sandbox; the factory never logs it and never puts it in
	// the task prompt.
	ProviderFiles map[string]string `toml:"provider_files"`
}

// Default returns development defaults. Production operators should use the
// versioned example and pin all external endpoints and agent binaries.
//
// Defaults are a convenience, not an assumption: every value is overridable and
// Validate reports what is missing.
func Default() Config {
	forgeConfig := forge.DefaultConfig()
	return Config{
		FactoryVersion: Version,
		SchemaVersion:  ConfigSchemaVersion,
		Cube:           cube.ConfigFromEnv(),
		Temporal: TemporalConfig{
			HostPort:       "127.0.0.1:7233",
			Namespace:      "default",
			TaskQueue:      "factory",
			IdentityPrefix: "factory-worker",
		},
		Storage: StorageConfig{DataDir: ".factory"},
		Sandbox: SandboxConfig{
			// Repository preparation needs git in every sandbox, whatever the
			// agent harness is. ca-certificates makes HTTPS cloning work.
			BasePackages: []string{"git", "ca-certificates"},
		},
		Limits: LimitsConfig{
			CommandOutputBytes:  4 << 20,
			ArtifactBytes:       artifacts.DefaultMaxArtifactBytes,
			WorkerConcurrency:   8,
			WorkerStopTimeout:   tomlx.FromStd(30 * time.Second),
			AgentTimeout:        tomlx.FromStd(30 * time.Minute),
			VerificationTimeout: tomlx.FromStd(15 * time.Minute),
			TotalTimeout:        tomlx.FromStd(90 * time.Minute),
			SandboxIdleTimeout:  tomlx.FromStd(60 * time.Minute),
			CPUMilli:            2000,
			MemoryMiB:           2048,
			DiskMiB:             1024,
		},
		Harnesses: map[string]HarnessConfig{
			agentharness.OpenCodeHarnessName: {
				Type:       "opencode",
				Binary:     envOr("FACTORY_OPENCODE_BINARY", agentharness.DefaultOpenCodeBinary),
				Model:      envOr("FACTORY_OPENCODE_MODEL", agentharness.DefaultOpenCodeModel),
				Timeout:    tomlx.FromStd(30 * time.Minute),
				Packages:   []string{"git", "ca-certificates"},
				PassEnv:    []string{"FACTORY_AGENT_TOKEN"},
				PromptMode: string(agentharness.PromptStdinFile),
				// Pre-staged model catalog: makes model resolution deterministic
				// and removes a network dependency from the critical path.
				CatalogCache: defaultCatalogCachePath(),
				// No provider session state is provisioned by default: it must
				// be an explicit operator decision.
				ProviderFiles: nil,
			},
		},
		Verification: defaultVerificationProfiles(),
		Repositories: RepositoriesConfig{},
		Models:       map[string]ModelConfig{},
		Egress:       map[string]EgressPolicyConfig{},
		Workspaces:   map[string]WorkspaceConfig{},
		Budgets: map[string]BudgetConfig{
			DefaultBudget: {},
		},
		Scopes: map[string]ScopeConfig{
			DefaultScope: {},
		},
		Review: ReviewConfig{
			Enabled: false,
			Timeout: tomlx.FromStd(DefaultReviewTimeout),
			Suspend: true,
		},
		Intake: IntakeConfig{Model: "jev-latest", Timeout: tomlx.FromStd(15 * time.Second)},
		Lifecycle: LifecycleConfig{
			Enabled:              false,
			TaskQueue:            DefaultLifecycleTaskQueue,
			ApprovalTimeout:      tomlx.FromStd(DefaultLifecycleApprovalTimeout),
			CITimeout:            tomlx.FromStd(DefaultLifecycleCITimeout),
			DecisionPollInterval: tomlx.FromStd(DefaultLifecycleDecisionPollInterval),
			DeployTimeout:        tomlx.FromStd(DefaultLifecycleDeployTimeout),
			MaxReworkAttempts:    DefaultLifecycleMaxReworkAttempts,
		},
		Deploy:         map[string]DeployTargetConfig{},
		Forge:          forgeConfig,
		ForgeConnector: defaultForgeConnectorConfig(forgeConfig),
		Chat:           defaultChatApprovalConfig(),
		Evidence:       EvidenceConfig{Enabled: false, RetentionDays: DefaultEvidenceRetentionDays},
		Policies:       map[string]RiskPolicy{},
		Hardening: HardeningConfig{
			// Deliberately fail-closed: a deployment whose egress policy does
			// not deny public internet must acknowledge that explicitly. Nil
			// pointer fields leave the egress probe, behavior monitor and
			// blocked-agent alerting enabled.
			AcknowledgeOpenEgress: false,
			TripSeverity:          DefaultTripSeverity,
			EgressCanaryURL:       DefaultEgressCanaryURL,
			MetadataProbeURL:      DefaultMetadataProbeURL,
			AlertTimeout:          tomlx.FromStd(DefaultAlertTimeout),
		},
		Observability: ObservabilityConfig{
			OTLPEndpoint: envOr("FACTORY_OTEL_ENDPOINT", ""),
			ServiceName:  "factory",
		},
	}
}

// defaultForgeConnectorConfig returns the [forge] defaults, including the
// disabled delivery adapters.
func defaultForgeConnectorConfig(connector forge.Config) ForgeConnectorConfig {
	return ForgeConnectorConfig{
		Config: connector,
		GitHub: forge.DefaultGitHubConfig(),
		CI: ForgeCIConfig{
			Enabled:  false,
			CIConfig: forge.DefaultCIConfig(),
		},
		Outbox: ForgeOutboxConfig{
			Enabled:       false,
			MaxAttempts:   forge.DefaultRetryPolicy().MaxAttempts,
			BaseBackoff:   tomlx.FromStd(forge.DefaultRetryPolicy().BaseBackoff),
			MaxBackoff:    tomlx.FromStd(forge.DefaultRetryPolicy().MaxBackoff),
			DrainInterval: tomlx.FromStd(DefaultForgeOutboxDrainInterval),
		},
		MergeExecutor: forge.DefaultMergeExecutorConfig(),
	}
}

// defaultChatApprovalConfig returns the [chat] defaults: the Teams adapter is
// disabled, so no credential or link file is read.
func defaultChatApprovalConfig() ChatApprovalConfig {
	return ChatApprovalConfig{Teams: TeamsApprovalConfig{TeamsConfig: chat.DefaultTeamsConfig()}}
}

// LoadConfig reads a TOML configuration file and applies environment overrides.
func LoadConfig(path string) (Config, error) {
	cfg := Default()
	if strings.TrimSpace(path) != "" {
		body, err := os.ReadFile(path)
		if err != nil {
			return Config{}, fmt.Errorf("read factory config %q: %w", path, err)
		}
		decoder := toml.NewDecoder(strings.NewReader(string(body)))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&cfg); err != nil {
			return Config{}, fmt.Errorf("parse factory config %q: %w", path, err)
		}
	}
	cfg.resolveForgeConnector()
	applyEnvOverrides(&cfg)
	return cfg, nil
}

// LoadV2WorkerConfig loads one opt-in V2 worker configuration without the
// V1 factory defaults that carry authority forbidden to V2 roles. A V2
// execution or verification worker mounts a minimal configuration with only
// Temporal and [orders]; injecting the default harness, model catalog, Cube
// provider, or intake model into that config would make the role boundary
// reject every real deployment. Any authority the file or environment does
// set is still decoded and checked by ValidateV2Worker.
func LoadV2WorkerConfig(path, role string) (Config, error) {
	switch role {
	case V2RoleCoordinator, V2RoleExecution, V2RoleVerification:
	default:
		return Config{}, errors.New("unknown V2 worker role")
	}
	cfg := Default()
	cfg.Harnesses = nil
	cfg.Models = nil
	cfg.Cube = cube.Config{}
	cfg.Intake = IntakeConfig{}
	if strings.TrimSpace(path) != "" {
		body, err := os.ReadFile(path)
		if err != nil {
			return Config{}, fmt.Errorf("read factory config %q: %w", path, err)
		}
		decoder := toml.NewDecoder(strings.NewReader(string(body)))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&cfg); err != nil {
			return Config{}, fmt.Errorf("parse factory config %q: %w", path, err)
		}
	}
	cfg.resolveForgeConnector()
	applyEnvOverrides(&cfg)
	return cfg, nil
}

// applyEnvOverrides lets environment variables win over the file, which is what
// makes the same config deployable to a different host.
func applyEnvOverrides(cfg *Config) {
	if v := envOr("FACTORY_DATA_DIR", ""); v != "" {
		cfg.Storage.DataDir = v
	}
	if v := envOr("TEMPORAL_HOST_PORT", ""); v != "" {
		cfg.Temporal.HostPort = v
	}
	if v := envOr("TEMPORAL_NAMESPACE", ""); v != "" {
		cfg.Temporal.Namespace = v
	}
	if v := envOr("TEMPORAL_TASK_QUEUE", ""); v != "" {
		cfg.Temporal.TaskQueue = v
	}
	if v := envOr("FACTORY_OTEL_ENDPOINT", ""); v != "" {
		cfg.Observability.OTLPEndpoint = v
	}
	// Cube settings come from the environment unless the file set them. Do not
	// materialize cube.ConfigFromEnv's non-zero proxy defaults when no Cube
	// environment is configured: V2 execution and verification workers hold
	// no Cube provider authority and reject any non-zero Cube settings.
	if cfg.Cube.APIURL == "" && (envOr("FACTORY_CUBE_API_URL", "") != "" ||
		envOr("CUBE_API_URL", "") != "" || envOr("E2B_API_URL", "") != "") {
		cfg.Cube = cube.ConfigFromEnv()
	}
}

// Validate checks the configuration at startup so a missing setting fails
// immediately rather than in the middle of a run.
func (c Config) Validate() error {
	if err := c.validateOrders(); err != nil {
		return fmt.Errorf("orders: %w", err)
	}
	// V2 activation is independent of the V1 order switch: a V2-only
	// installation has orders.mode disabled and still needs enrollment, three
	// distinct queues and independent trust roots. validateOrders returns early
	// for V1, so the V2 matrix is checked here as well as at worker startup.
	if err := c.ValidateV2Activation(); err != nil {
		return fmt.Errorf("orders: %w", err)
	}
	if err := c.Cube.Validate(); err != nil {
		return err
	}
	var problems []string
	if err := repository.ValidateLocalPaths(c.Repositories.LocalPaths); err != nil {
		problems = append(problems, "repositories.local_paths: "+err.Error())
	}
	if c.SchemaVersion != 0 && c.SchemaVersion != ConfigSchemaVersion {
		problems = append(problems, fmt.Sprintf("unsupported configuration schema_version %d (supported: %d)", c.SchemaVersion, ConfigSchemaVersion))
	}
	if err := c.Observability.validate(); err != nil {
		problems = append(problems, "observability: "+err.Error())
	}
	if err := c.Intake.Validate(); err != nil {
		problems = append(problems, "intake: "+err.Error())
	}
	if err := c.Identity.Validate(); err != nil {
		problems = append(problems, err.Error())
	}
	if err := c.validateIdentityCredentialIsolation(); err != nil {
		problems = append(problems, err.Error())
	}
	if err := c.Lifecycle.Validate(); err != nil {
		problems = append(problems, "lifecycle: "+err.Error())
	}
	if c.Lifecycle.Enabled && strings.TrimSpace(c.Lifecycle.TaskQueue) == strings.TrimSpace(c.Temporal.TaskQueue) {
		problems = append(problems, "lifecycle: task_queue must differ from temporal.task_queue")
	}
	if c.Lifecycle.Enabled {
		problems = append(problems, c.validateRiskPolicies()...)
	}
	problems = append(problems, c.validateDeployTargets()...)
	problems = append(problems, c.validateEvidence()...)
	if err := c.Forge.Validate(); err != nil {
		problems = append(problems, err.Error())
	}
	if c.Forge.Enabled {
		problems = append(problems, c.validateForgeResources()...)
	}
	problems = append(problems, c.validateForgeDelivery()...)
	if err := c.validateHardening(); err != nil {
		problems = append(problems, err.Error())
	}
	if c.Temporal.PayloadKeyring != "" {
		if _, err := loadPayloadCodec(c.Temporal.PayloadKeyring); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if _, err := c.Temporal.connectionOptions(); err != nil {
		problems = append(problems, err.Error())
	}
	if strings.TrimSpace(c.Temporal.HostPort) == "" {
		problems = append(problems, "temporal.host_port is required")
	}
	if strings.TrimSpace(c.Temporal.TaskQueue) == "" {
		problems = append(problems, "temporal.task_queue is required")
	}
	if strings.TrimSpace(c.Storage.DataDir) == "" {
		problems = append(problems, "storage.data_dir is required")
	}
	if len(c.Harnesses) == 0 {
		problems = append(problems, "at least one harness must be configured")
	}
	if err := agentharness.ValidatePackages(c.Sandbox.BasePackages); err != nil {
		problems = append(problems, "sandbox.base_packages: "+err.Error())
	}
	for name, h := range c.Harnesses {
		if kind := strings.ToLower(strings.TrimSpace(h.Type)); kind == "claude" || kind == "codex" {
			if _, err := buildNativeCLIHarness(name, h); err != nil {
				problems = append(problems, err.Error())
			}
		}
		if strings.EqualFold(strings.TrimSpace(h.Type), "pi") {
			if _, err := buildPiHarness(name, h); err != nil {
				problems = append(problems, err.Error())
			}
		}
		if strings.EqualFold(strings.TrimSpace(h.Type), "prime") {
			if _, err := buildPrimeHarness(name, h); err != nil {
				problems = append(problems, err.Error())
			}
		}
		if !strings.EqualFold(strings.TrimSpace(h.Type), "prime") && (strings.TrimSpace(h.KernelPython) != "" || strings.TrimSpace(h.AgentDir) != "") {
			problems = append(problems, fmt.Sprintf("harness %q: kernel_python and agent_dir are valid only for type prime", name))
		}
		if h.Preinstalled {
			kind := strings.ToLower(strings.TrimSpace(h.Type))
			if !supportsManagedHarness(kind) {
				problems = append(problems, fmt.Sprintf("harness %q: preinstalled is supported only for opencode, pi, prime, claude, and codex", name))
			}
			if !filepath.IsAbs(h.Binary) || len(h.BinarySHA256) != 64 || len(h.Packages) != 0 {
				problems = append(problems, fmt.Sprintf("harness %q: preinstalled requires an absolute sandbox binary path, a SHA-256 digest, and no packages", name))
			}
		}
		if strings.TrimSpace(h.Type) == "" {
			problems = append(problems, fmt.Sprintf("harness %q: type is required", name))
		}
		switch strings.ToLower(strings.TrimSpace(h.Type)) {
		case "", "opencode", "generic", "pi", "prime", "claude", "codex":
		default:
			problems = append(problems, fmt.Sprintf("harness %q: unknown type %q", name, h.Type))
		}
		if h.Timeout <= 0 {
			problems = append(problems, fmt.Sprintf("harness %q: timeout must be positive", name))
		}
		mode := strings.ToLower(strings.TrimSpace(h.CredentialMode))
		if mode != "" && mode != "environment" && mode != "cube_egress" {
			problems = append(problems, fmt.Sprintf("harness %q: credential_mode must be environment or cube_egress", name))
		}
		if mode == "cube_egress" && !supportsManagedHarness(h.Type) {
			problems = append(problems, fmt.Sprintf("harness %q: cube_egress credential mode requires opencode, pi, prime, claude, or codex", name))
		}
		if strings.TrimSpace(h.APIKeyFile) != "" && mode != "cube_egress" {
			problems = append(problems, fmt.Sprintf("harness %q: api_key_file requires credential_mode = cube_egress", name))
		}
		if mode == "cube_egress" {
			if err := validateCubeEgressConfig(name, h); err != nil {
				problems = append(problems, err.Error())
			}
			if strings.EqualFold(strings.TrimSpace(h.Type), "opencode") && (len(h.PassEnv) != 0 || len(h.ProviderFiles) != 0) {
				problems = append(problems, fmt.Sprintf("harness %q: opencode cube_egress forbids pass_env and provider_files", name))
			}
			if err := validateCredentialControlPlane(c.Cube.APIURL); err != nil {
				problems = append(problems, err.Error())
			}
		}
	}
	if len(c.Verification) == 0 {
		problems = append(problems, "at least one verification profile must be configured")
	}
	for name, profile := range c.Verification {
		if profile.Name == "" {
			profile.Name = name
		}
		if err := profile.Validate(); err != nil {
			problems = append(problems, fmt.Sprintf("verification %q: %v", name, err))
		}
	}
	for name, model := range c.Models {
		if err := model.Validate(name); err != nil {
			problems = append(problems, err.Error())
		}
	}
	for name, workspace := range c.Workspaces {
		if err := workspace.Validate(name); err != nil {
			problems = append(problems, err.Error())
		}
	}
	for name, budget := range c.Budgets {
		if err := budget.Validate(name); err != nil {
			problems = append(problems, err.Error())
		}
	}
	for name, scope := range c.Scopes {
		if scope.Egress != "" {
			if _, ok := c.Egress[scope.Egress]; !ok {
				problems = append(problems, fmt.Sprintf("scope %q: unknown egress policy %q", name, scope.Egress))
			}
		}
		if scope.Model != "" {
			if _, ok := c.Models[scope.Model]; !ok {
				problems = append(problems, fmt.Sprintf("scope %q: unknown model %q", name, scope.Model))
			}
		}
		if scope.Workspace != "" {
			if _, ok := c.Workspaces[scope.Workspace]; !ok {
				problems = append(problems, fmt.Sprintf("scope %q: unknown workspace %q", name, scope.Workspace))
			}
		}
		if scope.Budget != "" {
			if _, ok := c.Budgets[scope.Budget]; !ok {
				problems = append(problems, fmt.Sprintf("scope %q: unknown budget %q", name, scope.Budget))
			}
		}
		for _, h := range scope.Harnesses {
			if _, ok := c.Harnesses[h]; !ok {
				problems = append(problems, fmt.Sprintf("scope %q: unknown harness %q", name, h))
			}
		}
	}
	if c.Review.Timeout < 0 {
		problems = append(problems, "review.timeout must not be negative")
	}
	for _, port := range c.Review.PreviewPorts {
		if port <= 0 || port > 65535 {
			problems = append(problems, fmt.Sprintf("review.preview_ports: %d is out of range", port))
		}
	}
	if c.Limits.AgentTimeout <= 0 {
		problems = append(problems, "limits.agent_timeout must be positive")
	}
	if c.Limits.CommandOutputBytes != 0 && c.Limits.CommandOutputBytes < 2048 {
		problems = append(problems, "limits.command_output_bytes must be at least 2048")
	}
	if c.Limits.ArtifactBytes != 0 && (c.Limits.ArtifactBytes < 2048 || c.Limits.ArtifactBytes > 1<<30) {
		problems = append(problems, "limits.artifact_bytes must be between 2048 and 1073741824")
	}
	if c.Limits.WorkerConcurrency < 0 || c.Limits.WorkerConcurrency > 256 {
		problems = append(problems, "limits.worker_concurrency must be between 1 and 256")
	}
	if c.Limits.WorkerStopTimeout < 0 {
		problems = append(problems, "limits.worker_stop_timeout must not be negative")
	}
	if c.Limits.TotalTimeout > 0 && c.Limits.AgentTimeout > c.Limits.TotalTimeout {
		problems = append(problems, "limits.agent_timeout must not exceed limits.total_timeout")
	}
	if len(problems) > 0 {
		return fmt.Errorf("invalid factory configuration: %s", strings.Join(problems, "; "))
	}
	// Capture the resolved policies of the configuration in force. Lifecycle
	// decision activities have no access to Config and must re-resolve the
	// operator policy rather than trust the triage snapshot forever.
	registerOperatorRiskPolicies(c)
	return nil
}

// validateIdentityCredentialIsolation keeps a control-plane identity token out
// of any file the harness may stage into a sandbox. The identity loader already
// rejects duplicate identity paths; this check covers the cross-surface case.
func (c Config) validateIdentityCredentialIsolation() error {
	identityPaths := map[string]string{}
	if c.Identity.Enabled {
		for _, entry := range c.Identity.CredentialFiles() {
			if strings.TrimSpace(entry.Path) != "" {
				identityPaths[filepath.Clean(entry.Path)] = string(entry.Role)
			}
		}
	}
	check := func(surface, path string) error {
		if strings.TrimSpace(path) == "" {
			return nil
		}
		role, ok := identityPaths[filepath.Clean(path)]
		if !ok {
			return nil
		}
		return fmt.Errorf("identity.%s_token_file must not reuse the %s credential file %s", role, surface, path)
	}
	for name, harness := range c.Harnesses {
		if err := check("harness "+name+" api_key_file", harness.APIKeyFile); err != nil {
			return err
		}
		for inSandbox, hostPath := range harness.ProviderFiles {
			if err := check("harness "+name+" provider_files["+inSandbox+"]", hostPath); err != nil {
				return err
			}
		}
	}
	if err := check("hardening.alert_webhook_token_file", c.Hardening.AlertWebhookTokenFile); err != nil {
		return err
	}
	// A deploy credential is its own authority surface: a control-plane
	// identity token must never be reused as the token that mutates a deploy
	// target.
	for _, name := range sortedStringKeys(c.Deploy) {
		target := c.Deploy[name]
		if !target.Enabled {
			continue
		}
		if err := check("deploy."+name+".token_file", target.TokenFile); err != nil {
			return err
		}
	}
	// Forge intake secrets are a different authority surface: a control-plane
	// identity token must not be reused as the webhook HMAC key, and the
	// read-only clone credential must not be a merge or deploy credential.
	if c.Forge.Enabled {
		forgeSecrets := map[string]string{
			"webhook secret":             c.Forge.Webhook.SecretFile,
			"read-only clone credential": c.Forge.Webhook.ReadOnlyCloneCredentialFile,
		}
		for _, entry := range c.Identity.CredentialFiles() {
			if strings.TrimSpace(entry.Path) == "" {
				continue
			}
			for surface, path := range forgeSecrets {
				if strings.TrimSpace(path) == "" {
					continue
				}
				if filepath.Clean(entry.Path) == filepath.Clean(path) {
					return fmt.Errorf("identity.%s_token_file must not reuse the forge %s file %s", entry.Role, surface, path)
				}
			}
		}
	}
	// Delivery credentials are a third authority surface: a control-plane
	// identity token must never be reused as the forge-write, CI or chat
	// credential.
	deliverySecrets := map[string]string{}
	if c.ForgeConnector.GitHub.Enabled {
		deliverySecrets["forge github token"] = c.ForgeConnector.GitHub.TokenFile
	}
	if c.ForgeConnector.CI.Enabled {
		deliverySecrets["forge ci signing key"] = c.ForgeConnector.CI.SigningKeyFile
	}
	if c.Chat.Teams.Enabled {
		deliverySecrets["teams credential"] = c.Chat.Teams.CredentialFile
		deliverySecrets["teams inbound credential"] = c.Chat.Teams.InboundCredentialFile
		deliverySecrets["teams signing key"] = c.Chat.Teams.SigningKeyFile
		deliverySecrets["teams links file"] = c.Chat.Teams.LinksFile
	}
	for _, entry := range c.Identity.CredentialFiles() {
		if strings.TrimSpace(entry.Path) == "" {
			continue
		}
		for surface, path := range deliverySecrets {
			if strings.TrimSpace(path) == "" {
				continue
			}
			if filepath.Clean(entry.Path) == filepath.Clean(path) {
				return fmt.Errorf("identity.%s_token_file must not reuse the %s file %s", entry.Role, surface, path)
			}
		}
	}
	return nil
}

// validateForgeResources checks the forge operator mapping against the
// resources this configuration actually declares. A mapping that names an
// unknown harness, verification profile or scope would fail after intake has
// already recorded a change, so it is refused at startup.
func (c Config) validateForgeResources() []string {
	var problems []string
	if !c.Lifecycle.Enabled {
		problems = append(problems, "forge: lifecycle.enabled must be true when forge intake is enabled")
	}
	mapping := c.Forge.Mapping
	// The sponsor is compared with a provider-verified login when the approval
	// path excludes self-approval, so it must be a provider account identifier.
	// A free-form owner label or an email address cannot be compared safely.
	if err := validateProviderAccountIdentifier("forge.mapping.sponsor", mapping.Sponsor); err != nil {
		problems = append(problems, err.Error())
	}
	if strings.TrimSpace(mapping.Repository) != "" {
		approved := false
		for _, prefix := range c.Repositories.Allowed {
			if repository.URLMatchesPrefix(mapping.Repository, prefix) {
				approved = true
				break
			}
		}
		if !approved {
			problems = append(problems, fmt.Sprintf("forge.mapping.repository %q is not in repositories.allowed", mapping.Repository))
		}
	}
	if strings.TrimSpace(mapping.Harness) != "" {
		if _, ok := c.Harnesses[mapping.Harness]; !ok {
			problems = append(problems, fmt.Sprintf("forge.mapping.harness %q is not configured", mapping.Harness))
		}
	}
	if strings.TrimSpace(mapping.VerificationProfile) != "" {
		if _, ok := c.Verification[mapping.VerificationProfile]; !ok {
			problems = append(problems, fmt.Sprintf("forge.mapping.verification_profile %q is not configured", mapping.VerificationProfile))
		}
	}
	if strings.TrimSpace(mapping.Scope) != "" {
		if _, ok := c.Scopes[mapping.Scope]; !ok {
			problems = append(problems, fmt.Sprintf("forge.mapping.scope %q is not configured", mapping.Scope))
		}
	}
	return problems
}

// validateForgeDelivery checks the U6c delivery adapters. A disabled section
// reads no credential and validates nothing; an enabled one is validated only
// when the lifecycle (and, for every provider surface, forge intake) is also
// enabled.
func (c Config) validateForgeDelivery() []string {
	var problems []string
	githubEnabled := c.ForgeConnector.GitHub.Enabled
	ciEnabled := c.ForgeConnector.CI.Enabled
	outboxEnabled := c.ForgeConnector.Outbox.Enabled
	mergeExecutorEnabled := c.ForgeConnector.MergeExecutor.Enabled
	teamsEnabled := c.Chat.Teams.Enabled
	anyAdapter := githubEnabled || ciEnabled || outboxEnabled || mergeExecutorEnabled || teamsEnabled
	if !anyAdapter {
		return nil
	}
	if !c.Lifecycle.Enabled {
		return []string{"forge.github, forge.ci, forge.outbox, forge.merge_executor and chat.teams require lifecycle.enabled = true"}
	}
	if !c.Forge.Enabled {
		return []string{"forge.github, forge.ci, forge.outbox, forge.merge_executor and chat.teams require forge.enabled = true: the lifecycle is started by connector intake"}
	}
	artifactRoot, err := filepath.Abs(strings.TrimSpace(c.Storage.DataDir))
	if err != nil {
		return []string{"storage.data_dir could not be resolved: " + err.Error()}
	}

	if githubEnabled {
		if err := c.ForgeConnector.GitHub.Validate(); err != nil {
			problems = append(problems, err.Error())
		}
		// The mapped repository must resolve to the provider host the adapter
		// talks to. Publication keeps the clone URL for preparation and sends
		// only the owner/name slug to forge calls.
		providerHost, hostErr := forge.ProviderRepositoryHost(c.ForgeConnector.GitHub.APIBaseURL)
		if hostErr != nil {
			problems = append(problems, hostErr.Error())
		} else if repository := strings.TrimSpace(c.Forge.Mapping.Repository); repository != "" {
			if _, resolveErr := forge.ResolveRepositoryIdentity(repository, c.ForgeConnector.RepositorySlug, providerHost); resolveErr != nil {
				problems = append(problems, "forge.mapping.repository: "+resolveErr.Error())
			}
		}
		// The required merge-gate status must never be delivered directly: it is
		// enqueued durably before it is sent.
		if !outboxEnabled {
			problems = append(problems, "forge.outbox.enabled must be true when forge.github is enabled: status writeback is durable")
		}
	}
	if ciEnabled {
		if !githubEnabled {
			problems = append(problems, "forge.ci requires forge.github: CI results are bound to the published pull-request head")
		}
		if strings.TrimSpace(c.ForgeConnector.CI.CheckContext) == "" {
			problems = append(problems, "forge.ci.check_context is required when CI ingestion is enabled")
		}
		ciConfig := c.ForgeConnector.CI.CIConfig
		ciConfig.ArtifactRoot = artifactRoot
		if err := ciConfig.Validate(); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if outboxEnabled {
		if !githubEnabled {
			problems = append(problems, "forge.outbox requires forge.github: the outbox delivers through a configured status publisher")
		}
		policy := c.ForgeConnector.Outbox.retryPolicy()
		if err := policy.Validate(); err != nil {
			problems = append(problems, err.Error())
		}
		if _, err := c.ForgeConnector.Outbox.validateDrainInterval(); err != nil {
			problems = append(problems, "forge.outbox."+err.Error())
		}
		if err := c.ForgeConnector.Outbox.forgeConfig(forge.ProviderGitHub, artifactRoot).Validate(); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if mergeExecutorEnabled {
		if !githubEnabled {
			problems = append(problems, "forge.merge_executor requires forge.github: the merge gate reads the candidate state through the first-party adapter and delegates only the merge effect")
		}
		if err := c.ForgeConnector.MergeExecutor.Validate(); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if teamsEnabled {
		if !githubEnabled {
			problems = append(problems, "chat.teams requires forge.github: a Teams decision needs the linked login's provider repository permission")
		}
		if err := c.Chat.Teams.TeamsConfig.Validate(); err != nil {
			problems = append(problems, err.Error())
		}
		if err := validateTeamsConversationID(c.Chat.Teams.ConversationID); err != nil {
			problems = append(problems, err.Error())
		}
	}
	problems = append(problems, c.validateDeliveryCredentialSeparation()...)
	return problems
}

// validateTeamsConversationID bounds the operator-configured Teams destination.
func validateTeamsConversationID(value string) error {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return errors.New("chat.teams.conversation_id is required when the Teams adapter is enabled")
	}
	if trimmed != value {
		return errors.New("chat.teams.conversation_id must not have leading or trailing whitespace")
	}
	if len(trimmed) > 512 {
		return errors.New("chat.teams.conversation_id is unreasonably long")
	}
	for index := 0; index < len(trimmed); index++ {
		if trimmed[index] < 0x20 || trimmed[index] == 0x7f {
			return errors.New("chat.teams.conversation_id must not contain control characters")
		}
	}
	return nil
}

// validateDeliveryCredentialSeparation refuses two enabled surfaces sharing one
// credential file. A forge-write token must not double as a deploy, webhook,
// chat or CI secret.
func (c Config) validateDeliveryCredentialSeparation() []string {
	files := map[string]string{}
	add := func(surface, path string) []string {
		path = strings.TrimSpace(path)
		if path == "" {
			return nil
		}
		cleaned := filepath.Clean(path)
		if previous, exists := files[cleaned]; exists {
			return []string{fmt.Sprintf("%s must not reuse the %s credential file %s", surface, previous, path)}
		}
		files[cleaned] = surface
		return nil
	}
	var problems []string
	if c.Forge.Enabled {
		problems = append(problems, add("forge webhook secret", c.Forge.Webhook.SecretFile)...)
		problems = append(problems, add("read-only clone credential", c.Forge.Webhook.ReadOnlyCloneCredentialFile)...)
		for name, source := range c.Forge.Sources {
			problems = append(problems, add("forge source "+name+" api key", source.APIKeyFile)...)
		}
	}
	if c.ForgeConnector.GitHub.Enabled {
		problems = append(problems, add("forge.github.token_file", c.ForgeConnector.GitHub.TokenFile)...)
	}
	if c.ForgeConnector.CI.Enabled {
		problems = append(problems, add("forge.ci.signing_key_file", c.ForgeConnector.CI.SigningKeyFile)...)
	}
	if c.ForgeConnector.MergeExecutor.Enabled {
		problems = append(problems, add("forge.merge_executor.signing_key_file", c.ForgeConnector.MergeExecutor.SigningKeyFile)...)
	}
	if c.Chat.Teams.Enabled {
		problems = append(problems, add("chat.teams.credential_file", c.Chat.Teams.CredentialFile)...)
		problems = append(problems, add("chat.teams.inbound_credential_file", c.Chat.Teams.InboundCredentialFile)...)
		problems = append(problems, add("chat.teams.signing_key_file", c.Chat.Teams.SigningKeyFile)...)
		problems = append(problems, add("chat.teams.links_file", c.Chat.Teams.LinksFile)...)
	}
	// A deploy credential is a distinct authority surface from every control
	// and delivery credential. Check it against the files added above and
	// against every other enabled deploy target, so the deploy token can never
	// double as a forge-write, CI, Teams, webhook or evidence credential.
	for _, name := range sortedStringKeys(c.Deploy) {
		target := c.Deploy[name]
		if !target.Enabled {
			continue
		}
		problems = append(problems, add("deploy."+name+".token_file", target.TokenFile)...)
	}
	if c.Evidence.Enabled {
		// The evidence signing key must not double as a connector, deploy or
		// chat credential: key possession is authority over every bundle the
		// factory will ever sign.
		problems = append(problems, add("evidence.signing_key_file", c.Evidence.SigningKeyFile)...)
	}
	return problems
}

// validateProviderAccountIdentifier checks that a configured sponsor is the
// identifier a provider actually verifies (a forge or chat login), not a
// free-form display name or an email address. The approval path compares it
// with the provider-verified actor, so anything else makes the comparison
// meaningless.
func validateProviderAccountIdentifier(field, value string) error {
	if trimmed := strings.TrimSpace(value); trimmed != "" && isProviderAccountIdentifier(trimmed) {
		return nil
	}
	return fmt.Errorf("%s %q must be a provider account identifier (1-64 characters, for example a forge login; not an email address or display name)", field, value)
}

// isProviderAccountIdentifier reports whether value is a provider login: one
// leading letter or digit followed by letters, digits, dot, underscore or
// hyphen. That is the intersection of the forge and chat provider account
// namespaces the approval path compares against.
func isProviderAccountIdentifier(value string) bool {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || len(trimmed) > 64 {
		return false
	}
	for index := 0; index < len(trimmed); index++ {
		character := trimmed[index]
		alphanumeric := character >= 'a' && character <= 'z' ||
			character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9'
		if index == 0 {
			if !alphanumeric {
				return false
			}
			continue
		}
		if alphanumeric || character == '.' || character == '_' || character == '-' {
			continue
		}
		return false
	}
	return true
}

// VerificationProfiles returns the configured profiles as a resolved set.
func (c Config) VerificationProfiles() verification.Profiles {
	set := verification.Profiles{Profiles: map[string]verification.Profile{}}
	for name, profile := range c.Verification {
		if profile.Name == "" {
			profile.Name = name
		}
		set.Profiles[name] = profile
	}
	return set
}

// BuildHarnesses constructs the agent harness registry from configuration.
//
// This is the ONLY place a harness is created. Because the registry is keyed by
// the configured name, a request can select a harness but never define one.
func (c Config) BuildHarnesses() (*agentharness.Registry, error) {
	registry := agentharness.NewRegistry()
	// Deterministic order so error messages and logs are reproducible.
	for _, name := range sortedHarnessNames(c.Harnesses) {
		hc := c.Harnesses[name]
		if !strings.EqualFold(strings.TrimSpace(hc.Type), "prime") && (strings.TrimSpace(hc.KernelPython) != "" || strings.TrimSpace(hc.AgentDir) != "") {
			return nil, fmt.Errorf("harness %q: kernel_python and agent_dir are valid only for type prime", name)
		}
		var (
			harness agentharness.Harness
			err     error
		)
		switch strings.ToLower(strings.TrimSpace(hc.Type)) {
		case "opencode":
			harness, err = agentharness.NewOpenCode(agentharness.OpenCodeOptions{
				Name:          name,
				Binary:        hc.Binary,
				BinarySHA256:  hc.BinarySHA256,
				Preinstalled:  hc.Preinstalled,
				Model:         hc.Model,
				Timeout:       hc.Timeout.Std(),
				Packages:      hc.Packages,
				PassEnv:       hc.PassEnv,
				BaseURL:       hc.BaseURL,
				APIKeyEnv:     hc.APIKeyEnv,
				EgressManaged: strings.EqualFold(strings.TrimSpace(hc.CredentialMode), "cube_egress"),
				CatalogCache:  hc.CatalogCache,
				ProviderFiles: hc.ProviderFiles,
			})
		case "generic":
			spec := agentharness.Spec{
				Name:       name,
				Executable: hc.Executable,
				Args:       hc.Args,
				ModelFlag:  hc.ModelFlag,
				Model:      hc.Model,
				Timeout:    hc.Timeout.Std(),
				PassEnv:    hc.PassEnv,
				PromptMode: agentharness.PromptMode(hc.PromptMode),
				Provision: agentharness.Provision{
					Packages:     hc.Packages,
					BinarySource: hc.Binary,
					BinaryDest:   "/usr/local/bin/" + name,
					BinarySHA256: hc.BinarySHA256,
					VerifyArgs:   []string{name, "--version"},
				},
			}
			if hc.Binary == "" {
				spec.Provision = agentharness.Provision{Packages: hc.Packages, BinarySHA256: hc.BinarySHA256}
			}
			harness, err = agentharness.NewGeneric(spec)
		case "prime":
			harness, err = buildPrimeHarness(name, hc)
		case "claude", "codex":
			harness, err = buildNativeCLIHarness(name, hc)
		case "pi":
			harness, err = buildPiHarness(name, hc)
		default:
			return nil, fmt.Errorf("harness %q: unknown type %q", name, hc.Type)
		}
		if err != nil {
			return nil, fmt.Errorf("harness %q: %w", name, err)
		}
		if err := registry.Register(harness); err != nil {
			return nil, err
		}
	}
	return registry, nil
}

func supportsManagedHarness(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "opencode", "pi", "prime", "claude", "codex":
		return true
	default:
		return false
	}
}

func buildNativeCLIHarness(name string, hc HarnessConfig) (*agentharness.NativeCLIHarness, error) {
	kind := strings.ToLower(strings.TrimSpace(hc.Type))
	if !strings.EqualFold(strings.TrimSpace(hc.CredentialMode), cubeEgressCredentialMode) {
		return nil, fmt.Errorf("harness %q: %s requires credential_mode = cube_egress; provider keys must stay outside the sandbox", name, kind)
	}
	if hc.Executable != "" || len(hc.Args) != 0 || hc.ModelFlag != "" || hc.PromptMode != "" || len(hc.PassEnv) != 0 || len(hc.ProviderFiles) != 0 || hc.CatalogCache != "" || hc.RuntimeBinary != "" || hc.RuntimeSHA256 != "" || hc.API != "" || hc.ThinkingLevel != "" || hc.MaxProcessRestarts != nil {
		return nil, fmt.Errorf("harness %q: %s invocation is fixed; custom invocation, pass_env, provider_files, catalog_cache, and Pi runtime options are not allowed", name, kind)
	}
	provider := "openai"
	if kind == "claude" {
		provider = "anthropic"
	}
	if hc.Provider != "" && !strings.EqualFold(hc.Provider, provider) {
		return nil, fmt.Errorf("harness %q: %s requires provider %s", name, kind, provider)
	}
	opts := agentharness.NativeCLIOptions{
		Name: name, Binary: hc.Binary, BinarySHA256: hc.BinarySHA256, Preinstalled: hc.Preinstalled,
		Model: hc.Model, BaseURL: hc.BaseURL, APIKeyEnv: hc.APIKeyEnv, Timeout: hc.Timeout.Std(), Packages: hc.Packages,
		EgressManaged: strings.EqualFold(strings.TrimSpace(hc.CredentialMode), "cube_egress"),
	}
	var h *agentharness.NativeCLIHarness
	var err error
	if kind == "claude" {
		h, err = agentharness.NewClaude(opts)
	} else {
		h, err = agentharness.NewCodex(opts)
	}
	if err != nil {
		return nil, fmt.Errorf("harness %q: %w", name, err)
	}
	return h, nil
}

func buildPiHarness(name string, hc HarnessConfig) (*agentharness.PiHarness, error) {
	if hc.Executable != "" || len(hc.Args) != 0 || hc.ModelFlag != "" || hc.PromptMode != "" || len(hc.PassEnv) != 0 || len(hc.ProviderFiles) != 0 || len(hc.Packages) != 0 {
		return nil, fmt.Errorf("harness %q: pi invocation is fixed; executable, args, model_flag, prompt_mode, pass_env, provider_files, and packages are not allowed", name)
	}
	h, err := agentharness.NewPi(agentharness.PiOptions{
		Name: name, Binary: hc.Binary, BinarySHA256: hc.BinarySHA256, Preinstalled: hc.Preinstalled,
		RuntimeBinary: hc.RuntimeBinary, RuntimeSHA256: hc.RuntimeSHA256,
		Provider: hc.Provider, BaseURL: hc.BaseURL, Model: hc.Model, API: hc.API,
		APIKeyEnv: hc.APIKeyEnv, ThinkingLevel: hc.ThinkingLevel, CatalogCache: hc.CatalogCache,
		EgressManaged: strings.EqualFold(strings.TrimSpace(hc.CredentialMode), "cube_egress"),
		Timeout:       hc.Timeout.Std(), MaxProcessRestarts: hc.MaxProcessRestarts,
	})
	if err != nil {
		return nil, fmt.Errorf("harness %q: %w", name, err)
	}
	return h, nil
}

func buildPrimeHarness(name string, hc HarnessConfig) (*agentharness.PrimeHarness, error) {
	if hc.Executable != "" || len(hc.Args) != 0 || hc.ModelFlag != "" || hc.PromptMode != "" ||
		len(hc.PassEnv) != 0 || len(hc.ProviderFiles) != 0 || hc.CatalogCache != "" ||
		hc.RuntimeBinary != "" || hc.RuntimeSHA256 != "" || hc.API != "" || hc.MaxProcessRestarts != nil {
		return nil, fmt.Errorf("harness %q: prime invocation is fixed; executable, args, model_flag, prompt_mode, pass_env, provider_files, catalog_cache, runtime options, and pi api controls are not allowed", name)
	}
	h, err := agentharness.NewPrime(agentharness.PrimeOptions{
		Name:          name,
		Binary:        hc.Binary,
		BinarySHA256:  hc.BinarySHA256,
		Preinstalled:  hc.Preinstalled,
		Provider:      hc.Provider,
		BaseURL:       hc.BaseURL,
		Model:         hc.Model,
		APIKeyEnv:     hc.APIKeyEnv,
		EgressManaged: strings.EqualFold(strings.TrimSpace(hc.CredentialMode), cubeEgressCredentialMode),
		ThinkingLevel: hc.ThinkingLevel,
		Timeout:       hc.Timeout.Std(),
		KernelPython:  hc.KernelPython,
		AgentDir:      hc.AgentDir,
		Packages:      hc.Packages,
	})
	if err != nil {
		return nil, fmt.Errorf("harness %q: %w", name, err)
	}
	return h, nil
}

// defaultVerificationProfiles provides a small, safe default so the factory can
// run before an operator writes their own profile.
//
// The default deliberately runs the repository's own scripts when present and
// does not invent a build system.
func defaultVerificationProfiles() map[string]verification.Profile {
	mandatory := true
	return map[string]verification.Profile{
		"default": {
			Name: "default",
			Steps: []verification.Step{
				{
					ID:          "build",
					Argv:        []string{"./build.sh"},
					Mandatory:   &mandatory,
					Description: "repository build script",
					Timeout:     tomlx.FromStd(10 * time.Minute),
				},
				{
					ID:          "unit-tests",
					Argv:        []string{"./test.sh"},
					Mandatory:   &mandatory,
					Description: "repository test script",
					Timeout:     tomlx.FromStd(10 * time.Minute),
				},
			},
		},
	}
}

// defaultCatalogCachePath is explicit: a build must not depend on whichever
// interactive user's cache happens to be present on the host.
func defaultCatalogCachePath() string {
	return strings.TrimSpace(os.Getenv("FACTORY_OPENCODE_CATALOG_CACHE"))
}

func envOr(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return fallback
}

func sortedHarnessNames(m map[string]HarnessConfig) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	// Small map; insertion sort keeps the dependency list minimal and the order
	// deterministic.
	for i := 1; i < len(names); i++ {
		for j := i; j > 0 && names[j] < names[j-1]; j-- {
			names[j], names[j-1] = names[j-1], names[j]
		}
	}
	return names
}
