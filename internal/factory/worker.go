package factory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/converter"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/worker"

	"github.com/mitkox/esf/internal/agentharness"
	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/deploy"
	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/factoryartifacts"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/repository"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/sandbox/cube"
	"github.com/mitkox/esf/internal/verification"
)

// Runtime bundles the wired-up dependencies of a factory process.
//
// Constructing it validates configuration and connects nothing: Run connects.
type Runtime struct {
	Config    Config
	Provider  sandbox.Provider
	Repos     *repository.Provider
	Harnesses *agentharness.Registry
	Profiles  verification.Profiles
	Artifacts artifacts.Factory
	Redactor  *Redactor
	Telemetry *Telemetry
	Log       *slog.Logger
}

// RuntimeOptions configures construction.
type RuntimeOptions struct {
	Config Config
	// Logger defaults to a text logger on stderr.
	Logger *slog.Logger
	// SandboxProvider overrides the default CubeSandbox provider. Tests inject
	// a fake here so the whole runtime can be exercised without Cube.
	SandboxProvider sandbox.Provider
}

// NewRuntime builds a Runtime from configuration.
//
// Startup validation lives here: a missing Cube URL, an unknown harness type or
// a malformed verification profile fails immediately and loudly rather than
// halfway through a run.
func NewRuntime(ctx context.Context, opts RuntimeOptions) (*Runtime, error) {
	cfg := opts.Config
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	log := opts.Logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}

	harnesses, err := cfg.BuildHarnesses()
	if err != nil {
		return nil, fmt.Errorf("build harnesses: %w", err)
	}

	provider := opts.SandboxProvider
	if provider == nil {
		if cfg.Limits.CommandOutputBytes > 0 {
			cfg.Cube.CommandOutputBytes = cfg.Limits.CommandOutputBytes
		}
		cubeProvider, err := cube.New(cfg.Cube, cube.WithLogger(log))
		if err != nil {
			return nil, fmt.Errorf("build cubesandbox provider: %w", err)
		}
		provider = cubeProvider
	}

	artifactLimit := cfg.Limits.ArtifactBytes
	if artifactLimit == 0 {
		artifactLimit = artifacts.DefaultMaxArtifactBytes
	}
	artifactFactory, err := artifacts.NewLocalWithLimit(cfg.Storage.DataDir, artifactLimit)
	if err != nil {
		return nil, fmt.Errorf("build artifact store: %w", err)
	}

	telemetry, err := NewTelemetry(ctx, cfg.Observability)
	if err != nil {
		return nil, fmt.Errorf("build telemetry: %w", err)
	}

	// The redactor is seeded with secrets the factory itself handles, so they
	// can never be persisted into evidence even if the agent echoes them.
	redactor := NewRedactor(collectSecrets(cfg, harnesses)...)

	return &Runtime{
		Config:    cfg,
		Provider:  provider,
		Repos:     repository.New(cfg.Repositories.Allowed, repository.WithLocalPaths(cfg.Repositories.LocalPaths), repository.WithLogger(log)),
		Harnesses: harnesses,
		Profiles:  cfg.VerificationProfiles(),
		Artifacts: artifactFactory,
		Redactor:  redactor,
		Telemetry: telemetry,
		Log:       log,
	}, nil
}

// Close releases resources held by the runtime.
func (r *Runtime) Close(ctx context.Context) error {
	var firstErr error
	if closer, ok := r.Provider.(interface{ Close() error }); ok {
		if err := closer.Close(); err != nil {
			firstErr = err
		}
	}
	if err := r.Telemetry.Shutdown(ctx); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// Activities builds the activity set for this runtime.
func (r *Runtime) Activities() (*Activities, error) {
	return NewActivities(ActivitiesOptions{
		Provider:        r.Provider,
		Repositories:    r.Repos,
		Harnesses:       r.Harnesses,
		Profiles:        r.Profiles,
		ArtifactFactory: r.Artifacts,
		Redactor:        r.Redactor,
		Telemetry:       r.Telemetry,
		Config:          r.Config,
		Logger:          r.Log,
	})
}

// LifecycleActivities builds the change lifecycle activity set for this runtime.
//
// The lifecycle activities are deliberately separate from the run activities:
// they are registered on the lifecycle worker's queue only, so the factory
// queue never executes a lifecycle transition and the lifecycle queue never
// creates a sandbox.
func (r *Runtime) LifecycleActivities(signaler LifecycleSignaler) (*ChangeLifecycleActivities, error) {
	delivery, err := lifecycleDeliveryFromConfig(r.Config, r.Artifacts.Root())
	if err != nil {
		return nil, err
	}
	return r.lifecycleActivitiesWithDelivery(signaler, delivery)
}

// lifecycleActivitiesWithDelivery builds the activity set around an already
// built delivery surface. The worker builds one delivery so the scheduled
// outbox drain and the activities share exactly one queue and one adapter set.
func (r *Runtime) lifecycleActivitiesWithDelivery(signaler LifecycleSignaler, delivery LifecycleDeliveryOptions) (*ChangeLifecycleActivities, error) {
	changes, err := NewChangeStore(r.Config.Storage.DataDir)
	if err != nil {
		return nil, fmt.Errorf("build lifecycle change store: %w", err)
	}
	actions, err := NewLifecycleActionStore(r.Config.Storage.DataDir)
	if err != nil {
		return nil, fmt.Errorf("build lifecycle action store: %w", err)
	}
	return NewChangeLifecycleActivities(ChangeLifecycleActivitiesOptions{
		Changes:   changes,
		Config:    r.Config,
		Actions:   actions,
		Artifacts: r.Artifacts,
		Redactor:  r.Redactor,
		Delivery:  delivery,
		Signaler:  signaler,
	})
}

// lifecycleDeliveryFromConfig builds the optional forge, CI, outbox and Teams
// adapters. It is fail-closed: a configured adapter that cannot be built stops
// the lifecycle worker instead of degrading to a lifecycle that publishes
// nothing. A disabled section is never built and reads no credential file.
func lifecycleDeliveryFromConfig(cfg Config, artifactRoot string) (LifecycleDeliveryOptions, error) {
	var delivery LifecycleDeliveryOptions
	if !cfg.Lifecycle.Enabled {
		return delivery, nil
	}
	if cfg.ForgeConnector.GitHub.Enabled {
		github, err := forge.NewGitHub(cfg.ForgeConnector.GitHub)
		if err != nil {
			return delivery, fmt.Errorf("build lifecycle github adapter: %w", err)
		}
		delivery.Forge = github
		delivery.StatusContext = github.StatusContext()
		delivery.RequiredPermission = github.RepositoryPermission()
		// Publication builds the review commit on the host: the sandbox head
		// exists only inside the disposable clone. The forge-write credential is
		// read from its owner-only file per publication.
		committer, err := NewGitPublicationCommitter(PublicationCommitConfig{
			TokenFile:  cfg.ForgeConnector.GitHub.TokenFile,
			APIBaseURL: cfg.ForgeConnector.GitHub.APIBaseURL,
		})
		if err != nil {
			return delivery, fmt.Errorf("build lifecycle publication committer: %w", err)
		}
		delivery.CommitPublisher = committer
		resolver, err := forge.NewGitHubRepositoryResolver(
			cfg.ForgeConnector.GitHub.APIBaseURL, cfg.ForgeConnector.RepositorySlug)
		if err != nil {
			return delivery, fmt.Errorf("build lifecycle repository resolver: %w", err)
		}
		delivery.Repositories = resolver
	}
	if cfg.ForgeConnector.CI.Enabled {
		ciConfig := cfg.ForgeConnector.CI.CIConfig
		ciConfig.ArtifactRoot = artifactRoot
		ingester, err := forge.NewCIIngester(ciConfig)
		if err != nil {
			return delivery, fmt.Errorf("build lifecycle CI ingester: %w", err)
		}
		delivery.CI = ingester
		delivery.CIReader = ingester
		delivery.CheckContext = strings.TrimSpace(cfg.ForgeConnector.CI.CheckContext)
	}
	if cfg.ForgeConnector.MergeExecutor.Enabled {
		// The signed executor replaces only the merge effect. The first-party
		// adapter still publishes and still supplies the pre-merge candidate
		// read the gate verifies, so a merge executor without it is refused by
		// configuration validation.
		if delivery.Forge == nil {
			return delivery, errors.New("build lifecycle merge executor: forge.github is required for the merge candidate read")
		}
		candidateReader, ok := delivery.Forge.(forge.MergeCandidateReader)
		if !ok {
			return delivery, errors.New("build lifecycle merge executor: the configured forge adapter cannot report a merge candidate")
		}
		executor, err := forge.NewHTTPMergeExecutor(cfg.ForgeConnector.MergeExecutor)
		if err != nil {
			return delivery, fmt.Errorf("build lifecycle merge executor: %w", err)
		}
		signingKey, err := forge.LoadMergeSigningKey(cfg.ForgeConnector.MergeExecutor.SigningKeyFile)
		if err != nil {
			return delivery, fmt.Errorf("build lifecycle signed merge adapter: %w", err)
		}
		delivery.Forge = WithMergeAdapter(delivery.Forge, NewSignedMergeAdapter(executor, candidateReader, signingKey))
	}
	if cfg.ForgeConnector.Outbox.Enabled {
		outbox, err := forge.NewOutbox(cfg.ForgeConnector.Outbox.forgeConfig(forge.ProviderGitHub, artifactRoot))
		if err != nil {
			return delivery, fmt.Errorf("build lifecycle status outbox: %w", err)
		}
		delivery.Outbox = outbox
	}
	if cfg.Chat.Teams.Enabled {
		teams, err := chat.NewTeams(cfg.Chat.Teams.TeamsConfig)
		if err != nil {
			return delivery, fmt.Errorf("build lifecycle teams adapter: %w", err)
		}
		delivery.Chat = teams
		delivery.TeamsConversationID = strings.TrimSpace(cfg.Chat.Teams.ConversationID)
	}
	deploySurface, err := buildLifecycleDeployOptions(cfg, artifactRoot)
	if err != nil {
		return delivery, err
	}
	delivery.Deploy = deploySurface
	evidenceSurface, err := buildLifecycleEvidenceOptions(cfg, artifactRoot)
	if err != nil {
		return delivery, err
	}
	delivery.Evidence = evidenceSurface
	return delivery, nil
}

// buildLifecycleEvidenceOptions builds the signed-evidence surface. It is
// fail-closed: when the operator enables evidence, an unreadable, non-owner-only
// or non-Ed25519 signing key stops the lifecycle worker instead of silently
// completing changes without a bundle. A disabled section reads no key and
// creates no directory.
func buildLifecycleEvidenceOptions(cfg Config, artifactRoot string) (*LifecycleEvidenceOptions, error) {
	if !cfg.Lifecycle.Enabled || !cfg.Evidence.Enabled {
		return nil, nil
	}
	if _, err := evidence.LoadSigningKey(cfg.Evidence.SigningKeyFile); err != nil {
		return nil, fmt.Errorf("build lifecycle evidence signer: %w", err)
	}
	directory, err := ChangeEvidenceDir(artifactRoot, true)
	if err != nil {
		return nil, fmt.Errorf("build lifecycle evidence store: %w", err)
	}
	return &LifecycleEvidenceOptions{
		SigningKeyFile:      strings.TrimSpace(cfg.Evidence.SigningKeyFile),
		PublicKeyFiles:      append([]string(nil), cfg.Evidence.PublicKeyFiles...),
		VerificationKeyFile: cfg.Evidence.VerificationKeyFile,
		KeyRef:              strings.TrimSpace(cfg.Evidence.KeyRef),
		Directory:           directory,
		RetentionDays:       cfg.Evidence.RetentionDays,
		// The same operator-registered secrets the redactor uses also scrub
		// free text in a bundle; the list is held in memory only.
		Secrets: collectSecrets(cfg, nil),
	}, nil
}

// buildLifecycleDeployOptions builds one runtime binding per enabled deploy
// target. A disabled target is skipped and reads no file; an enabled target with
// a deploy step builds the generic HTTP adapter from its validated section,
// which reads the owner-only credential exactly once. Deploy is disabled by
// default and this binary never enables a target.
func buildLifecycleDeployOptions(cfg Config, artifactRoot string) (*LifecycleDeployOptions, error) {
	if !cfg.Lifecycle.Enabled || len(cfg.Deploy) == 0 {
		return nil, nil
	}
	targets := map[string]LifecycleDeployTarget{}
	for name, targetConfig := range cfg.Deploy {
		if !targetConfig.Enabled {
			continue
		}
		target, err := targetConfig.target(name)
		if err != nil {
			return nil, fmt.Errorf("build deploy target %q: %w", name, err)
		}
		if err := target.Validate(); err != nil {
			return nil, fmt.Errorf("build deploy target %q: %w", name, err)
		}
		binding := LifecycleDeployTarget{Target: target, Baseline: targetConfig.baseline()}
		if target.HasDeployStep() {
			adapter, err := deploy.NewHTTP(targetConfig.httpConfig())
			if err != nil {
				return nil, fmt.Errorf("build deploy target %q: %w", name, err)
			}
			binding.Deployer = adapter
		}
		targets[name] = binding
	}
	if len(targets) == 0 {
		return nil, nil
	}
	store, err := NewDeploymentReceiptStore(artifactRoot)
	if err != nil {
		return nil, fmt.Errorf("build deployment receipt store: %w", err)
	}
	timeout := cfg.Lifecycle.DeployTimeout.Std()
	if timeout <= 0 {
		timeout = DefaultLifecycleDeployTimeout
	}
	return &LifecycleDeployOptions{Targets: targets, Store: store, Timeout: timeout}, nil
}

// lifecycleWorkerSettings reports the queue of the optional lifecycle worker.
//
// A disabled lifecycle section starts no worker at all: that is what keeps
// lifecycle-disabled operation identical to the direct run path.
func lifecycleWorkerSettings(cfg Config) (queue string, enabled bool) {
	if !cfg.Lifecycle.Enabled {
		return "", false
	}
	return cfg.Lifecycle.TaskQueue, true
}

// TemporalClient dials Temporal. The caller must Close the returned client.
func (r *Runtime) TemporalClient() (client.Client, error) {
	return NewTemporalClient(r.Config, r.Log)
}

// NewTemporalClient dials Temporal from configuration without building a
// runtime.
//
// Containment commands use it deliberately: stopping a run must not depend on
// the configuration being policy-compliant. A worker refuses to start on an
// unacknowledged open egress policy, but an operator must still be able to halt
// the runs that are already in flight.
func NewTemporalClient(cfg Config, log *slog.Logger) (client.Client, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	connection, err := cfg.Temporal.connectionOptions()
	if err != nil {
		return nil, err
	}
	opts := client.Options{
		HostPort:  cfg.Temporal.HostPort,
		Namespace: cfg.Temporal.Namespace,
		// Identity makes it obvious in the Temporal UI which worker handled a
		// task, and distinguishes concurrent workers on one host.
		Identity:          workerIdentity(cfg.Temporal.IdentityPrefix),
		Logger:            newTemporalLogger(log),
		ConnectionOptions: connection,
	}
	if name := cfg.Temporal.APIKeyEnv; name != "" {
		opts.Credentials = client.NewAPIKeyStaticCredentials(os.Getenv(name))
	}
	opts.DataConverter, err = TemporalDataConverter(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Temporal.PayloadKeyring != "" {
		opts.FailureConverter = temporal.NewDefaultFailureConverter(temporal.DefaultFailureConverterOptions{EncodeCommonAttributes: true, DataConverter: opts.DataConverter})
	}
	c, err := client.Dial(opts)
	if err != nil {
		return nil, fmt.Errorf("dial temporal at %s: %w", cfg.Temporal.HostPort, err)
	}
	return c, nil
}

// TemporalDataConverter also decodes encrypted visibility memos for incident controls.
func TemporalDataConverter(cfg Config) (converter.DataConverter, error) {
	if cfg.Temporal.PayloadKeyring == "" {
		return converter.GetDefaultDataConverter(), nil
	}
	codec, err := loadPayloadCodec(cfg.Temporal.PayloadKeyring)
	if err != nil {
		return nil, err
	}
	return converter.NewCodecDataConverter(converter.GetDefaultDataConverter(), codec), nil
}

// RunWorker starts the Temporal worker and blocks until ctx is cancelled.
func (r *Runtime) RunWorker(ctx context.Context) error {
	acts, err := r.Activities()
	if err != nil {
		return err
	}

	temporalClient, err := r.TemporalClient()
	if err != nil {
		return err
	}
	defer temporalClient.Close()

	fatalErrors := make(chan error, 1)
	concurrency := r.Config.Limits.WorkerConcurrency
	if concurrency == 0 {
		concurrency = 8
	}
	stopTimeout := r.Config.Limits.WorkerStopTimeout.Std()
	if stopTimeout == 0 {
		stopTimeout = 30 * time.Second
	}
	w := worker.New(temporalClient, r.Config.Temporal.TaskQueue, worker.Options{
		Identity: workerIdentity(r.Config.Temporal.IdentityPrefix),
		OnFatalError: func(err error) {
			notifyFatalError(fatalErrors, err)
		},
		WorkerStopTimeout:                      stopTimeout,
		MaxConcurrentActivityExecutionSize:     concurrency,
		MaxConcurrentWorkflowTaskExecutionSize: concurrency,
	})

	w.RegisterWorkflowWithOptions(SoftwareChangeWorkflow, workflowRegistrationOptions())

	// RegisterActivity panics on a bad method set, so it has no error return.
	w.RegisterActivity(acts)

	// The lifecycle worker is a second poller on its own queue. Only the
	// lifecycle workflow and its activities are registered on it; the factory
	// queue keeps the run workflow and run activities untouched. Both workers
	// share one fatal-error channel so either failure stops the process.
	lifecycleQueue, lifecycleEnabled := lifecycleWorkerSettings(r.Config)
	var lifecycleWorker worker.Worker
	var delivery LifecycleDeliveryOptions
	if lifecycleEnabled {
		delivery, err = lifecycleDeliveryFromConfig(r.Config, r.Artifacts.Root())
		if err != nil {
			return err
		}
		lifecycleActs, err := r.lifecycleActivitiesWithDelivery(temporalClient, delivery)
		if err != nil {
			return err
		}
		lifecycleWorker = worker.New(temporalClient, lifecycleQueue, worker.Options{
			Identity: workerIdentity(r.Config.Temporal.IdentityPrefix),
			OnFatalError: func(err error) {
				notifyFatalError(fatalErrors, fmt.Errorf("lifecycle worker: %w", err))
			},
			WorkerStopTimeout:                      stopTimeout,
			MaxConcurrentActivityExecutionSize:     concurrency,
			MaxConcurrentWorkflowTaskExecutionSize: concurrency,
		})
		lifecycleWorker.RegisterWorkflowWithOptions(ChangeLifecycleWorkflow, lifecycleWorkflowRegistrationOptions())
		lifecycleWorker.RegisterActivity(lifecycleActs)
	}

	// Verify Cube is reachable before declaring the worker ready. A worker that
	// accepts work it cannot execute is worse than one that fails loudly.
	pingCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := r.Provider.Ping(pingCtx); err != nil {
		return fmt.Errorf("sandbox provider is not usable: %w", err)
	}
	r.Log.Info("factory worker starting",
		slog.String("temporal.address", r.Config.Temporal.HostPort),
		slog.String("temporal.namespace", r.Config.Temporal.Namespace),
		slog.String("task_queue", r.Config.Temporal.TaskQueue),
		slog.String("sandbox.provider", r.Provider.Name()),
		slog.String("sandbox.template", r.Config.Cube.TemplateID),
		slog.Any("harnesses", r.Harnesses.Names()),
		slog.String("artifacts", r.Artifacts.Root()),
	)

	if err := w.Start(); err != nil {
		return fmt.Errorf("temporal worker stopped: %w", err)
	}
	defer w.Stop()
	if lifecycleWorker != nil {
		// Restore one retry budget per startup before any lifecycle activity
		// can dispatch a write. A scheduled drain never resets the budget.
		if delivery.Outbox != nil {
			if err := delivery.Outbox.RecoverExhausted(); err != nil {
				return fmt.Errorf("recover exhausted lifecycle status writes: %w", err)
			}
		}
		if err := lifecycleWorker.Start(); err != nil {
			return fmt.Errorf("lifecycle temporal worker stopped: %w", err)
		}
		defer lifecycleWorker.Stop()
		r.Log.Info("lifecycle worker starting",
			slog.String("task_queue", lifecycleQueue),
			slog.String("temporal.address", r.Config.Temporal.HostPort),
			slog.String("temporal.namespace", r.Config.Temporal.Namespace),
		)
	}
	return r.waitForWorkerShutdown(ctx, fatalErrors, delivery)
}

// Both pollers are ready before the drain starts. On a fatal poller error
// the caller's context can remain live, so stop and join the drain explicitly.
func (r *Runtime) waitForWorkerShutdown(ctx context.Context, fatalErrors <-chan error, delivery LifecycleDeliveryOptions) error {
	interval := r.Config.ForgeConnector.Outbox.drainInterval()
	if stop := startLifecycleOutboxDrain(ctx, r.Log, delivery.Outbox, delivery.Forge, interval); stop != nil {
		defer stop()
		r.Log.Info("lifecycle status-drain loop starting", slog.Duration("interval", interval))
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-fatalErrors:
		return fmt.Errorf("temporal worker fatal error: %w", err)
	}
}

// notifyFatalError reports a worker failure without blocking a worker goroutine.
func notifyFatalError(fatalErrors chan<- error, err error) {
	select {
	case fatalErrors <- err:
	default:
	}
}

// lifecycleOutboxDrainTimeout bounds one scheduled drain.
const lifecycleOutboxDrainTimeout = 30 * time.Second

// runLifecycleOutboxDrain retries pending status writebacks on a bounded
// schedule. It is a no-op when there is no queue or publisher, and returns as
// soon as the worker context is cancelled.
func runLifecycleOutboxDrain(ctx context.Context, log *slog.Logger, outbox *forge.Outbox, publisher forge.StatusPublisher, interval time.Duration) {
	if outbox == nil || publisher == nil {
		return
	}
	if interval <= 0 {
		interval = DefaultForgeOutboxDrainInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			delivered, err := drainLifecycleOutbox(ctx, outbox, publisher)
			var exhausted *forge.OutboxExhaustedError
			switch {
			case errors.As(err, &exhausted):
				log.Warn("lifecycle status-writeback retries exhausted",
					slog.String("entry_id", exhausted.ID), slog.Int("delivered", delivered))
			case err != nil:
				// DeliverDue reports only already-redacted, bounded diagnostics.
				// Keep the log line content-free.
				log.Warn("lifecycle status-writeback drain did not complete",
					slog.Int("delivered", delivered))
			case delivered > 0:
				log.Info("lifecycle status-writeback drain delivered pending writes",
					slog.Int("delivered", delivered))
			}
		}
	}
}

// startLifecycleOutboxDrain returns a function that cancels and joins the
// scheduled drain, or nil if no drain is configured.
func startLifecycleOutboxDrain(ctx context.Context, log *slog.Logger, outbox *forge.Outbox, publisher forge.StatusPublisher, interval time.Duration) func() {
	if outbox == nil || publisher == nil {
		return nil
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runLifecycleOutboxDrain(ctx, log, outbox, publisher, interval)
	}()
	return func() {
		cancel()
		<-done
	}
}

// drainLifecycleOutbox performs one bounded retry pass over the durable status
// outbox. It is the scheduled counterpart of the in-line drain a publication
// performs.
func drainLifecycleOutbox(ctx context.Context, outbox *forge.Outbox, publisher forge.StatusPublisher) (int, error) {
	if outbox == nil || publisher == nil {
		return 0, nil
	}
	drainCtx, cancel := context.WithTimeout(ctx, lifecycleOutboxDrainTimeout)
	defer cancel()
	return outbox.DeliverDue(drainCtx, publisher)
}

// collectSecrets gathers the values that must never appear in evidence.
func collectSecrets(cfg Config, harnesses *agentharness.Registry) []string {
	var secrets []string
	if path := strings.TrimSpace(cfg.Hardening.AlertWebhookTokenFile); path != "" {
		if value, err := readCredentialFile(path); err == nil {
			secrets = append(secrets, value)
		}
	}
	if name := cfg.Temporal.APIKeyEnv; name != "" {
		secrets = append(secrets, os.Getenv(name))
	}
	if cfg.Cube.APIKey != "" {
		secrets = append(secrets, cfg.Cube.APIKey)
	}
	// Named model resources may grant a credential independently of a
	// harness's static pass_env list. Register those values before any activity
	// can persist agent output.
	for _, model := range cfg.Models {
		if name := strings.TrimSpace(model.APIKeyEnv); name != "" {
			if value := os.Getenv(name); value != "" {
				secrets = append(secrets, value)
			}
		}
	}
	// Operator-declared credential environment variables are the values most
	// likely to be echoed by an agent.
	for _, hc := range cfg.Harnesses {
		if name := hc.APIKeyEnv; name != "" {
			if value := os.Getenv(name); value != "" {
				secrets = append(secrets, value)
			}
		}
		if path := strings.TrimSpace(hc.APIKeyFile); path != "" {
			if value, err := readCredentialFile(path); err == nil {
				secrets = append(secrets, value)
			}
		}
		for _, name := range hc.PassEnv {
			if value := os.Getenv(name); value != "" {
				secrets = append(secrets, value)
			}
		}
		// Provider session files are staged INTO the sandbox, so their contents
		// are exactly what an agent might echo back. They are read here only to
		// seed the redactor, and are never logged or persisted.
		for _, source := range hc.ProviderFiles {
			if data, err := os.ReadFile(source); err == nil {
				secrets = append(secrets, jsonLeafStrings(data)...)
			}
		}
	}
	// Forge delivery credentials never enter a payload or a sandbox, but a
	// provider error or a spooled diagnostic could still echo one. Seed the
	// redactor with the configured values so no delivery secret can be
	// persisted into change evidence or workflow history.
	deliverySecrets := map[string]string{}
	if cfg.ForgeConnector.GitHub.Enabled {
		deliverySecrets["github token"] = cfg.ForgeConnector.GitHub.TokenFile
	}
	if cfg.ForgeConnector.CI.Enabled {
		deliverySecrets["ci signing key"] = cfg.ForgeConnector.CI.SigningKeyFile
	}
	if cfg.ForgeConnector.MergeExecutor.Enabled {
		deliverySecrets["merge executor signing key"] = cfg.ForgeConnector.MergeExecutor.SigningKeyFile
	}
	if cfg.Chat.Teams.Enabled {
		deliverySecrets["teams credential"] = cfg.Chat.Teams.CredentialFile
		deliverySecrets["teams inbound credential"] = cfg.Chat.Teams.InboundCredentialFile
		deliverySecrets["teams signing key"] = cfg.Chat.Teams.SigningKeyFile
	}
	// A deploy credential never enters a sandbox, a workflow payload or a
	// provider request body, but an adapter diagnostic could echo it. Seed the
	// redactor with each enabled target's value so no deploy secret can be
	// persisted into change evidence or workflow history.
	for name, target := range cfg.Deploy {
		if target.Enabled {
			deliverySecrets["deploy credential "+name] = target.TokenFile
		}
	}
	for _, path := range deliverySecrets {
		if strings.TrimSpace(path) == "" {
			continue
		}
		if value, err := readCredentialFile(path); err == nil {
			secrets = append(secrets, value)
		}
	}
	_ = harnesses
	return secrets
}

// jsonLeafStrings returns every plausibly-secret string leaf of a JSON
// document, so those values can be scrubbed from captured evidence.
//
// It is deliberately conservative: only values of at least eight characters are
// returned, and the values are held in memory solely for redaction.
func jsonLeafStrings(data []byte) []string {
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		return nil
	}
	var values []string
	var walk func(node any)
	walk = func(node any) {
		switch typed := node.(type) {
		case map[string]any:
			for _, v := range typed {
				walk(v)
			}
		case []any:
			for _, v := range typed {
				walk(v)
			}
		case string:
			if len(typed) >= 8 {
				values = append(values, typed)
			}
		}
	}
	walk(decoded)
	return values
}

func workerIdentity(prefix string) string {
	if prefix == "" {
		prefix = "factory-worker"
	}
	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown-host"
	}
	return fmt.Sprintf("%s@%s:%d", prefix, hostname, os.Getpid())
}
