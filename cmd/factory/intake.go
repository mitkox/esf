package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/httpsecurity"
	"github.com/mitkox/esf/internal/identity"
)

// The intake command is the operator surface of the forge connector contract.
//
// It accepts work-item facts and nothing else: there is deliberately no flag
// that names a repository, revision, harness, executable, base branch,
// environment, scope, risk tier, gate profile or deploy target. Those values
// come from `[forge.mapping]` configuration, which no request can widen. The
// webhook and the CLI run the same normalization, permission and deduplication
// path in internal/forge.

// newIntakeStarter dials Temporal for intake. Tests replace it so the CLI path
// can be exercised without a cluster; it is the only place the command reaches
// Temporal.
var newIntakeStarter = func(cfg factory.Config) (factory.LifecycleWorkflowStarter, func(), error) {
	temporalClient, err := factory.NewTemporalClient(cfg, nil)
	if err != nil {
		return nil, func() {}, err
	}
	return temporalClient, temporalClient.Close, nil
}

// newIntakeChangeStore is replaceable by tests for the same reason.
var newIntakeChangeStore = factory.NewChangeStore

func newIntakeCommand(configPath *string) *cobra.Command {
	command := &cobra.Command{
		Use:   "intake",
		Short: "Accept work items through the signed forge connector",
		Long: `Accept work items from a signed webhook, a schedule or the CLI.

Every channel normalizes the work item through the same contract. A payload
never selects a repository, revision, harness, executable, base branch,
environment, scope, risk tier, gate or verification profile, deploy target or
host path: the operator mapping in [forge.mapping] supplies execution authority,
and the lifecycle stays disabled unless [lifecycle] enabled = true.

Intake creates the change at INTAKE, advances it through TRIAGED and READY, and
starts ChangeLifecycleWorkflow on the lifecycle task queue.`,
		SilenceUsage: true,
	}
	command.AddCommand(
		newIntakeSubmitCommand(configPath),
		newIntakeWebhookCommand(configPath),
		newIntakeStatusCommand(configPath),
	)
	return command
}

// ── intake submit ───────────────────────────────────────────────────────────

type intakeSubmitOptions struct {
	WorkItemID       string
	WorkItemRevision string
	DeliveryID       string
	Requester        string
	Title            string
	Body             string
	WorkType         string
	Scheduled        bool
}

func newIntakeSubmitCommand(configPath *string) *cobra.Command {
	var opts intakeSubmitOptions
	var bodyFile string

	command := &cobra.Command{
		Use:   "submit",
		Short: "Submit one work item through the operator mapping",
		Long: `Submit one work item from the CLI.

Only work-item facts are accepted; execution resources come from
[forge.mapping]. With --scheduled the operator-configured sponsor is recorded
as the owner and intake fails closed when no sponsor is configured.`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(*configPath)
			if err != nil {
				return err
			}
			if bodyFile != "" {
				data, err := os.ReadFile(bodyFile)
				if err != nil {
					return fmt.Errorf("read body file: %w", err)
				}
				opts.Body = string(data)
			}
			outcome, err := runIntakeSubmit(cmd.Context(), cfg, opts)
			if err != nil {
				return err
			}
			status := "accepted"
			if outcome.Duplicate {
				status = "duplicate (converged on the existing change)"
			}
			fmt.Printf("Change ID: %s\n", outcome.ChangeID)
			fmt.Printf("Source:    %s\n", outcome.Source)
			fmt.Printf("Delivery:  %s\n", outcome.DeliveryID)
			fmt.Printf("Status:    %s\n", status)
			return nil
		},
	}
	command.Flags().StringVar(&opts.WorkItemID, "work-item", "", "provider work-item identifier")
	command.Flags().StringVar(&opts.WorkItemRevision, "work-item-revision", "", "provider work-item revision (a new revision is a new change)")
	command.Flags().StringVar(&opts.DeliveryID, "delivery-id", "", "delivery identifier; derived from the work item when empty")
	command.Flags().StringVar(&opts.Requester, "requester", "", "requester name (defaults to the operating-system user)")
	command.Flags().StringVar(&opts.Title, "title", "", "work-item title, used as the implementation prompt")
	command.Flags().StringVar(&opts.Body, "body", "", "optional work-item body, appended to the prompt")
	command.Flags().StringVar(&bodyFile, "body-file", "", "read the work-item body from a file")
	command.Flags().StringVar(&opts.WorkType, "work-type", "", "provider work type (the operator mapping may override)")
	command.Flags().BoolVar(&opts.Scheduled, "scheduled", false, "record the operator-configured owner as the human sponsor (scheduled/automation intake)")
	return command
}

// runIntakeSubmit is the testable CLI submit path.
func runIntakeSubmit(ctx context.Context, cfg factory.Config, opts intakeSubmitOptions) (forge.Outcome, error) {
	if !cfg.Forge.Enabled {
		return forge.Outcome{}, errors.New("forge intake is disabled ([forge] enabled = false)")
	}
	// Gate before any validation or Temporal connection: while the lifecycle is
	// disabled no workflow may start and the direct run path stays the only
	// execution path.
	if !cfg.Lifecycle.Enabled {
		return forge.Outcome{}, fmt.Errorf("forge intake requires the lifecycle: %w", factory.ErrLifecycleDisabled)
	}
	if err := cfg.Validate(); err != nil {
		return forge.Outcome{}, err
	}
	if strings.TrimSpace(opts.Title) == "" {
		return forge.Outcome{}, errors.New("--title is required")
	}
	if strings.TrimSpace(opts.WorkItemID) == "" || strings.TrimSpace(opts.WorkItemRevision) == "" {
		return forge.Outcome{}, errors.New("--work-item and --work-item-revision are required")
	}

	channel := "cli"
	requester := strings.TrimSpace(opts.Requester)
	actor := identity.Actor{ID: requester, Source: identity.SourceCLI}
	if opts.Scheduled {
		channel = "schedule"
		if requester == "" {
			requester = "schedule"
		}
		actor = identity.Actor{ID: "system:schedule", Source: identity.SourceSystem, Verified: true}
	} else if requester == "" {
		requester = os.Getenv("USER")
		if requester == "" {
			requester = "operator"
		}
		actor = identity.Actor{ID: requester, Source: identity.SourceCLI}
	}

	source := forge.OperatorSource(channel, requester, actor)
	dedupe, err := forge.NewDedupeStore(cfg.Storage.DataDir)
	if err != nil {
		return forge.Outcome{}, err
	}
	auditor, err := forge.NewFileAuditor(cfg.Storage.DataDir)
	if err != nil {
		return forge.Outcome{}, err
	}
	changes, err := newIntakeChangeStore(cfg.Storage.DataDir)
	if err != nil {
		return forge.Outcome{}, err
	}
	starter, closeStarter, err := newIntakeStarter(cfg)
	if err != nil {
		return forge.Outcome{}, err
	}
	defer closeStarter()

	service := &forge.Service{
		Source:  source,
		Mapping: cfg.Forge.Mapping,
		Dedupe:  dedupe,
		Intake:  &forgeLifecycleIntake{cfg: cfg, changes: changes, starter: starter},
		Auditor: auditor,
	}
	raw := forge.RawWorkItem{
		WorkItemID:       strings.TrimSpace(opts.WorkItemID),
		WorkItemRevision: strings.TrimSpace(opts.WorkItemRevision),
		DeliveryID:       strings.TrimSpace(opts.DeliveryID),
		Requester:        requester,
		Title:            opts.Title,
		Body:             opts.Body,
		WorkType:         opts.WorkType,
	}
	if opts.Scheduled {
		return service.SubmitScheduled(ctx, raw)
	}
	return service.SubmitCLI(ctx, raw)
}

// forgeLifecycleIntake adapts the forge connector's normalized request onto the
// factory's lifecycle intake entry.
type forgeLifecycleIntake struct {
	cfg     factory.Config
	changes *factory.ChangeStore
	starter factory.LifecycleWorkflowStarter
	now     func() time.Time
}

func (a *forgeLifecycleIntake) Submit(ctx context.Context, req forge.ChangeRequest) (string, error) {
	now := time.Now().UTC()
	if a.now != nil {
		now = a.now().UTC()
	}
	change, err := factory.SubmitLifecycleIntake(ctx, a.cfg, a.changes, a.starter, factory.LifecycleIntakeRequest{
		ChangeID:            req.ChangeID,
		Source:              factory.ChangeSource{Kind: req.Source, ID: req.WorkItemID, Requester: req.Requester},
		Actor:               req.Actor,
		Sponsor:             req.Sponsor,
		WorkType:            req.WorkType,
		InputDigest:         req.InputDigest,
		DeliveryID:          req.DeliveryID,
		Repository:          req.Repository,
		BaseBranch:          req.BaseBranch,
		Revision:            req.Revision,
		Harness:             req.Harness,
		VerificationProfile: req.VerificationProfile,
		Scope:               req.Scope,
		DeployTarget:        req.DeployTarget,
		Environment:         req.Environment,
		RiskPolicy:          req.RiskPolicy,
		Task:                req.Task,
		IgnoredSelectors:    req.IgnoredSelectors,
	}, now)
	if err != nil {
		return "", err
	}
	return change.ChangeID, nil
}

// ── intake webhook ──────────────────────────────────────────────────────────

func newIntakeWebhookCommand(configPath *string) *cobra.Command {
	return &cobra.Command{
		Use:          "webhook",
		Short:        "Serve the signed webhook ingress",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(*configPath)
			if err != nil {
				return err
			}
			return runIntakeWebhook(cmd.Context(), cfg)
		},
	}
}

// runIntakeWebhook builds the listener and blocks until the context is
// cancelled. It refuses to start when the forge section is disabled, the
// lifecycle is disabled, the bind address is non-loopback without TLS, or no
// source adapter is registered for the configured kind.
func runIntakeWebhook(ctx context.Context, cfg factory.Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	handler, closeHandler, err := newIntakeWebhookHandler(cfg)
	if err != nil {
		return err
	}
	defer closeHandler()

	webhook := cfg.Forge.Webhook
	tlsConfig, err := webhookTLSConfig(webhook)
	if err != nil {
		return err
	}
	server := &http.Server{
		Addr:              webhook.Bind,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	tlsState := "off"
	if webhook.TLS {
		tlsState = "on"
	}

	listener, err := net.Listen("tcp", webhook.Bind)
	if err != nil {
		return err
	}
	if tlsConfig != nil {
		listener = tls.NewListener(listener, tlsConfig)
	}
	fmt.Printf("Forge webhook listening on %s (TLS %s), source %q\n", listener.Addr(), tlsState, webhook.Source)

	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	err = server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) {
		<-shutdownDone
		return nil
	}
	return err
}

// webhookTLSConfig loads the webhook listener's TLS material through the shared
// private-file loader. The private key must be an owner-only file (no symlink),
// the certificate/key pair must parse together, and the certificate must be
// current; the same config is used for the listener the server serves.
func webhookTLSConfig(webhook forge.WebhookConfig) (*tls.Config, error) {
	if !webhook.TLS {
		return nil, nil
	}
	config, err := httpsecurity.LoadTLSConfig(webhook.TLSCertFile, webhook.TLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("forge webhook TLS: %w", err)
	}
	// The shared config advertises h2 for servers that call
	// http.Server.ServeTLS. This listener serves a tls.NewListener through
	// http.Server.Serve, which does not wire an HTTP/2 handler, so advertise
	// only the protocol it actually serves.
	config.NextProtos = []string{"http/1.1"}
	return config, nil
}

// newIntakeWebhookHandler wires the signed ingress onto the lifecycle intake
// entry. It is separate from runIntakeWebhook so a test can exercise the full
// wiring without opening a socket.
func newIntakeWebhookHandler(cfg factory.Config) (http.Handler, func(), error) {
	if !cfg.Forge.Enabled {
		return nil, func() {}, errors.New("forge intake is disabled ([forge] enabled = false)")
	}
	if !cfg.Lifecycle.Enabled {
		return nil, func() {}, fmt.Errorf("forge intake requires the lifecycle: %w", factory.ErrLifecycleDisabled)
	}
	webhook := cfg.Forge.Webhook
	secret, err := forge.LoadWebhookSecret(webhook.SecretFile)
	if err != nil {
		return nil, func() {}, err
	}
	// Validate the read-only clone credential now; repository preparation reads
	// it again when it needs it. It is never placed on the change or a sandbox.
	if _, err := forge.LoadReadOnlyCloneCredential(webhook.ReadOnlyCloneCredentialFile); err != nil {
		return nil, func() {}, err
	}
	sourceCfg, ok := cfg.Forge.Sources[webhook.Source]
	if !ok {
		return nil, func() {}, fmt.Errorf("forge webhook source %q is not configured", webhook.Source)
	}
	source, err := forge.NewSource(webhook.Source, sourceCfg)
	if err != nil {
		return nil, func() {}, err
	}
	dedupe, err := forge.NewDedupeStore(cfg.Storage.DataDir)
	if err != nil {
		return nil, func() {}, err
	}
	auditor, err := forge.NewFileAuditor(cfg.Storage.DataDir)
	if err != nil {
		return nil, func() {}, err
	}
	changes, err := newIntakeChangeStore(cfg.Storage.DataDir)
	if err != nil {
		return nil, func() {}, err
	}
	starter, closeStarter, err := newIntakeStarter(cfg)
	if err != nil {
		return nil, func() {}, err
	}
	service := &forge.Service{
		Source:  source,
		Mapping: cfg.Forge.Mapping,
		Dedupe:  dedupe,
		Intake:  &forgeLifecycleIntake{cfg: cfg, changes: changes, starter: starter},
		Auditor: auditor,
	}
	handler, err := forge.NewWebhookHandler(forge.WebhookOptions{
		Source:            source,
		Service:           service,
		Auditor:           auditor,
		Secret:            secret,
		ReplayWindow:      webhook.ReplayWindow.Std(),
		MaxBodyBytes:      webhook.MaxBodyBytes,
		RequestsPerMinute: webhook.RequestsPerMinute,
	})
	if err != nil {
		closeStarter()
		return nil, func() {}, err
	}
	return handler, closeStarter, nil
}

// ── intake status ───────────────────────────────────────────────────────────

func newIntakeStatusCommand(configPath *string) *cobra.Command {
	return &cobra.Command{
		Use:          "status",
		Short:        "Report forge intake configuration without revealing secrets",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(*configPath)
			if err != nil {
				return err
			}
			return runIntakeStatus(cmd.OutOrStdout(), cfg)
		},
	}
}

// runIntakeStatus reports the listener, signature, mapping and lifecycle state.
// It never prints a secret value, a token, or the HMAC key.
func runIntakeStatus(out io.Writer, cfg factory.Config) error {
	enabled := cfg.Forge.Enabled
	fmt.Fprintf(out, "Forge intake:\n")
	fmt.Fprintf(out, "  enabled:         %v\n", enabled)
	webhook := cfg.Forge.Webhook
	fmt.Fprintf(out, "  webhook bind:    %s\n", webhook.Bind)
	fmt.Fprintf(out, "  webhook TLS:     %v\n", webhook.TLS)
	fmt.Fprintf(out, "  webhook source:  %s\n", webhook.Source)

	secret := cfg.Forge.WebhookSecretStatus()
	switch {
	case !secret.Configured:
		fmt.Fprintf(out, "  HMAC secret:     [not configured]\n")
	case secret.Valid:
		fmt.Fprintf(out, "  HMAC secret:     [ok] loaded from %s\n", webhook.SecretFile)
	default:
		fmt.Fprintf(out, "  HMAC secret:     [FAIL] %s\n", secret.Problem)
	}

	clone := cfg.Forge.CloneCredentialStatus()
	switch {
	case !clone.Configured:
		fmt.Fprintf(out, "  clone credential:[not configured] (public repositories only)\n")
	case clone.Valid:
		fmt.Fprintf(out, "  clone credential:[ok] read-only, separate from merge and deploy\n")
	default:
		fmt.Fprintf(out, "  clone credential:[FAIL] %s\n", clone.Problem)
	}

	if kind := cfg.Forge.Sources[webhook.Source].Kind; kind != "" {
		state := "not implemented by this binary"
		if forge.SourceKindRegistered(kind) {
			state = "adapter registered"
		}
		fmt.Fprintf(out, "  source adapter:  %s (%s)\n", kind, state)
	}
	fmt.Fprintf(out, "  lifecycle:       enabled=%v queue=%s\n", cfg.Lifecycle.Enabled, cfg.Lifecycle.TaskQueue)
	mapping := cfg.Forge.Mapping
	fmt.Fprintf(out, "  mapping:         repository=%s revision=%s harness=%s profile=%s scope=%s sponsor=%s\n",
		mapping.Repository, mapping.Revision, mapping.Harness, mapping.VerificationProfile, mapping.Scope, mapping.Sponsor)

	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(out, "  [FAIL] %s\n", err)
		return fmt.Errorf("forge intake configuration is invalid: %w", err)
	}
	return nil
}

// printForgeDoctorReport writes the forge intake block of `factory doctor` and
// returns the number of problems found. It reports the bind, TLS mode, HMAC
// secret and clone-credential state without ever printing a secret value; the
// TLS certificate/key pair itself is validated by cfg.Validate through the
// shared private-file loader.
func printForgeDoctorReport(out io.Writer, cfg factory.Config) int {
	fmt.Fprintln(out, "Forge intake:")
	if !cfg.Forge.Enabled {
		fmt.Fprintln(out, "  [skip] forge intake disabled")
		return 0
	}
	problems := 0
	webhook := cfg.Forge.Webhook
	tlsState := "off"
	if webhook.TLS {
		tlsState = "on"
	}
	fmt.Fprintf(out, "  webhook bind:    %s (TLS %s)\n", webhook.Bind, tlsState)
	fmt.Fprintf(out, "  webhook source:  %s\n", webhook.Source)
	secret := cfg.Forge.WebhookSecretStatus()
	switch {
	case !secret.Configured:
		fmt.Fprintln(out, "  HMAC secret:     [FAIL] no webhook secret file is configured")
		problems++
	case secret.Valid:
		fmt.Fprintln(out, "  HMAC secret:     [ok] owner-only file, value not printed")
	default:
		fmt.Fprintf(out, "  HMAC secret:     [FAIL] %s\n", secret.Problem)
		problems++
	}
	clone := cfg.Forge.CloneCredentialStatus()
	switch {
	case !clone.Configured:
		fmt.Fprintln(out, "  clone credential:[not configured] public repositories only")
	case clone.Valid:
		fmt.Fprintln(out, "  clone credential:[ok] read-only, separate from merge and deploy")
	default:
		fmt.Fprintf(out, "  clone credential:[FAIL] %s\n", clone.Problem)
		problems++
	}
	if kind := cfg.Forge.Sources[webhook.Source].Kind; kind != "" {
		state := "not implemented by this binary"
		if forge.SourceKindRegistered(kind) {
			state = "adapter registered"
		}
		fmt.Fprintf(out, "  source adapter:  %s (%s)\n", kind, state)
	}
	return problems
}
