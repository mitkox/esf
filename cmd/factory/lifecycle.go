package main

// The lifecycle command group is the operator's action surface for a change
// that the lifecycle workflow cannot finish on its own. It is deliberately
// separate from `factory review` (the direct-run review gate) and it has no
// `approve` or `reject` command: a lifecycle approval is a provider-verified
// forge or Teams decision and no CLI actor can manufacture one.
//
// Every mutating command:
//   - requires an explicit --confirm;
//   - is refused while [lifecycle] enabled = false;
//   - writes an ATTEMPTED audit entry to the change's durable trail before it
//     acts, and a SUCCESS or FAILED entry after;
//   - reuses the lifecycle action core: the ChangeStore for audited store
//     transitions, and the ChangeLifecycleActivities for merge, deploy,
//     rollback and reconciliation. There is no second authorization model.
//
// The commands never bypass a durable binding: a merge still passes the merge
// gate, a deploy still needs a verified merge receipt and a recorded rollback
// target, and a rollback still refuses a migration class that does not permit
// it.

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"go.temporal.io/sdk/client"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/identity"
)

const (
	// lifecycleMergeBound is how long an operator command lets a merge remain
	// in flight before `describe change` calls it a dead-man wait. A merge has
	// no configured timeout; the console reports the same bound.
	lifecycleMergeBound = 15 * time.Minute
)

// lifecycleAuditAbandon and friends are additive audit labels for actions the
// factory did not previously name. They live in the CLI because the action is
// a CLI surface; the audit format is an open string type.
const (
	lifecycleAuditAbandon       factory.AuditAction = "abandon"
	lifecycleAuditRetryDeploy   factory.AuditAction = "retry-deploy"
	lifecycleAuditForceRollback factory.AuditAction = "force-rollback"
)

// lifecycleBackend is the durable action core and lifecycle activity surface a
// command drives. It is an interface so the command tests can assert
// attribution and ordering without Temporal, CubeSandbox or a provider.
type lifecycleBackend interface {
	Load(changeID string) (factory.Change, error)
	Reopen(changeID, actor, reason string) (factory.Change, error)
	Supersede(changeID, supersededBy, revision, actor, reason string) (factory.Change, error)
	Abandon(changeID, actor, reason string) (factory.Change, error)
	Advance(changeID string, to factory.ChangeState, actor, reason string) (factory.Change, error)

	EvaluateMergeGate(ctx context.Context, changeID string, dryRun bool) (factory.LifecycleMergeGateOutput, error)
	Merge(ctx context.Context, changeID, operationID string) (factory.LifecycleMergeDispatchOutput, error)
	ReconcileMerge(ctx context.Context, changeID, operationID string) (factory.LifecycleMergeReconcileOutput, error)
	RecordVerifiedMerge(ctx context.Context, changeID, operationID string) (factory.ChangeState, error)

	PrepareDeployment(ctx context.Context, changeID string, operator bool) (factory.LifecycleDeployPrepareOutput, error)
	Deploy(ctx context.Context, changeID, operationID string) (factory.LifecycleDeployOutput, error)
	VerifyDeployment(ctx context.Context, changeID, operationID string) (factory.LifecycleDeployOutput, error)
	ReconcileDeployment(ctx context.Context, changeID, operationID string) (factory.LifecycleDeployOutput, error)
	ReconcileRollback(ctx context.Context, changeID, operationID string) (factory.LifecycleRollbackOutput, error)
	RecordVerifiedDeployment(ctx context.Context, changeID, operationID string) (factory.ChangeState, error)
	RecordMergedNoDeploy(ctx context.Context, changeID string) (factory.ChangeState, error)
	FinalizeEvidence(ctx context.Context, changeID string) error
	Rollback(ctx context.Context, changeID, operationID, failureClass, reason string, force bool) (factory.LifecycleRollbackOutput, error)
	CompleteRollback(ctx context.Context, changeID string) (factory.LifecycleRollbackCompletionOutput, error)
	RecordRevert(ctx context.Context, changeID, revertRevision, deployBlockID, actor, reason string) (factory.LifecycleDeploymentRevertOutput, error)

	LatestDeployment(changeID string) (factory.DeploymentOperationRecord, bool, error)
	LatestRollback(changeID string) (factory.RollbackOperationRecord, bool, error)
	CancelWorkflow(ctx context.Context, changeID string) error

	Audit(changeID string, entry factory.AuditEntry) error
}

// lifecycleLoadConfig and newLifecycleBackend are seams for the command tests.
// Production uses loadConfig and the real runtime wiring below.
var (
	lifecycleLoadConfig = loadConfig
	newLifecycleBackend = buildLifecycleBackend
)

// cmdOut is where operator-facing command output goes. Tests may redirect it.
var cmdOut io.Writer = os.Stdout

// buildLifecycleBackend wires the durable store and the lifecycle activities.
func buildLifecycleBackend(ctx context.Context, cfg factory.Config) (lifecycleBackend, func(), error) {
	runtime, err := factory.NewRuntime(ctx, factory.RuntimeOptions{Config: cfg})
	if err != nil {
		return nil, func() {}, err
	}
	temporalClient, err := runtime.TemporalClient()
	if err != nil {
		runtime.Close(ctx)
		return nil, func() {}, err
	}
	activities, err := runtime.LifecycleActivities(temporalClient)
	if err != nil {
		temporalClient.Close()
		runtime.Close(ctx)
		return nil, func() {}, err
	}
	changes, err := factory.NewChangeStore(cfg.Storage.DataDir)
	if err != nil {
		temporalClient.Close()
		runtime.Close(ctx)
		return nil, func() {}, err
	}
	deployStore, err := factory.NewDeploymentReceiptStore(cfg.Storage.DataDir)
	if err != nil {
		temporalClient.Close()
		runtime.Close(ctx)
		return nil, func() {}, err
	}
	backend := &runtimeLifecycleBackend{
		runtime: runtime, client: temporalClient, activities: activities,
		changes: changes, deployStore: deployStore,
	}
	cleanup := func() {
		temporalClient.Close()
		runtime.Close(context.Background())
	}
	return backend, cleanup, nil
}

type runtimeLifecycleBackend struct {
	runtime     *factory.Runtime
	client      client.Client
	activities  *factory.ChangeLifecycleActivities
	changes     *factory.ChangeStore
	deployStore *factory.DeploymentReceiptStore
}

func (b *runtimeLifecycleBackend) Load(changeID string) (factory.Change, error) {
	return b.changes.Load(changeID)
}

func (b *runtimeLifecycleBackend) Reopen(changeID, actor, reason string) (factory.Change, error) {
	return b.changes.ReopenLifecycle(changeID, actor, reason, time.Now().UTC())
}

func (b *runtimeLifecycleBackend) Supersede(changeID, supersededBy, revision, actor, reason string) (factory.Change, error) {
	return b.changes.SupersedeLifecycle(changeID, supersededBy, revision, actor, reason, time.Now().UTC())
}

func (b *runtimeLifecycleBackend) Abandon(changeID, actor, reason string) (factory.Change, error) {
	return b.changes.AbandonLifecycle(changeID, actor, reason, time.Now().UTC())
}

func (b *runtimeLifecycleBackend) Advance(changeID string, to factory.ChangeState, actor, reason string) (factory.Change, error) {
	return b.changes.AdvanceLifecycle(changeID, to, actor, reason, time.Now().UTC())
}

func (b *runtimeLifecycleBackend) EvaluateMergeGate(ctx context.Context, changeID string, dryRun bool) (factory.LifecycleMergeGateOutput, error) {
	return b.activities.EvaluateMergeGate(ctx, factory.LifecycleMergeGateInput{ChangeID: changeID, DryRun: dryRun})
}

func (b *runtimeLifecycleBackend) Merge(ctx context.Context, changeID, operationID string) (factory.LifecycleMergeDispatchOutput, error) {
	return b.activities.MergeApprovedChange(ctx, factory.LifecycleMergeDispatchInput{ChangeID: changeID, OperationID: operationID})
}

func (b *runtimeLifecycleBackend) ReconcileMerge(ctx context.Context, changeID, operationID string) (factory.LifecycleMergeReconcileOutput, error) {
	return b.activities.ReconcileMergeOperation(ctx, factory.LifecycleMergeReconcileInput{ChangeID: changeID, OperationID: operationID})
}

func (b *runtimeLifecycleBackend) RecordVerifiedMerge(ctx context.Context, changeID, operationID string) (factory.ChangeState, error) {
	result, err := b.activities.RecordVerifiedMerge(ctx, factory.LifecycleMergeRecordInput{ChangeID: changeID, OperationID: operationID})
	return result.State, err
}

func (b *runtimeLifecycleBackend) PrepareDeployment(ctx context.Context, changeID string, operator bool) (factory.LifecycleDeployPrepareOutput, error) {
	return b.activities.PrepareDeployment(ctx, factory.LifecycleDeployPrepareInput{ChangeID: changeID, Operator: operator})
}

func (b *runtimeLifecycleBackend) Deploy(ctx context.Context, changeID, operationID string) (factory.LifecycleDeployOutput, error) {
	return b.activities.DeployMergedChange(ctx, factory.LifecycleDeployInput{ChangeID: changeID, OperationID: operationID, Operator: true})
}

func (b *runtimeLifecycleBackend) VerifyDeployment(ctx context.Context, changeID, operationID string) (factory.LifecycleDeployOutput, error) {
	return b.activities.VerifyDeployment(ctx, factory.LifecycleDeployVerifyInput{ChangeID: changeID, OperationID: operationID})
}

func (b *runtimeLifecycleBackend) ReconcileDeployment(ctx context.Context, changeID, operationID string) (factory.LifecycleDeployOutput, error) {
	return b.activities.ReconcileDeployment(ctx, factory.LifecycleDeployReconcileInput{ChangeID: changeID, OperationID: operationID})
}

func (b *runtimeLifecycleBackend) ReconcileRollback(ctx context.Context, changeID, operationID string) (factory.LifecycleRollbackOutput, error) {
	return b.activities.ReconcileRollback(ctx, factory.LifecycleRollbackReconcileInput{ChangeID: changeID, OperationID: operationID})
}

func (b *runtimeLifecycleBackend) RecordVerifiedDeployment(ctx context.Context, changeID, operationID string) (factory.ChangeState, error) {
	result, err := b.activities.RecordVerifiedDeployment(ctx, factory.LifecycleDeployCompletionInput{ChangeID: changeID, OperationID: operationID})
	return result.State, err
}

func (b *runtimeLifecycleBackend) RecordMergedNoDeploy(ctx context.Context, changeID string) (factory.ChangeState, error) {
	result, err := b.activities.RecordMergedNoDeploy(ctx, factory.LifecycleMergedNoDeployInput{ChangeID: changeID})
	return result.State, err
}

func (b *runtimeLifecycleBackend) FinalizeEvidence(ctx context.Context, changeID string) error {
	if !b.runtime.Config.Evidence.Enabled {
		return nil
	}
	output, err := b.activities.FinalizeChangeEvidence(ctx, factory.LifecycleEvidenceInput{ChangeID: changeID})
	if err != nil {
		return fmt.Errorf("deployment recorded, signed evidence incomplete: %w", err)
	}
	if !output.Written || output.BundleDigest == "" {
		return errors.New("deployment recorded without the required signed evidence")
	}
	return nil
}

func (b *runtimeLifecycleBackend) Rollback(ctx context.Context, changeID, operationID, failureClass, reason string, force bool) (factory.LifecycleRollbackOutput, error) {
	return b.activities.RollbackDeployment(ctx, factory.LifecycleRollbackInput{
		ChangeID: changeID, OperationID: operationID, FailureClass: failureClass, Reason: reason, Force: force,
	})
}

func (b *runtimeLifecycleBackend) CompleteRollback(ctx context.Context, changeID string) (factory.LifecycleRollbackCompletionOutput, error) {
	return b.activities.CompleteRollback(ctx, factory.LifecycleRollbackCompletionInput{ChangeID: changeID})
}

func (b *runtimeLifecycleBackend) RecordRevert(ctx context.Context, changeID, revertRevision, deployBlockID, actor, reason string) (factory.LifecycleDeploymentRevertOutput, error) {
	return b.activities.RecordDeploymentRevert(ctx, factory.LifecycleDeploymentRevertInput{
		ChangeID: changeID, RevertRevision: revertRevision, DeployBlockID: deployBlockID, Actor: actor, Reason: reason,
	})
}

func (b *runtimeLifecycleBackend) LatestDeployment(changeID string) (factory.DeploymentOperationRecord, bool, error) {
	record, err := b.deployStore.LatestDeployment(changeID)
	if errors.Is(err, factory.ErrDeploymentRecordNotFound) {
		return factory.DeploymentOperationRecord{}, false, nil
	}
	if err != nil {
		return factory.DeploymentOperationRecord{}, false, err
	}
	return record, true, nil
}

func (b *runtimeLifecycleBackend) LatestRollback(changeID string) (factory.RollbackOperationRecord, bool, error) {
	record, err := b.deployStore.LatestRollback(changeID)
	if errors.Is(err, factory.ErrDeploymentRecordNotFound) {
		return factory.RollbackOperationRecord{}, false, nil
	}
	if err != nil {
		return factory.RollbackOperationRecord{}, false, err
	}
	return record, true, nil
}

func (b *runtimeLifecycleBackend) CancelWorkflow(ctx context.Context, changeID string) error {
	return b.client.CancelWorkflow(ctx, factory.LifecycleWorkflowIDForChange(changeID), "")
}

func (b *runtimeLifecycleBackend) Audit(changeID string, entry factory.AuditEntry) error {
	return factory.AppendChangeAudit(b.runtime.Artifacts.Root(), changeID, entry, b.runtime.Redactor)
}

// ── Commands ────────────────────────────────────────────────────────────────

func newLifecycleCommand(configPath *string) *cobra.Command {
	command := &cobra.Command{
		Use:   "lifecycle",
		Short: "Operate a change lifecycle as an audited operator",
		Long: `Inspect and recover durable change lifecycle work.

Every command is audited on the change's own trail with the acting operator,
the channel (cli), the outcome and a reason. Mutating commands require
--confirm. There is deliberately no approve or reject command: a lifecycle
approval is a provider-verified forge or Teams decision and no CLI actor can
manufacture one.

The lifecycle is disabled by default; these commands refuse to act while
[lifecycle] enabled = false.`,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return cmd.Help()
			}
			return fmt.Errorf("unknown lifecycle command %q: there is no approve or reject command; use reopen, supersede, merge, deploy, retry-deploy, rollback, force-rollback, reconcile, cancel, abandon or verify-evidence", args[0])
		},
	}
	command.PersistentFlags().StringVar(&lifecycleActorFlag, "actor", "", "local operating-system attribution recorded on the change audit trail (defaults to $FACTORY_ACTOR or the current OS user); this is not a provider-verified identity and is stored as unverified attribution")
	command.AddCommand(
		newLifecycleReopenCommand(configPath),
		newLifecycleSupersedeCommand(configPath),
		newLifecycleMergeCommand(configPath),
		newLifecycleDeployCommand(configPath),
		newLifecycleRetryDeployCommand(configPath),
		newLifecycleRollbackCommand(configPath, false),
		newLifecycleRollbackCommand(configPath, true),
		newLifecycleReconcileCommand(configPath),
		newLifecycleCancelCommand(configPath),
		newLifecycleAbandonCommand(configPath),
		newLifecycleVerifyEvidenceCommand(configPath),
	)
	return command
}

// lifecycleActorFlag is the group-wide --actor override. Cobra persistent flags
// bind one variable per command tree, which is fine because only one lifecycle
// command runs per process.
var lifecycleActorFlag string

func newLifecycleReopenCommand(configPath *string) *cobra.Command {
	var (
		confirm bool
		reason  string
	)
	cmd := &cobra.Command{
		Use:          "reopen <change-id> --reason <text> --confirm",
		Short:        "Reopen a terminal change as an audited operator transition",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runLifecycleStageTransition(cmd.Context(), *configPath, args[0], confirm, reason, "reopen", factory.AuditReopen,
				func(backend lifecycleBackend, actor string) (factory.Change, error) {
					return backend.Reopen(args[0], actor, reason)
				})
		},
	}
	cmd.Flags().BoolVar(&confirm, "confirm", false, "confirm the operator action")
	cmd.Flags().StringVar(&reason, "reason", "", "reason recorded in the change history (required)")
	return cmd
}

func newLifecycleSupersedeCommand(configPath *string) *cobra.Command {
	var (
		confirm    bool
		reason     string
		superseded string
		revision   string
	)
	cmd := &cobra.Command{
		Use:          "supersede <change-id> --by <change-id|revision> --reason <text> --confirm",
		Short:        "Supersede a terminal change with a newer change or revision",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(superseded) == "" && strings.TrimSpace(revision) == "" {
				return errors.New("--by or --revision is required: a supersede must name the replacement")
			}
			return runLifecycleStageTransition(cmd.Context(), *configPath, args[0], confirm, reason, "supersede", factory.AuditSupersede,
				func(backend lifecycleBackend, actor string) (factory.Change, error) {
					return backend.Supersede(args[0], superseded, revision, actor, reason)
				})
		},
	}
	cmd.Flags().BoolVar(&confirm, "confirm", false, "confirm the operator action")
	cmd.Flags().StringVar(&reason, "reason", "", "reason recorded in the change history (required)")
	cmd.Flags().StringVar(&superseded, "by", "", "superseding change id")
	cmd.Flags().StringVar(&revision, "revision", "", "superseding revision")
	return cmd
}

func newLifecycleAbandonCommand(configPath *string) *cobra.Command {
	var (
		confirm bool
		reason  string
	)
	cmd := &cobra.Command{
		Use:          "abandon <change-id> --reason <text> --confirm",
		Short:        "Mark a change abandoned before merge",
		Long:         "Close a change that will not ship. A merged or deployed change is never abandoned; cancel or roll it back instead.",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runLifecycleStageTransition(cmd.Context(), *configPath, args[0], confirm, reason, "mark abandoned", lifecycleAuditAbandon,
				func(backend lifecycleBackend, actor string) (factory.Change, error) {
					return backend.Abandon(args[0], actor, reason)
				})
		},
	}
	cmd.Flags().BoolVar(&confirm, "confirm", false, "confirm the operator action")
	cmd.Flags().StringVar(&reason, "reason", "", "reason recorded in the change history (required)")
	return cmd
}

// runLifecycleStageTransition is the shared audited path for the store-level
// operator transitions (reopen, supersede, abandon).
func runLifecycleStageTransition(ctx context.Context, configPath, changeID string, confirm bool, reason, verb string, action factory.AuditAction, run func(lifecycleBackend, string) (factory.Change, error)) error {
	if strings.TrimSpace(changeID) == "" {
		return errors.New("a change id is required")
	}
	if err := requireLifecycleConfirm(confirm, verb, changeID); err != nil {
		return err
	}
	if strings.TrimSpace(reason) == "" {
		return fmt.Errorf("%s requires --reason: the operator's reason is recorded in the durable history", verb)
	}
	_, backend, cleanup, err := openLifecycleBackend(ctx, configPath)
	if err != nil {
		return err
	}
	defer cleanup()
	actor := lifecycleActor()
	return withLifecycleAudit(backend, action, actor, changeID, map[string]any{"reason": reason}, func() error {
		updated, err := run(backend, actor)
		if err != nil {
			return err
		}
		from := ""
		if updated.Lifecycle != nil && updated.Lifecycle.Prior != nil {
			from = string(updated.Lifecycle.Prior.State)
		}
		fmt.Fprintf(cmdOut, "%s %s: %s -> %s (actor %s)\n", verb, changeID, from, updated.Lifecycle.State, actor)
		return nil
	})
}

func newLifecycleCancelCommand(configPath *string) *cobra.Command {
	var (
		confirm bool
		reason  string
	)
	cmd := &cobra.Command{
		Use:          "cancel <change-id> --reason <text> --confirm",
		Short:        "Cancel a running lifecycle workflow",
		Long:         "Cancel the change's lifecycle workflow. The workflow cancels the change through its own durable path, reconciling any in-flight merge or deploy before it records CANCELLED.",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			changeID := args[0]
			if err := requireLifecycleConfirm(confirm, "cancel", changeID); err != nil {
				return err
			}
			if strings.TrimSpace(reason) == "" {
				return errors.New("cancel requires --reason: the operator's reason is recorded in the durable history")
			}
			_, backend, cleanup, err := openLifecycleBackend(cmd.Context(), *configPath)
			if err != nil {
				return err
			}
			defer cleanup()
			actor := lifecycleActor()
			return withLifecycleAudit(backend, factory.AuditCancel, actor, changeID, map[string]any{"reason": reason}, func() error {
				change, err := backend.Load(changeID)
				if err != nil {
					return err
				}
				if !change.HasLifecycle() {
					return fmt.Errorf("change %s has no lifecycle record", changeID)
				}
				if change.Lifecycle.State.Terminal() {
					return fmt.Errorf("change %s is already terminal (%s); use reopen, supersede or abandon", changeID, change.Lifecycle.State)
				}
				if err := backend.CancelWorkflow(cmd.Context(), changeID); err != nil {
					return fmt.Errorf("cancel lifecycle workflow: %w", err)
				}
				fmt.Fprintf(cmdOut, "cancel signal sent for %s (actor %s); the workflow records CANCELLED after it reconciles any in-flight operation\n", changeID, actor)
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&confirm, "confirm", false, "confirm the operator action")
	cmd.Flags().StringVar(&reason, "reason", "", "reason recorded in the change audit trail (required)")
	return cmd
}

func newLifecycleMergeCommand(configPath *string) *cobra.Command {
	var confirm bool
	cmd := &cobra.Command{
		Use:          "merge <change-id> --confirm",
		Short:        "Run the verified merge gate and dispatch the merge",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			changeID := args[0]
			if err := requireLifecycleConfirm(confirm, "merge", changeID); err != nil {
				return err
			}
			cfg, backend, cleanup, err := openLifecycleBackend(cmd.Context(), *configPath)
			if err != nil {
				return err
			}
			defer cleanup()
			if cfg.Lifecycle.DryRun {
				return errors.New("refusing to merge: [lifecycle] dry_run = true records intents and performs no external mutation")
			}
			actor := lifecycleActor()
			return withLifecycleAudit(backend, factory.AuditMerge, actor, changeID, nil, func() error {
				ctx := cmd.Context()
				change, err := backend.Load(changeID)
				if err != nil {
					return err
				}
				if !change.HasLifecycle() || change.Lifecycle.State != factory.LifecycleMergeReady {
					return fmt.Errorf("merge requires a change in MERGE_READY, not %s", effectiveLifecycleState(change))
				}
				gate, err := backend.EvaluateMergeGate(ctx, changeID, false)
				if err != nil {
					return fmt.Errorf("evaluate merge gate: %w", err)
				}
				if !gate.Satisfied {
					return fmt.Errorf("the merge gate is not satisfied: %s", firstNonEmptyText(gate.Reason, gate.Outcome))
				}
				if gate.DryRun {
					return errors.New("the merge gate recorded a dry-run intent; nothing was dispatched")
				}
				if _, err := backend.Advance(changeID, factory.LifecycleMerging, actor, "operator dispatch of merge operation "+gate.OperationID); err != nil {
					return fmt.Errorf("advance to MERGING: %w", err)
				}
				dispatched, err := backend.Merge(ctx, changeID, gate.OperationID)
				if err != nil {
					return fmt.Errorf("dispatch merge operation %s: %w", gate.OperationID, err)
				}
				return applyMergeOutcome(ctx, backend, changeID, actor, dispatched)
			})
		},
	}
	cmd.Flags().BoolVar(&confirm, "confirm", false, "confirm the operator action")
	return cmd
}

// applyMergeOutcome maps one dispatched merge onto the same durable states the
// workflow uses. The operation receipt remains authoritative; a state change
// never substitutes for it.
func applyMergeOutcome(ctx context.Context, backend lifecycleBackend, changeID, actor string, output factory.LifecycleMergeDispatchOutput) error {
	switch output.Outcome {
	case factory.MergeOutcomeMerged:
		state, err := backend.RecordVerifiedMerge(ctx, changeID, output.OperationID)
		if err != nil {
			return fmt.Errorf("record verified merge: %w", err)
		}
		fmt.Fprintf(cmdOut, "merge %s verified: commit %s, state %s\n", output.OperationID, output.MergeCommit, state)
		return nil
	case factory.MergeOutcomeAmbiguous:
		return advanceLifecyclePath(backend, changeID, actor, []factory.ChangeState{factory.LifecycleReconciling},
			"merge operation "+output.OperationID+" was ambiguous: "+output.Reason)
	case factory.MergeOutcomeExternalMerge:
		return advanceLifecyclePath(backend, changeID, actor, []factory.ChangeState{factory.LifecycleBlocked},
			"the pull request was merged outside the lifecycle operation: "+output.Reason)
	case factory.MergeOutcomeClosed, factory.MergeOutcomeConflict:
		return advanceLifecyclePath(backend, changeID, actor,
			[]factory.ChangeState{factory.LifecycleMergeReady, factory.LifecycleReview},
			"the pull request cannot be merged as reviewed: "+output.Reason)
	case factory.MergeOutcomeHeadMoved, factory.MergeOutcomeBaseMoved, factory.MergeOutcomeGateUnavailable,
		factory.MergeGateCandidateUnavailable, factory.MergeOutcomeProviderError, factory.MergeOutcomeRefused:
		return advanceLifecyclePath(backend, changeID, actor, []factory.ChangeState{factory.LifecycleMergeReady},
			"the merge was not dispatched: "+output.Reason)
	case factory.MergeOutcomeBranchProtection:
		return advanceLifecyclePath(backend, changeID, actor, []factory.ChangeState{factory.LifecycleBlocked},
			"branch protection refused the merge: "+output.Reason)
	default:
		return advanceLifecyclePath(backend, changeID, actor, []factory.ChangeState{factory.LifecycleNeedsHuman},
			"the merge outcome could not be classified: "+firstNonEmptyText(output.Reason, output.Outcome))
	}
}

func newLifecycleDeployCommand(configPath *string) *cobra.Command {
	var confirm bool
	cmd := &cobra.Command{
		Use:          "deploy <change-id> --confirm",
		Short:        "Deploy a merged change or retry terminal evidence signing and writeback",
		Long:         "Deploy a change in MERGED. With evidence enabled, DEPLOYED and MERGED_NO_DEPLOY retry only evidence signing and configured forge writeback.",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			changeID := args[0]
			if err := requireLifecycleConfirm(confirm, "deploy", changeID); err != nil {
				return err
			}
			cfg, backend, cleanup, err := openLifecycleBackend(cmd.Context(), *configPath)
			if err != nil {
				return err
			}
			defer cleanup()
			if cfg.Lifecycle.DryRun {
				return errors.New("refusing to deploy: [lifecycle] dry_run = true records intents and performs no external mutation")
			}
			actor := lifecycleActor()
			return withLifecycleAudit(backend, factory.AuditDeploy, actor, changeID, nil, func() error {
				change, err := backend.Load(changeID)
				if err != nil {
					return err
				}
				if cfg.Evidence.Enabled && change.HasLifecycle() &&
					(change.Lifecycle.State == factory.LifecycleDeployed || change.Lifecycle.State == factory.LifecycleMergedNoDeploy) {
					return backend.FinalizeEvidence(cmd.Context(), changeID)
				}
				if !change.HasLifecycle() || change.Lifecycle.State != factory.LifecycleMerged {
					return fmt.Errorf("deploy requires a change in MERGED, not %s", effectiveLifecycleState(change))
				}
				return runDeployPhase(cmd.Context(), backend, changeID, actor, "", "", "", "")
			})
		},
	}
	cmd.Flags().BoolVar(&confirm, "confirm", false, "confirm the operator action")
	return cmd
}

func newLifecycleRetryDeployCommand(configPath *string) *cobra.Command {
	var (
		confirm   bool
		operation string
	)
	cmd := &cobra.Command{
		Use:          "retry-deploy <change-id> [--operation <deploy-op>] --confirm",
		Short:        "Recover a deployment or retry terminal evidence signing and writeback",
		Long:         "Reconcile a deployment by operation ID before any retry. Redispatch requires proof that the target never applied it. On DEPLOYED or MERGED_NO_DEPLOY, retry only evidence signing and configured forge writeback.",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			changeID := args[0]
			if err := requireLifecycleConfirm(confirm, "retry deploy for", changeID); err != nil {
				return err
			}
			cfg, backend, cleanup, err := openLifecycleBackend(cmd.Context(), *configPath)
			if err != nil {
				return err
			}
			defer cleanup()
			if cfg.Lifecycle.DryRun {
				return errors.New("refusing to retry a deploy: [lifecycle] dry_run = true performs no external mutation")
			}
			actor := lifecycleActor()
			return withLifecycleAudit(backend, lifecycleAuditRetryDeploy, actor, changeID, map[string]any{"operation_id": operation}, func() error {
				return retryDeploy(cmd.Context(), backend, changeID, actor, operation)
			})
		},
	}
	cmd.Flags().BoolVar(&confirm, "confirm", false, "confirm the operator action")
	cmd.Flags().StringVar(&operation, "operation", "", "deploy operation id to reconcile and retry (defaults to the latest recorded operation)")
	return cmd
}

// newLifecycleRollbackCommand builds both `rollback` and `force-rollback`.
// Force rollback additionally accepts a deployment whose operation was already
// verified; it still refuses a migration class that does not permit an
// automatic rollback.
func newLifecycleRollbackCommand(configPath *string, force bool) *cobra.Command {
	var (
		confirm      bool
		operation    string
		failureClass string
		reason       string
		revert       string
		deployBlock  string
	)
	use := "rollback"
	short := "Roll the recorded failed deployment back to its prior revision"
	verb := "roll back"
	action := factory.AuditRollback
	if force {
		use = "force-rollback"
		short = "Force a rollback of a recorded deployment as an operator action"
		verb = "force roll back"
		action = lifecycleAuditForceRollback
	}
	cmd := &cobra.Command{
		Use:   use + " <change-id> [--operation <deploy-op>] --reason <text> --confirm",
		Short: short,
		Long: "Rollback uses the recorded deployment receipt and the target's rollback class. A forward-only migration is never restored automatically; " +
			"the migration outcome is recorded and the change needs a human. Pass --revert or --deploy-block to record the linked completion after a " +
			"verified rollback.\n\nBoth commands require an active deploy state: DEPLOYING, POST_DEPLOY_VERIFY or RECONCILING. A change that is already " +
			"DEPLOYED is a completed deployment, and a change in ROLLBACK_FAILED is an incident; neither can be rolled back by this command. Restore " +
			"the prior revision through the deploy target's own procedure and record the result as a new change, or reopen the change as a new audited " +
			"activation.",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			changeID := args[0]
			if err := requireLifecycleConfirm(confirm, verb, changeID); err != nil {
				return err
			}
			if strings.TrimSpace(reason) == "" {
				return fmt.Errorf("%s requires --reason: the operator's reason is recorded on the rollback receipt", verb)
			}
			cfg, backend, cleanup, err := openLifecycleBackend(cmd.Context(), *configPath)
			if err != nil {
				return err
			}
			defer cleanup()
			if cfg.Lifecycle.DryRun {
				return fmt.Errorf("refusing to %s: [lifecycle] dry_run = true performs no external mutation", verb)
			}
			actor := lifecycleActor()
			return withLifecycleAudit(backend, action, actor, changeID, map[string]any{"reason": reason, "force": force}, func() error {
				return runRollback(cmd.Context(), backend, changeID, actor, operation, failureClass, reason, revert, deployBlock, force)
			})
		},
	}
	cmd.Flags().BoolVar(&confirm, "confirm", false, "confirm the operator action")
	cmd.Flags().StringVar(&reason, "reason", "", "reason recorded on the rollback receipt (required)")
	cmd.Flags().StringVar(&operation, "operation", "", "failed deploy operation id (defaults to the latest recorded deployment)")
	cmd.Flags().StringVar(&failureClass, "failure-class", "", "recorded failure class")
	cmd.Flags().StringVar(&revert, "revert", "", "linked revert commit that completes the rollback")
	cmd.Flags().StringVar(&deployBlock, "deploy-block", "", "durable deploy block id that completes the rollback")
	return cmd
}

func newLifecycleReconcileCommand(configPath *string) *cobra.Command {
	var (
		confirm   bool
		kind      string
		operation string
	)
	cmd := &cobra.Command{
		Use:          "reconcile <change-id> --kind <merge|deploy|rollback> --operation <id> --confirm",
		Short:        "Reconcile an ambiguous external merge or deploy by operation id",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			changeID := args[0]
			if err := requireLifecycleConfirm(confirm, "reconcile", changeID); err != nil {
				return err
			}
			kind = strings.ToLower(strings.TrimSpace(kind))
			if kind != "merge" && kind != "deploy" && kind != "rollback" {
				return errors.New(`--kind is required: use "merge", "deploy" or "rollback"`)
			}
			if strings.TrimSpace(operation) == "" {
				return errors.New("--operation is required: reconciliation is always by durable operation id")
			}
			cfg, backend, cleanup, err := openLifecycleBackend(cmd.Context(), *configPath)
			if err != nil {
				return err
			}
			defer cleanup()
			if cfg.Lifecycle.DryRun {
				return errors.New("reconciliation may redispatch or publish evidence and is disabled with dry_run = true")
			}
			actor := lifecycleActor()
			return withLifecycleAudit(backend, factory.AuditReconcile, actor, changeID, map[string]any{"kind": kind, "operation_id": operation}, func() error {
				return reconcileOperation(cmd.Context(), backend, changeID, actor, kind, operation)
			})
		},
	}
	cmd.Flags().BoolVar(&confirm, "confirm", false, "confirm the operator action")
	cmd.Flags().StringVar(&kind, "kind", "", `operation kind: "merge", "deploy" or "rollback" (required)`)
	cmd.Flags().StringVar(&operation, "operation", "", "durable operation id to reconcile (required)")
	return cmd
}

// ── Deploy and rollback execution ──────────────────────────────────────────

// runDeployPhase runs one operator-driven deploy pass. It never waits on a
// timer: an unresolved observation remains recorded for a later retry.
func runDeployPhase(ctx context.Context, backend lifecycleBackend, changeID, actor, operationID, failureClass, revert, deployBlock string) error {
	prepared, err := backend.PrepareDeployment(ctx, changeID, true)
	if err != nil {
		return fmt.Errorf("prepare deployment: %w", err)
	}
	switch prepared.Outcome {
	case factory.DeployOutcomeDisabled:
		return fmt.Errorf("deploy is not configured for this change: %s", prepared.Reason)
	case factory.DeployOutcomeAlreadyComplete:
		fmt.Fprintf(cmdOut, "change %s is already complete (%s)\n", changeID, prepared.State)
		return nil
	case factory.DeployOutcomeMergedNoDeploy:
		state, err := backend.RecordMergedNoDeploy(ctx, changeID)
		if err != nil {
			return fmt.Errorf("record merged-no-deploy completion: %w", err)
		}
		if err := backend.FinalizeEvidence(ctx, changeID); err != nil {
			return err
		}
		fmt.Fprintf(cmdOut, "change %s completed with class merged-no-deploy: state %s\n", changeID, state)
		return nil
	case factory.DeployOutcomeRefused:
		return fmt.Errorf("the deploy was refused: %s", prepared.Reason)
	case factory.DeployOutcomeDryRun:
		return errors.New("the deploy recorded a dry-run intent; nothing was dispatched")
	}
	if operationID == "" {
		operationID = prepared.OperationID
	}
	if prepared.State == factory.LifecycleMerged {
		if _, err := backend.Advance(changeID, factory.LifecycleDeploying, actor, "operator deploy of operation "+operationID); err != nil {
			return fmt.Errorf("advance to DEPLOYING: %w", err)
		}
	}
	switch prepared.Outcome {
	case factory.DeployOutcomeDeploy:
		dispatched, err := backend.Deploy(ctx, changeID, operationID)
		if err != nil {
			return fmt.Errorf("dispatch deploy operation %s: %w", operationID, err)
		}
		return applyDeployOutput(ctx, backend, changeID, actor, dispatched, failureClass, revert, deployBlock)
	case factory.DeployOutcomeVerify, factory.DeployOutcomeDeployed:
		return applyDeployOutput(ctx, backend, changeID, actor, factory.LifecycleDeployOutput{
			ChangeID: changeID, Outcome: prepared.Outcome, OperationID: operationID,
		}, failureClass, revert, deployBlock)
	default:
		fmt.Fprintf(cmdOut, "deploy phase outcome %q left the change in %s\n", prepared.Outcome, prepared.State)
		return nil
	}
}

// applyDeployOutput maps one deploy activity answer onto the lifecycle. The
// output is classified by the activity; this function only records the durable
// transition and never invents an observation.
func applyDeployOutput(ctx context.Context, backend lifecycleBackend, changeID, actor string, output factory.LifecycleDeployOutput, failureClass, revert, deployBlock string) error {
	switch output.Outcome {
	case factory.DeployOutcomeDeploy, factory.DeployOutcomeVerify:
		// One operator pass observes the deployment once. It never waits on a
		// timer: an unresolved observation is recorded for a later retry.
		if err := ensureDeployVerificationState(backend, changeID, actor); err != nil {
			return err
		}
		verified, err := backend.VerifyDeployment(ctx, changeID, output.OperationID)
		if err != nil {
			return fmt.Errorf("verify deploy operation %s: %w", output.OperationID, err)
		}
		return applyDeployOutput(ctx, backend, changeID, actor, verified, failureClass, revert, deployBlock)
	case factory.DeployOutcomeDeployed:
		if err := ensureDeployVerificationState(backend, changeID, actor); err != nil {
			return err
		}
		state, err := backend.RecordVerifiedDeployment(ctx, changeID, output.OperationID)
		if err != nil {
			return fmt.Errorf("record verified deployment %s: %w", output.OperationID, err)
		}
		if err := backend.FinalizeEvidence(ctx, changeID); err != nil {
			return err
		}
		fmt.Fprintf(cmdOut, "deploy %s verified: state %s\n", output.OperationID, state)
		return nil
	case factory.DeployOutcomePending, factory.DeployOutcomeUnverified:
		fmt.Fprintf(cmdOut, "deploy %s is not yet observed (%s); no success was recorded\n", output.OperationID, firstNonEmptyText(output.Detail, output.Reason))
		return nil
	case factory.DeployOutcomeAmbiguous, factory.DeployOutcomeReconcile:
		return advanceLifecyclePath(backend, changeID, actor, []factory.ChangeState{factory.LifecycleReconciling},
			"deploy operation "+output.OperationID+" requires reconciliation: "+firstNonEmptyText(output.Reason, output.Detail, output.Outcome))
	case factory.DeployOutcomeNotApplied:
		return fmt.Errorf("deploy operation %s was not applied by the target; run `factory lifecycle retry-deploy %s --operation %s --confirm`",
			output.OperationID, changeID, output.OperationID)
	case factory.DeployOutcomeFailed, factory.DeployOutcomeMismatch, factory.DeployOutcomeUnhealthy:
		fmt.Fprintf(cmdOut, "deploy %s failed (%s): %s\n", output.OperationID, output.FailureClass, output.Detail)
		return runRollback(ctx, backend, changeID, actor, output.OperationID, failureClass, "deploy failed: "+firstNonEmptyText(output.Detail, output.Reason), revert, deployBlock, false)
	case factory.DeployOutcomeRefused, factory.DeployOutcomeSuperseded:
		return advanceLifecyclePath(backend, changeID, actor, []factory.ChangeState{factory.LifecycleBlocked},
			"the deploy was refused: "+output.Reason)
	default:
		return advanceLifecyclePath(backend, changeID, actor, []factory.ChangeState{factory.LifecycleNeedsHuman},
			"the deploy outcome could not be classified: "+firstNonEmptyText(output.Detail, output.Reason, output.Outcome))
	}
}

func ensureDeployVerificationState(backend lifecycleBackend, changeID, actor string) error {
	change, err := backend.Load(changeID)
	if err != nil {
		return err
	}
	if !change.HasLifecycle() {
		return fmt.Errorf("change %s has no lifecycle record", changeID)
	}
	switch change.Lifecycle.State {
	case factory.LifecyclePostDeployVerify:
		return nil
	case factory.LifecycleDeploying:
		return advanceLifecyclePath(backend, changeID, actor,
			[]factory.ChangeState{factory.LifecyclePostDeployVerify},
			"operator confirmation of the reconciled deployment")
	case factory.LifecycleReconciling, factory.LifecycleMerged:
		return advanceLifecyclePath(backend, changeID, actor,
			[]factory.ChangeState{factory.LifecycleDeploying, factory.LifecyclePostDeployVerify},
			"operator confirmation of the reconciled deployment")
	default:
		return fmt.Errorf("change %s is %q, not an active deploy state", changeID, change.Lifecycle.State)
	}
}

// runRollback executes the rollback phase and records its classified outcome.
// force only relaxes the precondition that the deployment operation failed; the
// migration class still decides whether an automatic rollback is safe.
func runRollback(ctx context.Context, backend lifecycleBackend, changeID, actor, operationID, failureClass, reason, revert, deployBlock string, force bool) error {
	change, err := backend.Load(changeID)
	if err != nil {
		return err
	}
	if !change.HasLifecycle() {
		return fmt.Errorf("change %s has no lifecycle record", changeID)
	}
	if force {
		// The rollback activity can only restore a deployment that is still an
		// active deploy state. Say so before doing any work: a DEPLOYED change
		// is a completed deployment and a ROLLBACK_FAILED change is already an
		// incident, and the CLI/docs must not promise otherwise.
		switch change.Lifecycle.State {
		case factory.LifecycleDeploying, factory.LifecyclePostDeployVerify, factory.LifecycleReconciling:
		default:
			return fmt.Errorf(
				"force-rollback requires an active deploy state (DEPLOYING, POST_DEPLOY_VERIFY or RECONCILING); change %s is %s: restore the prior revision through the deploy target's own procedure and record the result as a new change, or reopen the change as a new audited activation",
				changeID, change.Lifecycle.State)
		}
	}
	record, ok, err := backend.LatestDeployment(changeID)
	if err != nil {
		return err
	}
	if !ok || (operationID != "" && operationID != record.OperationID) {
		return fmt.Errorf("change %s has no matching current deployment receipt to roll back", changeID)
	}
	operationID = record.OperationID
	if record.State == factory.DeployOperationVerified {
		if !force {
			return errors.New("the recorded deployment is verified; use force-rollback to roll back an observed deployment deliberately")
		}
		fmt.Fprintf(cmdOut, "forcing a rollback of verified deploy operation %s\n", operationID)
	}
	output, err := backend.Rollback(ctx, changeID, operationID, failureClass, reason, force)
	if err != nil {
		return fmt.Errorf("rollback: %w", err)
	}
	switch output.Outcome {
	case factory.RollbackOutcomeRolledBack:
		if strings.TrimSpace(revert) != "" || strings.TrimSpace(deployBlock) != "" {
			if _, err := backend.RecordRevert(ctx, changeID, revert, deployBlock, actor, reason); err != nil {
				return fmt.Errorf("record linked revert: %w", err)
			}
		}
		completion, err := backend.CompleteRollback(ctx, changeID)
		if err != nil {
			return fmt.Errorf("complete rollback: %w", err)
		}
		if completion.Completed {
			fmt.Fprintf(cmdOut, "rollback %s verified and completed: state %s\n", output.OperationID, completion.State)
			return nil
		}
		fmt.Fprintf(cmdOut, "rollback %s verified; the change stays in rework until a linked revert or deploy block is recorded (%s)\n", output.OperationID, completion.Reason)
		return nil
	case factory.RollbackOutcomeFailed:
		fmt.Fprintf(cmdOut, "rollback %s failed: %s\n", output.OperationID, firstNonEmptyText(output.Detail, output.Reason))
		return advanceLifecyclePath(backend, changeID, actor, []factory.ChangeState{factory.LifecycleRollbackFailed},
			"rollback operation "+output.OperationID+" failed: "+firstNonEmptyText(output.Detail, output.Reason))
	case factory.RollbackOutcomeNotSafe:
		fmt.Fprintf(cmdOut, "rollback refused by the migration class: %s\n", firstNonEmptyText(output.MigrationOutcome, output.Reason))
		return advanceLifecyclePath(backend, changeID, actor, []factory.ChangeState{factory.LifecycleNeedsHuman},
			"the migration class does not permit an automatic rollback: "+firstNonEmptyText(output.MigrationOutcome, output.Reason))
	case factory.RollbackOutcomePending, factory.RollbackOutcomeUnverified:
		fmt.Fprintf(cmdOut, "rollback %s is not yet observed (%s); no completion was recorded\n", output.OperationID, firstNonEmptyText(output.Detail, output.Reason))
		return nil
	case factory.RollbackOutcomeAmbiguous:
		fmt.Fprintf(cmdOut, "rollback %s is ambiguous; reconcile the rollback operation before any retry\n", output.OperationID)
		return nil
	case factory.RollbackOutcomeRefused, factory.RollbackOutcomeSuperseded:
		return advanceLifecyclePath(backend, changeID, actor, []factory.ChangeState{factory.LifecycleBlocked},
			"the rollback was refused: "+output.Reason)
	default:
		return advanceLifecyclePath(backend, changeID, actor, []factory.ChangeState{factory.LifecycleNeedsHuman},
			"the rollback outcome could not be classified: "+firstNonEmptyText(output.Detail, output.Reason, output.Outcome))
	}
}

// retryDeploy reconciles the recorded operation before any re-dispatch.
func retryDeploy(ctx context.Context, backend lifecycleBackend, changeID, actor, operationID string) error {
	change, err := backend.Load(changeID)
	if err != nil {
		return err
	}
	if !change.HasLifecycle() {
		return fmt.Errorf("change %s has no lifecycle record", changeID)
	}
	record, ok, err := backend.LatestDeployment(changeID)
	if err != nil {
		return err
	}
	if operationID != "" && (!ok || operationID != record.OperationID) {
		return errors.New("the requested operation is not the current deployment")
	}
	if change.Lifecycle.State == factory.LifecycleDeployed || change.Lifecycle.State == factory.LifecycleMergedNoDeploy {
		return backend.FinalizeEvidence(ctx, changeID)
	}
	if change.Lifecycle.State.Terminal() {
		return fmt.Errorf("cannot retry deployment of a %s change", change.Lifecycle.State)
	}
	if operationID == "" {
		if !ok {
			prepared, err := backend.PrepareDeployment(ctx, changeID, true)
			if err != nil {
				return fmt.Errorf("prepare deployment: %w", err)
			}
			if prepared.Outcome == factory.DeployOutcomeMergedNoDeploy {
				state, err := backend.RecordMergedNoDeploy(ctx, changeID)
				if err != nil {
					return err
				}
				if err := backend.FinalizeEvidence(ctx, changeID); err != nil {
					return err
				}
				fmt.Fprintf(cmdOut, "change %s completed with class merged-no-deploy: state %s\n", changeID, state)
				return nil
			}
			if prepared.Outcome != factory.DeployOutcomeDeploy && prepared.Outcome != factory.DeployOutcomeVerify && prepared.Outcome != factory.DeployOutcomeReconcile {
				return fmt.Errorf("no unresolved deploy operation to retry: %s", firstNonEmptyText(prepared.Reason, prepared.Outcome))
			}
			operationID = prepared.OperationID
			record = factory.DeploymentOperationRecord{OperationID: prepared.OperationID, State: factory.DeployOperationPrepared}
			ok = true
		} else {
			operationID = record.OperationID
		}
	}
	if err := checkDeploymentRollback(backend, changeID, operationID); err != nil {
		return err
	}
	switch record.State {
	case factory.DeployOperationVerified:
		return applyDeployOutput(ctx, backend, changeID, actor, factory.LifecycleDeployOutput{
			ChangeID: changeID, Outcome: factory.DeployOutcomeDeployed, OperationID: operationID,
		}, "", "", "")
	case factory.DeployOperationAmbiguous, factory.DeployOperationPending, factory.DeployOperationUnverified:
		fmt.Fprintf(cmdOut, "reconciling deploy %s before any retry\n", operationID)
		reconciled, err := backend.ReconcileDeployment(ctx, changeID, operationID)
		if err != nil {
			return fmt.Errorf("reconcile deploy operation %s: %w", operationID, err)
		}
		if reconciled.Outcome != factory.DeployOutcomeNotApplied {
			return applyDeployOutput(ctx, backend, changeID, actor, reconciled, "", "", "")
		}
		fmt.Fprintf(cmdOut, "deploy %s was not applied; re-dispatching the same operation id\n", operationID)
	case factory.DeployOperationPrepared, factory.DeployOperationNotApplied:
		fmt.Fprintf(cmdOut, "re-dispatching the recorded deploy operation %s\n", operationID)
	case factory.DeployOperationFailed:
		return fmt.Errorf("deploy %s failed; a rollback is required, not a retry (`factory lifecycle rollback %s --operation %s`)", operationID, changeID, operationID)
	default:
		return fmt.Errorf("deploy %s is %q; it cannot be retried", operationID, record.State)
	}
	if change.Lifecycle.State != factory.LifecycleDeploying {
		if err := advanceLifecyclePath(backend, changeID, actor, []factory.ChangeState{factory.LifecycleDeploying},
			"operator retry of deploy operation "+operationID); err != nil {
			return err
		}
	}
	dispatched, err := backend.Deploy(ctx, changeID, operationID)
	if err != nil {
		return fmt.Errorf("re-dispatch deploy operation %s: %w", operationID, err)
	}
	return applyDeployOutput(ctx, backend, changeID, actor, dispatched, "", "", "")
}

func checkDeploymentRollback(backend lifecycleBackend, changeID, operationID string) error {
	rollback, ok, err := backend.LatestRollback(changeID)
	if err != nil {
		return fmt.Errorf("check rollback before deployment recovery: %w", err)
	}
	if ok && rollback.FailedOperationID == operationID {
		return fmt.Errorf("deployment %s has a recorded rollback %s, resolve that rollback first", operationID, rollback.OperationID)
	}
	return nil
}

// reconcileOperation resolves one durable operation by id and applies its
// classified outcome. It never dispatches a new operation.
func reconcileOperation(ctx context.Context, backend lifecycleBackend, changeID, actor, kind, operationID string) error {
	change, err := backend.Load(changeID)
	if err != nil {
		return err
	}
	if !change.HasLifecycle() {
		return fmt.Errorf("change %s has no lifecycle record", changeID)
	}
	if change.Lifecycle.State != factory.LifecycleReconciling {
		return fmt.Errorf("reconcile requires a change in RECONCILING, not %s", change.Lifecycle.State)
	}
	switch kind {
	case "merge":
		output, err := backend.ReconcileMerge(ctx, changeID, operationID)
		if err != nil {
			return fmt.Errorf("reconcile merge operation %s: %w", operationID, err)
		}
		if output.Outcome == factory.MergeOutcomeRefused && output.State == factory.LifecycleReconciling {
			return fmt.Errorf("merge %s remains in reconciliation: %s", operationID, output.Reason)
		}
		return applyMergeOutcome(ctx, backend, changeID, actor, output)
	case "deploy":
		if err := checkDeploymentRollback(backend, changeID, operationID); err != nil {
			return err
		}
		output, err := backend.ReconcileDeployment(ctx, changeID, operationID)
		if err != nil {
			return fmt.Errorf("reconcile deploy operation %s: %w", operationID, err)
		}
		switch output.Outcome {
		case factory.DeployOutcomeDeployed:
			return applyDeployOutput(ctx, backend, changeID, actor, output, "", "", "")
		case factory.DeployOutcomeNotApplied:
			fmt.Fprintf(cmdOut, "deploy %s was never applied; `factory lifecycle retry-deploy %s --operation %s --confirm` may re-dispatch it\n", operationID, changeID, operationID)
			return nil
		case factory.DeployOutcomeFailed, factory.DeployOutcomeMismatch, factory.DeployOutcomeUnhealthy:
			fmt.Fprintf(cmdOut, "deploy %s failed (%s); roll back with `factory lifecycle rollback %s --operation %s --confirm`\n", operationID, output.FailureClass, changeID, operationID)
			return nil
		default:
			return applyDeployOutput(ctx, backend, changeID, actor, output, "", "", "")
		}
	case "rollback":
		output, err := backend.ReconcileRollback(ctx, changeID, operationID)
		if err != nil {
			return fmt.Errorf("reconcile rollback operation %s: %w", operationID, err)
		}
		switch output.Outcome {
		case factory.RollbackOutcomeRolledBack:
			completion, err := backend.CompleteRollback(ctx, changeID)
			if err != nil {
				return fmt.Errorf("complete rollback operation %s: %w", operationID, err)
			}
			if completion.Completed {
				fmt.Fprintf(cmdOut, "rollback %s is verified and completed: state %s\n", operationID, completion.State)
				return nil
			}
			fmt.Fprintf(cmdOut, "rollback %s is verified; the change stays in rework until a linked revert or deploy block is recorded (%s)\n",
				operationID, completion.Reason)
			return nil
		case factory.RollbackOutcomeFailed:
			fmt.Fprintf(cmdOut, "rollback %s failed: %s\n", operationID, firstNonEmptyText(output.Detail, output.Reason))
			// RECONCILING has no direct ROLLBACK_FAILED edge; the failed
			// rollback incident is recorded through the dispatch state.
			return advanceLifecyclePath(backend, changeID, actor,
				[]factory.ChangeState{factory.LifecycleDeploying, factory.LifecycleRollbackFailed},
				"rollback operation "+operationID+" failed: "+firstNonEmptyText(output.Detail, output.Reason))
		case factory.RollbackOutcomeNotSafe:
			return advanceLifecyclePath(backend, changeID, actor, []factory.ChangeState{factory.LifecycleNeedsHuman},
				"the migration class does not permit an automatic rollback: "+firstNonEmptyText(output.MigrationOutcome, output.Reason))
		case factory.RollbackOutcomeRefused, factory.RollbackOutcomeSuperseded:
			return advanceLifecyclePath(backend, changeID, actor, []factory.ChangeState{factory.LifecycleBlocked},
				"the rollback was refused: "+output.Reason)
		case factory.RollbackOutcomePending, factory.RollbackOutcomeUnverified, factory.RollbackOutcomeAmbiguous:
			fmt.Fprintf(cmdOut, "rollback %s is not yet verified (%s); no completion was recorded\n",
				operationID, firstNonEmptyText(output.Detail, output.Reason))
			return nil
		default:
			return fmt.Errorf("rollback operation %s returned the unclassified outcome %q", operationID, output.Outcome)
		}
	default:
		return fmt.Errorf("unknown reconcile kind %q", kind)
	}
}

// ── Evidence verification ───────────────────────────────────────────────────

func newLifecycleVerifyEvidenceCommand(configPath *string) *cobra.Command {
	var publicKey string
	cmd := &cobra.Command{
		Use:          "verify-evidence <change-id> [--public-key <path>]",
		Short:        "Verify the change's signed evidence bundle offline",
		Long:         "Resolve the signed bundle recorded on the change, verify it with the operator's retained public key ring, and print the same verdict as `factory evidence verify`. No private key, Temporal or provider is touched.",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := lifecycleLoadConfig(*configPath)
			if err != nil {
				return err
			}
			return verifyChangeEvidence(cfg, args[0], publicKey)
		},
	}
	cmd.Flags().StringVar(&publicKey, "public-key", "", "PEM/OpenSSH public key file (defaults to the configured verification key ring)")
	return cmd
}

func verifyChangeEvidence(cfg factory.Config, changeID, publicKeyPath string) error {
	changes, err := factory.NewChangeStore(cfg.Storage.DataDir)
	if err != nil {
		return err
	}
	change, err := changes.Load(changeID)
	if err != nil {
		return err
	}
	if !change.HasLifecycle() || change.Lifecycle.Evidence == nil || strings.TrimSpace(change.Lifecycle.Evidence.BundleDigest) == "" {
		return fmt.Errorf("change %s records no signed evidence bundle", changeID)
	}
	bundlePath := strings.TrimSpace(change.Lifecycle.Evidence.Path)
	if bundlePath == "" {
		bundlePath, err = factory.ChangeEvidencePath(cfg.Storage.DataDir, changeID)
		if err != nil {
			return err
		}
	}
	keys, err := evidenceKeysFor(cfg, publicKeyPath)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return errors.New("no verification public key is configured; pass --public-key or configure [evidence] verification_key_file")
	}
	data, err := readEvidenceBundle(bundlePath)
	if err != nil {
		return err
	}
	result, err := evidence.Verify(data, evidence.VerifyOptions{PublicKeys: keys})
	if err != nil {
		return fmt.Errorf("evidence verification failed for %s: %s", safeEvidencePath(bundlePath), safeEvidenceText(err.Error()))
	}
	if err := factory.VerifyChangeEvidenceBinding(change, result); err != nil {
		return err
	}
	printEvidenceVerdict(cmdOut, bundlePath, result)
	return nil
}

// ── Shared command plumbing ────────────────────────────────────────────────

func openLifecycleBackend(ctx context.Context, configPath string) (factory.Config, lifecycleBackend, func(), error) {
	cfg, err := lifecycleLoadConfig(configPath)
	if err != nil {
		return factory.Config{}, nil, func() {}, err
	}
	if !cfg.Lifecycle.Enabled {
		return factory.Config{}, nil, func() {}, fmt.Errorf("lifecycle operator actions require the lifecycle: %w", factory.ErrLifecycleDisabled)
	}
	backend, cleanup, err := newLifecycleBackend(ctx, cfg)
	if err != nil {
		return factory.Config{}, nil, func() {}, err
	}
	return cfg, backend, cleanup, nil
}

func requireLifecycleConfirm(confirmed bool, verb, changeID string) error {
	if confirmed {
		return nil
	}
	return fmt.Errorf("refusing to %s change %s without --confirm: an operator action is deliberate and audited", verb, changeID)
}

// withLifecycleAudit writes the ATTEMPTED entry before the action and the
// outcome after it. The change audit is the attribution record the console and
// auditors read; it never carries command output or a credential.
//
// The CLI actor is local operating-system attribution, not authentication. It
// is stored in Actor and labelled unverified in Detail; ActorID (the field a
// provider-verified identity occupies) stays empty and Verified stays false. No
// CLI flag can manufacture a verified actor.
func withLifecycleAudit(backend lifecycleBackend, action factory.AuditAction, actor, changeID string, detail map[string]any, run func() error) error {
	labelled := make(map[string]any, len(detail)+2)
	for key, value := range detail {
		labelled[key] = value
	}
	labelled["attribution"] = "local-os"
	labelled["actor_verified"] = false
	entry := factory.AuditEntry{
		Action:      action,
		Actor:       actor,
		ActorSource: identity.SourceCLI,
		Channel:     "cli",
		Outcome:     factory.AuditOutcomeAttempted,
		Detail:      labelled,
	}
	if err := backend.Audit(changeID, entry); err != nil {
		return fmt.Errorf("record lifecycle action attempt: %w", err)
	}
	runErr := run()
	entry.Outcome = string(factory.OutcomeSuccess)
	if runErr != nil {
		entry.Outcome = string(factory.OutcomeFailed)
		entry.Error = runErr.Error()
	}
	if auditErr := backend.Audit(changeID, entry); auditErr != nil {
		if runErr != nil {
			return fmt.Errorf("%v; record lifecycle action outcome: %w", runErr, auditErr)
		}
		return fmt.Errorf("record lifecycle action outcome: %w", auditErr)
	}
	return runErr
}

// advanceLifecyclePath applies the shortest legal path to the last state in
// path. An intermediate state that is already current is skipped.
func advanceLifecyclePath(backend lifecycleBackend, changeID, actor string, path []factory.ChangeState, reason string) error {
	change, err := backend.Load(changeID)
	if err != nil {
		return err
	}
	if !change.HasLifecycle() {
		return fmt.Errorf("change %s has no lifecycle record", changeID)
	}
	current := change.Lifecycle.State
	target := path[len(path)-1]
	for _, next := range path {
		if current == next {
			continue
		}
		if !factory.ValidLifecycleTransition(current, next) {
			return fmt.Errorf("lifecycle: illegal operator transition %q -> %q", current, next)
		}
		updated, err := backend.Advance(changeID, next, actor, reason)
		if err != nil {
			return fmt.Errorf("advance %s -> %s: %w", current, next, err)
		}
		current = updated.Lifecycle.State
	}
	fmt.Fprintf(cmdOut, "change %s is now %s\n", changeID, current)
	_ = target
	return nil
}

func lifecycleActor() string {
	if strings.TrimSpace(lifecycleActorFlag) != "" {
		return strings.TrimSpace(lifecycleActorFlag)
	}
	if env := strings.TrimSpace(os.Getenv("FACTORY_ACTOR")); env != "" {
		return env
	}
	if current, err := user.Current(); err == nil && strings.TrimSpace(current.Username) != "" {
		return current.Username
	}
	return "operator"
}

func effectiveLifecycleState(change factory.Change) factory.ChangeState {
	if change.HasLifecycle() {
		return change.Lifecycle.State
	}
	return ""
}

func firstNonEmptyText(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func evidenceKeysFor(cfg factory.Config, overridePath string) ([]ed25519.PublicKey, error) {
	paths := []string{}
	if strings.TrimSpace(overridePath) != "" {
		paths = append(paths, overridePath)
	} else {
		paths = append(paths, cfg.Evidence.PublicKeyFiles...)
		if path := strings.TrimSpace(cfg.Evidence.VerificationKeyFile); path != "" {
			paths = append(paths, path)
		}
	}
	var keys []ed25519.PublicKey
	for _, path := range paths {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		loaded, err := evidence.LoadPublicKeys(path)
		if err != nil {
			return nil, fmt.Errorf("load verification key %s: %w", safeEvidencePath(path), err)
		}
		keys = append(keys, loaded...)
	}
	return keys, nil
}

func readEvidenceBundle(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read signed evidence bundle: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > evidence.MaxBundleBytes {
		return nil, fmt.Errorf("signed evidence bundle %s is not a bounded regular file", safeEvidencePath(path))
	}
	return io.ReadAll(io.LimitReader(file, evidence.MaxBundleBytes))
}

// ── Read-only lifecycle inspection for `factory describe` ──────────────────

var (
	describeDeployOperationPattern   = regexp.MustCompile(`^deploy-[0-9a-f]{16}$`)
	describeRollbackOperationPattern = regexp.MustCompile(`^rollback-[0-9a-f]{16}$`)
)

// describeDeadManSignal reports the console's dead-man derivation for the CLI.
// It is derived from the same durable timestamp and the same configured bounds;
// it is a signal, not a delivery.
func describeDeadManSignal(cfg factory.Config, change factory.Change) string {
	if !change.HasLifecycle() || change.Lifecycle.State.Terminal() {
		return "not stuck (no active lifecycle wait)"
	}
	since := change.UpdatedAt
	if !change.Lifecycle.UpdatedAt.IsZero() {
		since = change.Lifecycle.UpdatedAt
	}
	if since.IsZero() {
		return "not measured (no lifecycle timestamp)"
	}
	bound := time.Duration(0)
	kind := ""
	switch change.Lifecycle.State {
	case factory.LifecycleReview, factory.LifecycleMergeReady:
		kind, bound = "approval", cfg.Lifecycle.ApprovalTimeout.Std()
		if bound <= 0 {
			bound = factory.DefaultLifecycleApprovalTimeout
		}
	case factory.LifecycleMerging:
		kind, bound = "merge", lifecycleMergeBound
	case factory.LifecycleDeploying, factory.LifecyclePostDeployVerify:
		kind, bound = "deploy", cfg.Lifecycle.DeployTimeout.Std()
		if bound <= 0 {
			bound = factory.DefaultLifecycleDeployTimeout
		}
	case factory.LifecycleReconciling:
		kind, bound = "reconcile", cfg.Lifecycle.DeployTimeout.Std()
		if bound <= 0 {
			bound = factory.DefaultLifecycleDeployTimeout
		}
	default:
		return "not stuck (state does not wait on an external operation)"
	}
	if age := time.Since(since); age > bound {
		return fmt.Sprintf("STUCK %s since %s (%s ago, bound %s)", kind, since.UTC().Format(time.RFC3339), age.Truncate(time.Second), bound)
	}
	return fmt.Sprintf("not stuck (bound %s, waited %s)", bound, time.Since(since).Truncate(time.Second))
}

func changeDeadManSummary(runtime *factory.Runtime, change factory.Change) string {
	signal := describeDeadManSignal(runtime.Config, change)
	if strings.HasPrefix(signal, "STUCK ") {
		fields := strings.Fields(signal)
		if len(fields) > 1 {
			return fields[1]
		}
		return "stuck"
	}
	return "-"
}

// lifecycleOperatorCommands suggests the audited CLI actions that are valid in
// the current state. It renders no approve or reject command by construction.
func lifecycleOperatorCommands(change factory.Change) []string {
	if !change.HasLifecycle() {
		return nil
	}
	state := change.Lifecycle.State
	commands := []string{"factory describe changes " + change.ChangeID}
	switch {
	case state.Reopenable():
		commands = append(commands, "factory lifecycle reopen "+change.ChangeID+" --reason <text> --confirm")
	case state.Terminal() && state != factory.LifecycleSuperseded:
		commands = append(commands, "factory lifecycle supersede "+change.ChangeID+" --by <change> --reason <text> --confirm")
	}
	if factory.ValidLifecycleTransition(state, factory.LifecycleCancelled) {
		commands = append(commands, "factory lifecycle cancel "+change.ChangeID+" --reason <text> --confirm")
	}
	if factory.ValidLifecycleTransition(state, factory.LifecycleAbandoned) {
		commands = append(commands, "factory lifecycle abandon "+change.ChangeID+" --reason <text> --confirm")
	}
	switch state {
	case factory.LifecycleMergeReady:
		commands = append(commands, "factory lifecycle merge "+change.ChangeID+" --confirm")
	case factory.LifecycleMerged:
		commands = append(commands, "factory lifecycle deploy "+change.ChangeID+" --confirm")
	case factory.LifecycleReconciling:
		commands = append(commands, "factory lifecycle reconcile "+change.ChangeID+" --kind <merge|deploy|rollback> --operation <id> --confirm")
		commands = append(commands, "factory lifecycle retry-deploy "+change.ChangeID+" --confirm")
	case factory.LifecycleDeploying, factory.LifecyclePostDeployVerify:
		commands = append(commands, "factory lifecycle retry-deploy "+change.ChangeID+" --confirm")
		commands = append(commands, "factory lifecycle rollback "+change.ChangeID+" --operation <deploy-op> --reason <text> --confirm")
	case factory.LifecycleRollbackFailed:
		// A failed rollback is an incident, not a rollback candidate.
		// force-rollback refuses terminal states, so it must not be suggested:
		// the supported recovery is the deploy target's own restore plus a new
		// change, or the reopen action already suggested above.
	}
	if change.Lifecycle.Evidence != nil && strings.TrimSpace(change.Lifecycle.Evidence.BundleDigest) != "" {
		commands = append(commands, "factory lifecycle verify-evidence "+change.ChangeID)
	}
	return commands
}

// readLatestLifecycleDeployRecord reads the newest deploy operation receipt
// without creating the deploy store.
func readLatestLifecycleDeployRecord(root, changeID string) (factory.DeploymentOperationRecord, bool) {
	if strings.ContainsAny(changeID, `/\`) || changeID == "" || changeID == "." || changeID == ".." {
		return factory.DeploymentOperationRecord{}, false
	}
	dir := filepath.Join(root, factory.ChangeDirName, "deploy", "receipts", changeID)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return factory.DeploymentOperationRecord{}, false
	}
	var records []factory.DeploymentOperationRecord
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		operationID := strings.TrimSuffix(entry.Name(), ".json")
		if !describeDeployOperationPattern.MatchString(operationID) {
			continue
		}
		var record factory.DeploymentOperationRecord
		if err := readBoundedJSON(filepath.Join(dir, entry.Name()), &record); err != nil {
			continue
		}
		records = append(records, record)
	}
	if len(records) == 0 {
		return factory.DeploymentOperationRecord{}, false
	}
	sort.Slice(records, func(i, j int) bool {
		if !records[i].CreatedAt.Equal(records[j].CreatedAt) {
			return records[i].CreatedAt.Before(records[j].CreatedAt)
		}
		return records[i].OperationID < records[j].OperationID
	})
	return records[len(records)-1], true
}

func readLatestLifecycleRollbackRecord(root, changeID string) (factory.RollbackOperationRecord, bool) {
	if strings.ContainsAny(changeID, `/\`) || changeID == "" || changeID == "." || changeID == ".." {
		return factory.RollbackOperationRecord{}, false
	}
	dir := filepath.Join(root, factory.ChangeDirName, "deploy", "rollbacks", changeID)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return factory.RollbackOperationRecord{}, false
	}
	var records []factory.RollbackOperationRecord
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		operationID := strings.TrimSuffix(entry.Name(), ".json")
		if !describeRollbackOperationPattern.MatchString(operationID) {
			continue
		}
		var record factory.RollbackOperationRecord
		if err := readBoundedJSON(filepath.Join(dir, entry.Name()), &record); err != nil {
			continue
		}
		records = append(records, record)
	}
	if len(records) == 0 {
		return factory.RollbackOperationRecord{}, false
	}
	sort.Slice(records, func(i, j int) bool {
		if !records[i].CreatedAt.Equal(records[j].CreatedAt) {
			return records[i].CreatedAt.Before(records[j].CreatedAt)
		}
		return records[i].OperationID < records[j].OperationID
	})
	return records[len(records)-1], true
}

func readBoundedJSON(path string, target any) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 1<<20 {
		return errors.New("lifecycle record is not a bounded regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, target)
}
