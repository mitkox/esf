package console

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/factory"
)

// The lifecycle console is the operator's read-only view of the authoritative
// lifecycle record. It derives every fact from durable records: the change
// document, the triage and approval stores, merge operation receipts, deploy and
// rollback operation receipts, the signed evidence bundle and the change audit
// trail.
//
// The console never mutates any of them. Each action is rendered as a copyable,
// shell-quoted CLI command; executing it is the operator's decision and the
// CLI's durable, attributed action.

const (
	// defaultLifecycleMergeStuckAfter bounds how long a merge may remain
	// in-flight before the console raises a dead-man signal. A merge has no
	// operator-configurable timeout today; the value is deliberately generous
	// and is reported beside the signal so the bound is never implied.
	defaultLifecycleMergeStuckAfter = 15 * time.Minute

	// maxLifecycleRecordBytes bounds one deploy/rollback operation record.
	maxLifecycleRecordBytes = 1 << 20

	// lifecycleDeployStore is the deploy receipt store location below the
	// artifact root. It is read directly rather than through
	// NewDeploymentReceiptStore because a console read must never create a
	// directory.
	lifecycleDeployStore = "deploy"
)

var (
	lifecycleDeployOperationPattern   = regexp.MustCompile(`^deploy-[0-9a-f]{16}$`)
	lifecycleRollbackOperationPattern = regexp.MustCompile(`^rollback-[0-9a-f]{16}$`)
)

// getOnly refuses every mutating method on a read-only console route. The
// console holds no write credential and exposes no action endpoint; 405 is a
// deliberate refusal rather than a routing accident.
func (s *Server) getOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet && request.Method != http.MethodHead {
			response.Header().Set("Allow", "GET, HEAD")
			writeError(response, http.StatusMethodNotAllowed, "method_not_allowed",
				"This console route is read-only. Lifecycle actions run through the authenticated factory CLI.")
			return
		}
		next(response, request)
	}
}

// ── Routes ──────────────────────────────────────────────────────────────────

// handleLifecycleList returns the paginated lifecycle ledger. The cheap
// lifecycle fields decide filtering and the dead-man age bound; the full view
// (receipts, approvals, bundle verification) is built only for the page.
func (s *Server) handleLifecycleList(response http.ResponseWriter, request *http.Request) {
	query := request.URL.Query()
	spec := parseWindow(query.Get("window"), s.now())
	limit := parseInt(query.Get("limit"), defaultPageLimit, maxPageLimit)
	offset := parseOffset(query.Get("cursor"))
	states := splitValues(query["state"])
	stages := splitValues(query["stage"])
	repositories := splitValues(query["repository"])
	scopes := splitValues(query["scope"])
	stuckOnly := query.Get("stuck") == "true" || query.Get("stuck") == "1"
	search := capQuery(query.Get("query"))
	now := s.now().UTC()

	_, changes, _ := s.snapshot()
	base := make([]*changeRecord, 0, len(changes))
	stateCounts := map[string]int{}
	stageCounts := map[string]int{}
	repositoryCounts := map[string]int{}
	scopeCounts := map[string]int{}
	stuck := 0
	for _, record := range changes {
		change := record.Change
		// The lifecycle ledger is about lifecycle changes; a legacy change has
		// no stage, receipts or lifecycle evidence and belongs to /changes.
		if !change.HasLifecycle() {
			continue
		}
		updated := lifecycleUpdateTime(change)
		if !spec.contains(updated) {
			continue
		}
		if search != "" && !changeMatchesQuery(record, search) {
			continue
		}
		state := string(change.EffectiveState())
		stage := ""
		if change.HasLifecycle() {
			stage = string(change.Lifecycle.State.Stage())
		}
		if len(states) > 0 && !containsValue(states, state) {
			continue
		}
		if len(stages) > 0 && !containsValue(stages, stage) {
			continue
		}
		if len(repositories) > 0 && !containsValue(repositories, change.Repository) {
			continue
		}
		if len(scopes) > 0 && !containsValue(scopes, change.Scope) {
			continue
		}
		kind, _, _, isStuck := s.lifecycleDeadManCheap(change, now)
		if stuckOnly && !isStuck {
			continue
		}
		if isStuck {
			stuck++
		}
		_ = kind
		base = append(base, record)
		stateCounts[state]++
		if stage != "" {
			stageCounts[stage]++
		}
		if change.Repository != "" {
			repositoryCounts[change.Repository]++
		}
		if change.Scope != "" {
			scopeCounts[change.Scope]++
		}
	}

	sortLifecycleRecords(base, query.Get("sort"))
	page, meta := paginate(base, offset, limit)
	views := make([]LifecycleView, 0, len(page))
	for _, record := range page {
		view, _ := s.buildLifecycleView(record.Change, true, true, nil, now)
		views = append(views, view)
	}
	writeJSON(response, http.StatusOK, LifecycleListResponse{
		Changes:          views,
		Page:             meta,
		Facets:           Facets{Statuses: facetCounts(stateCounts), Stages: facetCounts(stageCounts), Repositories: facetCounts(repositoryCounts), Scopes: facetCounts(scopeCounts)},
		Window:           spec.info(),
		GeneratedAt:      now,
		Stuck:            stuck,
		LifecycleEnabled: s.cfg.Factory.Lifecycle.Enabled,
		Warnings:         s.lifecycleGlobalWarnings(),
	})
}

// handleLifecycleDetail returns one change with its full projection and the
// durable change audit trail (who acted, in what channel, with what outcome).
func (s *Server) handleLifecycleDetail(response http.ResponseWriter, request *http.Request) {
	changeID := request.PathValue("id")
	if !validEvidenceID(changeID) {
		writeError(response, http.StatusNotFound, "not_found", "Change ID is not valid.")
		return
	}
	_, _, _ = s.snapshot()
	record, ok := s.index.change(changeID)
	if !ok {
		writeError(response, http.StatusNotFound, "not_found", "No change record matches that ID.")
		return
	}
	change := record.Change
	view, warnings := s.buildLifecycleView(change, true, true, nil, s.now().UTC())
	if !change.HasLifecycle() {
		warnings = append(warnings, "This change has no lifecycle record; it is a legacy run-derived change and the lifecycle fields describe no durable lifecycle.")
	}
	audit, err := factory.ReadChangeAudit(s.root, changeID)
	if err != nil {
		warnings = append(warnings, "The change audit trail could not be read: "+err.Error())
		audit = []factory.AuditEntry{}
	}
	if audit == nil {
		audit = []factory.AuditEntry{}
	}
	writeJSON(response, http.StatusOK, LifecycleDetailResponse{
		Change: view, Audit: audit, GeneratedAt: s.now().UTC(), Warnings: warnings,
	})
}

// handleLifecycleEvidence is the read-only bundle verification view. A missing
// bundle is reported as missing and an unverified bundle is reported as
// unverified; neither is ever rendered as evidence of success.
func (s *Server) handleLifecycleEvidence(response http.ResponseWriter, request *http.Request) {
	changeID := request.PathValue("id")
	if !validEvidenceID(changeID) {
		writeError(response, http.StatusNotFound, "not_found", "Change ID is not valid.")
		return
	}
	_, _, _ = s.snapshot()
	record, ok := s.index.change(changeID)
	if !ok {
		writeError(response, http.StatusNotFound, "not_found", "No change record matches that ID.")
		return
	}
	change := record.Change
	warnings := []string{}
	var summary *ChangeEvidenceSummary
	if !change.HasLifecycle() {
		warnings = append(warnings, "This is a legacy change with no lifecycle record; it records no signed change evidence bundle.")
	} else {
		summary = s.changeEvidenceSummary(change)
	}
	if change.HasLifecycle() && summary == nil {
		warnings = append(warnings, "No signed evidence bundle is recorded for this change.")
	}
	if summary != nil && !summary.Verified {
		warnings = append(warnings, "The signed evidence bundle is present but was not verified: "+
			firstNonEmpty(summary.VerificationError, "the configured verification key did not prove it"))
	}
	result := LifecycleEvidenceDetailResponse{
		ChangeID:    changeID,
		Evidence:    summary,
		Warnings:    warnings,
		GeneratedAt: s.now().UTC(),
	}
	if summary != nil && summary.Available {
		result.VerifyCommand = "factory lifecycle verify-evidence " + shellArg(changeID)
		result.VerifyArgs = []string{"factory", "lifecycle", "verify-evidence", changeID}
	}
	writeJSON(response, http.StatusOK, result)
}

// ── Projection ──────────────────────────────────────────────────────────────

// buildLifecycleView projects one change. full adds the expensive reads (signed
// bundle verification, per-approval authority, receipt paths) used by the
// detail page; the list view keeps the cheap fields and the dead-man age bound.
func (s *Server) buildLifecycleView(change factory.Change, full, withEvidence bool, evidence *ChangeEvidenceSummary, now time.Time) (LifecycleView, []string) {
	taskPreview, _ := truncateText(change.Task, 180)
	view := LifecycleView{
		ChangeID:          change.ChangeID,
		Repository:        change.Repository,
		Scope:             change.Scope,
		RequestedRevision: change.RequestedRevision,
		TaskPreview:       taskPreview,
		State:             string(change.EffectiveState()),
		Stage:             string(factory.StageLegacy),
		Known:             true,
		Legacy:            !change.HasLifecycle(),
		Attempts:          change.Attempts,
		LastRunID:         change.LastRunID,
		LastResult:        string(change.LastResult),
		Approvals:         []LifecycleApproval{},
		Actions:           []LifecycleCommand{},
		Warnings:          []string{},
	}
	if !change.CreatedAt.IsZero() {
		at := change.CreatedAt.UTC()
		view.CreatedAt = &at
	}
	if updated := lifecycleUpdateTime(change); !updated.IsZero() {
		at := updated.UTC()
		view.UpdatedAt = &at
	}
	var triage *factory.RiskTriageRecord
	if change.HasLifecycle() {
		lifecycle := change.Lifecycle
		view.State = string(lifecycle.State)
		view.Stage = string(lifecycle.State.Stage())
		view.Known = lifecycle.State.Valid()
		view.Terminal = lifecycle.State.Terminal()
		view.Reopenable = lifecycle.State.Reopenable()
		view.WorkType = lifecycle.WorkType
		view.Sponsor = lifecycle.Sponsor
		if lifecycle.Source != nil {
			view.SourceKind = lifecycle.Source.Kind
			view.SourceID = lifecycle.Source.ID
		}
		if record, err := factory.ReadRiskTriage(s.root, change.ChangeID); err == nil {
			triage = &record
		}
	}
	if triage != nil {
		view.PolicyName = triage.PolicyName
		view.PolicyDigest = triage.PolicyDigest
		view.AutoApproved = triage.AutoApproved
		view.ProvisionalTier = string(triage.Provisional.Tier)
		if triage.Enforced != nil {
			view.FinalRiskTier = string(triage.Enforced.Tier)
			view.FinalRiskTierSource = "triage-enforced"
			view.RequiredApprovals = triage.Enforced.RequiredApprovals
		} else if triage.Provisional.Tier != "" {
			view.FinalRiskTier = string(triage.Provisional.Tier)
			view.FinalRiskTierSource = "triage-provisional"
		}
	}
	// The lifecycle record wins when it carries a tier: it is the state the
	// lifecycle itself acted on. It is never inferred from the provisional value.
	if change.HasLifecycle() && strings.TrimSpace(change.Lifecycle.RiskTier) != "" {
		view.FinalRiskTier = change.Lifecycle.RiskTier
		view.FinalRiskTierSource = "lifecycle"
	}
	if view.FinalRiskTierSource == "" {
		if change.HasLifecycle() {
			view.FinalRiskTierSource = "not measured"
		} else {
			view.FinalRiskTierSource = "legacy"
		}
	}

	// Approvals: the approval store is authoritative for current/stale/expired.
	if change.HasLifecycle() {
		if full {
			views, err := factory.ReadApprovalViews(s.root, change.ChangeID)
			if err != nil {
				view.Warnings = append(view.Warnings, "Approval records could not be read: "+err.Error())
			}
			for _, approval := range views {
				entry := lifecycleApprovalView(approval)
				view.Approvals = append(view.Approvals, entry)
			}
		}
		// The lifecycle record keeps the summaries of approvals that authorized
		// a decision. They are shown when the per-approval store has nothing
		// (or, in the list view, as the only available approval facts).
		if len(view.Approvals) == 0 {
			for i, summary := range change.Lifecycle.Approvals {
				state := "recorded"
				if summary.InvalidatedAt != nil {
					state = "stale"
				}
				entry := LifecycleApproval{
					ApprovalID:     "summary-" + strconv.Itoa(i),
					Decision:       summary.Decision,
					State:          state,
					Detail:         summary.InvalidationReason,
					Actor:          summary.Actor,
					Channel:        summary.Channel,
					ArtifactDigest: summary.ArtifactDigest,
					ApprovedHead:   summary.ApprovedHead,
					PolicyDigest:   summary.PolicyDigest,
					ApprovedAt:     timePointerUTC(summary.ApprovedAt),
					ExpiresAt:      timePointerUTC(summary.ExpiresAt),
					// A summary records an approval that authorized a decision;
					// it is never counted as a current approval from a projection.
					Current: false,
				}
				view.Approvals = append(view.Approvals, entry)
			}
		}
	}

	merge, mergeOps := s.lifecycleMergeReceipt(change)
	view.Merge = merge
	deploy, rollback, deployOps, rollbackOps := s.lifecycleDeployReceipts(change)
	view.Deploy = deploy
	view.Rollback = rollback
	view.Reconciliation = reconciliationState(change, mergeOps, deployOps, rollbackOps)
	view.DeadMan = s.lifecycleDeadMan(change, view.Approvals, mergeOps, deployOps, rollbackOps, now)
	view.ApprovalSummary = summarizeApprovals(view.Approvals, triage)

	if change.HasLifecycle() && change.Lifecycle.Evidence != nil && strings.TrimSpace(change.Lifecycle.Evidence.BundleDigest) != "" {
		view.EvidenceRecorded = true
		view.BundleDigest = change.Lifecycle.Evidence.BundleDigest
	}
	if withEvidence && evidence == nil && change.HasLifecycle() {
		evidence = s.changeEvidenceSummary(change)
	}
	view.Evidence = evidence
	if evidence != nil && evidence.BundleDigest != "" {
		view.BundleDigest = evidence.BundleDigest
	}

	if deploy != nil && deploy.NotMeasured {
		switch view.State {
		case string(factory.LifecycleMerged), string(factory.LifecycleDeploying),
			string(factory.LifecyclePostDeployVerify), string(factory.LifecycleDeployed):
			view.Warnings = append(view.Warnings, "No deployment receipt is recorded for this change; deployment is not measured, not successful.")
		}
	}
	if change.HasLifecycle() && change.Lifecycle.State.Terminal() && s.cfg.Factory.Evidence.Enabled && !view.EvidenceRecorded {
		view.Warnings = append(view.Warnings, "The change is terminal but no signed evidence bundle is recorded for it.")
	}
	if evidence != nil && !evidence.Verified {
		view.Warnings = append(view.Warnings, "The signed evidence bundle is present but was not verified: "+
			firstNonEmpty(evidence.VerificationError, "the configured verification key did not prove it"))
	}
	if view.DeadMan.Stuck {
		view.Warnings = append(view.Warnings, "Dead-man signal: "+view.DeadMan.Detail)
	}
	view.Actions = s.lifecycleCommands(change, view)
	return view, view.Warnings
}

func (s *Server) lifecycleGlobalWarnings() []string {
	warnings := []string{}
	if !s.cfg.Factory.Lifecycle.Enabled {
		warnings = append(warnings, "The lifecycle is disabled in [lifecycle] enabled = false; these views describe durable records only and no lifecycle workflow is admitted.")
	}
	return warnings
}

func lifecycleApprovalView(approval factory.ApprovalView) LifecycleApproval {
	record := approval.Record
	state := approval.State
	current := state == factory.ApprovalStateCurrent
	return LifecycleApproval{
		ApprovalID:         record.ApprovalID,
		Decision:           string(record.Decision),
		State:              state,
		Detail:             approval.Detail,
		Actor:              record.Actor.ID,
		Channel:            record.Channel,
		AccountType:        record.AccountType,
		Permission:         record.Permission,
		PermissionVerified: record.PermissionVerified,
		ArtifactDigest:     record.ArtifactDigest,
		ApprovedHead:       record.ApprovedHead,
		PolicyDigest:       record.PolicyDigest,
		SpecHash:           record.SpecHash,
		Tier:               string(record.Tier),
		ApprovedAt:         timePointerUTC(&record.ApprovedAt),
		ExpiresAt:          timePointerUTC(&record.ExpiresAt),
		Current:            current,
	}
}

// summarizeApprovals groups approval authority states. Required is the
// enforceable count, zero when no triage has measured one.
func summarizeApprovals(approvals []LifecycleApproval, triage *factory.RiskTriageRecord) LifecycleApprovalSummary {
	summary := LifecycleApprovalSummary{State: "none"}
	if triage != nil && triage.Enforced != nil {
		summary.Required = triage.Enforced.RequiredApprovals
	}
	for _, approval := range approvals {
		switch approval.State {
		case factory.ApprovalStateCurrent:
			summary.Current++
		case factory.ApprovalStateExpired:
			summary.Expired++
		case factory.ApprovalStateStale, factory.ApprovalStateWithdrawn, factory.ApprovalStateSuperseded,
			factory.ApprovalStatePermissionLost, factory.ApprovalStateRefused:
			summary.Stale++
		case factory.ApprovalStateConsumed:
			summary.Consumed++
		default:
			summary.Other++
		}
	}
	switch {
	case summary.Current > 0:
		summary.State = "current"
	case summary.Expired > 0:
		summary.State = "expired"
	case summary.Stale > 0:
		summary.State = "stale"
	case summary.Consumed > 0:
		summary.State = "consumed"
	case summary.Other > 0:
		summary.State = "recorded"
	}
	return summary
}

// ── Merge, deploy and rollback receipts ─────────────────────────────────────

func (s *Server) lifecycleMergeReceipt(change factory.Change) (*LifecycleMergeReceipt, []factory.MergeOperationRecord) {
	operations, err := factory.ReadMergeOperations(s.root, change.ChangeID)
	if err != nil {
		operations = nil
	}
	var gate *factory.MergeGateRecord
	if record, err := factory.ReadMergeGate(s.root, change.ChangeID); err == nil {
		gate = &record
	}
	recorded := change.HasLifecycle() && change.Lifecycle.Merge != nil
	if len(operations) == 0 && !recorded {
		return nil, operations
	}
	receipt := &LifecycleMergeReceipt{Recorded: true}
	if recorded {
		receipt.OperationID = change.Lifecycle.Merge.OperationID
		receipt.Commit = change.Lifecycle.Merge.Commit
		receipt.Revision = change.Lifecycle.Merge.Revision
		receipt.At = timePointerUTC(change.Lifecycle.Merge.At)
	}
	if gate != nil {
		satisfied := gate.Satisfied
		receipt.GateSatisfied = &satisfied
		receipt.GateOperation = gate.OperationID
		receipt.GateReason = gate.Reason
	}
	if len(operations) > 0 {
		// ReadMergeOperations returns oldest first; the last record is the
		// current operation, unless a recorded lifecycle merge names its id.
		latest := operations[len(operations)-1]
		if recorded {
			for _, operation := range operations {
				if operation.OperationID == receipt.OperationID {
					latest = operation
					break
				}
			}
			if latest.OperationID != receipt.OperationID || receipt.Commit != latest.MergeCommit ||
				receipt.Revision != latest.Revision {
				return receipt, operations
			}
		} else {
			receipt.OperationID = latest.OperationID
		}
		receipt.State = latest.State
		receipt.Commit = firstNonEmpty(latest.MergeCommit, receipt.Commit)
		receipt.Revision = firstNonEmpty(latest.Revision, receipt.Revision)
		if receipt.At == nil {
			receipt.At = firstTimePointer(timeValuePointer(latest.MergedAt), latest.FinishedAt, latest.DispatchedAt, timeValuePointer(latest.UpdatedAt))
		}
		receipt.Verified = latest.VerifiedMerge()
		receipt.RevertRequired = latest.RevertRequired
		receipt.DeployBlocked = latest.DeployBlocked
	}
	return receipt, operations
}

// lifecycleDeployReceipts reads the deploy, rollback, revert and block records
// without creating a store directory. A missing receipt is a fact, never a
// successful deployment.
func (s *Server) lifecycleDeployReceipts(change factory.Change) (*LifecycleDeployReceipt, *LifecycleRollbackReceipt, []factory.DeploymentOperationRecord, []factory.RollbackOperationRecord) {
	deployments, deployErr := s.readDeploymentRecords(change.ChangeID)
	rollbacks, rollbackErr := s.readRollbackRecords(change.ChangeID)
	revert := s.readDeployRevert(change.ChangeID)
	classification := s.readDeployClassification(change.ChangeID)

	var deploy *LifecycleDeployReceipt
	if len(deployments) > 0 {
		latest := deployments[len(deployments)-1]
		deploy = &LifecycleDeployReceipt{
			Recorded:         true,
			OperationID:      latest.OperationID,
			State:            latest.State,
			Target:           latest.Target.Name,
			Environment:      latest.Environment,
			Revision:         latest.Revision,
			PriorRevision:    latest.PriorRevision,
			ExternalDeployID: latest.ExternalDeployID,
			FailureClass:     latest.FailureClass,
			Detail:           latest.Detail,
			At:               firstTimePointer(latest.FinishedAt, latest.ObservedAt, latest.DispatchedAt, timeValuePointer(latest.UpdatedAt)),
			Verified:         latest.State == factory.DeployOperationVerified && latest.Validate() == nil,
			PriorRecorded:    latest.PriorRevision != "",
			CompletionClass:  "",
		}
		if latest.Receipt != nil {
			deploy.ObservedRevision = latest.Receipt.ObservedRevision
			deploy.ObservedGeneration = latest.Receipt.ObservedGeneration
			deploy.ReceiptStatus = string(latest.Receipt.Status)
			if deploy.At == nil {
				deploy.At = timeValuePointer(latest.Receipt.ObservedAt)
			}
		}
		if change.HasLifecycle() && change.Lifecycle.Deploy != nil {
			d := change.Lifecycle.Deploy
			deploy.Verified = deploy.Verified && d.OperationID == latest.OperationID && d.Target == latest.Target.Name &&
				d.Environment == latest.Environment && d.Revision == latest.Revision && d.PriorRevision == latest.PriorRevision &&
				(d.Generation == "" || d.Generation == strconv.FormatInt(deploy.ObservedGeneration, 10))
		}
	} else {
		deploy = &LifecycleDeployReceipt{
			NotMeasured:       true,
			NotMeasuredReason: "no deploy operation receipt is recorded",
		}
		if classification != nil {
			deploy.CompletionClass = string(classification.CompletionClass)
			deploy.NotMeasuredReason = "the target completed as " + string(classification.CompletionClass) + "; no deployment receipt is recorded"
		}
	}
	if deployErr != nil {
		deploy.NotMeasuredReason = "the deploy records could not be read"
	}

	var rollback *LifecycleRollbackReceipt
	if rollbackErr != nil {
		rollback = &LifecycleRollbackReceipt{State: "unknown"}
	} else if len(rollbacks) > 0 {
		latest := rollbacks[len(rollbacks)-1]
		entry := &LifecycleRollbackReceipt{
			Recorded:          true,
			OperationID:       latest.OperationID,
			State:             latest.State,
			Class:             string(latest.RollbackClass),
			TargetRevision:    latest.Revision,
			FailedOperationID: latest.FailedOperationID,
			FailureClass:      latest.FailureClass,
			MigrationOutcome:  latest.MigrationOutcome,
			Verified:          latest.State == factory.RollbackOperationVerified && latest.Validate() == nil,
			At:                firstTimePointer(latest.FinishedAt, latest.ObservedAt, latest.DispatchedAt, timeValuePointer(latest.UpdatedAt)),
		}
		if change.HasLifecycle() && change.Lifecycle.Rollback != nil {
			r := change.Lifecycle.Rollback
			entry.Verified = entry.Verified && r.OperationID == latest.OperationID && r.TargetRevision == latest.Revision &&
				r.Class == string(latest.RollbackClass)
		}
		if entry.Verified && revert != nil && revert.Validate() == nil && revert.MatchesRollback(latest) {
			entry.RevertRevision = revert.RevertRevision
			entry.DeployBlockID = revert.DeployBlockID
			entry.Completed = change.HasLifecycle() && change.Lifecycle.Rollback != nil && change.Lifecycle.State == factory.LifecycleRolledBack
		}
		rollback = entry
	} else if change.HasLifecycle() && change.Lifecycle.Rollback != nil {
		record := change.Lifecycle.Rollback
		rollback = &LifecycleRollbackReceipt{
			Recorded:       true,
			OperationID:    record.OperationID,
			State:          "recorded",
			Class:          record.Class,
			TargetRevision: record.TargetRevision,
			At:             timePointerUTC(record.At),
		}
	}
	return deploy, rollback, deployments, rollbacks
}

func reconciliationState(change factory.Change, merges []factory.MergeOperationRecord, deployments []factory.DeploymentOperationRecord, rollbacks []factory.RollbackOperationRecord) LifecycleReconciliation {
	state := LifecycleReconciliation{}
	if !change.HasLifecycle() || change.Lifecycle.State != factory.LifecycleReconciling {
		return state
	}
	state.Active = true
	if len(rollbacks) > 0 {
		latest := rollbacks[len(rollbacks)-1]
		switch latest.State {
		case factory.RollbackOperationPrepared, factory.RollbackOperationPending,
			factory.RollbackOperationUnverified, factory.RollbackOperationAmbiguous:
			state.Kind, state.OperationID, state.State = "rollback", latest.OperationID, latest.State
			state.Detail = latest.Detail
			return state
		}
	}
	if len(deployments) > 0 {
		latest := deployments[len(deployments)-1]
		switch latest.State {
		case factory.DeployOperationPrepared, factory.DeployOperationPending,
			factory.DeployOperationUnverified, factory.DeployOperationAmbiguous:
			state.Kind, state.OperationID, state.State = "deploy", latest.OperationID, latest.State
			state.Detail = latest.Detail
			return state
		}
	}
	if len(merges) > 0 {
		latest := merges[len(merges)-1]
		if latest.State == factory.MergeOperationAmbiguous {
			state.Kind, state.OperationID, state.State = "merge", latest.OperationID, latest.State
			state.Detail = latest.Detail
			return state
		}
	}
	state.Detail = "the change is reconciling an external result"
	return state
}

// ── Dead-man signal ─────────────────────────────────────────────────────────

// lifecycleDeadMan derives the stuck-work signal from durable timestamps and
// the operator's configured bounds. It never claims a delivery: paging is a
// separate surface. An expired or stale approval at REVIEW is immediately
// actionable; a long-running merge, deploy or rollback uses the age bound.
func (s *Server) lifecycleDeadMan(change factory.Change, approvals []LifecycleApproval, merges []factory.MergeOperationRecord, deployments []factory.DeploymentOperationRecord, rollbacks []factory.RollbackOperationRecord, now time.Time) LifecycleDeadMan {
	kind, since, bound, detail, stuck := s.lifecycleDeadManAt(change, rollbacks, now)
	signal := LifecycleDeadMan{Kind: kind, Since: timeValuePointer(since), Detail: detail}
	if stuck {
		signal.Stuck = true
		signal.AgeSeconds = int64(now.Sub(since).Seconds())
		signal.BoundSeconds = int64(bound.Seconds())
		return signal
	}
	if !stuck {
		// Enrich an approval wait with the per-approval authority: a change in
		// REVIEW whose only approvals are expired or stale is stuck even before
		// the full age bound elapses.
		if change.HasLifecycle() && change.Lifecycle.State == factory.LifecycleReview {
			hasDecision := false
			hasCurrent := false
			for _, approval := range approvals {
				if approval.Decision == "" || approval.State == "recorded" {
					continue
				}
				hasDecision = true
				if approval.Current {
					hasCurrent = true
				}
			}
			if hasDecision && !hasCurrent {
				updated := lifecycleUpdateTime(change)
				signal.Stuck = true
				signal.Kind = "approval"
				signal.Since = timeValuePointer(updated)
				signal.AgeSeconds = int64(now.Sub(updated).Seconds())
				signal.BoundSeconds = int64(s.lifecycleBound("approval").Seconds())
				signal.Detail = "every recorded approval for this change is expired, stale or consumed; the review wait cannot complete without a new provider-verified approval"
			}
		}
	}
	return signal
}

// lifecycleDeadManCheap is the list-view signal: it uses only the change
// document and the configured bounds, so a list request does not read every
// operation store. The detail view refines it with approval authority.
func (s *Server) lifecycleDeadManCheap(change factory.Change, now time.Time) (kind string, since time.Time, bound time.Duration, stuck bool) {
	kind, since, bound, _, stuck = s.lifecycleDeadManAt(change, nil, now)
	return kind, since, bound, stuck
}

func (s *Server) lifecycleDeadManAt(change factory.Change, rollbacks []factory.RollbackOperationRecord, now time.Time) (kind string, since time.Time, bound time.Duration, detail string, stuck bool) {
	if !change.HasLifecycle() {
		return "", time.Time{}, 0, "", false
	}
	state := change.Lifecycle.State
	if state.Terminal() {
		return "", time.Time{}, 0, "", false
	}
	since = lifecycleUpdateTime(change)
	if since.IsZero() {
		return "", time.Time{}, 0, "", false
	}
	// A pending rollback is a rollback wait, not a generic deploy wait. The
	// rollback operation receipt is the durable timestamp source.
	if state == factory.LifecycleDeploying || state == factory.LifecyclePostDeployVerify || state == factory.LifecycleReconciling {
		if len(rollbacks) > 0 {
			latest := rollbacks[len(rollbacks)-1]
			switch latest.State {
			case factory.RollbackOperationPrepared, factory.RollbackOperationPending,
				factory.RollbackOperationUnverified, factory.RollbackOperationAmbiguous:
				bound = s.lifecycleBound("rollback")
				since = lifecycleUpdateTime(change)
				if latest.UpdatedAt.After(since) {
					since = latest.UpdatedAt
				}
				if now.Sub(since) > bound {
					return "rollback", since, bound, "the rollback operation has remained unresolved beyond the deploy timeout; reconcile the rollback by its operation id", true
				}
				return "", time.Time{}, 0, "", false
			}
		}
	}
	switch state {
	case factory.LifecycleReview, factory.LifecycleMergeReady:
		bound = s.lifecycleBound("approval")
		if now.Sub(since) > bound {
			return "approval", since, bound, "the change has waited for a verified approval beyond the configured approval timeout", true
		}
	case factory.LifecycleMerging:
		bound = s.lifecycleBound("merge")
		if now.Sub(since) > bound {
			return "merge", since, bound, "the merge operation has remained in flight beyond the bound; reconcile the operation by its receipt before retrying", true
		}
	case factory.LifecycleDeploying, factory.LifecyclePostDeployVerify:
		bound = s.lifecycleBound("deploy")
		if now.Sub(since) > bound {
			return "deploy", since, bound, "the deployment has remained in flight beyond the deploy timeout; reconcile the operation by its receipt", true
		}
	case factory.LifecycleReconciling:
		bound = s.lifecycleBound("deploy")
		if now.Sub(since) > bound {
			return "deploy", since, bound, "the change has remained in reconciliation beyond the deploy timeout", true
		}
	}
	return "", time.Time{}, 0, "", false
}

func (s *Server) lifecycleBound(kind string) time.Duration {
	lifecycle := s.cfg.Factory.Lifecycle
	switch kind {
	case "approval":
		if timeout := lifecycle.ApprovalTimeout.Std(); timeout > 0 {
			return timeout
		}
		return factory.DefaultLifecycleApprovalTimeout
	case "merge":
		return defaultLifecycleMergeStuckAfter
	case "deploy", "rollback":
		if timeout := lifecycle.DeployTimeout.Std(); timeout > 0 {
			return timeout
		}
		return factory.DefaultLifecycleDeployTimeout
	default:
		return 0
	}
}

// ── Copyable CLI commands ───────────────────────────────────────────────────

// lifecycleCommands renders every lifecycle action as one copyable shell
// command. A command that is not valid in the current state is still shown,
// marked unavailable with the reason, so an operator is not left guessing.
func (s *Server) lifecycleCommands(change factory.Change, view LifecycleView) []LifecycleCommand {
	id := shellArg(change.ChangeID)
	const reason = `--reason "…"`
	const by = `--by "…"`
	const operation = `--operation "…"`
	state := view.State
	operationID := ""
	if view.Reconciliation.OperationID != "" {
		// The reconciliation operation is authoritative for the reconcile
		// command. A recorded deploy operation must not overwrite it: an
		// ambiguous rollback reconciles its own rollback operation id.
		operationID = shellArg(view.Reconciliation.OperationID)
	} else if view.Deploy != nil && view.Deploy.OperationID != "" {
		operationID = shellArg(view.Deploy.OperationID)
	}
	opArg := operation
	if operationID != "" {
		opArg = "--operation " + operationID
	}
	deployArg := operation
	if view.Deploy != nil && view.Deploy.OperationID != "" {
		deployArg = "--operation " + shellArg(view.Deploy.OperationID)
	}
	mergeAvailable := state == string(factory.LifecycleMergeReady)
	recoverEvidence := s.cfg.Factory.Evidence.Enabled && !view.EvidenceRecorded &&
		(state == string(factory.LifecycleDeployed) || state == string(factory.LifecycleMergedNoDeploy))
	deployLabel := "Deploy"
	if recoverEvidence {
		deployLabel = "Recover signed evidence"
	}
	deployAvailable := state == string(factory.LifecycleMerged) || recoverEvidence
	activeDeployState := state == string(factory.LifecycleDeploying) || state == string(factory.LifecyclePostDeployVerify) ||
		state == string(factory.LifecycleReconciling)
	retryAvailable := view.Deploy != nil && view.Deploy.Recorded && (activeDeployState || state == string(factory.LifecycleMerged)) &&
		(view.Rollback == nil || (view.Rollback.FailedOperationID != "" && view.Rollback.FailedOperationID != view.Deploy.OperationID))
	retryLabel := "Retry deploy"
	if retryAvailable {
		switch view.Deploy.State {
		case factory.DeployOperationVerified:
			retryAvailable = view.Deploy.Verified
			retryLabel = "Complete verified deployment"
		case factory.DeployOperationPrepared, factory.DeployOperationNotApplied, factory.DeployOperationAmbiguous,
			factory.DeployOperationPending, factory.DeployOperationUnverified:
		default:
			retryAvailable = false
		}
	}
	forceAvailable := view.Deploy != nil && view.Deploy.Recorded && activeDeployState
	rollbackAvailable := forceAvailable && view.Deploy.State != factory.DeployOperationVerified
	reconcileAvailable := view.Reconciliation.Active && view.Reconciliation.Kind != "" && view.Reconciliation.OperationID != ""
	cancelAvailable := change.HasLifecycle() && factory.ValidLifecycleTransition(change.Lifecycle.State, factory.LifecycleCancelled)
	abandonAvailable := change.HasLifecycle() && factory.ValidLifecycleTransition(change.Lifecycle.State, factory.LifecycleAbandoned)

	commands := []LifecycleCommand{
		{ID: "describe", Label: "Describe", Command: "factory describe changes " + id, Available: true,
			Note: "Read the durable change record, risk policy and approvals."},
		{ID: "reopen", Label: "Reopen", Command: "factory lifecycle reopen " + id + " " + reason + " --confirm",
			Available: view.Reopenable, Note: availabilityNote(view.Reopenable, "only a terminal, reopenable change can be reopened")},
		{ID: "supersede", Label: "Supersede", Command: "factory lifecycle supersede " + id + " " + by + " " + reason + " --confirm",
			Available: view.Terminal && state != string(factory.LifecycleSuperseded),
			Note:      availabilityNote(view.Terminal && state != string(factory.LifecycleSuperseded), "only a terminal change can be superseded")},
		{ID: "merge", Label: "Merge", Command: "factory lifecycle merge " + id + " --confirm",
			Available: mergeAvailable, Note: availabilityNote(mergeAvailable, "the change must reach MERGE_READY with a satisfied merge gate")},
		{ID: "deploy", Label: deployLabel, Command: "factory lifecycle deploy " + id + " --confirm",
			Available: deployAvailable, Note: availabilityNote(deployAvailable, "the change must be MERGED with a verified merge receipt")},
		{ID: "retry-deploy", Label: retryLabel, Command: "factory lifecycle retry-deploy " + id + " " + deployArg + " --confirm",
			Available: retryAvailable, Note: availabilityNote(retryAvailable, "there is no unresolved deploy operation to retry")},
		{ID: "rollback", Label: "Rollback", Command: "factory lifecycle rollback " + id + " " + deployArg + " " + reason + " --confirm",
			Available: rollbackAvailable, Note: availabilityNote(rollbackAvailable, "requires an active, unverified deployment receipt")},
		{ID: "force-rollback", Label: "Force rollback", Command: "factory lifecycle force-rollback " + id + " " + deployArg + " " + reason + " --confirm",
			Available: forceAvailable,
			Note: availabilityNote(forceAvailable,
				"force-rollback requires an active deploy state (DEPLOYING, POST_DEPLOY_VERIFY or RECONCILING); a DEPLOYED or ROLLBACK_FAILED change is terminal")},
		{ID: "reconcile", Label: "Reconcile", Command: "factory lifecycle reconcile " + id + " --kind " + firstNonEmpty(view.Reconciliation.Kind, "deploy") + " " + opArg + " --confirm",
			Available: reconcileAvailable, Note: availabilityNote(reconcileAvailable, "the change is not reconciling a known operation")},
		{ID: "cancel", Label: "Cancel", Command: "factory lifecycle cancel " + id + " " + reason + " --confirm",
			Available: cancelAvailable, Note: availabilityNote(cancelAvailable, "the current state cannot transition to CANCELLED")},
		{ID: "abandon", Label: "Mark abandoned", Command: "factory lifecycle abandon " + id + " " + reason + " --confirm",
			Available: abandonAvailable, Note: availabilityNote(abandonAvailable, "a merged or deployed change is never abandoned; cancel or roll it back")},
		{ID: "verify-evidence", Label: "Verify evidence", Command: "factory lifecycle verify-evidence " + id,
			Available: view.EvidenceRecorded, Note: availabilityNote(view.EvidenceRecorded, "no signed evidence bundle is recorded")},
	}
	for i := range commands {
		cmd := &commands[i]
		switch cmd.ID {
		case "merge", "deploy", "retry-deploy", "rollback", "force-rollback", "reconcile":
			if s.cfg.Factory.Lifecycle.DryRun {
				cmd.Available, cmd.Note = false, "disabled by dry_run"
			} else if cmd.ID != "merge" && view.Rollback != nil && view.Rollback.State == "unknown" {
				cmd.Available, cmd.Note = false, "could not read rollback receipts"
			}
		}
	}
	return commands
}

func availabilityNote(available bool, note string) string {
	if available {
		return ""
	}
	return note
}

// uniqueStrings drops duplicate warnings while preserving order, so the same
// evidence fact reported by two projections is shown once.
func uniqueStrings(values []string) []string {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

// ── Store readers (read-only) ───────────────────────────────────────────────

func (s *Server) readDeploymentRecords(changeID string) ([]factory.DeploymentOperationRecord, error) {
	dir := filepath.Join(s.root, factory.ChangeDirName, lifecycleDeployStore, "receipts", changeID)
	records := []factory.DeploymentOperationRecord{}
	err := readLifecycleRecordDir(dir, func(name string) bool {
		return lifecycleDeployOperationPattern.MatchString(name)
	}, func(name string) error {
		var record factory.DeploymentOperationRecord
		if err := readLifecycleJSON(filepath.Join(dir, name+".json"), &record); err != nil {
			return err
		}
		if record.ChangeID != changeID || record.OperationID != name {
			return errors.New("deployment receipt identity does not match path")
		}
		records = append(records, record)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(records, func(i, j int) bool {
		if !records[i].CreatedAt.Equal(records[j].CreatedAt) {
			return records[i].CreatedAt.Before(records[j].CreatedAt)
		}
		return records[i].OperationID < records[j].OperationID
	})
	return records, nil
}

func (s *Server) readRollbackRecords(changeID string) ([]factory.RollbackOperationRecord, error) {
	dir := filepath.Join(s.root, factory.ChangeDirName, lifecycleDeployStore, "rollbacks", changeID)
	records := []factory.RollbackOperationRecord{}
	err := readLifecycleRecordDir(dir, func(name string) bool {
		return lifecycleRollbackOperationPattern.MatchString(name)
	}, func(name string) error {
		var record factory.RollbackOperationRecord
		if err := readLifecycleJSON(filepath.Join(dir, name+".json"), &record); err != nil {
			return err
		}
		if record.ChangeID != changeID || record.OperationID != name {
			return errors.New("rollback receipt identity does not match path")
		}
		records = append(records, record)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(records, func(i, j int) bool {
		if !records[i].CreatedAt.Equal(records[j].CreatedAt) {
			return records[i].CreatedAt.Before(records[j].CreatedAt)
		}
		return records[i].OperationID < records[j].OperationID
	})
	return records, nil
}

// readDeployRevert reads the linked revert or deploy block of a change. A
// missing record is not an error.
func (s *Server) readDeployRevert(changeID string) *factory.DeploymentRevertRecord {
	var record factory.DeploymentRevertRecord
	path := filepath.Join(s.root, factory.ChangeDirName, lifecycleDeployStore, "reverts", changeID+".json")
	if err := readLifecycleJSON(path, &record); err != nil {
		return nil
	}
	return &record
}

// readDeployClassification reads the explicit completion class of a target with
// no deploy step. A missing record is not an error.
func (s *Server) readDeployClassification(changeID string) *factory.DeploymentClassificationRecord {
	var record factory.DeploymentClassificationRecord
	path := filepath.Join(s.root, factory.ChangeDirName, lifecycleDeployStore, "classifications", changeID+".json")
	if err := readLifecycleJSON(path, &record); err != nil {
		return nil
	}
	return &record
}

func readLifecycleRecordDir(dir string, validName func(string) bool, read func(name string) error) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		name := strings.TrimSuffix(entry.Name(), ".json")
		if !validName(name) {
			continue
		}
		if err := read(name); err != nil {
			return err
		}
	}
	return nil
}

func readLifecycleJSON(path string, target any) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxLifecycleRecordBytes {
		return errors.New("lifecycle record is not a bounded regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxLifecycleRecordBytes+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > maxLifecycleRecordBytes {
		return errors.New("lifecycle record exceeds the console read bound")
	}
	return json.Unmarshal(data, target)
}

// ── Ordering and helpers ────────────────────────────────────────────────────

func lifecycleUpdateTime(change factory.Change) time.Time {
	if change.HasLifecycle() && !change.Lifecycle.UpdatedAt.IsZero() {
		return change.Lifecycle.UpdatedAt
	}
	return change.UpdatedAt
}

func sortLifecycleRecords(records []*changeRecord, sortKey string) {
	key := strings.TrimSpace(sortKey)
	descending := true
	if strings.HasPrefix(key, "+") {
		descending = false
		key = key[1:]
	} else if strings.HasPrefix(key, "-") {
		key = key[1:]
	}
	value := func(record *changeRecord) time.Time {
		switch key {
		case "created_at":
			return record.Change.CreatedAt
		default:
			return lifecycleUpdateTime(record.Change)
		}
	}
	sort.SliceStable(records, func(i, j int) bool {
		left, right := value(records[i]), value(records[j])
		if descending {
			return left.After(right)
		}
		return left.Before(right)
	})
}

func timePointerUTC(value *time.Time) *time.Time {
	if value == nil || value.IsZero() {
		return nil
	}
	at := value.UTC()
	return &at
}

func firstTimePointer(values ...*time.Time) *time.Time {
	for _, value := range values {
		if value == nil || value.IsZero() {
			continue
		}
		at := value.UTC()
		return &at
	}
	return nil
}

func timeValuePointer(value time.Time) *time.Time {
	if value.IsZero() {
		return nil
	}
	at := value.UTC()
	return &at
}
