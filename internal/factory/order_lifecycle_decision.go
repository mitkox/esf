package factory

// Production package review, feedback triage and rework lifecycle (U8).
//
// The coordinator workflow delegates every decision-stage transition here:
// package review routing after qualification, trial completion into review,
// feedback triage with deterministic per-contribution-set event identity,
// competing-interpretation owner routing, returned/trial-defect replacement
// with retained corrections and reusable unaffected work, and owner-driven
// scope revision. Every durable transition is journaled once; an unavailable
// seam leaves a visible hold rather than silently waiting on a library caller.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/spec"
)

const (
	v2FeedbackTriageSchema    = "esf/order/feedback/triage/v2"
	v2FeedbackTriageBatchMax  = 16
	v2FeedbackTriageTextLimit = 1 << 20

	v2LifecyclePackageHold     = "package-unroutable"
	v2LifecycleDecisionHold    = "decision-unavailable"
	v2LifecycleRouteHold       = "package-route-blocked"
	v2LifecycleTriageHold      = "pending-triage"
	v2LifecycleReuseHold       = "reuse-blocked"
	v2LifecycleBlockerHold     = "blocker-unroutable"
	v2LifecycleReplanHold      = "replan-unavailable"
	v2LifecycleReplacementHold = "replacement-blocked"
)

// V2FeedbackTriageRequest is the bounded input handed to a production triage
// producer for one untriaged contribution set. It never crosses Temporal.
type V2FeedbackTriageRequest struct {
	Schema        string           `json:"schema"`
	Order         string           `json:"order"`
	Contributions []V2Contribution `json:"contributions"`
}

// V2FeedbackTriageProducer turns one attributed contribution set into a
// structured claim and advice. A missing or unreviewable classification leaves
// the contributions in a visible pending-triage hold; it never auto-classifies.
type V2FeedbackTriageProducer interface {
	V2TriageFeedback(ctx context.Context, req V2FeedbackTriageRequest) (V2FeedbackClaim, V2FeedbackAdvice, error)
}

// V2FeedbackTriageFunc adapts a function to V2FeedbackTriageProducer.
type V2FeedbackTriageFunc func(ctx context.Context, req V2FeedbackTriageRequest) (V2FeedbackClaim, V2FeedbackAdvice, error)

func (f V2FeedbackTriageFunc) V2TriageFeedback(ctx context.Context, req V2FeedbackTriageRequest) (V2FeedbackClaim, V2FeedbackAdvice, error) {
	return f(ctx, req)
}

// V2FeedbackStatus exposes pending triage and owner-routing state without
// leaking contribution text or private evidence.
type V2FeedbackStatus struct {
	Schema        string                   `json:"schema"`
	Order         string                   `json:"order"`
	Stage         string                   `json:"stage"`
	Hold          string                   `json:"hold,omitempty"`
	PendingTriage []string                 `json:"pending_triage,omitempty"`
	Reports       []V2FeedbackStatusRecord `json:"reports,omitempty"`
}

// V2FeedbackStatusRecord is the compact durable state of one feedback report.
type V2FeedbackStatusRecord struct {
	ID              string          `json:"id"`
	Class           V2FeedbackClass `json:"class"`
	Resolved        string          `json:"resolved,omitempty"`
	Correction      string          `json:"correction,omitempty"`
	Difference      string          `json:"difference,omitempty"`
	DecisionSubject string          `json:"decision_subject,omitempty"`
	Owner           string          `json:"owner,omitempty"`
	Hold            string          `json:"hold,omitempty"`
	ResumeStage     string          `json:"resume_stage,omitempty"`
}

// v2PendingFeedbackContributions returns the recorded contributions that no
// feedback report has classified yet, in stable order.
func v2PendingFeedbackContributions(order V2Order, impact V2ImpactState) []string {
	var pending []string
	for id := range order.Inputs {
		if _, ok := impact.ByContribution[id]; !ok {
			pending = append(pending, id)
		}
	}
	slices.Sort(pending)
	return pending
}

// V2FeedbackStatusFor reports pending triage and durable report/routing state.
func (d *V2Desk) V2FeedbackStatusFor(id string) (V2FeedbackStatus, error) {
	var out V2FeedbackStatus
	order, _, err := d.Load(id)
	if err != nil {
		return out, err
	}
	impact, err := v2ImpactStateFor(&order)
	if err != nil {
		return out, err
	}
	out = V2FeedbackStatus{
		Schema: v2ImpactSchema, Order: order.ID, Stage: order.Stage, Hold: order.Hold,
		PendingTriage: v2PendingFeedbackContributions(order, impact),
	}
	for _, reportID := range slices.Sorted(maps.Keys(impact.Reports)) {
		record := impact.Reports[reportID]
		out.Reports = append(out.Reports, V2FeedbackStatusRecord{
			ID: reportID, Class: record.Class, Resolved: record.Resolved,
			Correction: record.Correction, Difference: record.Difference,
			DecisionSubject: record.DecisionSubject, Owner: record.Owner,
			Hold: record.Hold, ResumeStage: record.ResumeStage,
		})
	}
	return out, nil
}

// V2TriageFeedback reconciles one explicit claim/advice over an attributed
// contribution set. The event identity is derived from the sorted contribution
// set, so a transport retry or duplicate delivery cannot classify the same set
// twice, and a different claim for the same set is refused as a conflict.
func (d *V2Desk) V2TriageFeedback(id string, at time.Time, principal string, claim V2FeedbackClaim, advice V2FeedbackAdvice) (V2FeedbackOutcome, error) {
	if d == nil {
		return V2FeedbackOutcome{}, errV2DecisionUnavailable
	}
	claim.normalise()
	if err := claim.validate(); err != nil {
		return V2FeedbackOutcome{}, err
	}
	if err := advice.validate(); err != nil {
		return V2FeedbackOutcome{}, err
	}
	if strings.TrimSpace(principal) == "" {
		principal = "coordinator"
	}
	if at.IsZero() {
		at = d.Now()
	}
	ids := slices.Clone(claim.Contributions)
	slices.Sort(ids)
	set := strings.Join(ids, "\n")
	ev, err := NewV2Event(v2ImpactReconcile, principal, d.policy.Project, at, map[string]string{
		"contributions": set, "claim": digestOf(claim), "advice": digestOf(advice),
	})
	if err != nil {
		return V2FeedbackOutcome{}, err
	}
	if err = ev.WithEventID(v2LifecycleEventID("feedback-set", id, set)); err != nil {
		return V2FeedbackOutcome{}, err
	}
	return d.V2ReconcileFeedback(id, ev, claim, advice)
}

func (d *V2Desk) v2ProfileOwners() []string {
	if d == nil || d.profile == nil {
		return nil
	}
	return v2ProfileEligibleOwners(*d.profile)
}

// v2EnsureLifecycleHold records one visible hold without overwriting a hold
// owned by another decision subject.
func (d *V2Desk) v2EnsureLifecycleHold(id, code string, missing, blockers []string, at time.Time) (bool, error) {
	order, _, err := d.Load(id)
	if err != nil {
		return false, err
	}
	hold := "lifecycle:" + code
	if order.Hold != "" && order.Hold != hold {
		return false, nil
	}
	state, err := d.v2LifecycleState(id)
	if err != nil {
		return false, err
	}
	if order.Hold == hold && state.Hold == code && slices.Equal(state.Missing, missing) && slices.Equal(state.Blockers, blockers) {
		return false, nil
	}
	if _, err = d.v2HoldLifecycle(id, code, missing, nil, blockers, d.v2ProfileOwners(), at); err != nil {
		return false, err
	}
	return true, nil
}

// v2ClearLifecycleHold clears one lifecycle-owned hold after its condition has
// been resolved. An unrelated hold is never touched.
func (d *V2Desk) v2ClearLifecycleHold(id, code string, at time.Time) (bool, error) {
	order, _, err := d.Load(id)
	if err != nil {
		return false, err
	}
	hold := "lifecycle:" + code
	state, err := d.v2LifecycleState(id)
	if err != nil {
		return false, err
	}
	if order.Hold != hold && state.Hold != code {
		return false, nil
	}
	evID := v2LifecycleEventID("clear-hold", id, code, fmt.Sprint(order.Revision))
	ev, err := v2LifecycleEvent(d, "resume", evID, at, map[string]string{"hold": code})
	if err != nil {
		return false, err
	}
	changed := false
	_, err = d.Update(id, ev, func(o *V2Order) (string, error) {
		if o.Hold == hold {
			o.Hold = ""
			changed = true
		}
		var stored V2LifecycleState
		if unitErr := o.Unit(v2LifecycleUnit, &stored); unitErr == nil && stored.Hold == code {
			stored.Hold = ""
			stored.Missing, stored.Unresolved, stored.Blockers = nil, nil, nil
			stored.Routed = nil
			stored.At = at.UTC()
			if putErr := o.PutUnit(v2LifecycleUnit, stored); putErr != nil {
				return "", putErr
			}
			changed = true
		}
		if !changed {
			return "unchanged", nil
		}
		return "resumed", nil
	})
	if err != nil {
		return false, err
	}
	return changed, nil
}

// v2ClearLifecycleHolds clears the decision-owned lifecycle holds that are no
// longer needed after a stage advance.
func (d *V2Desk) v2ClearLifecycleHolds(id string, at time.Time, codes ...string) (bool, error) {
	changed := false
	for _, code := range codes {
		cleared, err := d.v2ClearLifecycleHold(id, code, at)
		if err != nil {
			return changed, err
		}
		changed = changed || cleared
	}
	return changed, nil
}

// v2CloseDecisionOpens closes every open non-scope decision subject and retires
// stale assignments when a replacement generation withdraws the old candidate.
func v2CloseDecisionOpens(state *V2DecisionState, reason string) {
	for _, subject := range slices.Sorted(maps.Keys(state.Opens)) {
		v2CloseSubject(state, subject, reason)
	}
}

// v2MarkCandidateWithdrawn records a current candidate withdrawn before a
// correction-driven replacement. It does not touch an already closed candidate.
func v2MarkCandidateWithdrawn(order *V2Order, reason string) error {
	candidate, ok, err := order.CurrentCandidate()
	if err != nil || !ok || candidate.Disposition != "" {
		return err
	}
	closure, err := v2ClosureStateFor(order)
	if err != nil {
		return err
	}
	if record, ok := closure.Candidates[candidate.Digest]; ok && record.Outcome != "" {
		return nil
	}
	return v2PackageMarkCandidate(order, candidate.Digest, reason)
}

// v2ActiveCorrectionTasks maps every active correction to the task named by
// its authorized scope obligation.
func v2ActiveCorrectionTasks(scope evidence.OrderV2Scope, impact V2ImpactState) []string {
	var roots []string
	for _, correction := range v2ActiveCorrections(impact) {
		obligation, ok := v2EvidenceObligation(scope, correction.Requirement)
		if !ok || obligation.Task == "" {
			continue
		}
		roots = append(roots, obligation.Task)
	}
	slices.Sort(roots)
	return slices.Compact(roots)
}

// v2ReopenTasksForReplacement reopens the affected roots and returns the
// complete affected closure (roots plus dependents).
func (d *V2Desk) v2ReopenTasksForReplacement(order V2Order, frozen spec.V2Frozen, roots []string, at time.Time) ([]string, error) {
	closure := map[string]bool{}
	for _, root := range roots {
		closure[root] = true
	}
	for changed := true; changed; {
		changed = false
		for _, task := range frozen.Tasks {
			if closure[task.ID] {
				continue
			}
			if slices.ContainsFunc(task.Depends, func(dep string) bool { return closure[dep] }) ||
				slices.ContainsFunc(task.Prerequisites, func(dep string) bool { return closure[dep] }) {
				closure[task.ID] = true
				changed = true
			}
		}
	}
	affected := slices.Sorted(maps.Keys(closure))
	for _, root := range slices.Sorted(slices.Values(roots)) {
		evID := v2LifecycleEventID("reopen-rework", order.ID, root, fmt.Sprint(order.Generation))
		if _, exists := order.Actions[evID]; exists {
			continue
		}
		ev, err := v2LifecycleEvent(d, "reopen_task", evID, at, map[string]string{"task": root, "generation": fmt.Sprint(order.Generation)})
		if err != nil {
			return nil, err
		}
		if _, err = d.V2ReopenTask(order.ID, ev, root, "replacement requires rework"); err != nil {
			return nil, err
		}
	}
	return affected, nil
}

// v2RetireTrialsForReplacement retires trial leases and receipts for a
// withdrawn candidate. The production coordinator calls this before a new
// candidate generation becomes usable.
func (d *V2Desk) v2RetireTrialsForReplacement(ctx context.Context, id, reason string, at time.Time) error {
	order, _, err := d.Load(id)
	if err != nil {
		return err
	}
	state, err := order.trialState()
	if err != nil {
		return err
	}
	if len(state.Sessions) == 0 && len(state.Receipts) == 0 {
		return nil
	}
	evID := v2LifecycleEventID("retire-trials", id, reason, fmt.Sprint(order.Generation), fmt.Sprint(order.Revision))
	if _, ok := order.Actions[evID]; ok {
		return nil
	}
	in := OrderV2TrialRevokeInput{
		OrderID: id, EventID: evID, Principal: "coordinator", Reason: reason,
	}
	if reason == V2TrialReplacedBy {
		return fmt.Errorf("%w: replacement digest is required", ErrOrderV2Trial)
	}
	_, err = d.RevokeOrderV2Trial(ctx, nil, nil, in)
	return err
}

// v2FreezeReplacementDifference records the durable rework difference with the
// unaffected confirmed outputs available for reuse under the new generation.
func (d *V2Desk) v2FreezeReplacementDifference(order V2Order, frozen spec.V2Frozen, reason, report string, affected []string, at time.Time) (V2ScopeDifference, error) {
	state, err := v2ImpactStateFor(&order)
	if err != nil {
		return V2ScopeDifference{}, err
	}
	for _, existing := range state.Differences {
		if existing.Kind == v2ImpactDifferenceRework && existing.Report == report && existing.PriorScope == frozen.Digest {
			return existing, nil
		}
	}
	execution, err := v2ExecutionState(&order)
	if err != nil {
		return V2ScopeDifference{}, err
	}
	tasks := v2TaskIndex(frozen.Tasks)
	affectedSet := map[string]bool{}
	for _, task := range affected {
		affectedSet[task] = true
	}
	difference := V2ScopeDifference{
		Schema: v2ImpactSchema,
		ID:     v2DecisionIDs("d2-", "esf/order/impact/difference\x00"+report),
		Order:  order.ID, Report: report, Kind: v2ImpactDifferenceRework,
		PriorScope: frozen.Digest, PriorGeneration: order.Generation,
		PriorFrozen: frozen, PolicyDigest: digestOf(d.policy), At: at,
		Held: slices.Clone(affected), Rework: slices.Clone(affected),
	}
	if grant, grantErr := v2CurrentGrant(order, at); grantErr == nil {
		difference.PriorGrant = grant.ID
	}
	difference.Model, difference.Tools = d.v2DifferencePins()
	reuseSafe := false
	if candidate, ok, candidateErr := order.CurrentCandidate(); candidateErr == nil && ok &&
		candidate.Disposition == evidence.OrderV2OutcomeReturned {
		reuseSafe = true
	}
	for _, taskID := range slices.Sorted(maps.Keys(execution.Outputs)) {
		if affectedSet[taskID] {
			continue
		}
		task, ok := tasks[taskID]
		if !ok || task.Kind != "code" {
			continue
		}
		output := execution.Outputs[taskID]
		difference.Independent = append(difference.Independent, taskID)
		if reuseSafe {
			difference.Reusable = append(difference.Reusable, V2ReusableOutput{
				Task: taskID, Attempt: output.Attempt,
				Output: v2OutputDigest(output), Paths: slices.Clone(output.Paths), Record: output,
			})
		}
		difference.CostMaxMicros += d.v2AttemptLimit(task.Kind, orderProposalEnvelope(order))
	}
	if difference.CostMaxMicros <= 0 {
		difference.CostMaxMicros = d.policy.Limits.MaxCostMicros
		if difference.CostMaxMicros <= 0 {
			difference.CostMaxMicros = 1
		}
	}
	difference.Corrections = digestOf(v2ActiveCorrections(state))
	if difference.CostMaxMicros > 1<<50 {
		difference.CostMaxMicros = 1 << 50
	}
	for _, attempt := range execution.Attempts {
		if attempt.Status != V2AttemptAdmitted && attempt.Status != V2AttemptRunning {
			continue
		}
		difference.Outstanding = append(difference.Outstanding, attempt.ID)
	}
	slices.Sort(difference.Outstanding)
	if len(difference.Outstanding) > 0 {
		difference.Status = "draining"
	} else {
		difference.Status = "awaiting-replacement"
	}
	evID := v2LifecycleEventID("rework-difference", order.ID, report, fmt.Sprint(order.Generation))
	ev, err := v2LifecycleEvent(d, "impact_freeze", evID, at, map[string]string{"difference": difference.ID, "report": report})
	if err != nil {
		return V2ScopeDifference{}, err
	}
	_, err = d.Update(order.ID, ev, func(o *V2Order) (string, error) {
		current, err := v2ImpactStateFor(o)
		if err != nil {
			return "", err
		}
		for _, existing := range current.Differences {
			if existing.ID == difference.ID {
				return "already-frozen", nil
			}
		}
		current.Differences = append(current.Differences, difference)
		if len(current.Differences) > v2ImpactMaxDifferences {
			current.Differences = current.Differences[len(current.Differences)-v2ImpactMaxDifferences:]
		}
		return "frozen", current.store(o)
	})
	if err != nil {
		return V2ScopeDifference{}, err
	}
	return difference, nil
}

// orderProposalEnvelope returns the envelope from the stored proposal, or an
// empty envelope when a legacy fixture has none.
func orderProposalEnvelope(order V2Order) spec.V2Envelope {
	var state V2ProposalState
	if err := order.Unit(v2ProposalUnit, &state); err != nil {
		return spec.V2Envelope{}
	}
	return state.Envelope
}

// v2AdvanceReworkGeneration advances the authorization generation for one
// recorded rework difference (same frozen proposal allowed) and clears the
// prior scope's invitations.
func (d *V2Desk) v2AdvanceReworkGeneration(order V2Order, frozen spec.V2Frozen, difference V2ScopeDifference, at time.Time) (bool, error) {
	evID := v2LifecycleEventID("advance-rework", order.ID, difference.ID)
	if _, exists := order.Actions[evID]; exists {
		return false, nil
	}
	ev, err := v2LifecycleEvent(d, v2ImpactAdvance, evID, at, map[string]string{"difference": difference.ID})
	if err != nil {
		return false, err
	}
	_, err = d.V2AdvanceDifference(order.ID, ev)
	if err != nil {
		return false, err
	}
	// Close decision subjects bound to the retired scope seal and clear any
	// pending correction marker that belonged to the withdrawn candidate.
	orderNow, _, loadErr := d.Load(order.ID)
	if loadErr != nil {
		return true, loadErr
	}
	if scopeRecord, scopeErr := d.V2ScopeState(order.ID); scopeErr == nil {
		_ = scopeRecord
	}
	cleanupID := v2LifecycleEventID("rework-cleanup", order.ID, fmt.Sprint(orderNow.Generation), difference.ID)
	if _, exists := orderNow.Actions[cleanupID]; !exists {
		cleanEv, evErr := v2LifecycleEvent(d, "rework_cleanup", cleanupID, at, map[string]string{"difference": difference.ID})
		if evErr != nil {
			return true, evErr
		}
		if _, err = d.Update(order.ID, cleanEv, func(o *V2Order) (string, error) {
			var decisions V2DecisionState
			_ = o.Unit(v2DecisionUnit, &decisions)
			decisions.init()
			v2CloseDecisionOpens(&decisions, "replacement-generation")
			impact, impactErr := v2ImpactStateFor(o)
			if impactErr != nil {
				return "", impactErr
			}
			for _, record := range impact.Reports {
				if record.Class == V2FeedbackTrialDefect && record.Resolved == "" && record.Correction != "" {
					d.v2ClearImpactCorrection(&decisions, record.Correction)
					d.v2ClearImpactCorrection(&decisions, record.Marker)
				}
			}
			if putErr := o.PutUnit(v2DecisionUnit, decisions); putErr != nil {
				return "", putErr
			}
			return "cleaned", nil
		}); err != nil {
			return true, err
		}
	}
	return true, nil
}

// v2BuildReplacementScope rebuilds and seals the replacement scope for the new
// generation, then routes the fresh scope decision for authorization.
func (d *V2Desk) v2BuildReplacementScope(ctx context.Context, a *V2FlowActivities, id string, frozen spec.V2Frozen, at time.Time) (bool, error) {
	order, _, err := d.Load(id)
	if err != nil {
		return false, err
	}
	if order.Stage != V2StageScopeReview {
		return false, nil
	}
	record, scopeErr := d.CurrentOrderV2Scope(id)
	needBuild := scopeErr != nil || record.Scope.Generation != order.Generation
	if needBuild {
		evID := v2LifecycleEventID("replacement-scope", id, frozen.Digest, fmt.Sprint(order.Generation))
		ev, err := v2LifecycleEvent(d, v2OrderScopeAction, evID, at, map[string]string{
			"frozen": frozen.Digest, "generation": fmt.Sprint(order.Generation),
		})
		if err != nil {
			return false, err
		}
		if _, _, err = d.BuildOrderV2Scope(ctx, id, ev); err != nil {
			return false, err
		}
	}
	if a == nil || a.Lifecycle == nil {
		_, _ = d.v2EnsureLifecycleHold(id, v2LifecycleReplanHold, []string{"lifecycle-program"}, nil, at)
		return false, nil
	}
	out, err := d.PlanV2Order(ctx, id, a.Lifecycle, V2LifecycleOptions{
		Authority: a.Gates, RouteScope: a.Gates != nil, At: at,
	})
	if err != nil {
		return true, err
	}
	if a.Gates == nil {
		_, _ = d.v2EnsureLifecycleHold(id, v2LifecycleDecisionHold, []string{"scope-route"}, nil, at)
		return needBuild, nil
	}
	_, _ = d.v2ClearLifecycleHolds(id, at, v2LifecycleReplanHold, v2LifecyclePackageHold, v2LifecycleDecisionHold, v2LifecycleRouteHold)
	return needBuild || out.Changed || out.Routed, nil
}

// v2CarryReusableOutputs signs reuse for every unaffected confirmed output of
// a replacement difference once the fresh grant exists.
func (d *V2Desk) v2CarryReusableOutputs(ctx context.Context, id string, at time.Time) (bool, error) {
	order, _, err := d.Load(id)
	if err != nil {
		return false, err
	}
	frozen, ok := v2FrozenOf(order)
	if !ok {
		return false, nil
	}
	state, err := v2ImpactStateFor(&order)
	if err != nil {
		return false, err
	}
	var difference *V2ScopeDifference
	for idx := len(state.Differences) - 1; idx >= 0; idx-- {
		diff := state.Differences[idx]
		if diff.Replacement == frozen.Digest && len(diff.Reusable) > 0 {
			c := diff
			difference = &c
			break
		}
	}
	if difference == nil {
		return false, nil
	}
	_, err = v2CurrentGrant(order, at)
	if err != nil {
		return false, nil
	}
	execution, err := v2ExecutionState(&order)
	if err != nil {
		return false, err
	}
	carried := map[string]bool{}
	for _, record := range state.Reuse {
		if record.Difference == difference.ID && record.Generation == order.Generation {
			carried[record.Task] = true
		}
	}
	changed := false
	tasks := v2TaskIndex(frozen.Tasks)
	for _, reusable := range difference.Reusable {
		task, ok := tasks[reusable.Task]
		if !ok || carried[reusable.Task] {
			continue
		}
		priorTask, ok := findV2Task(difference.PriorFrozen.Tasks, reusable.Task)
		if !ok || v2TaskShape(task) != v2TaskShape(priorTask) {
			continue
		}
		output := reusable.Record
		deps := map[string]string{}
		dependencyReady := true
		for _, dep := range task.Depends {
			if depOutput, found := execution.Outputs[dep]; found {
				deps[dep] = v2OutputDigest(depOutput)
			} else {
				dependencyReady = false
			}
		}
		for _, prereq := range task.Prerequisites {
			if prereq == task.ID {
				continue
			}
			if _, known := tasks[prereq]; !known {
				continue
			}
			if depOutput, found := execution.Outputs[prereq]; found {
				deps[prereq] = v2OutputDigest(depOutput)
			} else {
				dependencyReady = false
			}
		}
		if !dependencyReady {
			continue
		}
		req := V2ReuseRequest{
			Difference: difference.ID, Task: task.ID, Output: reusable.Output,
			Inputs: output.InputTree, Choices: digestOf(frozen.Choices),
			Checks: v2TaskChecksDigest(frozen, task), Base: d.v2TaskBase(task),
			Paths: slices.Clone(output.Paths), Contracts: v2TaskContractsDigest(task),
			Dependencies: deps, Model: difference.Model, Tools: difference.Tools,
			Policy: digestOf(d.policy), Corrections: digestOf(v2ActiveCorrections(state)),
			Replayed: output.OutputTree,
		}
		evID := v2LifecycleEventID("reuse", id, difference.ID, task.ID, fmt.Sprint(order.Generation))
		if _, exists := order.Actions[evID]; exists {
			continue
		}
		ev, evErr := v2LifecycleEvent(d, v2ImpactReuse, evID, at, map[string]string{
			"difference": difference.ID, "task": task.ID, "output": reusable.Output,
		})
		if evErr != nil {
			return changed, evErr
		}
		if _, reuseErr := d.V2ReuseOutput(id, ev, req); reuseErr != nil {
			_, _ = d.v2EnsureLifecycleHold(id, v2LifecycleReuseHold, []string{task.ID}, []string{v2BoundedReason(reuseErr.Error())}, at)
			return changed, nil
		}
		carried[task.ID] = true
		changed = true
		// Reload execution state so later dependencies see the carried output.
		orderNow, _, loadErr := d.Load(id)
		if loadErr != nil {
			return changed, loadErr
		}
		order = orderNow
		if execution, err = v2ExecutionState(&order); err != nil {
			return changed, err
		}
	}
	if changed {
		_, _ = d.v2ClearLifecycleHolds(id, at, v2LifecycleReuseHold)
	}
	return changed, nil
}

// v2DriveBlockers routes an open attempt blocker to an eligible owner and,
// once the owner's dispute decision is recorded, feeds the answer back through
// V2ResolveBlocker so the task can be admitted again.
func (d *V2Desk) v2DriveBlockers(ctx context.Context, a *V2FlowActivities, order V2Order, at time.Time) (bool, error) {
	state, err := v2ExecutionState(&order)
	if err != nil {
		return false, err
	}
	var blocked []V2Attempt
	for _, attempt := range state.Attempts {
		if attempt.Status == V2AttemptBlocked && attempt.Blocker != nil && attempt.Blocker.Resolution == "" && attempt.Generation == order.Generation {
			blocked = append(blocked, attempt)
		}
	}
	if len(blocked) == 0 {
		return false, nil
	}
	slices.SortFunc(blocked, func(x, y V2Attempt) int { return strings.Compare(x.ID, y.ID) })
	if a == nil || a.Gates == nil {
		_, err = d.v2EnsureLifecycleHold(order.ID, v2LifecycleDecisionHold, []string{"blocker-owner"}, nil, at)
		return false, err
	}
	decisions, err := d.v2DecisionLoad(order.ID)
	if err != nil {
		return false, err
	}
	for _, attempt := range blocked {
		question := attempt.Blocker.Question
		var subject *V2DecisionPresentation
		for key, packet := range decisions.state.Presentations {
			if packet.Purpose != chat.V2DecisionDispute || packet.Dispute == nil ||
				packet.Dispute.Question != question || !slices.Contains(packet.Dispute.Affected, "attempt:"+attempt.ID) {
				continue
			}
			cp := packet
			_ = key
			subject = &cp
			break
		}
		if subject == nil {
			proposal, err := d.ProposalStatus(order.ID)
			if err != nil {
				return false, err
			}
			recipient := ""
			if task, ok := findV2Task(proposal.Frozen.Tasks, attempt.Task); ok {
				if person, enrolled := proposal.Envelope.People[task.Owner]; enrolled && len(person.Roles) > 0 {
					recipient = task.Owner
				}
			}
			target := V2DecisionTarget{Purpose: chat.V2DecisionDispute, Dispute: attempt.Blocker.V2Dispute(), Recipient: recipient}
			target.Dispute.Affected = append(target.Dispute.Affected, "attempt:"+attempt.ID)
			evID := v2LifecycleEventID("blocker-route", order.ID, attempt.ID)
			if _, exists := order.Actions[evID]; exists {
				continue
			}
			ev, evErr := v2LifecycleEvent(d, v2DecisionRoutes, evID, at, map[string]string{"attempt": attempt.ID})
			if evErr != nil {
				return false, evErr
			}
			if _, routeErr := d.V2Route(ctx, a.Gates, order.ID, ev, target); routeErr != nil {
				_, holdErr := d.v2EnsureLifecycleHold(order.ID, v2LifecycleBlockerHold, []string{attempt.ID}, []string{v2BoundedReason(routeErr.Error())}, at)
				return false, holdErr
			}
			return true, nil
		}
		// A routed dispute: wait until it has a counted answer, then resolve
		// the attempt from that answer.
		for assignmentID, assignment := range decisions.state.Assignments {
			if assignment.SubjectDigest != subject.SubjectDigest || assignment.Purpose != chat.V2DecisionDispute || !assignment.Resolved {
				continue
			}
			votes := decisions.state.Votes[assignmentID]
			if len(votes) == 0 {
				continue
			}
			answer := votes[len(votes)-1].Answer
			resolution := strings.TrimSpace(answer.Choice)
			if resolution == "" {
				resolution = strings.TrimSpace(answer.Reason)
			}
			if resolution == "" {
				resolution = "owner resolved the blocker"
			}
			resolveID := v2LifecycleEventID("blocker-resolve", order.ID, attempt.ID, subject.SubjectDigest)
			if _, exists := order.Actions[resolveID]; exists {
				continue
			}
			ev, evErr := v2LifecycleEvent(d, "blocker_resolve", resolveID, at, map[string]string{"attempt": attempt.ID, "resolution": resolution})
			if evErr != nil {
				return false, evErr
			}
			if _, resolveErr := d.V2ResolveBlocker(order.ID, ev, attempt.ID, resolution); resolveErr != nil {
				return false, resolveErr
			}
			return true, nil
		}
	}
	return false, nil
}

// v2AutoReassign retires an ineligible owner's invitation and reassigns the
// seat to an eligible alternate using the durable policy check.
func (d *V2Desk) v2AutoReassign(ctx context.Context, a *V2FlowActivities, id string, at time.Time) (bool, error) {
	if a == nil || a.Gates == nil {
		return false, nil
	}
	order, _, err := d.Load(id)
	if err != nil {
		return false, err
	}
	decisions, err := d.v2DecisionLoad(id)
	if err != nil {
		return false, err
	}
	ids := slices.Sorted(maps.Keys(decisions.state.Assignments))
	for _, assignmentID := range ids {
		assignment := decisions.state.Assignments[assignmentID]
		if assignment.Retired != "" || assignment.Resolved || assignment.SubjectDigest == "" {
			continue
		}
		evID := v2LifecycleEventID("reassign", id, assignmentID, assignment.Owner, fmt.Sprint(assignment.Attempt))
		if _, exists := order.Actions[evID]; exists {
			continue
		}
		ev, evErr := v2LifecycleEvent(d, v2DecisionReissue, evID, at, map[string]string{"assignment": assignmentID, "owner": assignment.Owner})
		if evErr != nil {
			return false, evErr
		}
		delivery, _, reassignErr := d.V2Reassign(ctx, a.Gates, id, ev, assignmentID, "", "eligibility-recheck")
		if reassignErr != nil {
			if strings.Contains(reassignErr.Error(), "remains eligible") || errors.Is(reassignErr, errV2DecisionStale) ||
				errors.Is(reassignErr, errV2DecisionUnavailable) {
				continue
			}
			// A missing alternate is visible in the existing delivery shortage;
			// leave the incumbent route intact instead of mutating authority.
			continue
		}
		if delivery.ID != "" {
			return true, nil
		}
	}
	return false, nil
}

// v2ValidateTriageClaim strictly binds the producer's claim to the exact
// untriaged contribution set it was given.
func v2ValidateTriageClaim(claim V2FeedbackClaim, advice V2FeedbackAdvice, batch []string) error {
	if len(claim.Contributions) != len(batch) {
		return errors.New("triage claim does not cover the exact contribution set")
	}
	want := slices.Clone(batch)
	slices.Sort(want)
	got := slices.Clone(claim.Contributions)
	slices.Sort(got)
	if !slices.Equal(want, got) {
		return errors.New("triage claim names another contribution set")
	}
	claim.normalise()
	if err := claim.validate(); err != nil {
		return err
	}
	return advice.validate()
}

// v2EnsurePackageRoute routes the current candidate to the required review
// seats once after qualification. A missing authority or unroutable seat leaves
// a durable visible hold.
func (d *V2Desk) v2EnsurePackageRoute(ctx context.Context, a *V2FlowActivities, order V2Order, candidate V2CandidateRef, record V2CandidateEvidence, at time.Time) (changed, held bool, err error) {
	eligible := d.v2ProfileOwners()
	if a == nil || a.Gates == nil {
		_, err = d.v2EnsureLifecycleHold(order.ID, v2LifecycleDecisionHold, []string{"package-route"}, nil, at)
		return false, true, err
	}
	evID := v2LifecycleEventID("package-route", order.ID, candidate.Digest, fmt.Sprint(candidate.Generation), record.ScopeDigest)
	if _, exists := order.Actions[evID]; exists {
		if order.Hold == "lifecycle:"+v2LifecyclePackageHold || order.Hold == "lifecycle:"+v2LifecycleDecisionHold || order.Hold == "lifecycle:"+v2LifecycleRouteHold {
			return false, true, nil
		}
		return false, false, nil
	}
	if order.Hold == "lifecycle:"+v2LifecyclePackageHold || order.Hold == "lifecycle:"+v2LifecycleDecisionHold || order.Hold == "lifecycle:"+v2LifecycleRouteHold {
		return false, true, nil
	}
	ev, err := v2LifecycleEvent(d, v2ClosureRoute, evID, at, map[string]string{
		"candidate": candidate.Digest, "generation": fmt.Sprint(candidate.Generation), "scope_seal": record.ScopeDigest,
	})
	if err != nil {
		return false, false, err
	}
	route, routeErr := d.V2RoutePackage(ctx, a.Gates, order.ID, ev)
	if routeErr != nil {
		switch {
		case errors.Is(routeErr, errV2DecisionUnavailable):
			_, err = d.v2EnsureLifecycleHold(order.ID, v2LifecycleDecisionHold, []string{"package-route"}, eligible, at)
			return false, true, err
		case errors.Is(routeErr, errV2DecisionUnrouted):
			var blockers []string
			for _, block := range route.Blocked {
				blockers = append(blockers, v2BoundedReason(block.Role+": "+block.Reason))
			}
			if len(blockers) == 0 {
				blockers = []string{"no eligible package reviewer"}
			}
			_, err = d.v2EnsureLifecycleHold(order.ID, v2LifecyclePackageHold, nil, blockers, at)
			return false, true, err
		default:
			_, err = d.v2EnsureLifecycleHold(order.ID, v2LifecycleRouteHold, nil, []string{v2BoundedReason(routeErr.Error())}, at)
			return false, true, err
		}
	}
	if _, err = d.v2ClearLifecycleHolds(order.ID, at, v2LifecyclePackageHold, v2LifecycleDecisionHold, v2LifecycleRouteHold); err != nil {
		return false, false, err
	}
	return route.Receipt.EventID != "", false, nil
}

// v2TrialsReady reports whether every required reviewer trial has one complete
// signed receipt with confirmed cleanup for the current candidate.
func (d *V2Desk) v2TrialsReady(order V2Order, record V2CandidateEvidence) (bool, error) {
	scopeSeal, err := d.v2ClosureLoadSeal(record.Scope)
	if err != nil {
		return false, err
	}
	var scopeDoc evidence.OrderV2Scope
	if err = d.v2ClosureSeal(scopeSeal, evidence.OrderKindScopeV2, &scopeDoc); err != nil {
		return false, err
	}
	if len(scopeDoc.Trials) == 0 {
		return true, nil
	}
	candidateSeal, err := d.v2ClosureLoadSeal(record.Seal)
	if err != nil {
		return false, err
	}
	acceptance, trialErr := d.CheckOrderV2Trial(order.ID, scopeSeal, candidateSeal)
	if trialErr != nil || len(acceptance.Blockers) > 0 {
		return false, nil
	}
	return len(acceptance.Seals) > 0, nil
}

// v2TransitionReview moves a candidate whose trials are complete into the
// Review stage exactly once per candidate generation.
func (d *V2Desk) v2TransitionReview(order V2Order, candidate V2CandidateRef, at time.Time) (bool, error) {
	if order.Stage != V2StageVerified && order.Stage != V2StageTrial {
		return false, nil
	}
	evID := v2LifecycleEventID("package-ready", order.ID, candidate.Digest, fmt.Sprint(candidate.Generation))
	if _, exists := order.Actions[evID]; exists {
		return false, nil
	}
	ev, err := v2LifecycleEvent(d, "package_ready", evID, at, map[string]string{
		"candidate": candidate.Digest, "generation": fmt.Sprint(candidate.Generation),
	})
	if err != nil {
		return false, err
	}
	_, err = d.Update(order.ID, ev, func(o *V2Order) (string, error) {
		if o.Stage == V2StageReview {
			return "review", nil
		}
		if o.Stage != V2StageVerified && o.Stage != V2StageTrial {
			return "", errV2PackageClosed
		}
		if o.Hold != "" {
			return "", errors.New("V2 order is held")
		}
		current, ok, currentErr := o.CurrentCandidate()
		if currentErr != nil || !ok || current.Digest != candidate.Digest || current.Generation != candidate.Generation {
			return "", errV2PackageClosed
		}
		return "review", o.Transition(V2StageReview, "reviewer trials complete; package review open", ev)
	})
	if err != nil {
		return false, err
	}
	return true, nil
}

// v2CandidateMissingCorrections reports whether the current candidate predates
// any active correction that must be carried by a replacement.
func (d *V2Desk) v2CandidateMissingCorrections(order V2Order, record V2CandidateEvidence) (missing []string, err error) {
	scope, candidateDoc, _, _, docsErr := d.v2PackageDocs(record)
	if docsErr != nil {
		return nil, docsErr
	}
	carried := map[string]bool{}
	for _, id := range candidateDoc.Corrections {
		carried[id] = true
	}
	for _, id := range v2PackageActiveCorrections(order, scope) {
		if !carried[id] {
			missing = append(missing, id)
		}
	}
	slices.Sort(missing)
	return missing, nil
}

// v2ClearRequalifiedReports settles trial-defect reports once the replacement
// candidate has been sealed carrying their corrections and passed checks.
func (d *V2Desk) v2ClearRequalifiedReports(order V2Order, candidate V2CandidateRef, record V2CandidateEvidence, at time.Time) (bool, error) {
	_, candidateDoc, _, _, err := d.v2PackageDocs(record)
	if err != nil {
		return false, err
	}
	carried := map[string]bool{}
	for _, id := range candidateDoc.Corrections {
		carried[id] = true
	}
	impact, err := v2ImpactStateFor(&order)
	if err != nil {
		return false, err
	}
	needs := false
	for _, report := range impact.Reports {
		if report.Class == V2FeedbackTrialDefect && report.Resolved == "" && report.Correction != "" && carried[report.Correction] {
			needs = true
			break
		}
	}
	if !needs {
		return false, nil
	}
	evID := v2LifecycleEventID("requalified", order.ID, candidate.Digest, fmt.Sprint(candidate.Generation))
	ev, err := v2LifecycleEvent(d, "requalified", evID, at, map[string]string{
		"candidate": candidate.Digest, "generation": fmt.Sprint(candidate.Generation),
	})
	if err != nil {
		return false, err
	}
	_, err = d.Update(order.ID, ev, func(o *V2Order) (string, error) {
		current := *o
		state, err := v2ImpactStateFor(&current)
		if err != nil {
			return "", err
		}
		var decisions V2DecisionState
		_ = o.Unit(v2DecisionUnit, &decisions)
		decisions.init()
		changed := false
		for id, report := range state.Reports {
			if report.Class != V2FeedbackTrialDefect || report.Resolved != "" || !carried[report.Correction] {
				continue
			}
			report.Resolved = "requalified"
			report.Resolution = "replacement candidate carries the correction and passed qualification"
			state.Reports[id] = report
			d.v2ClearImpactCorrection(&decisions, report.Correction)
			d.v2ClearImpactCorrection(&decisions, report.Marker)
			changed = true
		}
		if !changed {
			return "unchanged", nil
		}
		state.At = at
		if strings.HasPrefix(o.Hold, "trial-defect:") {
			o.Hold = ""
		}
		if err = o.PutUnit(v2DecisionUnit, decisions); err != nil {
			return "", err
		}
		return "requalified", state.store(o)
	})
	if err != nil {
		return false, err
	}
	return true, nil
}

// v2ResolveAuthorizedScopes settles new-scope feedback reports once a fresh
// scope grant exists for their replacement scope.
func (d *V2Desk) v2ResolveAuthorizedScopes(order V2Order, frozen spec.V2Frozen, at time.Time) (bool, error) {
	grant, grantErr := v2CurrentGrant(order, at)
	if grantErr != nil {
		return false, nil
	}
	record, scopeErr := d.CurrentOrderV2Scope(order.ID)
	if scopeErr != nil || record.Seal.Digest != grant.OrderV2ScopeSeal || record.FrozenDigest != frozen.Digest {
		return false, nil
	}
	impact, err := v2ImpactStateFor(&order)
	if err != nil {
		return false, err
	}
	needs := false
	for _, report := range impact.Reports {
		if report.Class == V2FeedbackNewScope && report.Resolved == "" &&
			(report.Difference != "" || (report.FrozenDigest != "" && report.FrozenDigest != frozen.Digest)) {
			needs = true
			break
		}
	}
	if !needs {
		return false, nil
	}
	evID := v2LifecycleEventID("scope-authorized", order.ID, frozen.Digest, fmt.Sprint(order.Generation))
	if _, exists := order.Actions[evID]; exists {
		return false, nil
	}
	ev, err := v2LifecycleEvent(d, "scope_authorized", evID, at, map[string]string{"scope": frozen.Digest})
	if err != nil {
		return false, err
	}
	_, err = d.Update(order.ID, ev, func(o *V2Order) (string, error) {
		state, err := v2ImpactStateFor(o)
		if err != nil {
			return "", err
		}
		changed := false
		for id, report := range state.Reports {
			if report.Class != V2FeedbackNewScope || report.Resolved != "" {
				continue
			}
			found := report.Difference == "" && report.FrozenDigest != "" && report.FrozenDigest != frozen.Digest
			if report.Difference != "" {
				for _, diff := range state.Differences {
					if diff.ID == report.Difference && diff.Replacement == frozen.Digest {
						found = true
						break
					}
				}
			}
			if !found {
				continue
			}
			report.Resolved = "authorized"
			report.Resolution = "fresh authorization granted for the replacement scope"
			state.Reports[id] = report
			changed = true
		}
		if !changed {
			return "unchanged", nil
		}
		state.At = at
		if strings.HasPrefix(o.Hold, "scope-change:") {
			o.Hold = ""
		}
		return "authorized", state.store(o)
	})
	if err != nil {
		return false, err
	}
	return true, nil
}

// v2RetireSupersededCandidate marks an open current candidate superseded and
// closes its package invitations when the order replans for fresh scope.
func (d *V2Desk) v2RetireSupersededCandidate(id, key string, at time.Time) (bool, error) {
	order, _, err := d.Load(id)
	if err != nil {
		return false, err
	}
	candidate, ok, candidateErr := order.CurrentCandidate()
	if candidateErr != nil || !ok || candidate.Disposition != "" {
		return false, candidateErr
	}
	evID := v2LifecycleEventID("supersede", id, candidate.Digest, key)
	if _, exists := order.Actions[evID]; exists {
		return false, nil
	}
	ev, err := v2LifecycleEvent(d, "supersede", evID, at, map[string]string{"candidate": candidate.Digest})
	if err != nil {
		return false, err
	}
	_, err = d.Update(id, ev, func(o *V2Order) (string, error) {
		if err = v2MarkCandidateWithdrawn(o, "superseded"); err != nil {
			return "", err
		}
		var decisions V2DecisionState
		_ = o.Unit(v2DecisionUnit, &decisions)
		decisions.init()
		v2CloseDecisionOpens(&decisions, "scope-replan")
		return "superseded", o.PutUnit(v2DecisionUnit, decisions)
	})
	if err != nil {
		return false, err
	}
	return true, nil
}

// v2ReplanDraftFreeze advances a replanned order from Draft through a sealed
// frozen proposal, without building a scope yet. The caller advances the
// authorization generation with V2AdvanceDifference before scope building.
func (d *V2Desk) v2ReplanDraftFreeze(ctx context.Context, a *V2FlowActivities, order V2Order, difference V2ScopeDifference, at time.Time) (bool, error) {
	if a == nil || a.Lifecycle == nil {
		_, _ = d.v2EnsureLifecycleHold(order.ID, v2LifecycleReplanHold, []string{"lifecycle-program"}, nil, at)
		return false, nil
	}
	planner := a.Lifecycle
	if order.Stage != V2StageDraft {
		evID := v2LifecycleEventID("replan-draft", order.ID, difference.ID, fmt.Sprint(order.Revision))
		ev, err := v2LifecycleEvent(d, "replan", evID, at, map[string]string{"difference": difference.ID})
		if err != nil {
			return false, err
		}
		_, err = d.Update(order.ID, ev, func(o *V2Order) (string, error) {
			if o.Stage == V2StageDraft {
				return "draft", nil
			}
			if err = v2MarkCandidateWithdrawn(o, "superseded"); err != nil {
				return "", err
			}
			var decisions V2DecisionState
			_ = o.Unit(v2DecisionUnit, &decisions)
			decisions.init()
			v2CloseDecisionOpens(&decisions, "scope-replan")
			if err = o.PutUnit(v2DecisionUnit, decisions); err != nil {
				return "", err
			}
			if strings.HasPrefix(o.Hold, "lifecycle:") || strings.HasPrefix(o.Hold, "scope-change:") {
				o.Hold = ""
			}
			return "draft", o.Transition(V2StageDraft, "feedback requires revised scope", ev)
		})
		if err != nil {
			return false, err
		}
		return true, nil
	}
	order, _, err := d.Load(order.ID)
	if err != nil {
		return false, err
	}
	state, err := d.DiscoveryStatus(order.ID)
	if err != nil || state.Result.Digest == "" || !state.Result.Sealed() {
		_, holdErr := d.v2HoldLifecycle(order.ID, "missing-input", []string{"discovery"}, nil, nil, d.v2ProfileOwners(), at)
		if holdErr != nil {
			return false, errors.Join(err, holdErr)
		}
		return false, nil
	}
	if !state.Draft.Sealed() || state.Draft.DiscoveryDigest != state.Result.Digest ||
		state.Draft.InputDigest != state.Result.InputDigest {
		if _, _, draftErr := d.PublishDiscoveryDraftForLifecycle(ctx, order.ID, planner, at, order.Revision, state); draftErr != nil {
			_, holdErr := d.v2HoldLifecycle(order.ID, "planning-failed", nil, nil, []string{"draft"}, d.v2ProfileOwners(), at)
			if holdErr != nil {
				return false, errors.Join(draftErr, holdErr)
			}
			return false, nil
		}
		return true, nil
	}
	env, err := d.V2Envelope()
	if err != nil {
		return false, err
	}
	discoveryState, sealedEvidence, err := d.v2CurrentDiscovery(order)
	if err != nil {
		return false, err
	}
	if err = d.validateV2Envelope(&env, sealedEvidence); err != nil {
		return false, err
	}
	lifecycleState, err := d.v2LifecycleState(order.ID)
	if err != nil {
		return false, err
	}
	choices := maps.Clone(lifecycleState.Choices)
	if choices == nil {
		choices = map[string]string{}
	}
	proposalState, err := d.ProposalStatus(order.ID)
	if err != nil {
		return false, err
	}
	reuse := proposalState.Draft.Digest != "" && proposalState.Draft.Sealed() &&
		proposalState.DiscoveryDigest == discoveryState.Result.Digest &&
		proposalState.Envelope.Digest == env.Digest &&
		proposalState.OrderRevision > 0 && order.Revision == proposalState.OrderRevision+1
	var draft spec.V2Draft
	if !reuse {
		pctx, ctxErr := d.PlannerContext(order.ID, env)
		if ctxErr != nil {
			return false, ctxErr
		}
		proposal, proposeErr := planner.Propose(ctx, order.ID, pctx)
		if proposeErr != nil {
			_, holdErr := d.v2HoldLifecycle(order.ID, "planning-failed", nil, nil, []string{"proposal"}, d.v2ProfileOwners(), at)
			if holdErr != nil {
				return false, errors.Join(proposeErr, holdErr)
			}
			return false, nil
		}
		proposeID := v2LifecycleEventID("propose", order.ID, fmt.Sprint(order.Revision), digestOf(proposal))
		proposeEv, evErr := v2LifecycleEvent(d, "propose", proposeID, at, map[string]string{"digest": digestOf(proposal)})
		if evErr != nil {
			return false, evErr
		}
		pctxResolver := newV2CatalogCheckResolver(env, d.policy.Catalog.Checks)
		var compileErr error
		draft, _, compileErr = d.CompileProposal(ctx, order.ID, proposeEv, env, proposal, pctxResolver)
		if compileErr != nil {
			return false, compileErr
		}
		if usage := lifecyclePlanningUsage(planner); len(usage) > 0 {
			if usageErr := d.recordProposalUsage(order.ID, at, order.Revision, draft.Digest, usage); usageErr != nil {
				return false, usageErr
			}
		}
	} else {
		draft = proposalState.Draft
	}
	if len(draft.Blockers) > 0 {
		unresolved, remaining := v2LifecyclePendingBlockers(draft, choices)
		if len(unresolved) > 0 || len(remaining) > 0 {
			blockers := remaining
			if len(blockers) == 0 {
				blockers = draft.Blockers
			}
			_, holdErr := d.v2HoldLifecycle(order.ID, "unresolved-questions", nil, unresolved, blockers, d.v2ProfileOwners(), at)
			if holdErr != nil {
				return false, holdErr
			}
			return false, nil
		}
	}
	freezeID := v2LifecycleEventID("freeze", order.ID, draft.Digest)
	freezeEv, err := v2LifecycleEvent(d, "freeze", freezeID, at, map[string]string{"draft": draft.Digest})
	if err != nil {
		return false, err
	}
	resolver := newV2CatalogCheckResolver(env, d.policy.Catalog.Checks)
	if _, _, err = d.FreezeProposal(ctx, order.ID, freezeEv, choices, resolver); err != nil {
		_, holdErr := d.v2HoldLifecycle(order.ID, "unresolved-questions", nil, nil, []string{"freeze-blocked"}, d.v2ProfileOwners(), at)
		if holdErr != nil {
			return false, errors.Join(err, holdErr)
		}
		return false, nil
	}
	return true, nil
}

// v2DriveNewScope advances one unresolved new-scope feedback difference:
// drain, replan/freeze a changed proposal, advance the authorization
// generation, then build and route the fresh scope decision.
func (d *V2Desk) v2DriveNewScope(ctx context.Context, a *V2FlowActivities, order V2Order, impact V2ImpactState, frozen spec.V2Frozen, at time.Time) (changed, waiting bool, err error) {
	var report *V2FeedbackRecord
	for _, reportID := range slices.Sorted(maps.Keys(impact.Reports)) {
		record := impact.Reports[reportID]
		if record.Class == V2FeedbackNewScope && record.Resolved == "" && record.Difference != "" {
			copied := record
			report = &copied
			break
		}
	}
	if report == nil {
		return false, false, nil
	}
	var difference *V2ScopeDifference
	for idx := range impact.Differences {
		if impact.Differences[idx].ID == report.Difference {
			copied := impact.Differences[idx]
			difference = &copied
			break
		}
	}
	if difference == nil {
		_, _ = d.v2EnsureLifecycleHold(order.ID, v2LifecycleReplanHold, []string{"difference"}, []string{"scope difference is missing"}, at)
		return false, true, nil
	}
	if difference.Replacement != "" {
		if order.Stage == V2StageScopeReview || order.Stage == V2StageDraft {
			built, buildErr := d.v2BuildReplacementScope(ctx, a, order.ID, frozen, at)
			if buildErr != nil {
				_, holdErr := d.v2EnsureLifecycleHold(order.ID, v2LifecycleReplanHold, []string{"scope"}, []string{v2BoundedReason(buildErr.Error())}, at)
				return built, !built || holdErr == nil, holdErr
			}
			return built, !built, nil
		}
		return false, false, nil
	}
	execution, err := v2ExecutionState(&order)
	if err != nil {
		return false, false, err
	}
	for _, attemptID := range difference.Outstanding {
		if attempt, ok := execution.Attempts[attemptID]; ok &&
			(attempt.Status == V2AttemptAdmitted || attempt.Status == V2AttemptRunning) {
			return false, true, nil
		}
	}
	if frozen.Digest == difference.PriorScope {
		progress, replanErr := d.v2ReplanDraftFreeze(ctx, a, order, *difference, at)
		if replanErr != nil {
			_, holdErr := d.v2EnsureLifecycleHold(order.ID, v2LifecycleReplanHold, []string{"planning"}, []string{v2BoundedReason(replanErr.Error())}, at)
			if holdErr != nil {
				return false, true, holdErr
			}
			return false, true, nil
		}
		return progress, !progress, nil
	}
	evID := v2LifecycleEventID("advance-diff", order.ID, difference.ID)
	if _, exists := order.Actions[evID]; !exists {
		ev, evErr := v2LifecycleEvent(d, v2ImpactAdvance, evID, at, map[string]string{"difference": difference.ID})
		if evErr != nil {
			return false, false, evErr
		}
		if _, advanceErr := d.V2AdvanceDifference(order.ID, ev); advanceErr != nil {
			_, holdErr := d.v2EnsureLifecycleHold(order.ID, v2LifecycleReplanHold, []string{"draining"}, []string{v2BoundedReason(advanceErr.Error())}, at)
			if holdErr != nil {
				return false, true, holdErr
			}
			return false, true, nil
		}
	}
	// The scope was replanned; make sure an open old candidate is retired
	// before routing the replacement.
	if _, retireErr := d.v2RetireSupersededCandidate(order.ID, difference.ID, at); retireErr != nil {
		return true, false, retireErr
	}
	built, buildErr := d.v2BuildReplacementScope(ctx, a, order.ID, frozen, at)
	if buildErr != nil {
		_, holdErr := d.v2EnsureLifecycleHold(order.ID, v2LifecycleReplanHold, []string{"scope"}, []string{v2BoundedReason(buildErr.Error())}, at)
		return built, true, holdErr
	}
	return built, !built, nil
}

// v2TriggerReplacement performs the durable returned/trial-defect/covered-
// correction replacement: reopen affected tasks, close old invitations, retire
// trials, freeze the rework difference, advance the generation, rebuild the
// scope and route fresh authorization.
func (d *V2Desk) v2TriggerReplacement(ctx context.Context, a *V2FlowActivities, order V2Order, reportKey, markReason string, roots []string, at time.Time) (bool, error) {
	frozen, ok := v2FrozenOf(order)
	if !ok {
		return false, errors.New("replacement needs a sealed frozen proposal")
	}
	if len(roots) == 0 {
		return false, errors.New("replacement has no affected task")
	}
	affected, err := d.v2ReopenTasksForReplacement(order, frozen, roots, at)
	if err != nil {
		return false, err
	}
	withdrawID := v2LifecycleEventID("rework-withdraw", order.ID, reportKey, fmt.Sprint(order.Generation))
	if _, exists := order.Actions[withdrawID]; !exists {
		ev, evErr := v2LifecycleEvent(d, "rework_withdraw", withdrawID, at, map[string]string{"reason": reportKey})
		if evErr != nil {
			return false, evErr
		}
		if _, err = d.Update(order.ID, ev, func(o *V2Order) (string, error) {
			if markReason != "" {
				if markErr := v2MarkCandidateWithdrawn(o, markReason); markErr != nil {
					return "", markErr
				}
			}
			var decisions V2DecisionState
			_ = o.Unit(v2DecisionUnit, &decisions)
			decisions.init()
			v2CloseDecisionOpens(&decisions, "replacement")
			impact, impactErr := v2ImpactStateFor(o)
			if impactErr != nil {
				return "", impactErr
			}
			for _, report := range impact.Reports {
				if report.Class == V2FeedbackTrialDefect && report.Resolved == "" {
					d.v2ClearImpactCorrection(&decisions, report.Correction)
					d.v2ClearImpactCorrection(&decisions, report.Marker)
				}
			}
			if err = o.PutUnit(v2DecisionUnit, decisions); err != nil {
				return "", err
			}
			if strings.HasPrefix(o.Hold, "trial-defect:") || strings.HasPrefix(o.Hold, "scope-change:") ||
				strings.HasPrefix(o.Hold, "impact:") {
				o.Hold = ""
			}
			return "withdrawn", nil
		}); err != nil {
			return false, err
		}
	}
	if err = d.v2RetireTrialsForReplacement(ctx, order.ID, V2TrialWithdrawn, at); err != nil {
		return false, err
	}
	order, _, err = d.Load(order.ID)
	if err != nil {
		return false, err
	}
	difference, err := d.v2FreezeReplacementDifference(order, frozen, reportKey, reportKey, affected, at)
	if err != nil {
		return false, err
	}
	if difference.Status == "draining" {
		execution, execErr := v2ExecutionState(&order)
		if execErr != nil {
			return false, execErr
		}
		for _, attemptID := range difference.Outstanding {
			if attempt, ok := execution.Attempts[attemptID]; ok &&
				(attempt.Status == V2AttemptAdmitted || attempt.Status == V2AttemptRunning) {
				return false, nil
			}
		}
	}
	advanced, err := d.v2AdvanceReworkGeneration(order, frozen, difference, at)
	if err != nil {
		return false, err
	}
	if !advanced {
		order, _, err = d.Load(order.ID)
		if err != nil {
			return false, err
		}
		if order.Generation == difference.PriorGeneration {
			return false, nil
		}
	}
	built, err := d.v2BuildReplacementScope(ctx, a, order.ID, frozen, at)
	if err != nil {
		return built, err
	}
	return built, nil
}

// v2TriggerReturnReplacement rebuilds a returned candidate's replacement from
// the retained corrections.
func (d *V2Desk) v2TriggerReturnReplacement(ctx context.Context, a *V2FlowActivities, order V2Order, at time.Time) (bool, error) {
	record, scopeErr := d.CurrentOrderV2Scope(order.ID)
	if scopeErr != nil {
		_, _ = d.v2EnsureLifecycleHold(order.ID, v2LifecycleReplacementHold, []string{"scope"}, []string{v2BoundedReason(scopeErr.Error())}, at)
		return false, nil
	}
	impact, err := v2ImpactStateFor(&order)
	if err != nil {
		return false, err
	}
	roots := v2ActiveCorrectionTasks(record.Scope, impact)
	if len(roots) == 0 {
		_, _ = d.v2EnsureLifecycleHold(order.ID, v2LifecycleReplacementHold, []string{"correction"}, []string{"no active correction names an authorized task"}, at)
		return false, nil
	}
	candidate, _, _ := order.CurrentCandidate()
	reportKey := "return:" + candidate.Digest
	changed, err := d.v2TriggerReplacement(ctx, a, order, reportKey, "", roots, at)
	if err != nil {
		_, _ = d.v2EnsureLifecycleHold(order.ID, v2LifecycleReplacementHold, []string{"return"}, []string{v2BoundedReason(err.Error())}, at)
		return false, nil
	}
	return changed, nil
}

// v2TriggerCorrectionReplacement handles trial defects and covered corrections
// discovered after a candidate was sealed.
func (d *V2Desk) v2TriggerCorrectionReplacement(ctx context.Context, a *V2FlowActivities, order V2Order, impact V2ImpactState, reportID string, markReason string, at time.Time) (bool, error) {
	record, scopeErr := d.CurrentOrderV2Scope(order.ID)
	if scopeErr != nil {
		_, _ = d.v2EnsureLifecycleHold(order.ID, v2LifecycleReplacementHold, []string{"scope"}, []string{v2BoundedReason(scopeErr.Error())}, at)
		return false, nil
	}
	roots := v2ActiveCorrectionTasks(record.Scope, impact)
	if reportID == "" {
		for id, report := range impact.Reports {
			if report.Resolved == "" && (report.Class == V2FeedbackTrialDefect || report.Class == V2FeedbackCoveredCorrection) && report.Correction != "" {
				reportID = id
				break
			}
		}
	}
	if len(roots) == 0 {
		_, _ = d.v2EnsureLifecycleHold(order.ID, v2LifecycleReplacementHold, []string{"correction"}, []string{"no active correction names an authorized task"}, at)
		return false, nil
	}
	if reportID != "" && markReason == "withdrawn" {
		if report, ok := impact.Reports[reportID]; ok && report.Class == V2FeedbackTrialDefect && report.Resolved == "" {
			settled, settleErr := d.v2SettleTrialDefectReturn(order, impact, reportID, at)
			if settleErr != nil {
				return false, settleErr
			}
			if settled {
				loaded, _, loadErr := d.Load(order.ID)
				if loadErr != nil {
					return false, loadErr
				}
				order = loaded
			}
		}
	}
	key := reportID
	if key == "" {
		if report, ok := impact.Reports[reportID]; ok {
			key = report.Correction
		}
	}
	if key == "" {
		key = "correction:" + markReason
	}
	changed, err := d.v2TriggerReplacement(ctx, a, order, "rework:"+key, markReason, roots, at)
	if err != nil {
		_, _ = d.v2EnsureLifecycleHold(order.ID, v2LifecycleReplacementHold, []string{"correction"}, []string{v2BoundedReason(err.Error())}, at)
		return false, nil
	}
	return changed, nil
}

// v2SettleTrialDefectReturn records the reviewer's covered trial defect as the
// signed return that withdraws the exact candidate. The evidence contract ties
// retained corrections and reusable outputs to a returned disposition, so a
// trial defect that will be requalified must not leave an unverifiable gap in
// the candidate chain. The contributor must be a mapped eligible reviewer; a
// defect from an unlinked identity never fabricates a human return.
func (d *V2Desk) v2SettleTrialDefectReturn(order V2Order, impact V2ImpactState, reportID string, at time.Time) (bool, error) {
	report, ok := impact.Reports[reportID]
	if !ok || report.Class != V2FeedbackTrialDefect || report.Correction == "" {
		return false, nil
	}
	candidate, ok, err := order.CurrentCandidate()
	if err != nil || !ok || candidate.Disposition != "" {
		return false, err
	}
	closure, err := v2ClosureStateFor(&order)
	if err != nil {
		return false, err
	}
	record, ok := closure.Candidates[candidate.Digest]
	if !ok || record.Outcome != "" || record.Disposition != "" {
		return false, nil
	}
	proposal, err := d.ProposalStatus(order.ID)
	if err != nil {
		return false, err
	}
	env := proposal.Envelope
	reviewers, err := d.v2Reviewers(order)
	if err != nil {
		return false, err
	}
	var actor, role, sourceDigest string
	for _, active := range v2ActiveCorrections(impact) {
		for _, contributionID := range active.Contributions {
			contribution, ok := order.Inputs[contributionID]
			if !ok || reviewers[contribution.Author] == "" {
				continue
			}
			registered, ok := d.policy.Approvals.People[contribution.Author]
			if !ok {
				continue
			}
			roles := slices.Clone(env.People[contribution.Author].Roles)
			slices.Sort(roles)
			for _, candidateRole := range roles {
				if !slices.Contains(registered.Roles, candidateRole) {
					continue
				}
				if role == "" || candidateRole == "reviewer" {
					actor, role = contribution.Author, candidateRole
				}
				if candidateRole == "reviewer" {
					break
				}
			}
			if actor == "" {
				continue
			}
			sourceDigest = contribution.Digest
			if !orderV2QualifDigest(sourceDigest) {
				sourceDigest = digestOfBytes([]byte(contribution.Text))
			}
			break
		}
		if actor != "" {
			break
		}
	}
	if actor == "" || role == "" || sourceDigest == "" {
		return false, nil
	}
	scope, candidateDoc, _, _, err := d.v2PackageDocs(record)
	if err != nil {
		return false, err
	}
	history, err := d.v2PackageHistory(closure, record)
	if err != nil {
		return false, err
	}
	known := map[string]bool{}
	for _, seal := range history {
		var row evidence.OrderV2Disposition
		if err = d.v2ClosureSeal(seal, evidence.OrderKindDispositionV2, &row); err != nil {
			return false, err
		}
		for _, correction := range row.Corrections {
			known[correction.ID] = true
		}
	}
	var corrections []evidence.OrderV2Correction
	for _, active := range v2ActiveCorrections(impact) {
		if known[active.ID] {
			continue
		}
		obligation, found := v2EvidenceObligation(scope, active.Requirement)
		if !found {
			return false, fmt.Errorf("trial defect correction %q does not name an authorized obligation", active.ID)
		}
		source := sourceDigest
		if len(active.Contributions) > 0 {
			first := active.Contributions[0]
			if orderV2QualifDigest(first) {
				source = first
			} else if contribution, exists := order.Inputs[first]; exists && orderV2QualifDigest(contribution.Digest) {
				source = contribution.Digest
			}
		}
		corrections = append(corrections, evidence.OrderV2Correction{
			ID: active.ID, Criterion: active.Requirement, Check: obligation.Check,
			Source: source, Digest: active.Digest,
		})
	}
	if len(corrections) == 0 {
		return false, nil
	}
	slices.SortFunc(corrections, func(a, b evidence.OrderV2Correction) int { return strings.Compare(a.ID, b.ID) })
	event := evidence.OrderV2HumanEvent{
		ID:    v2DecisionIDs("h-", "esf/order/lifecycle/trial-return\x00"+order.ID+"\x00"+reportID+"\x00"+candidate.Digest),
		Actor: actor, Role: role, Purpose: v2PackagePurpose, Subject: evidence.OrderV2OutcomeSubject,
		Answer: evidence.OrderV2AnswerReturn, Digest: sourceDigest,
	}
	_, dispositionSeal, err := d.v2PackageDisposition(scope, candidateDoc, record, history, nil,
		[]evidence.OrderV2HumanEvent{event}, corrections)
	if err != nil {
		return false, err
	}
	blob, err := d.v2ClosureStoreSeal(dispositionSeal)
	if err != nil {
		return false, err
	}
	eventID := v2LifecycleEventID("trial-return", order.ID, candidate.Digest, reportID)
	ev, err := v2LifecycleEvent(d, "trial_return", eventID, at, map[string]string{
		"candidate": candidate.Digest, "disposition": dispositionSeal.Digest,
	})
	if err != nil {
		return false, err
	}
	_, err = d.Update(order.ID, ev, func(o *V2Order) (string, error) {
		head, ok, headErr := o.CurrentCandidate()
		if headErr != nil || !ok || head.Digest != candidate.Digest || head.Generation != candidate.Generation || head.Disposition != "" {
			return "", errV2Stale
		}
		fresh, stateErr := v2ClosureStateFor(o)
		if stateErr != nil {
			return "", stateErr
		}
		entry, exists := fresh.Candidates[candidate.Digest]
		if !exists || entry.Outcome != "" || entry.Disposition != "" {
			return "", errV2Conflict
		}
		entry.Disposition, entry.Outcome = blob, evidence.OrderV2OutcomeReturned
		fresh.Candidates[candidate.Digest] = entry
		if storeErr := fresh.store(o); storeErr != nil {
			return "", storeErr
		}
		if markErr := v2PackageMarkCandidate(o, candidate.Digest, evidence.OrderV2OutcomeReturned); markErr != nil {
			return "", markErr
		}
		return "returned", nil
	})
	if err != nil {
		return false, err
	}
	return true, nil
}

// v2RouteCompetingOwner routes one unresolved competing-interpretation report
// to its mapped eligible owner.
func (d *V2Desk) v2RouteCompetingOwner(ctx context.Context, a *V2FlowActivities, order V2Order, impact V2ImpactState, at time.Time) (bool, error) {
	if a == nil || a.Gates == nil {
		_, err := d.v2EnsureLifecycleHold(order.ID, v2LifecycleDecisionHold, []string{"dispute-owner"}, nil, at)
		return false, err
	}
	for _, reportID := range slices.Sorted(maps.Keys(impact.Reports)) {
		record := impact.Reports[reportID]
		if record.Class != V2FeedbackCompetingInterpretation || record.Resolved != "" ||
			record.DecisionSubject != "" || record.Dispute.Question == "" {
			continue
		}
		evID := v2LifecycleEventID("ask-owner", order.ID, reportID)
		if _, exists := order.Actions[evID]; exists {
			continue
		}
		ev, err := v2LifecycleEvent(d, v2DecisionRoutes, evID, at, map[string]string{"report": reportID})
		if err != nil {
			return false, err
		}
		if _, routeErr := d.V2AskOwner(ctx, a.Gates, order.ID, ev, reportID); routeErr != nil {
			if errors.Is(routeErr, errV2DecisionUnrouted) {
				return false, nil
			}
			return false, routeErr
		}
		return true, nil
	}
	return false, nil
}

func v2HasUnresolvedTrialDefect(impact V2ImpactState) (string, bool) {
	for _, reportID := range slices.Sorted(maps.Keys(impact.Reports)) {
		report := impact.Reports[reportID]
		if report.Class == V2FeedbackTrialDefect && report.Resolved == "" {
			return reportID, true
		}
	}
	return "", false
}

// v2CandidateRecordFor returns the current open candidate evidence record.
func (d *V2Desk) v2CandidateRecordFor(order V2Order) (V2CandidateRef, V2CandidateEvidence, bool, error) {
	candidate, ok, err := order.CurrentCandidate()
	if err != nil || !ok {
		return V2CandidateRef{}, V2CandidateEvidence{}, false, err
	}
	closure, err := v2ClosureStateFor(&order)
	if err != nil {
		return V2CandidateRef{}, V2CandidateEvidence{}, false, err
	}
	record, ok := closure.Candidates[candidate.Digest]
	if !ok || record.Generation != candidate.Generation {
		return V2CandidateRef{}, V2CandidateEvidence{}, false, nil
	}
	return candidate, record, true, nil
}

// advanceDecisionLifecycle drives every decision-stage transition from the
// durable journal. It returns only after a no-change read or an explicit hold;
// every journal change re-reads the head before choosing the next step.
func (a *V2FlowActivities) advanceDecisionLifecycle(ctx context.Context, req V2FlowLifecycleRequest, at time.Time) (V2FlowLifecycleResult, error) {
	result := V2FlowLifecycleResult{Order: req.Order, Action: "waiting"}
	if a == nil || a.Desk == nil {
		return result, errV2FlowUnavailable
	}
	d := a.Desk
	profile, err := d.V2Profile()
	if err != nil {
		return result, err
	}
	_ = profile
	anyChanged := false
	for step := 0; step < 16; step++ {
		order, _, err := d.Load(req.Order)
		if err != nil {
			return result, errV2FlowUnavailable
		}
		result.Order, result.Stage = order.ID, order.Stage
		if v2FlowTerminal(order.Stage) {
			result.Action = "terminal"
			result.Changed = anyChanged
			return result, nil
		}
		proposal, err := d.ProposalStatus(req.Order)
		if err != nil {
			return result, err
		}
		_ = proposal
		frozen, hasFrozen := v2FrozenOf(order)
		impact, err := v2ImpactStateFor(&order)
		if err != nil {
			return result, err
		}
		// Pending feedback triage is never silently dropped. With a producer
		// configured each contribution set is classified once under a
		// deterministic event identity; without one it stays visibly held for
		// an explicit owner/gateway feedback action.
		if hasFrozen && !oneOf(order.Stage, V2StageIntake, V2StageDraft) {
			pending := v2PendingFeedbackContributions(order, impact)
			if len(pending) > 0 {
				if a.Triage != nil {
					batch := pending
					if len(batch) > v2FeedbackTriageBatchMax {
						batch = batch[:v2FeedbackTriageBatchMax]
					}
					contributions := make([]V2Contribution, 0, len(batch))
					for _, id := range batch {
						if c, ok := order.Inputs[id]; ok {
							contributions = append(contributions, c)
						}
					}
					claim, advice, triageErr := a.Triage.V2TriageFeedback(ctx, V2FeedbackTriageRequest{
						Schema: v2FeedbackTriageSchema, Order: order.ID, Contributions: contributions,
					})
					if triageErr == nil {
						triageErr = v2ValidateTriageClaim(claim, advice, batch)
					}
					if triageErr == nil {
						_, triageErr = d.V2TriageFeedback(order.ID, at, "coordinator", claim, advice)
					}
					if triageErr != nil {
						held, holdErr := d.v2EnsureLifecycleHold(order.ID, v2LifecycleTriageHold, pending, []string{"triage producer returned no valid claim"}, at)
						if holdErr != nil {
							return result, holdErr
						}
						anyChanged = anyChanged || held
						result.Action, result.Held, result.PendingTriage = "pending_triage", true, pending
						result.Changed = anyChanged
						return result, nil
					}
					anyChanged = true
					continue
				}
				held, err := d.v2EnsureLifecycleHold(order.ID, v2LifecycleTriageHold, pending, nil, at)
				if err != nil {
					return result, err
				}
				anyChanged = anyChanged || held
				result.Action, result.Held, result.PendingTriage = "pending_triage", true, pending
				result.Changed = anyChanged
				return result, nil
			}
			if cleared, clearErr := d.v2ClearLifecycleHold(order.ID, v2LifecycleTriageHold, at); clearErr != nil {
				return result, clearErr
			} else if cleared {
				anyChanged = true
				continue
			}
		}
		// A new-scope feedback request is advanced for every lifecycle stage.
		if hasFrozen {
			changed, waiting, diffErr := d.v2DriveNewScope(ctx, a, order, impact, frozen, at)
			if diffErr != nil {
				_, holdErr := d.v2EnsureLifecycleHold(order.ID, v2LifecycleReplanHold, []string{"scope"}, []string{v2BoundedReason(diffErr.Error())}, at)
				if holdErr != nil {
					return result, holdErr
				}
				result.Action, result.Held = "replan_blocked", true
				result.Changed = anyChanged
				return result, nil
			}
			if changed {
				anyChanged = true
				continue
			}
			if waiting {
				result.Action, result.Held = "scope_difference_waiting", true
				result.Changed = anyChanged
				return result, nil
			}
		}
		switch order.Stage {
		case V2StageIntake, V2StageDraft, V2StageScopeReview:
			if order.Hold != "" {
				result.Held = true
			}
			result.Action = "waiting"
			result.Changed = anyChanged
			return result, nil
		case V2StageApproved:
			result.Action = "approved"
			result.Changed = anyChanged
			return result, nil
		case V2StageRunning:
			if changed, scopeErr := d.v2ResolveAuthorizedScopes(order, frozen, at); scopeErr != nil {
				return result, scopeErr
			} else if changed {
				anyChanged = true
				continue
			}
			if changed, blockErr := d.v2DriveBlockers(ctx, a, order, at); blockErr != nil {
				return result, blockErr
			} else if changed {
				anyChanged = true
				continue
			}
			if changed, reuseErr := d.v2CarryReusableOutputs(ctx, req.Order, at); reuseErr != nil {
				return result, reuseErr
			} else if changed {
				anyChanged = true
				continue
			}
			if changed, reassignErr := d.v2AutoReassign(ctx, a, req.Order, at); reassignErr == nil && changed {
				anyChanged = true
				continue
			}
			if order.Hold != "" {
				result.Action, result.Held = "held", true
				result.Changed = anyChanged
				return result, nil
			}
			result.Action = "running"
			result.Changed = anyChanged
			return result, nil
		case V2StageHeld:
			if reportID, trialDefect := v2HasUnresolvedTrialDefect(impact); trialDefect || strings.HasPrefix(order.Hold, "trial-defect:") {
				changed, replErr := d.v2TriggerCorrectionReplacement(ctx, a, order, impact, reportID, "withdrawn", at)
				if replErr != nil {
					return result, replErr
				}
				if changed {
					anyChanged = true
					continue
				}
				result.Action, result.Held = "trial_defect_waiting", true
				result.Changed = anyChanged
				return result, nil
			}
			if strings.HasPrefix(order.Hold, "impact:") || strings.HasPrefix(order.Hold, "decision:") {
				if changed, routeErr := d.v2RouteCompetingOwner(ctx, a, order, impact, at); routeErr != nil {
					return result, routeErr
				} else if changed {
					anyChanged = true
					continue
				}
			}
			result.Action, result.Held = "held", true
			result.Changed = anyChanged
			return result, nil
		case V2StageReturned:
			changed, replErr := d.v2TriggerReturnReplacement(ctx, a, order, at)
			if replErr != nil {
				return result, replErr
			}
			if changed {
				anyChanged = true
				continue
			}
			result.Action, result.Held = "return_waiting", true
			result.Changed = anyChanged
			return result, nil
		case V2StageVerified, V2StageTrial:
			candidate, record, ok, candErr := d.v2CandidateRecordFor(order)
			if candErr != nil {
				return result, candErr
			}
			if !ok || record.Outcome != "" {
				result.Action, result.Held = "candidate_missing", true
				result.Changed = anyChanged
				return result, nil
			}
			missing, missingErr := d.v2CandidateMissingCorrections(order, record)
			if missingErr != nil {
				_, _ = d.v2EnsureLifecycleHold(order.ID, v2LifecycleReplacementHold, []string{"candidate"}, []string{v2BoundedReason(missingErr.Error())}, at)
				result.Action, result.Held = "correction_blocked", true
				result.Changed = anyChanged
				return result, nil
			}
			if len(missing) > 0 {
				reportID := ""
				if id, ok := v2HasUnresolvedTrialDefect(impact); ok {
					reportID = id
				}
				changed, replErr := d.v2TriggerCorrectionReplacement(ctx, a, order, impact, reportID, "withdrawn", at)
				if replErr != nil {
					return result, replErr
				}
				if changed {
					anyChanged = true
					continue
				}
				result.Action, result.Held = "correction_waiting", true
				result.Changed = anyChanged
				return result, nil
			}
			if changed, err := d.v2ClearRequalifiedReports(order, candidate, record, at); err != nil {
				return result, err
			} else if changed {
				anyChanged = true
				continue
			}
			changedRoute, routeHeld, routeErr := d.v2EnsurePackageRoute(ctx, a, order, candidate, record, at)
			if routeErr != nil {
				return result, routeErr
			}
			if changedRoute {
				anyChanged = true
				continue
			}
			if routeHeld || order.Hold != "" {
				result.Action, result.Held = "package_held", true
				result.Changed = anyChanged
				return result, nil
			}
			if changed, reassignErr := d.v2AutoReassign(ctx, a, req.Order, at); reassignErr == nil && changed {
				anyChanged = true
				continue
			}
			ready, readyErr := d.v2TrialsReady(order, record)
			if readyErr != nil {
				return result, readyErr
			}
			if !ready {
				result.Action, result.TrialsPending = "trials_pending", true
				result.PackageReview = false
				result.Changed = anyChanged
				return result, nil
			}
			if changed, reviewErr := d.v2TransitionReview(order, candidate, at); reviewErr != nil {
				return result, reviewErr
			} else if changed {
				anyChanged = true
				continue
			}
			result.Action = "waiting"
			result.PackageReview = true
			result.Changed = anyChanged
			return result, nil
		case V2StageReview:
			candidate, record, ok, candErr := d.v2CandidateRecordFor(order)
			if candErr != nil {
				return result, candErr
			}
			if !ok || record.Outcome != "" {
				result.Action, result.Held = "candidate_missing", true
				result.Changed = anyChanged
				return result, nil
			}
			missing, missingErr := d.v2CandidateMissingCorrections(order, record)
			if missingErr != nil {
				_, _ = d.v2EnsureLifecycleHold(order.ID, v2LifecycleReplacementHold, []string{"candidate"}, []string{v2BoundedReason(missingErr.Error())}, at)
				result.Action, result.Held = "correction_blocked", true
				result.Changed = anyChanged
				return result, nil
			}
			if len(missing) > 0 {
				changed, replErr := d.v2TriggerCorrectionReplacement(ctx, a, order, impact, "", "withdrawn", at)
				if replErr != nil {
					return result, replErr
				}
				if changed {
					anyChanged = true
					continue
				}
				result.Action, result.Held = "correction_waiting", true
				result.Changed = anyChanged
				return result, nil
			}
			changedRoute, routeHeld, routeErr := d.v2EnsurePackageRoute(ctx, a, order, candidate, record, at)
			if routeErr != nil {
				return result, routeErr
			}
			if changedRoute {
				anyChanged = true
				continue
			}
			if routeHeld || order.Hold != "" {
				result.Action, result.Held = "package_held", true
				result.Changed = anyChanged
				return result, nil
			}
			if changed, reassignErr := d.v2AutoReassign(ctx, a, req.Order, at); reassignErr == nil && changed {
				anyChanged = true
				continue
			}
			result.Action, result.PackageReview = "waiting", true
			result.Changed = anyChanged
			return result, nil
		default:
			result.Action = "waiting"
			result.Changed = anyChanged
			return result, nil
		}
	}
	result.Changed = anyChanged
	return result, errors.New("V2 decision lifecycle exceeded its transition bound")
}
