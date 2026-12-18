package factory

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/sandbox"
	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/api/serviceerror"
)

// Stop fences writes before requesting cancellation. A lost Temporal reply
// cannot make an earlier attempt eligible for a later grant.
func (d *OrderDesk) Stop(ctx context.Context, id string) error {
	var s WorkOrder
	seq, err := d.journal.load(id, &s)
	if err != nil {
		return err
	}
	if s.ID != id || s.Project != d.policy.Project || oneOf(s.Stage, "Attested", "Rejected", "Cancelled") {
		return errors.New("cannot stop this order")
	}
	if s.Stage != "Held" {
		s.Stage, s.Hold, s.Updated = "Held", "Operator stopped admission. Reconcile outstanding effects and renew authorization.", time.Now().UTC()
		if err = d.journal.append(id, seq, fmt.Sprintf("stop:%d", seq), s); err != nil {
			return err
		}
	}
	if len(s.Grant) == 0 {
		return nil
	}
	c, err := NewTemporalClient(d.cfg, nil)
	if err != nil {
		return err
	}
	defer c.Close()
	return c.CancelWorkflow(ctx, orderFlowID(orderReference(s)), "")
}
func (d *OrderDesk) Reconcile(ctx context.Context, p sandbox.Provider, id string) error {
	var s WorkOrder
	seq, err := d.journal.load(id, &s)
	if err != nil {
		return err
	}
	if s.ID != id || s.Project != d.policy.Project || s.Stage != "Held" {
		return errors.New("reconciliation requires a held order")
	}
	if len(s.Grant) > 0 {
		c, err := NewTemporalClient(d.cfg, nil)
		if err != nil {
			return err
		}
		defer c.Close()
		info, err := c.DescribeWorkflowExecution(ctx, orderFlowID(orderReference(s)), "")
		var absent *serviceerror.NotFound
		if err != nil && !errors.As(err, &absent) {
			return err
		}
		if err == nil && info.GetWorkflowExecutionInfo().GetStatus() <= enumspb.WORKFLOW_EXECUTION_STATUS_RUNNING {
			return errors.New("wait for worker cancellation")
		}
	}
	live, err := p.List(ctx)
	if err != nil {
		return err
	}
	for _, sb := range live {
		if sb.Metadata["order_id"] == id {
			return errors.New("resolve the remaining work order sandboxes first")
		}
	}
	if !s.Candidate.IsZero() {
		s.Prior = append(s.Prior, s.Candidate)
	}
	s.resetDraft()
	s.Policy = d.policyDigest(id)
	s.PlanningToken = ""
	s.Revision++
	s.Hold = ""
	s.Updated = time.Now().UTC()
	return d.journal.append(id, seq, fmt.Sprintf("reconcile:%d", seq), s)
}

// V2ResumePoint reports where V2 work resumes after an interruption or a
// released hold: the first unfinished or invalid step. A still-valid package
// resumes its outstanding trial or decision instead of rebuilding. The result
// carries no private worker content.
type V2ResumePoint struct {
	Order            string   `json:"order"`
	Stage            string   `json:"stage"`
	Generation       uint64   `json:"generation"`
	Task             string   `json:"task,omitempty"`
	Confirmed        []string `json:"confirmed,omitempty"`
	Invalid          []string `json:"invalid,omitempty"`
	Held             []string `json:"held,omitempty"`
	Unknown          []string `json:"unknown,omitempty"`
	AwaitingDecision string   `json:"awaiting_decision,omitempty"`
	Candidate        string   `json:"candidate,omitempty"`
	Trial            bool     `json:"trial,omitempty"`
	Review           bool     `json:"review,omitempty"`
}

// V2InventoryRecoveryProbe is the production recovery probe. It reads the
// private health surface with authenticated provider guest inventory (when
// supplied) and reports only compact counts and alert codes. Unavailable or
// uncertain inventory and observer/creation stalls are recovery-blocking.
type V2InventoryRecoveryProbe struct {
	Desk       *V2Desk
	Guests     func() ([]sandbox.Info, error)
	StaleAfter time.Duration
}

// V2ProbeFlow implements V2FlowRecoveryProbe without mutating any state.
func (p V2InventoryRecoveryProbe) V2ProbeFlow(ctx context.Context, order string) (V2FlowRecovery, error) {
	recovery := V2FlowRecovery{Order: order}
	if p.Desk == nil || ctx == nil || ctx.Err() != nil {
		return recovery, errV2FlowUnavailable
	}
	stale := p.StaleAfter
	if stale <= 0 {
		stale = v2FlowRecoveryStale
	}
	health, err := p.Desk.HealthV2(order, V2HealthQuery{StaleAfter: stale, Guests: p.Guests})
	if err != nil {
		return recovery, errV2FlowUnavailable
	}
	recovery.Configured = true
	recovery.Anchored = health.Anchored
	recovery.OpenClaims = health.OpenClaims
	recovery.OwnedGuests = health.OwnedGuests
	recovery.OpenCharges = health.OpenReservations
	recovery.AvailableMicros = health.AvailableMicros
	recovery.Alerts = slices.Clone(health.Alerts)
	recovery.Healthy = len(v2FlowCriticalAlerts(health.Alerts)) == 0
	return recovery, nil
}

// V2ResumePoint derives the first unfinished or invalid step from the sealed
// scope and the execution and impact units. It never restarts confirmed work.
func (d *V2Desk) V2ResumePoint(id string) (V2ResumePoint, error) {
	var point V2ResumePoint
	order, _, err := d.Load(id)
	if err != nil {
		return point, err
	}
	point = V2ResumePoint{Order: order.ID, Stage: order.Stage, Generation: order.Generation}
	frozen, ok := v2FrozenOf(order)
	if !ok {
		return point, errors.New("V2 order has no sealed proposal")
	}
	execution, err := v2ExecutionState(&order)
	if err != nil {
		return point, err
	}
	impact, err := v2ImpactStateFor(&order)
	if err != nil {
		return point, err
	}
	for _, task := range frozen.Tasks {
		if _, confirmed := execution.Outputs[task.ID]; confirmed {
			point.Confirmed = append(point.Confirmed, task.ID)
			continue
		}
	}
	switch order.Stage {
	case V2StageTrial:
		point.Trial = true
	case V2StageReview:
		point.Review = true
	}
	reports := make([]string, 0, len(impact.Reports))
	for report := range impact.Reports {
		reports = append(reports, report)
	}
	slices.Sort(reports)
	invalid := map[string]bool{}
	for _, report := range reports {
		record := impact.Reports[report]
		if record.Resolved != "" {
			continue
		}
		point.Held = appendUnique(point.Held, record.Impact.Held...)
		point.Unknown = appendUnique(point.Unknown, record.Impact.Unknown...)
		if record.DecisionSubject != "" && point.AwaitingDecision == "" {
			point.AwaitingDecision = record.DecisionSubject
		}
		if record.Class == V2FeedbackTrialDefect {
			for _, task := range record.Impact.Held {
				invalid[task] = true
			}
		}
	}
	slices.Sort(point.Confirmed)
	slices.Sort(point.Held)
	slices.Sort(point.Unknown)
	for _, task := range frozen.Tasks {
		if invalid[task.ID] || slices.Contains(point.Held, task.ID) {
			point.Invalid = append(point.Invalid, task.ID)
			continue
		}
		if _, confirmed := execution.Outputs[task.ID]; !confirmed && point.Task == "" && v2AttemptKind(task.Kind) {
			point.Task = task.ID
		}
	}
	slices.Sort(point.Invalid)
	point.Invalid = slices.Compact(point.Invalid)
	if current, ok, _ := order.CurrentCandidate(); ok {
		point.Candidate = current.Digest
	}
	point.Held = slices.Compact(point.Held)
	if len(point.Held) == 0 {
		point.Held = nil
	}
	if strings.TrimSpace(point.AwaitingDecision) == "" {
		point.AwaitingDecision = ""
	}
	return point, nil
}
