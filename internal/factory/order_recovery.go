package factory

import (
	"context"
	"errors"
	"fmt"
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
