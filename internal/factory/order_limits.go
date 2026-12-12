package factory

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/spec"
)

// Only opaque references cross the Temporal boundary. Grant includes the
// last human return, so an earlier workflow cannot resume a later repair.
type OrderRef struct{ Order, Grant string }
type OrderJob struct {
	Ref   OrderRef
	Token string
}
type orderLease struct {
	Job  OrderJob
	Item string
}
type orderRun struct {
	Generation  uint64
	OutputBytes int
	Sizes       map[string]int
	Previous    map[string]string
	Pending     []orderLease
	Outputs     map[string]string
}

func orderReference(s WorkOrder) OrderRef {
	return OrderRef{digestOf([]string{s.Project, s.ID}), digestOf([]any{s.Scope.Digest, s.Grant, s.previousReceipt()})}
}
func (d *OrderDesk) current(ref OrderRef) (WorkOrder, uint64, error) {
	var s WorkOrder
	entries, err := os.ReadDir(d.journal.root)
	if err != nil {
		return s, 0, err
	}
	for _, e := range entries {
		if !e.IsDir() || digestOf([]string{d.policy.Project, e.Name()}) != ref.Order {
			continue
		}
		seq, err := d.journal.load(e.Name(), &s)
		if err != nil || s.ID != e.Name() || s.Project != d.policy.Project || s.Stage != "Running" || ref != orderReference(s) || len(s.Grant) == 0 {
			return WorkOrder{}, 0, errors.New("stale grant")
		}
		return s, seq, nil
	}
	return s, 0, errors.New("unknown order reference")
}
func (d *OrderDesk) active(s WorkOrder) error {
	now := time.Now()
	if d.cfg.Orders.Mode != "protected" || !now.Before(s.Expires) || d.checkEnrollment(s) != nil || d.validateInputs(s, now) != nil || s.RiskDigest != d.cfg.RiskPolicySnapshot(d.policy.RiskPolicy).Digest {
		return errors.New("expired or changed authority")
	}
	return evidence.VerifyOrderSeal(s.Scope, "scope", []ed25519.PublicKey{d.journal.pub}, nil)
}
func readyTasks(graph []spec.Task, outputs map[string]string, parallel int) []string {
	var ready []string
	for _, task := range graph {
		if len(ready) >= parallel {
			break
		}
		if outputs[task.ID] != "" || slices.ContainsFunc(task.Depends, func(id string) bool { return outputs[id] == "" }) {
			continue
		}
		ready = append(ready, task.ID)
	}
	return ready
}

func (d *OrderDesk) reserve(ref OrderRef) ([]OrderJob, error) {
	s, seq, err := d.current(ref)
	if err != nil {
		return nil, err
	}
	if err = d.active(s); err != nil {
		return nil, err
	}
	if s.Run.Generation != s.Generation {
		s.Run = orderRun{Generation: s.Generation, Outputs: map[string]string{}, Sizes: map[string]int{}}
	}
	if len(s.Run.Pending) == 0 {
		l := d.policy.Limits
		ready := readyTasks(s.Draft.Graph, s.Run.Outputs, l.Parallel)
		if len(ready) == 0 {
			if len(s.Run.Outputs) != len(s.Draft.Graph) || s.Spent > l.MaxCostMicros-l.VerificationMicros {
				return nil, errors.New("incomplete graph or verification budget exhausted")
			}
			ready = []string{""}
			s.Spent += l.VerificationMicros
		} else {
			remaining := len(s.Draft.Graph) - len(s.Run.Outputs)
			if remaining > l.MaxAttempts-s.Attempts || int64(remaining) > (l.MaxCostMicros-l.VerificationMicros-s.Spent)/l.AttemptMicros {
				return nil, errors.New("attempt or cost limit exhausted")
			}
			s.Attempts += len(ready)
			s.Spent += int64(len(ready)) * l.AttemptMicros
		}
		for _, item := range ready {
			token := digestOf([]any{ref, s.Generation, item, s.Run.Outputs, s.Attempts, s.Spent})
			s.Run.Pending = append(s.Run.Pending, orderLease{OrderJob{ref, token}, item})
		}
		s.Updated = time.Now().UTC()
		if err = d.journal.append(s.ID, seq, "reserve:"+s.Run.Pending[0].Job.Token, s); err != nil {
			return nil, err
		}
	}
	var jobs []OrderJob
	for _, l := range s.Run.Pending {
		jobs = append(jobs, l.Job)
	}
	return jobs, nil
}
func (d *OrderDesk) resolve(job OrderJob) (WorkOrder, string, error) {
	s, _, err := d.current(job.Ref)
	if err != nil {
		return s, "", err
	}
	if err = d.active(s); err != nil {
		return s, "", err
	}
	for _, lease := range s.Run.Pending {
		if s.Run.Generation == s.Generation && lease.Job == job {
			return s, lease.Item, nil
		}
	}
	return s, "", errors.New("unreserved attempt")
}

// An ambiguous crash consumes the reservation. Never run the model twice
// on a redelivered activity even when the previous result is unavailable.
func (d *OrderDesk) claim(job OrderJob) error {
	s, _, err := d.resolve(job)
	if err != nil {
		return err
	}
	dir, err := d.privateDir(s.ID, "claims")
	if err != nil {
		return err
	}
	if err = os.Mkdir(filepath.Join(dir, strings.TrimPrefix(job.Token, "sha256:")), 0700); err != nil {
		return errors.New("attempt already claimed or unavailable")
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
func (d *OrderDesk) hold(ref OrderRef, reason string) error {
	s, seq, err := d.current(ref)
	if err != nil {
		return err
	}
	s.Stage, s.Hold, s.Updated = "Held", reason, time.Now().UTC()
	return d.journal.append(s.ID, seq, fmt.Sprintf("hold:%d", seq), s)
}

const orderExportBytes = 256 << 20

// Reuse only results still bound to this grant and unchanged inputs. A
// replacement package always runs the complete independent verification.
func (s *WorkOrder) repair(items map[string]bool) {
	s.Repairs++
	s.Generation++
	if s.Run.Generation+1 != s.Generation || len(items) == 0 {
		return
	}
	s.Run.Previous = map[string]string{}
	for _, task := range s.Draft.Graph {
		if !items[task.ID] && !slices.ContainsFunc(task.Ancestors, func(id string) bool { return items[id] }) {
			continue
		}
		s.Run.Previous[task.ID] = s.Run.Outputs[task.ID]
		s.Run.OutputBytes -= s.Run.Sizes[task.ID]
		delete(s.Run.Outputs, task.ID)
		delete(s.Run.Sizes, task.ID)
	}
	s.Run.Generation = s.Generation
	s.Run.Pending = nil
}
func (s WorkOrder) failedTasks(results []evidence.OrderResult) map[string]bool {
	items := map[string]bool{}
	for _, r := range results {
		if r.Status != "FAIL" {
			continue
		}
		for _, t := range s.Draft.Graph {
			if slices.Contains(t.Criteria, r.ID) {
				items[t.ID] = true
			}
		}
		for _, f := range s.Feedback {
			if f.ID == r.ID {
				items[f.Item] = true
			}
		}
	}
	return items
}
