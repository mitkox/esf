package factory

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/mitkox/esf/internal/evidence"
)

func (d *OrderDesk) checkObservations(a orderAttempt, phases ...string) error {
	p := d.policy.Runtime
	if len(a.Observations) != len(phases) {
		return errors.New("missing phase evidence")
	}
	seen := map[string]bool{}
	for _, phase := range phases {
		o := a.Observations[phase]
		rec := o.Isolation
		id := rec.Report.CubeID
		if seen[id] || id == "" || rec.UID != p.UID || len(rec.Guest) != 3 || len(rec.Report.Observations) != 3 {
			return errors.New("isolation evidence incomplete")
		}
		seen[id] = true
		req := isolationRequest{Version: "esf.order-isolation.v1", CubeID: id, Attempt: rec.Report.Attempt}
		for i, url := range []string{p.ControlURL, d.cfg.Hardening.CanaryURL(), d.cfg.Hardening.MetadataURL()} {
			req.Targets = append(req.Targets, isolationTarget{url, rec.Report.Observations[i].Target.SourcePort})
		}
		if err := rec.verify(orderJSON(rec.isolationProof), p.ObserverKey, req, p.PolicyDigest); err != nil {
			return err
		}
		if err := p.VerifyUsage(o.Usage, id, a.Job.Token+"/"+phase, p.Model, d.limitFor(phase)); err != nil {
			return err
		}
	}
	return nil
}
func (d *OrderDesk) join(ref OrderRef, hashes []string) (bool, error) {
	s, seq, err := d.current(ref)
	if err != nil {
		return false, err
	}
	pending := s.Run.Pending
	if len(hashes) == 0 || len(hashes) != len(pending) || s.Run.Generation != s.Generation || d.active(s) != nil {
		return false, errors.New("stale or partial wave")
	}
	for i, lease := range pending {
		a, err := d.readAttempt(s, hashes[i])
		if err != nil || a.Job != lease.Job {
			return false, errors.New("wrong attempt result")
		}
		if lease.Item == "" {
			if len(pending) != 1 || len(s.Run.Outputs) != len(s.Draft.Graph) {
				return false, errors.New("incomplete assembly")
			}
			if err = d.sealResult(&s, a); err != nil {
				return false, err
			}
			break
		}
		if err = d.checkObservations(a, "agent"); err != nil {
			return false, err
		}
		delta := a.Delta
		task, ok := findOrderTask(s, lease.Item)
		if !ok || !matchesOrderTask(s.Draft.Graph, task, delta) || len(delta.Patch) == 0 || digestOfBytes(delta.Patch) != "sha256:"+delta.PatchSHA256 || len(delta.Paths) == 0 || a.Packet != digestOf(d.packet(s, task, delta.InputTree)) {
			return false, errors.New("invalid attempt manifest")
		}
		if err = s.Run.recordOutput(lease.Item, hashes[i], a.encodedBytes); err != nil {
			return false, err
		}
	}
	s.Run.Pending = nil
	s.Updated = time.Now().UTC()
	return s.Stage != "Running", d.journal.append(s.ID, seq, "join:"+pending[0].Job.Token, s)
}

func (r *orderRun) recordOutput(item, hash string, size int) error {
	if size <= 0 || size > orderExportBytes-r.OutputBytes || r.Outputs[item] != "" {
		return errors.New("duplicate or oversized aggregate attempt")
	}
	r.OutputBytes += size
	r.Sizes[item] = size
	r.Outputs[item] = hash
	return nil
}

func (d *OrderDesk) sealResult(s *WorkOrder, a orderAttempt) error {
	if err := d.checkObservations(a, "builder", "target", "verifier"); err != nil {
		return err
	}
	c := a.Candidate
	var q orderQualification
	if decodeOrder(c.Details, &q) != nil || c.Manifest == nil || q.PackageDigest != c.Manifest["package.bin"] || q.PackageDigest == "" || q.BuilderCubeID != a.Observations["builder"].Isolation.Report.CubeID || q.TargetCubeID != a.Observations["target"].Isolation.Report.CubeID || q.VerifierCubeID != a.Observations["verifier"].Isolation.Report.CubeID {
		return errors.New("unverified qualification")
	}
	var paths []string
	for _, t := range s.Draft.Graph {
		attempt, err := d.readAttempt(*s, s.Run.Outputs[t.ID])
		if err != nil {
			return err
		}
		paths = append(paths, attempt.Delta.Paths...)
		c.Manifest["attempt-"+t.ID+".json"] = s.Run.Outputs[t.ID]
	}
	policy := d.policy
	if q.BuilderDigest != policy.Runtime.Builder.Digest || q.InstallerDigest != policy.Runtime.Installer.Digest || q.VerifierDigest != policy.Runtime.Verifier.Digest {
		return errors.New("qualification tool differs from the grant")
	}
	passed := !slices.ContainsFunc(c.Results, func(r evidence.OrderResult) bool { return r.Status != "PASS" && r.Status != "PENDING_HUMAN" })
	risk := EvaluateRisk(d.cfg.RiskPolicySnapshot(policy.RiskPolicy), RiskFacts{WorkType: policy.WorkType, Scope: s.Project, Environment: policy.Environment, ChangedPaths: paths, VerificationSucceeded: passed})
	finalCount := 0
	for _, n := range policy.Approvals.Final {
		finalCount += n
	}
	admitted := !risk.FailClosed && risk.Tier.Rank() <= policy.MaxRisk.Rank() && risk.RequiredApprovals <= len(s.Grant) && risk.RequiredApprovals <= finalCount
	audit, err := json.Marshal(struct {
		PolicyAdmitted bool
		Risk           RiskDecision
		Grant          []OrderVote
		Qualification  map[string]orderObservation
		ReservedMicros int64
	}{admitted, risk, s.Grant, a.Observations, s.Spent})
	if err != nil {
		return err
	}
	hash, err := d.storeBlob(s.ID, audit)
	if err != nil {
		return err
	}
	c.Manifest["execution.json"] = hash
	c.ScopeDigest, c.Generation, c.PreviousReceipt = s.Scope.Digest, s.Generation, s.previousReceipt()
	c.Returns = nil
	for _, f := range s.Feedback {
		c.Returns = append(c.Returns, feedbackCondition(f))
	}
	seal, err := evidence.SealOrder("candidate", c, d.journal.key)
	if err != nil {
		return err
	}
	s.Candidate = seal
	b, err := d.bundle(*s)
	if err != nil {
		return err
	}
	verdict, err := evidence.VerifyOrder(b, d.verification(*s))
	if err != nil {
		return err
	}
	switch {
	case passed && !admitted:
		s.Stage, s.Hold = "Held", "Changed paths require a new risk authorization"
	case verdict.MachineReady && verdict.Complete && verdict.Trusted && verdict.Integrity:
		s.Stage = "ArtifactReady"
	case verdict.Complete && s.Repairs < policy.Limits.Repairs && slices.ContainsFunc(c.Results, func(r evidence.OrderResult) bool { return r.Status == "FAIL" }):
		s.Prior = append(s.Prior, seal)
		s.Candidate = evidence.OrderSeal{}
		s.repair(s.failedTasks(c.Results))
	default:
		s.Stage, s.Hold = "Held", "Missing measurements, inconclusive checks or exhausted repair limit"
	}
	return nil
}
