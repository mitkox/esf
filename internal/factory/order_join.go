package factory

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/spec"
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

// ── V2 combined-change risk seam ────────────────────────────────────────────
//
// Qualification owns installation and product checks. It calls V2JoinEvidence to obtain
// the combined captured change and V2JoinRisk to repeat the captured-path risk
// decision on the whole assembly. The risk decision never reads ChecksPassed:
// a failed product check cannot relax the path ceiling, and a passing one
// cannot admit a change above the grant.

// V2JoinEvidence is the combined captured change for one order generation.
type V2JoinEvidence struct {
	Schema        string         `json:"schema"`
	Order         string         `json:"order"`
	Grant         string         `json:"grant"`
	ScopeDigest   string         `json:"scope_digest"`
	PolicyDigest  string         `json:"policy_digest"`
	Generation    uint64         `json:"generation"`
	ScopeRevision uint64         `json:"scope_revision"`
	Tasks         []V2TaskOutput `json:"tasks,omitempty"`
	Paths         []string       `json:"paths,omitempty"`
	// ChecksPassed is recorded for qualification's contractual evidence. V2JoinRisk
	// deliberately never reads it.
	ChecksPassed bool `json:"checks_passed"`
}

// V2JoinEvidence collects every credited task and the cumulative captured
// paths for the current generation.
func (d *V2Desk) V2JoinEvidence(id string) (V2JoinEvidence, error) {
	order, _, err := d.Load(id)
	if err != nil {
		return V2JoinEvidence{}, err
	}
	proposal, err := v2AttemptProposal(order)
	if err != nil {
		return V2JoinEvidence{}, err
	}
	grant, err := v2CurrentGrant(order, d.Now())
	if err != nil {
		return V2JoinEvidence{}, err
	}
	state, err := v2ExecutionState(&order)
	if err != nil {
		return V2JoinEvidence{}, err
	}
	evidence := V2JoinEvidence{
		Schema: "esf/order/join/v2", Order: order.ID, Grant: grant.ID,
		ScopeDigest: proposal.Frozen.Digest, PolicyDigest: digestOf(d.policy),
		Generation: order.Generation, ScopeRevision: grant.ScopeRevision,
	}
	var paths []string
	for _, output := range state.Outputs {
		evidence.Tasks = append(evidence.Tasks, output)
		paths = append(paths, output.Paths...)
	}
	slices.SortFunc(evidence.Tasks, func(a, b V2TaskOutput) int { return strings.Compare(a.Task, b.Task) })
	evidence.Paths = normalizedChangedPaths(paths)
	return evidence, nil
}

// V2JoinRisk repeats the captured-path risk decision on the combined change. It
// returns a hold when the tier or required votes exceed the frozen grant, and
// it does so even when the product check failed. V1 sealResult is unchanged.
func (d *V2Desk) V2JoinRisk(evidence V2JoinEvidence) (V2RiskAdmission, error) {
	order, _, err := d.Load(evidence.Order)
	if err != nil {
		return V2RiskAdmission{}, err
	}
	proposal, err := v2AttemptProposal(order)
	if err != nil {
		return V2RiskAdmission{}, err
	}
	grant, err := v2CurrentGrant(order, d.Now())
	if err != nil {
		return V2RiskAdmission{}, err
	}
	if evidence.ScopeDigest != proposal.Frozen.Digest || evidence.Generation != order.Generation ||
		evidence.Grant != grant.ID || evidence.PolicyDigest != digestOf(d.policy) {
		return V2RiskAdmission{}, errors.New("stale V2 join evidence")
	}
	riskGrant, err := v2RiskGrantOf(proposal)
	if err != nil {
		return V2RiskAdmission{}, err
	}
	return V2EvaluateCapturedRisk(d.cfg.RiskPolicySnapshot(d.policy.RiskPolicy), d.policy.WorkType, d.policy.Project, d.policy.Environment, evidence.Paths, riskGrant), nil
}

// ── V2 reuse carry seam (U9 reauthorization → U8 execution) ─────────────────
//
// A scope change starts a new authorization generation. U8 discards an
// execution record from another generation so an old lease cannot leak into the
// new grant. U9 therefore carries only outputs it has proven equivalent (and
// signed a reuse record for) into the new generation here. The cumulative spend
// ledger is preserved; no attempt is admitted and no second charge is booked.

// v2CarryOutput writes one proven-equivalent confirmed output into the current
// authorization generation.
func v2CarryOutput(state *V2ExecutionState, order V2Order, grant V2Grant, frozen spec.V2Frozen, output V2TaskOutput, task spec.V2Task) error {
	if state.Schema != v2ExecutionSchema {
		return errors.New("invalid V2 execution state")
	}
	if state.Generation != order.Generation {
		// Keep the project's cumulative attempt ledger; retire the old
		// generation's attempts and outputs that were not proven reusable.
		*state = V2ExecutionState{
			Schema: v2ExecutionSchema, Order: order.ID, Generation: order.Generation,
			Spend:       state.Spend,
			Attempts:    map[string]V2Attempt{},
			Outputs:     map[string]V2TaskOutput{},
			Generations: map[string]uint64{},
			Failures:    map[string][]V2SanitizedFailure{},
			Guidance:    map[string][]string{},
			Samples:     map[string]V2SampleRecord{},
		}
	}
	state.Order, state.Grant, state.ScopeDigest, state.ScopeRevision = order.ID, grant.ID, frozen.Digest, grant.ScopeRevision
	generation := state.Generations[task.ID]
	if generation == 0 {
		generation = 1
	}
	state.Generations[task.ID] = generation
	if existing, ok := state.Outputs[task.ID]; ok {
		if v2OutputDigest(existing) != v2OutputDigest(output) {
			return errors.New("V2 reuse conflicts with a confirmed output")
		}
		return nil
	}
	state.Outputs[task.ID] = output
	return nil
}
