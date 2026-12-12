package factory

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/spec"
)

var pinnedOrderRevision = regexp.MustCompile("^[a-f0-9]{40}$")

func (s *WorkOrder) resetDraft() {
	s.Stage = "Draft"
	s.Run = orderRun{}
	s.Draft = spec.Draft{}
	s.ContextDigest = ""
	s.Choices = nil
	s.ChoiceDigests = nil
	s.RiskDigest = ""
	s.Scope = evidence.OrderSeal{}
	s.Grant = nil
	s.Review = ReviewWindow{}
	s.Candidate = evidence.OrderSeal{}
	s.Receipt = evidence.OrderSeal{}
	s.Expires = time.Time{}
}

// Fill each slot with a distinct principal. A person already assigned to
// another role can move if a different reviewer can take that seat.
func (cfg OrderApprovals) canFill(s WorkOrder, roles map[string]int) bool {
	eligible := map[string][]string{}
	for name, id := range cfg.reviewers(s) {
		for _, role := range cfg.People[name].Roles {
			eligible[role] = append(eligible[role], id)
		}
	}
	assigned := map[string]string{}
	var fill func(string, map[string]bool) bool
	fill = func(role string, visited map[string]bool) bool {
		if visited[role] {
			return false
		}
		visited[role] = true
		for _, id := range eligible[role] {
			if old, ok := assigned[id]; !ok || fill(old, visited) {
				assigned[id] = role
				return true
			}
		}
		return false
	}
	for role, n := range roles {
		if strings.TrimSpace(role) == "" || n < 1 || n > len(eligible[role]) {
			return false
		}
		for range n {
			if !fill(role, map[string]bool{}) {
				return false
			}
		}
	}
	return true
}

func (d *OrderDesk) checkEnrollment(s WorkOrder) error {
	if len(d.policy.Repositories) == 0 {
		return errors.New("no enrolled repositories")
	}
	for _, t := range s.Draft.Graph {
		if _, ok := d.policy.Repositories[t.Repository]; !ok {
			return errors.New("unknown repository")
		}
	}
	host, err := forge.ProviderRepositoryHost(d.cfg.ForgeConnector.GitHub.APIBaseURL)
	if err != nil {
		return err
	}
	for _, repo := range d.policy.Repositories {
		if !slices.Contains(d.cfg.Orders.Repositories, repo.Source) || !pinnedOrderRevision.MatchString(repo.Base) {
			return errors.New("unenrolled repository or mutable base")
		}
		if _, err = forge.ResolveRepositoryIdentity(repo.Source, repo.Slug, host); err != nil || repo.Slug == "" {
			return errors.New("unverified repository mapping")
		}
	}
	return nil
}

type returnedCheck struct {
	ID         string
	Definition spec.Check
}

func feedbackCheck(checks map[string]spec.Check, f OrderFeedback) (returnedCheck, bool) {
	if f.ManualRole == "" {
		c, ok := checks[f.Check]
		return returnedCheck{f.Check, c}, ok
	}
	for _, id := range slices.Sorted(maps.Keys(checks)) {
		c := checks[id]
		if c.ManualRole == f.ManualRole && c.Rubric == f.Rubric && c.ReturnFor == f.Criterion {
			return returnedCheck{id, c}, true
		}
	}
	return returnedCheck{}, false
}

type orderScopeDetails struct {
	Harness, Model, AgentDigest, HarnessDigest     string
	BuilderDigest, InstallerDigest, VerifierDigest string
	Project, Policy, Context, RiskPolicyDigest     string
	Inputs                                         map[string]forge.TeamInput
	Draft                                          spec.Draft
	Repositories                                   map[string]OrderRepository
	Limits                                         OrderLimits
	Options                                        map[string]string
	Feedback                                       []OrderFeedback
	Checks                                         map[string]spec.Check
	MaxRisk                                        RiskTier
}

func (d *OrderDesk) freeze(s *WorkOrder) error {
	p := d.policy
	if len(s.Draft.Graph) == 0 || len(s.Draft.Blockers) > 0 || s.ContextDigest == "" {
		return errors.New("incomplete specification")
	}
	if !orderName.MatchString(p.Runtime.Harness) || p.Runtime.Model == "" || !evidenceDigestShapePattern.MatchString(p.Runtime.AgentDigest) || !evidenceDigestShapePattern.MatchString(p.Runtime.HarnessDigest) {
		return errors.New("missing protected agent pin")
	}
	for _, program := range []OrderProgram{p.Runtime.Builder, p.Runtime.Installer, p.Runtime.Verifier} {
		if !evidenceDigestShapePattern.MatchString(program.Digest) {
			return errors.New("unapproved qualification tool")
		}
	}
	l := p.Limits
	if l.LifetimeSeconds <= 0 || l.LifetimeSeconds > 604800 || l.Parallel < 1 || l.Parallel > 32 || l.MaxAttempts < len(s.Draft.Graph) || l.MaxAttempts > 1000 || l.Repairs < 0 || l.Repairs > 10 || l.AttemptMicros < 1 || d.limitFor("verifier") < 1 || l.MaxCostMicros <= l.VerificationMicros || int64(len(s.Draft.Graph)) > (l.MaxCostMicros-l.VerificationMicros)/l.AttemptMicros {
		return errors.New("unfunded or unbounded order")
	}
	if len(p.Approvals.Start) == 0 || len(p.Approvals.Final) == 0 || !p.MaxRisk.Valid() || len(p.Approvals.GatewayKey) != ed25519.PublicKeySize || len(p.ReadPublicKey) != ed25519.PublicKeySize {
		return errors.New("missing trust settings or review roles")
	}
	if !p.Approvals.canFill(*s, p.Approvals.Start) || !p.Approvals.canFill(*s, p.Approvals.Final) {
		return errors.New("review roles require distinct eligible people")
	}
	if err := d.checkEnrollment(*s); err != nil {
		return err
	}
	for _, q := range s.Draft.Questions {
		if s.ChoiceDigests[q.ID] != digestOf(q) || s.Choices[q.ID] != s.Draft.Choices[q.ID] || !slices.Contains(q.Choices, s.Choices[q.ID]) {
			return errors.New("question changed since owner resolution")
		}
	}
	if err := d.validateSupersessions(*s); err != nil {
		return err
	}
	for _, f := range s.Feedback {
		if slices.ContainsFunc(s.Draft.Criteria, func(c spec.Criterion) bool { return c.ID == f.ID }) {
			return errors.New("criterion reuses a reserved feedback ID")
		}
		if d.superseded(*s, f.ID) {
			continue
		}
		if !d.covered(*s, f) {
			return errors.New("unresolved return condition")
		}
		check, ok := feedbackCheck(p.Catalog.Checks, f)
		if prior, recorded := s.ReturnedChecks[f.ID]; !ok || recorded && prior != check {
			return errors.New("returned check changed without supersession")
		}
	}
	risk := d.cfg.RiskPolicySnapshot(p.RiskPolicy)
	if _, err := d.approvalFloor(risk); err != nil {
		return err
	}
	s.RiskDigest = risk.Digest
	scope := evidence.OrderScope{OrderID: s.ID, Revision: s.Revision, Supersessions: d.supersessions(*s), Details: orderJSON(orderScopeDetails{
		Harness: p.Runtime.Harness, Model: p.Runtime.Model, AgentDigest: p.Runtime.AgentDigest, HarnessDigest: p.Runtime.HarnessDigest,
		BuilderDigest: p.Runtime.Builder.Digest, InstallerDigest: p.Runtime.Installer.Digest, VerifierDigest: p.Runtime.Verifier.Digest,
		Project: s.Project, Policy: s.Policy, Context: s.ContextDigest, RiskPolicyDigest: s.RiskDigest, Inputs: s.Inputs, Draft: s.Draft,
		Repositories: p.Repositories, Limits: p.Limits, Options: p.Options, Feedback: s.Feedback, Checks: p.Catalog.Checks, MaxRisk: p.MaxRisk,
	})}
	for _, r := range s.Draft.Criteria {
		c := p.Catalog.Checks[r.Check]
		if err := d.validateCheck(c); err != nil {
			return fmt.Errorf("%s: %w", r.ID, err)
		}
		scope.Criteria = append(scope.Criteria, evidence.OrderCondition{ID: r.ID, Manual: c.ManualRole != "", Details: orderJSON(r)})
	}
	seal, err := evidence.SealOrder("scope", scope, d.journal.key)
	if err != nil {
		return err
	}
	s.Scope = seal
	return nil
}
func (d *OrderDesk) validateCheck(c spec.Check) error {
	if c.ManualRole != "" {
		if d.policy.Approvals.Final[c.ManualRole] < 1 || c.Rubric == "" {
			return errors.New("unassigned manual rubric")
		}
	} else if !evidenceDigestShapePattern.MatchString(c.ToolDigest) || !evidenceDigestShapePattern.MatchString(c.FixtureDigest) || c.ToolDigest != d.policy.Runtime.Verifier.Digest {
		return errors.New("unpinned verification tool or fixture")
	}
	return nil
}

func (d *OrderDesk) begin(s *WorkOrder) error {
	if err := evidence.VerifyOrderSeal(s.Scope, "scope", []ed25519.PublicKey{d.journal.pub}, nil); err != nil {
		return err
	}
	if err := d.validateInputs(*s, time.Now()); err != nil {
		return err
	}
	risk := d.cfg.RiskPolicySnapshot(d.policy.RiskPolicy)
	required, err := d.approvalFloor(risk)
	if err != nil || risk.Digest != s.RiskDigest || len(s.Review.Votes) < required {
		return errors.New("insufficient approval for current risk")
	}
	now := time.Now().UTC()
	expires := now.Add(time.Duration(d.policy.Limits.LifetimeSeconds) * time.Second)
	for _, v := range s.Review.Votes {
		if !v.current(now, risk.Policy.ApprovalLifetime.Std()) {
			return errors.New("approval expired before execution")
		}
		if until := v.Event.ConfirmedAt.Add(risk.Policy.ApprovalLifetime.Std()); until.Before(expires) {
			expires = until
		}
	}
	s.Grant = slices.Clone(s.Review.Votes)
	s.Generation++
	s.Stage = "Running"
	s.Expires = expires
	s.Attempts, s.Repairs, s.Spent = 0, 0, 0
	s.Hold = ""
	return nil
}
