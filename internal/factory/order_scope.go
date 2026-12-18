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
	if len(p.Approvals.Start) == 0 || len(p.Approvals.Final) == 0 || !p.MaxRisk.Valid() ||
		len(p.Approvals.GatewayKey) != ed25519.PublicKeySize || len(p.ReadPublicKey) != ed25519.PublicKeySize ||
		(len(p.Approvals.DecisionKey) != 0 && len(p.Approvals.DecisionKey) != ed25519.PublicKeySize) {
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

// validateV2Envelope confines a caller-supplied operator envelope to the
// enrolled repositories, trusted check families, limits, budget and risk the
// operator policy permits. It then seals the exact envelope for the proposal.
func (d *V2Desk) validateV2Envelope(env *spec.V2Envelope, evidence spec.V2Evidence) error {
	if env == nil {
		return errors.New("missing V2 operator envelope")
	}
	env.Schema = spec.V2EnvelopeSchema
	if env.Project == "" {
		env.Project = d.policy.Project
	}
	if env.Project != d.policy.Project {
		return errors.New("V2 envelope names another project")
	}
	if d.profile != nil {
		expected, profileErr := d.profile.Envelope()
		if profileErr != nil {
			return fmt.Errorf("V2 profile envelope: %w", profileErr)
		}
		base := *env
		base.Schema, base.Project, base.Digest = expected.Schema, expected.Project, ""
		want := expected
		want.Digest = ""
		if digestOf(base) != digestOf(want) {
			return errors.New("V2 envelope differs from the authorized profile")
		}
	}
	if err := spec.ValidateV2Envelope(*env); err != nil {
		return fmt.Errorf("V2 envelope: %w", err)
	}
	for _, name := range slices.Sorted(maps.Keys(env.Repositories)) {
		repo := env.Repositories[name]
		pinned, ok := d.policy.Repositories[name]
		if !ok {
			return fmt.Errorf("V2 envelope repository %q is not enrolled", name)
		}
		if !pinnedOrderRevision.MatchString(pinned.Base) || repo.Base != pinned.Base {
			return fmt.Errorf("V2 envelope repository %q is not pinned to the operator base", name)
		}
		if !slices.Contains(d.cfg.Orders.Repositories, pinned.Source) {
			return fmt.Errorf("V2 envelope repository %q is not enrolled for orders", name)
		}
		if revision, ok := evidence.Repositories[name]; !ok || revision != repo.Base {
			return fmt.Errorf("V2 envelope repository %q is not discovered at its pinned base", name)
		}
	}
	limits := d.policy.Limits
	if limits.Parallel < 1 || limits.MaxAttempts < 1 || limits.MaxCostMicros < 1 ||
		limits.AttemptMicros < 1 || limits.VerificationMicros < 1 ||
		env.Limits.Parallel > limits.Parallel || env.Limits.MaxTasks > limits.MaxAttempts ||
		env.Limits.MaxAttempts > limits.MaxAttempts || env.Limits.Repairs > limits.Repairs ||
		env.Limits.LifetimeSeconds > limits.LifetimeSeconds ||
		env.Limits.AttemptMicros > limits.AttemptMicros ||
		env.Limits.VerificationMicros > limits.VerificationMicros ||
		env.Limits.MaxCostMicros > limits.MaxCostMicros {
		return errors.New("V2 envelope exceeds the operator limits")
	}
	budget, err := d.BudgetPolicy()
	if err != nil {
		return err
	}
	if env.Budget.PlanningMicros > budget.Phases[V2PhasePlanning] ||
		env.Budget.AttemptMicros > budget.Phases[V2PhaseAttempt] ||
		env.Budget.VerificationMicros > budget.Phases[V2PhaseVerification] ||
		env.Budget.RepairMicros > budget.Phases[V2PhaseRepair] ||
		env.Budget.TrialMicros > budget.Phases[V2PhaseTrial] ||
		env.Budget.TotalMicros > budget.orderCeiling() {
		return errors.New("V2 envelope budget exceeds the operator phase ceilings")
	}
	for rank, name := range env.Risk.Tiers {
		tier := RiskTier(name)
		if !tier.Valid() || tier.Rank() != rank {
			return errors.New("V2 envelope risk ladder is not the operator ladder")
		}
	}
	tier := RiskTier(env.Risk.Max)
	if !tier.Valid() || !d.policy.MaxRisk.Valid() || tier.Rank() > d.policy.MaxRisk.Rank() {
		return errors.New("V2 envelope risk exceeds the operator ceiling")
	}
	for _, name := range slices.Sorted(maps.Keys(env.Checks)) {
		family := env.Checks[name]
		checks := d.v2FamilyChecks(name)
		if len(checks) != 1 {
			return fmt.Errorf("check family %q has %d operator bindings", name, len(checks))
		}
		check := checks[0]
		if family.Manual != (check.ManualRole != "") || family.ManualRole != check.ManualRole || family.Mandatory != check.Mandatory {
			return fmt.Errorf("check family %q does not match the operator catalog", name)
		}
		if family.Manual {
			if strings.TrimSpace(check.Rubric) == "" {
				return fmt.Errorf("manual check family %q has no operator rubric", name)
			}
			if _, ok := env.Roles[family.ManualRole]; !ok {
				return fmt.Errorf("manual check family %q needs required role %q", name, family.ManualRole)
			}
			continue
		}
		if !evidenceDigestShapePattern.MatchString(check.FixtureDigest) || check.ToolDigest != d.v2VerifierDigest() ||
			!evidenceDigestShapePattern.MatchString(check.ToolDigest) {
			return fmt.Errorf("check family %q has no trusted pinned fixture and verifier", name)
		}
	}
	provided := env.Digest
	env.Seal()
	if provided != "" && provided != env.Digest {
		return errors.New("V2 envelope changed after sealing")
	}
	return nil
}

func (d *V2Desk) v2FamilyChecks(family string) []spec.Check {
	var checks []spec.Check
	for _, name := range slices.Sorted(maps.Keys(d.policy.Catalog.Checks)) {
		check := d.policy.Catalog.Checks[name]
		owner := check.Family
		if owner == "" {
			owner = name
		}
		if owner == family {
			checks = append(checks, check)
		}
	}
	return checks
}

// validateV2CheckBindings refuses any resolved binding that differs from the
// operator catalog, so a resolver cannot widen or weaken a trusted check.
func (d *V2Desk) validateV2CheckBindings(env spec.V2Envelope, checks map[string]spec.V2CheckBinding) error {
	for _, example := range slices.Sorted(maps.Keys(checks)) {
		binding := checks[example]
		family, ok := env.Checks[binding.Family]
		if !ok {
			return fmt.Errorf("example %q binds an unapproved check family", example)
		}
		matched := d.v2FamilyChecks(binding.Family)
		if len(matched) != 1 {
			return fmt.Errorf("check family %q has %d operator bindings", binding.Family, len(matched))
		}
		check := matched[0]
		if binding.PublicExpected != check.PublicExpected || binding.Expected != check.Expected ||
			binding.Unit != check.Unit || binding.Mandatory != check.Mandatory ||
			binding.ManualRole != check.ManualRole || binding.Rubric != check.Rubric ||
			binding.FixtureDigest != check.FixtureDigest || binding.ToolDigest != check.ToolDigest ||
			binding.Measure != family.Measure {
			return fmt.Errorf("example %q: check binding does not match the operator catalog", example)
		}
		if binding.ManualRole == "" && binding.ToolDigest != d.v2VerifierDigest() {
			return fmt.Errorf("example %q: check binding uses an unapproved verifier", example)
		}
	}
	return nil
}

// v2CatalogCheckResolver binds a V2 check family to exactly one trusted
// operator catalog entry. It never reads planner-provided expected results and
// never selects an executable.
type v2CatalogCheckResolver struct {
	env    spec.V2Envelope
	checks map[string]spec.Check
}

func newV2CatalogCheckResolver(env spec.V2Envelope, checks map[string]spec.Check) v2CatalogCheckResolver {
	return v2CatalogCheckResolver{env: env, checks: checks}
}

func (r v2CatalogCheckResolver) ResolveV2Check(request spec.V2CheckRequest) (spec.V2CheckBinding, error) {
	var matched []spec.Check
	for _, name := range slices.Sorted(maps.Keys(r.checks)) {
		check := r.checks[name]
		owner := check.Family
		if owner == "" {
			owner = name
		}
		if owner == request.Family {
			matched = append(matched, check)
		}
	}
	if len(matched) != 1 {
		return spec.V2CheckBinding{}, fmt.Errorf("check family %q has %d operator bindings", request.Family, len(matched))
	}
	check := matched[0]
	family := r.env.Checks[request.Family]
	return spec.V2CheckBinding{
		Family: request.Family, Parameters: maps.Clone(request.Parameters),
		PublicExpected: check.PublicExpected, Expected: check.Expected, Unit: check.Unit,
		Measure: family.Measure, FixtureDigest: check.FixtureDigest, ToolDigest: check.ToolDigest,
		Mandatory: check.Mandatory, ManualRole: check.ManualRole, Rubric: check.Rubric,
	}, nil
}
