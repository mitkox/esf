package factory

import (
	"crypto/ed25519"
	"errors"
	"fmt"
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
	s.Scope = evidence.OrderSeal{}
	s.Grant = nil
	s.Review = ReviewWindow{}
	s.Candidate = evidence.OrderSeal{}
	s.Receipt = evidence.OrderSeal{}
	s.Expires = time.Time{}
}

func (d *OrderDesk) freeze(s *WorkOrder) error {
	p := d.policy
	if len(s.Draft.Graph) == 0 || len(s.Draft.Blockers) > 0 || s.ContextDigest == "" {
		return errors.New("incomplete specification")
	}
	l := p.Limits
	if l.LifetimeSeconds <= 0 || l.LifetimeSeconds > 604800 || l.Parallel < 1 || l.Parallel > 32 || l.MaxAttempts < len(s.Draft.Graph) || l.MaxAttempts > 1000 || l.Repairs < 0 || l.Repairs > 10 || l.AttemptMicros < 1 || l.VerificationMicros < 1 || l.MaxCostMicros <= l.VerificationMicros || int64(len(s.Draft.Graph)) > (l.MaxCostMicros-l.VerificationMicros)/l.AttemptMicros {
		return errors.New("unfunded or unbounded order")
	}
	if len(p.Approvals.Start) == 0 || len(p.Approvals.Final) == 0 || !p.MaxRisk.Valid() || len(p.Approvals.GatewayKey) != ed25519.PublicKeySize || len(p.ReadPublicKey) != ed25519.PublicKeySize {
		return errors.New("missing trust settings or review roles")
	}
	for _, roles := range []map[string]int{p.Approvals.Start, p.Approvals.Final} {
		for role, n := range roles {
			eligible := map[string]bool{}
			for _, person := range p.Approvals.People {
				if person.Teams == "" || person.GitHub == "" || !slices.Contains(person.Roles, role) {
					continue
				}
				self := false
				for _, input := range s.Inputs {
					for _, name := range []string{input.Requester, input.Sponsor} {
						pl := p.Approvals.People[name]
						if pl.Teams == "" || pl.GitHub == "" {
							return errors.New("unlinked source author")
						}
						if pl.Teams == person.Teams || strings.EqualFold(pl.GitHub, person.GitHub) {
							self = true
						}
					}
				}
				if !self {
					eligible[strings.ToLower(person.GitHub)] = true
				}
			}
			if n < 1 || len(eligible) < n {
				return fmt.Errorf("unfillable review role %s", role)
			}
		}
	}
	for _, t := range s.Draft.Graph {
		if _, ok := p.Repositories[t.Repository]; !ok {
			return errors.New("unknown repository")
		}
	}
	for _, repo := range p.Repositories {
		if !slices.Contains(d.cfg.Orders.Repositories, repo.Source) || !pinnedOrderRevision.MatchString(repo.Base) {
			return errors.New("unenrolled repository or mutable base")
		}
		host, err := forge.ProviderRepositoryHost(d.cfg.ForgeConnector.GitHub.APIBaseURL)
		if err != nil {
			return err
		}
		if _, err = forge.ResolveRepositoryIdentity(repo.Source, repo.Slug, host); err != nil || repo.Slug == "" {
			return errors.New("unverified repository mapping")
		}
	}
	for _, f := range s.Feedback {
		if !d.superseded(f.ID) && !d.covered(*s, f) {
			return errors.New("unresolved return condition")
		}
	}
	s.RiskDigest = d.cfg.RiskPolicySnapshot(p.RiskPolicy).Digest
	scope := evidence.OrderScope{OrderID: s.ID, Revision: s.Revision, Supersessions: p.Supersessions, Details: orderJSON(struct {
		Project, Policy, Context, RiskPolicyDigest string
		Inputs                                     map[string]forge.TeamInput
		Draft                                      spec.Draft
		Repositories                               map[string]OrderRepository
		Limits                                     OrderLimits
		Options                                    map[string]string
		Feedback                                   []OrderFeedback
	}{s.Project, s.Policy, s.ContextDigest, s.RiskDigest, s.Inputs, s.Draft, p.Repositories, p.Limits, p.Options, s.Feedback})}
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
	s.Grant = slices.Clone(s.Review.Votes)
	s.Generation++
	s.Stage = "Running"
	s.Expires = time.Now().UTC().Add(time.Duration(d.policy.Limits.LifetimeSeconds) * time.Second)
	s.Attempts, s.Repairs, s.Spent = 0, 0, 0
	s.Hold = ""
	return nil
}
