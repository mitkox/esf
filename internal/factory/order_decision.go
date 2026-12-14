package factory

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/forge"
)

type OrderRepository struct{ Source, Base, Slug string }
type OrderLimits struct {
	LifetimeSeconds, Parallel, Repairs, MaxAttempts  int
	MaxCostMicros, AttemptMicros, VerificationMicros int64
}
type OrderApprovals struct {
	GatewayKey []byte
	// DecisionKey is the optional gateway public key pinned for the V2 decision
	// purpose. When unset, V2 falls back to GatewayKey. The gateway's private
	// keys never enter ESF.
	DecisionKey                      []byte
	ProofSocket                      string
	Tenant, Conversation, ReviewPath string
	People                           map[string]OrderPerson
	Start, Final                     map[string]int
}
type OrderPerson struct {
	Teams, GitHub string
	Roles         []string
}
type OrderAuthority interface {
	ReadPermission(context.Context, forge.PermissionQuery) (forge.PermissionFact, error)
}
type OrderFeedback struct {
	ID, Text, Option, Check, Criterion, Item, ManualRole, Rubric string
}
type OrderAnswer struct {
	Question, Choice, Reason string
	Answers                  map[string]bool
	Feedback                 []OrderFeedback
}
type OrderVote struct {
	Event       chat.OrderEvent
	Content     OrderAnswer
	Facts       []forge.PermissionFact
	Checked     time.Time
	ProofAccess string
}
type ReviewWindow struct {
	Pending map[string]chat.OrderChallenge
	Votes   []OrderVote
}

// Collapse aliases across both providers before excluding every source's
// requester and sponsor. A missing author mapping makes the entire set unsafe.
func (cfg OrderApprovals) reviewers(s WorkOrder) map[string]string {
	links := map[string]string{}
	root := func(id string) string {
		for links[id] != "" {
			id = links[id]
		}
		return id
	}
	names := map[string]string{}
	for name, p := range cfg.People {
		if p.GitHub == "" || p.Teams == "" || name == "" || strings.TrimSpace(p.GitHub) != p.GitHub || strings.TrimSpace(p.Teams) != p.Teams || strings.TrimSpace(name) != name {
			continue
		}
		gh := "gh:" + strings.ToLower(p.GitHub)
		teams := "teams:" + strings.ToLower(p.Teams)
		if a, b := root(gh), root(teams); a != b {
			links[a] = b
		}
		names[name] = gh
	}
	excluded := map[string]bool{}
	for _, src := range s.Inputs {
		for _, id := range []string{src.Requester, src.Sponsor} {
			if names[id] == "" {
				return nil
			}
			excluded[root(names[id])] = true
		}
	}
	for name, gh := range names {
		id := root(gh)
		if excluded[id] {
			delete(names, name)
		} else {
			names[name] = id
		}
	}
	return names
}

func (d *OrderDesk) permission(ctx context.Context, a OrderAuthority, s WorkOrder, name, role string) ([]forge.PermissionFact, error) {
	person := d.policy.Approvals.People[name]
	if a == nil || d.policy.Approvals.reviewers(s)[name] == "" || !slices.Contains(person.Roles, role) || len(d.policy.Repositories) == 0 {
		return nil, errors.New("unlinked or ineligible human")
	}
	risk := d.cfg.RiskPolicySnapshot(d.policy.RiskPolicy)
	minimum, err := forge.ParseRepositoryPermission(d.cfg.ForgeConnector.GitHub.RepositoryPermission)
	if err != nil || risk.failClosedReason() != "" {
		return nil, errors.New("invalid work order permission policy")
	}
	for _, floor := range []string{forge.PermissionWrite, risk.Policy.RequiredPermission} {
		if !forge.MeetsRepositoryPermission(minimum, floor) {
			minimum = floor
		}
	}
	var facts []forge.PermissionFact
	for _, id := range slices.Sorted(maps.Keys(d.policy.Repositories)) {
		repo := d.policy.Repositories[id]
		fact, err := a.ReadPermission(ctx, forge.PermissionQuery{Repository: repo.Slug, Actor: person.GitHub, MinimumPermission: minimum})
		if err != nil || !fact.Verified || !fact.MeetsRequirement || fact.AccountType != "User" || fact.Repository != repo.Slug || fact.Provider != forge.ProviderGitHub || !strings.EqualFold(fact.Actor, person.GitHub) || !forge.MeetsRepositoryPermission(fact.Permission, minimum) {
			return nil, errors.New("current human permission not established")
		}
		facts = append(facts, fact)
	}
	return facts, nil
}

func (d *OrderDesk) decisionSubject(s WorkOrder) (stage, subject string, roles map[string]int, err error) {
	switch s.Stage {
	case "Draft":
		if len(s.Draft.Questions) > 0 {
			return "draft", orderSubject(s), d.policy.Approvals.Start, nil
		}
	case "SpecReview":
		return "spec", s.Scope.Digest, d.policy.Approvals.Start, nil
	case "ArtifactReady":
		return "review", s.Candidate.Digest, d.policy.Approvals.Final, nil
	}
	return "", "", nil, errors.New("no actionable review")
}

func (d *OrderDesk) reviewable(s WorkOrder) error {
	if err := d.reviewPolicy(s); err != nil {
		return err
	}
	if s.Stage == "ArtifactReady" {
		return d.verifyCandidate(s)
	}
	return nil
}
func (d *OrderDesk) reviewPolicy(s WorkOrder) error {
	if d.cfg.Orders.Mode != "protected" {
		return errors.New("protected work disabled")
	}
	if err := d.validateInputs(s, time.Now()); err != nil {
		return err
	}
	risk := d.cfg.RiskPolicySnapshot(d.policy.RiskPolicy)
	if risk.failClosedReason() != "" || s.Stage != "Draft" && s.RiskDigest != risk.Digest {
		return errors.New("unavailable or changed work order risk policy")
	}
	if s.Stage != "Draft" {
		if _, err := d.approvalFloor(risk); err != nil {
			return err
		}
	}
	if err := d.checkEnrollment(s); err != nil {
		return err
	}
	if s.Stage == "ArtifactReady" && !time.Now().Before(s.Expires) {
		return errors.New("grant expired")
	}
	return nil
}

// Issue records a separate action per actor and role. Renewals replace the
// prior challenge atomically without changing the subject.
func (d *OrderDesk) Issue(ctx context.Context, a OrderAuthority, id, reviewer, role string, answer OrderAnswer) (chat.OrderChallenge, error) {
	var s WorkOrder
	var empty chat.OrderChallenge
	seq, err := d.journal.load(id, &s)
	if err != nil {
		return empty, err
	}
	if err = d.reviewable(s); err != nil {
		return empty, err
	}
	stage, subject, roles, err := d.decisionSubject(s)
	if err != nil || roles[role] < 1 {
		return empty, errors.New("review role not requested")
	}
	if stage == "draft" {
		if _, err = d.resolution(s, reviewer, answer); err != nil {
			return empty, err
		}
	}
	if _, err = d.permission(ctx, a, s, reviewer, role); err != nil {
		return empty, err
	}
	if _, err = d.proofAccess(ctx, a, s, reviewer, role); err != nil {
		return empty, err
	}
	cfg := d.policy.Approvals
	person := cfg.People[reviewer]
	b := chat.OrderBinding{OrderID: id, Scope: s.Project, Stage: stage, Revision: s.Revision, Generation: s.Generation, SubjectDigest: subject, ContentDigest: digestOf(answer), PolicyDigest: s.Policy, TenantID: cfg.Tenant, ConversationID: cfg.Conversation, UserID: person.Teams, Reviewer: reviewer, Role: role}
	c, err := chat.NewOrderChallenge(b, time.Now(), chat.DefaultCardExpiry, d.journal.key)
	if err != nil {
		return empty, err
	}
	if s.Review.Pending == nil {
		s.Review.Pending = map[string]chat.OrderChallenge{}
	}
	s.Review.Pending[digestOf([]string{reviewer, role})] = c
	s.Updated = c.IssuedAt
	if err = d.journal.append(id, seq, "issue:"+c.Nonce, s); err != nil {
		return empty, err
	}
	return c, nil
}

type OrderResponse struct {
	Event   chat.OrderEvent
	Content OrderAnswer
}

func (d *OrderDesk) Decide(ctx context.Context, a OrderAuthority, id string, res OrderResponse) (string, error) {
	var s WorkOrder
	seq, err := d.journal.load(id, &s)
	if err != nil {
		return "", err
	}
	if err = d.reviewable(s); err != nil {
		return "", err
	}
	stage, subject, roles, err := d.decisionSubject(s)
	if err != nil {
		return "", err
	}
	b := res.Event.Challenge.Binding
	index := digestOf([]string{b.Reviewer, b.Role})
	expected := s.Review.Pending[index]
	now := time.Now().UTC()
	cfg := d.policy.Approvals
	if err = chat.VerifyOrderEvent(res.Event, expected, d.journal.pub, ed25519.PublicKey(cfg.GatewayKey), now, chat.DefaultReplayWindow); err != nil {
		return "", err
	}
	if b.OrderID != id || b.Stage != stage || b.SubjectDigest != subject || b.PolicyDigest != s.Policy || b.ContentDigest != digestOf(res.Content) || b.Scope != s.Project || b.Revision != s.Revision || b.Generation != s.Generation || b.UserID != cfg.People[b.Reviewer].Teams || roles[b.Role] < 1 {
		return "", errors.New("stale or changed decision")
	}
	delete(s.Review.Pending, index)
	vote := OrderVote{Event: res.Event, Content: res.Content}
	// Quorum checks the new vote and all retained votes together.
	if res.Event.Verdict != "authorize" && res.Event.Verdict != "attest" {
		if err = d.checkVote(ctx, a, s, &vote); err != nil {
			return "", err
		}
	}
	s.Updated = now
	switch res.Event.Verdict {
	case "resolve":
		questionDigest, err := d.resolution(s, b.Reviewer, res.Content)
		if err != nil {
			return "", err
		}
		if s.Choices == nil {
			s.Choices = map[string]string{}
		}
		if s.ChoiceDigests == nil {
			s.ChoiceDigests = map[string]string{}
		}
		s.ChoiceDigests[res.Content.Question] = questionDigest
		s.Choices[res.Content.Question] = res.Content.Choice
		s.Draft.Questions = nil
	case "revise":
		s.resetDraft()
	case "decline":
		s.Stage = "Rejected"
	case "reject", "return":
		if err = d.disposition(&s, []OrderVote{vote}, res.Event.Verdict); err != nil {
			return "", err
		}
		for _, f := range vote.Content.Feedback {
			if check, ok := feedbackCheck(d.policy.Catalog.Checks, f); ok {
				if s.ReturnedChecks == nil {
					s.ReturnedChecks = map[string]returnedCheck{}
				}
				s.ReturnedChecks[f.ID] = check
			}
		}
	case "authorize", "attest":
		if len(vote.Content.Feedback) != 0 {
			return "", errors.New("corrections require return")
		}
		lifetime := d.cfg.RiskPolicySnapshot(d.policy.RiskPolicy).Policy.ApprovalLifetime.Std()
		s.Review.Votes = slices.DeleteFunc(s.Review.Votes, func(v OrderVote) bool {
			old := v.Event.Challenge
			return !v.current(now, lifetime) || old.Binding.Reviewer == b.Reviewer && old.Binding.Role == b.Role
		})
		s.Review.Votes = append(s.Review.Votes, vote)
		complete, err := d.quorum(ctx, a, &s, roles)
		if err != nil {
			return "", err
		}
		vote = s.Review.Votes[len(s.Review.Votes)-1]
		if complete {
			if stage == "spec" {
				if err = d.begin(&s); err != nil {
					return "", err
				}
			} else if err = d.disposition(&s, s.Review.Votes, "attest"); err != nil {
				return "", err
			}
		}
	default:
		return "", errors.New("unsupported work order action")
	}
	s.Audit = append(s.Audit, vote)
	if s.Stage != "SpecReview" && s.Stage != "ArtifactReady" {
		s.Review = ReviewWindow{}
	}
	if err = d.journal.append(id, seq, "decision:"+expected.Nonce, s); err != nil {
		return "", err
	}
	return s.Stage, nil
}

func (d *OrderDesk) checkVote(ctx context.Context, a OrderAuthority, s WorkOrder, vote *OrderVote) error {
	b := vote.Event.Challenge.Binding
	facts, err := d.permission(ctx, a, s, b.Reviewer, b.Role)
	if err != nil {
		return err
	}
	proof, err := d.proofAccess(ctx, a, s, b.Reviewer, b.Role)
	if err != nil {
		return err
	}
	vote.Facts, vote.ProofAccess, vote.Checked = facts, proof, time.Now().UTC()
	return nil
}

func (d *OrderDesk) quorum(ctx context.Context, a OrderAuthority, s *WorkOrder, roles map[string]int) (bool, error) {
	risk := d.cfg.RiskPolicySnapshot(d.policy.RiskPolicy)
	required, err := d.approvalFloor(risk)
	if err != nil {
		return false, err
	}
	lifetime := risk.Policy.ApprovalLifetime.Std()
	counts := map[string]int{}
	users := map[string]bool{}
	people := d.policy.Approvals.reviewers(*s)
	manual := map[string][]string{}
	if s.Stage == "ArtifactReady" {
		for _, o := range d.obligations(*s) {
			if o.ManualRole != "" {
				manual[o.ManualRole] = append(manual[o.ManualRole], o.ID)
			}
		}
	}
	for i, v := range s.Review.Votes {
		b := v.Event.Challenge.Binding
		principal := people[b.Reviewer]
		if principal == "" || users[principal] || !v.current(time.Now(), lifetime) {
			return false, errors.New("repeat voter or expired vote")
		}
		users[principal] = true
		if len(v.Content.Answers) != len(manual[b.Role]) {
			return false, errors.New("manual answers must exactly cover the reviewer's role")
		}
		for _, id := range manual[b.Role] {
			if !v.Content.Answers[id] {
				return false, errors.New("negative or missing judgment requires return or rejection")
			}
		}
		if err := d.checkVote(ctx, a, *s, &s.Review.Votes[i]); err != nil {
			return false, err
		}
		counts[b.Role]++
	}
	// Earlier votes and the underlying grant can expire during remote checks.
	now := time.Now()
	if s.Stage == "ArtifactReady" && !now.Before(s.Expires) {
		return false, errors.New("grant expired while checking votes")
	}
	for _, v := range s.Review.Votes {
		if !v.current(now, lifetime) {
			return false, errors.New("approval expired while checking votes")
		}
	}
	for role, n := range roles {
		if n < 1 {
			return false, fmt.Errorf("invalid quorum for %s", role)
		}
		if counts[role] < n {
			return false, nil
		}
	}
	return len(roles) > 0 && len(users) >= required, nil
}

func orderJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}
