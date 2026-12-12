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
	GatewayKey                       []byte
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
	Event   chat.OrderEvent
	Content OrderAnswer
	Facts   []forge.PermissionFact
	Checked time.Time
}
type ReviewWindow struct {
	Pending map[string]chat.OrderChallenge
	Votes   []OrderVote
}

func (d *OrderDesk) permission(ctx context.Context, a OrderAuthority, s WorkOrder, name, role string) ([]forge.PermissionFact, error) {
	people := d.policy.Approvals.People
	person, ok := people[name]
	if !ok || a == nil || person.Teams == "" || person.GitHub == "" || !slices.Contains(person.Roles, role) || len(d.policy.Repositories) == 0 {
		return nil, errors.New("unlinked or ineligible human")
	}
	for _, in := range s.Inputs {
		for _, id := range []string{in.Requester, in.Sponsor} {
			p := people[id]
			if p.GitHub == "" || p.Teams == "" || p.Teams == person.Teams || strings.EqualFold(p.GitHub, person.GitHub) {
				return nil, errors.New("unresolved attribution or self-approval")
			}
		}
	}
	var facts []forge.PermissionFact
	for _, id := range slices.Sorted(maps.Keys(d.policy.Repositories)) {
		repo := d.policy.Repositories[id]
		fact, err := a.ReadPermission(ctx, forge.PermissionQuery{Repository: repo.Slug, Actor: person.GitHub, MinimumPermission: forge.PermissionWrite})
		if err != nil || !fact.Verified || !fact.MeetsRequirement || fact.AccountType != "User" || fact.Repository != repo.Slug || fact.Provider != forge.ProviderGitHub || !strings.EqualFold(fact.Actor, person.GitHub) || !forge.MeetsRepositoryPermission(fact.Permission, forge.PermissionWrite) {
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
	if d.cfg.Orders.Mode != "protected" {
		return errors.New("protected work disabled")
	}
	if err := d.validateInputs(s, time.Now()); err != nil {
		return err
	}
	if s.Stage == "ArtifactReady" {
		if !time.Now().Before(s.Expires) {
			return errors.New("grant expired")
		}
		if err := d.verifyCandidate(s); err != nil {
			return err
		}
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
	if _, err = d.permission(ctx, a, s, reviewer, role); err != nil {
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
	facts, err := d.permission(ctx, a, s, b.Reviewer, b.Role)
	if err != nil {
		return "", err
	}
	vote := OrderVote{res.Event, res.Content, facts, now}
	s.Updated = now
	switch res.Event.Verdict {
	case "resolve":
		valid := false
		for _, q := range s.Draft.Questions {
			if q.ID == res.Content.Question && slices.Contains(q.Choices, res.Content.Choice) {
				for _, src := range q.Sources {
					team, _, _ := strings.Cut(src, "/")
					if s.Inputs[team].Owner == b.Reviewer {
						valid = true
					}
				}
			}
		}
		if !valid {
			return "", errors.New("choice needs affected owner")
		}
		if s.Choices == nil {
			s.Choices = map[string]string{}
		}
		s.Choices[res.Content.Question] = res.Content.Choice
		s.Draft.Questions = nil
	case "revise", "decline":
		s.Stage = "Draft"
		if res.Event.Verdict == "decline" {
			s.Stage = "Rejected"
		}
	case "reject", "return":
		if err = d.disposition(&s, []OrderVote{vote}, res.Event.Verdict); err != nil {
			return "", err
		}
	case "authorize", "attest":
		if len(vote.Content.Feedback) != 0 {
			return "", errors.New("corrections require return")
		}
		s.Review.Votes = slices.DeleteFunc(s.Review.Votes, func(v OrderVote) bool { return !now.Before(v.Event.Challenge.ExpiresAt) })
		s.Review.Votes = append(s.Review.Votes, vote)
		complete, err := d.quorum(ctx, a, &s, roles)
		if err != nil {
			return "", err
		}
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

func (d *OrderDesk) quorum(ctx context.Context, a OrderAuthority, s *WorkOrder, roles map[string]int) (bool, error) {
	counts := map[string]int{}
	users := map[string]bool{}
	for i, v := range s.Review.Votes {
		b := v.Event.Challenge.Binding
		p := d.policy.Approvals.People[b.Reviewer]
		login := strings.ToLower(p.GitHub)
		if users["gh:"+login] || users["teams:"+p.Teams] || !time.Now().Before(v.Event.Challenge.ExpiresAt) {
			return false, errors.New("repeat voter or expired vote")
		}
		users["gh:"+login], users["teams:"+p.Teams] = true, true
		facts, err := d.permission(ctx, a, *s, b.Reviewer, b.Role)
		if err != nil {
			return false, err
		}
		s.Review.Votes[i].Facts = facts
		s.Review.Votes[i].Checked = time.Now().UTC()
		counts[b.Role]++
	}
	for role, n := range roles {
		if n < 1 {
			return false, fmt.Errorf("invalid quorum for %s", role)
		}
		if counts[role] < n {
			return false, nil
		}
	}
	return len(roles) > 0, nil
}

func orderJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}
