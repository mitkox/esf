package factory

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/spec"
)

type OrderView struct {
	ID          string           `json:"id"`
	Stage       string           `json:"stage"`
	Revision    uint64           `json:"revision"`
	Generation  uint64           `json:"generation"`
	Updated     time.Time        `json:"updated"`
	Subject     string           `json:"subject"`
	Previous    string           `json:"previous,omitempty"`
	Blockers    []string         `json:"blockers,omitempty"`
	Criteria    []map[string]any `json:"criteria,omitempty"`
	Tasks       []map[string]any `json:"tasks,omitempty"`
	Artifacts   []map[string]any `json:"artifacts,omitempty"`
	Questions   []map[string]any `json:"questions,omitempty"`
	Risks       []string         `json:"risks,omitempty"`
	Limits      string           `json:"limits,omitempty"`
	DecisionURL string           `json:"decision_url,omitempty"`
}

func (d *OrderDesk) ReadKey() ed25519.PublicKey { return ed25519.PublicKey(d.policy.ReadPublicKey) }
func (d *OrderDesk) Reader(user, role, project string) bool {
	person := d.policy.Approvals.People[user]
	return project == d.policy.Project && person.Teams != "" && person.GitHub != "" && slices.Contains(person.Roles, role)
}
func orderSubject(s WorkOrder) string {
	if s.Candidate.Digest != "" {
		return s.Candidate.Digest
	}
	if s.Scope.Digest != "" {
		return s.Scope.Digest
	}
	return digestOf([]any{s.ID, s.Revision, s.Inputs, s.Draft})
}
func summary(s WorkOrder) OrderView {
	return OrderView{ID: s.ID, Stage: s.Stage, Revision: s.Revision, Generation: s.Generation, Updated: s.Updated, Subject: orderSubject(s)}
}
func (d *OrderDesk) Index() ([]OrderView, error) {
	views := []OrderView{}
	entries, err := os.ReadDir(d.journal.root)
	if errors.Is(err, os.ErrNotExist) {
		return views, nil
	}
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		var s WorkOrder
		if _, err = d.journal.load(entry.Name(), &s); err != nil {
			return nil, err
		}
		if s.ID != entry.Name() || s.Project != d.policy.Project {
			return nil, errors.New("mismatched order project")
		}
		views = append(views, summary(s))
	}
	return views, nil
}
func (d *OrderDesk) Attachment(id, name, subject string) ([]byte, error) {
	var s WorkOrder
	if _, err := d.journal.load(id, &s); err != nil {
		return nil, err
	}
	if id != s.ID || s.Project != d.policy.Project || subject != orderSubject(s) {
		return nil, errors.New("changed review subject")
	}
	if name == "sources.json" {
		return json.Marshal(s.Inputs)
	}
	if name == "scope.json" && !s.Scope.IsZero() {
		return json.Marshal(s.Scope)
	}
	if name == "candidate.json" && !s.Candidate.IsZero() {
		return json.Marshal(s.Candidate)
	}
	if name == "receipt.json" && !s.Receipt.IsZero() {
		return json.Marshal(s.Receipt)
	}
	var c evidence.OrderCandidate
	if err := evidence.VerifyOrderSeal(s.Candidate, "candidate", d.verification(s).PublicKeys, &c); err != nil {
		return nil, err
	}
	return d.blob(s, c.Manifest[name])
}
func orderRows(seal evidence.OrderSeal) map[string]evidence.OrderResult {
	var c evidence.OrderCandidate
	rows := map[string]evidence.OrderResult{}
	if json.Unmarshal(seal.Payload, &c) == nil {
		for _, r := range c.Results {
			rows[r.ID] = r
		}
	}
	return rows
}

type measuredValue struct{ Actual, Unit, FixtureDigest, PackageDigest, ToolDigest string }

func observed(r evidence.OrderResult) string {
	var v measuredValue
	if json.Unmarshal(r.Details, &v) != nil {
		return ""
	}
	return v.Actual
}
func (d *OrderDesk) View(id string) (OrderView, error) {
	return d.ViewFor(id, "", "")
}
func (d *OrderDesk) ViewFor(id, user, role string) (OrderView, error) {
	var s WorkOrder
	if _, err := d.journal.load(id, &s); err != nil {
		return OrderView{}, err
	}
	if s.ID != id || s.Project != d.policy.Project {
		return OrderView{}, errors.New("mismatched order project")
	}
	v := summary(s)
	v.Blockers = slices.Clone(s.Draft.Blockers)
	if s.Hold != "" {
		v.Blockers = append(v.Blockers, s.Hold)
	}
	if err := d.validateInputs(s, time.Now()); err != nil {
		v.Blockers = append(v.Blockers, err.Error())
	}
	v.Risks = []string{string(d.policy.MaxRisk)}
	v.Limits = fmt.Sprintf("%d of %d attempts, %d of %d repairs, reserved %d of %d micro-USD", s.Attempts, d.policy.Limits.MaxAttempts, s.Repairs, d.policy.Limits.Repairs, s.Spent, d.policy.Limits.MaxCostMicros)
	for _, q := range s.Draft.Questions {
		v.Questions = append(v.Questions, map[string]any{"id": q.ID, "description": q.Description, "choices": q.Choices, "selected": s.Choices[q.ID], "sources": q.Sources})
	}
	for _, t := range s.Draft.Graph {
		v.Tasks = append(v.Tasks, map[string]any{"id": t.ID, "repository": t.Repository, "depends": t.Depends, "paths": t.Paths})
	}
	current := orderRows(s.Candidate)
	var previous map[string]evidence.OrderResult
	if n := len(s.Prior); n > 0 {
		prior := s.Prior[n-1]
		v.Previous = prior.Digest
		previous = orderRows(prior)
	}
	add := func(id string, c spec.Criterion, f OrderFeedback) {
		var sources []map[string]string
		for _, ref := range c.Sources {
			team, key, _ := strings.Cut(ref, "/")
			for _, src := range s.Inputs[team].Statements {
				if src.ID == key {
					sources = append(sources, map[string]string{"team": team, "id": key, "text": src.Text})
				}
			}
		}
		r := current[id]
		if s.Stage == "Attested" && r.Status == "PENDING_HUMAN" {
			r.Status = "MANUAL_PASS"
		}
		if r.Status == "" {
			r.Status = "MISSING"
		}
		if d.superseded(id) {
			r.Status = "SUPERSEDED"
		}
		rubric := d.policy.Catalog.Checks[c.Check].Rubric
		if f.ID != "" {
			c.Items = []string{f.Item}
			check := d.policy.Catalog.Checks[f.Check]
			c.Expected, c.Unit, rubric = check.Expected, check.Unit, f.Rubric
		}
		v.Criteria = append(v.Criteria, map[string]any{"id": id, "sources": sources, "items": c.Items, "requirement": c.Requirement, "given": c.Given, "when": c.When, "check": c.Check, "expected": c.Expected, "unit": c.Unit, "actual": observed(r), "status": r.Status, "previous": observed(previous[id]), "proof": r.Proof, "option": f.Option, "feedback": f.Text, "rubric": rubric})
	}
	byID := map[string]spec.Criterion{}
	for _, c := range s.Draft.Criteria {
		add(c.ID, c, OrderFeedback{})
		byID[c.ID] = c
	}
	for _, f := range s.Feedback {
		add(f.ID, byID[f.Criterion], f)
	}
	addArtifact := func(name string, b []byte) {
		v.Artifacts = append(v.Artifacts, map[string]any{"name": name, "digest": digestOfBytes(b), "size": len(b)})
	}
	addArtifact("sources.json", orderJSON(s.Inputs))
	if !s.Scope.IsZero() {
		addArtifact("scope.json", orderJSON(s.Scope))
	}
	if !s.Candidate.IsZero() {
		addArtifact("candidate.json", orderJSON(s.Candidate))
		b, err := d.bundle(s)
		if err != nil {
			v.Blockers = append(v.Blockers, "missing or altered evidence")
		} else {
			for _, name := range slices.Sorted(maps.Keys(b.Attachments)) {
				addArtifact(name, b.Attachments[name])
			}
		}
	}
	if !s.Receipt.IsZero() {
		addArtifact("receipt.json", orderJSON(s.Receipt))
	}
	prefix := d.policy.Approvals.ReviewPath
	eligible := d.Reader(user, role, s.Project)
	p := d.policy.Approvals.People[user]
	for _, src := range s.Inputs {
		for _, id := range []string{src.Requester, src.Sponsor} {
			author := d.policy.Approvals.People[id]
			if author.Teams == "" || author.GitHub == "" || author.Teams == p.Teams || strings.EqualFold(author.GitHub, p.GitHub) {
				eligible = false
			}
		}
	}
	if _, _, roles, err := d.decisionSubject(s); err == nil && eligible && roles[role] > 0 && strings.HasPrefix(prefix, "/") && !strings.HasPrefix(prefix, "//") && d.reviewable(s) == nil {
		v.DecisionURL = strings.TrimSuffix(prefix, "/") + "/" + url.PathEscape(id) + "?subject=" + url.QueryEscape(v.Subject)
	}
	return v, nil
}
