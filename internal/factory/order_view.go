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

// Index pages the sorted order directories before replaying their journals.
func (d *OrderDesk) Index(offset, limit int) ([]OrderView, int, error) {
	views := []OrderView{}
	entries, err := os.ReadDir(d.journal.root)
	if errors.Is(err, os.ErrNotExist) {
		return views, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	entries = slices.DeleteFunc(entries, func(e os.DirEntry) bool { return !e.IsDir() })
	total := len(entries)
	offset = min(max(offset, 0), total)
	count := min(max(limit, 0), total-offset)
	for _, entry := range entries[offset : offset+count] {
		var s WorkOrder
		if _, err = d.journal.load(entry.Name(), &s); err != nil {
			return nil, 0, err
		}
		if s.ID != entry.Name() || s.Project != d.policy.Project {
			return nil, 0, errors.New("mismatched order project")
		}
		views = append(views, summary(s))
	}
	return views, total, nil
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
	rows, _ := candidateRows(seal)
	return rows
}

func candidateRows(seal evidence.OrderSeal) (map[string]evidence.OrderResult, map[string]string) {
	var c evidence.OrderCandidate
	rows := map[string]evidence.OrderResult{}
	if json.Unmarshal(seal.Payload, &c) == nil {
		for _, r := range c.Results {
			rows[r.ID] = r
		}
	}
	return rows, c.Manifest
}

type measuredValue struct{ Actual, Unit, FixtureDigest, PackageDigest, ToolDigest, ProofDigest string }

func observed(r evidence.OrderResult) measuredValue {
	var v measuredValue
	if json.Unmarshal(r.Details, &v) != nil {
		return measuredValue{}
	}
	return v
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
	// Policy changes may block new actions, but they cannot change the
	// interpretation of the checks and choices in a sealed record.
	details := orderScopeDetails{Limits: d.policy.Limits, Checks: d.policy.Catalog.Checks, Options: d.policy.Options, MaxRisk: d.policy.MaxRisk}
	var scope evidence.OrderScope
	if !s.Scope.IsZero() {
		details = orderScopeDetails{}
		if err := evidence.VerifyOrderSeal(s.Scope, "scope", d.verification(s).PublicKeys, &scope); err != nil {
			return OrderView{}, err
		}
		if err := json.Unmarshal(scope.Details, &details); err != nil {
			return OrderView{}, err
		}
	}
	v.Risks = []string{string(details.MaxRisk)}
	v.Limits = fmt.Sprintf("%d of %d attempts, %d of %d repairs, reserved %d of %d micro-USD", s.Attempts, details.Limits.MaxAttempts, s.Repairs, details.Limits.Repairs, s.Spent, details.Limits.MaxCostMicros)
	for _, q := range s.Draft.Questions {
		v.Questions = append(v.Questions, map[string]any{"id": q.ID, "description": q.Description, "choices": q.Choices, "selected": s.Choices[q.ID], "sources": q.Sources})
	}
	for _, t := range s.Draft.Graph {
		v.Tasks = append(v.Tasks, map[string]any{"id": t.ID, "repository": t.Repository, "depends": t.Depends, "paths": t.Paths})
	}
	current, manifest := candidateRows(s.Candidate)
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
		if slices.ContainsFunc(scope.Supersessions, func(x evidence.OrderSupersession) bool { return x.ID == id }) {
			r.Status = "SUPERSEDED"
		}
		check := details.Checks[c.Check]
		role, rubric := check.ManualRole, check.Rubric
		optionDigest := ""
		if f.ID != "" {
			c.Items = []string{f.Item}
			def, ok := s.ReturnedChecks[f.ID]
			if !ok {
				def, _ = feedbackCheck(details.Checks, f)
			}
			c.Check, c.Expected, c.Unit = def.ID, def.Definition.Expected, def.Definition.Unit
			role, rubric = f.ManualRole, f.Rubric
			if f.Option != "" && details.Options[f.Option] == def.ID {
				optionDigest = digestOf([]any{f.Option, def})
			}
		}
		actual, prior := observed(r), observed(previous[id])
		v.Criteria = append(v.Criteria, map[string]any{
			"id": id, "sources": sources, "items": c.Items, "requirement": c.Requirement, "given": c.Given, "when": c.When,
			"check": c.Check, "expected": c.Expected, "unit": c.Unit,
			"actual": actual.Actual, "actual_unit": actual.Unit, "status": r.Status,
			"previous": prior.Actual, "previous_unit": prior.Unit, "previous_status": previous[id].Status,
			"proof": r.Proof, "option": f.Option, "option_digest": optionDigest, "feedback": f.Text, "rubric": rubric, "manual_role": role,
		})
	}
	byID := map[string]spec.Criterion{}
	for _, c := range s.Draft.Criteria {
		add(c.ID, c, OrderFeedback{})
		byID[c.ID] = c
	}
	for _, f := range s.Feedback {
		add(f.ID, byID[f.Criterion], f)
	}
	verified := s.Stage != "ArtifactReady"
	addArtifact := func(name, digest string, size int) {
		v.Artifacts = append(v.Artifacts, map[string]any{"name": name, "digest": digest, "size": size})
	}
	addJSON := func(name string, value any) {
		b := orderJSON(value)
		addArtifact(name, digestOfBytes(b), len(b))
	}
	addJSON("sources.json", s.Inputs)
	if !s.Scope.IsZero() {
		addJSON("scope.json", s.Scope)
	}
	if !s.Candidate.IsZero() {
		addJSON("candidate.json", s.Candidate)
		b, err := d.bundle(s)
		if err != nil {
			v.Blockers = append(v.Blockers, "missing or altered evidence")
		} else {
			if s.Stage == "ArtifactReady" {
				verified = d.checkBundle(s, b) == nil
				if !verified {
					v.Blockers = append(v.Blockers, "candidate verification failed")
				}
			}
			// bundle already checked every blob against the signed manifest.
			for _, name := range slices.Sorted(maps.Keys(b.Attachments)) {
				addArtifact(name, manifest[name], len(b.Attachments[name]))
			}
		}
	}
	if !s.Receipt.IsZero() {
		addJSON("receipt.json", s.Receipt)
	}
	prefix := d.policy.Approvals.ReviewPath
	eligible := d.Reader(user, role, s.Project) && d.policy.Approvals.reviewers(s)[user] != ""
	if s.Stage == "Draft" {
		eligible = eligible && d.ownsQuestion(s, user, "")
	}
	if _, _, roles, err := d.decisionSubject(s); err == nil && eligible && roles[role] > 0 && strings.HasPrefix(prefix, "/") && !strings.HasPrefix(prefix, "//") && verified && d.reviewPolicy(s) == nil {
		v.DecisionURL = strings.TrimSuffix(prefix, "/") + "/" + url.PathEscape(id) + "?subject=" + url.QueryEscape(v.Subject)
	}
	return v, nil
}
