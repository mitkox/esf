package factory

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/spec"
)

func testOrderDesk(t *testing.T) *OrderDesk {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(nil)
	p := OrderPolicy{Project: "power", Teams: map[string]forge.TeamPolicy{"product": {Owner: "owner", Requester: "author", Sponsor: "bob", MaxAgeSeconds: 3600, PublicKey: pub}}}
	d := &OrderDesk{journal: orderJournal{root: t.TempDir(), audit: t.TempDir(), key: key, pub: pub}, cfg: Config{Orders: OrderConfig{Mode: "protected", Root: t.TempDir()}}, policy: p}
	return d
}
func TestOrderPlannerClassification(t *testing.T) {
	d := testOrderDesk(t)
	importPower(t, d)
	s, seq := orderReviewState(t, d)
	src := s.Inputs["product"]
	src.Classification = "restricted"
	if err := src.Sign(d.journal.key); err != nil {
		t.Fatal(err)
	}
	s.Inputs["product"] = src
	if err := d.journal.append(s.ID, seq, "restricted", s); err != nil {
		t.Fatal(err)
	}
	f := sandbox.NewFake()
	if _, err := d.Plan(t.Context(), f, s.ID); err == nil || !strings.Contains(err.Error(), "classification") || len(f.Created()) != 0 {
		t.Fatalf("unapproved source reached planner: %v", err)
	}
	for _, tc := range []struct {
		byTeam  map[string][]string
		allowed bool
	}{
		{map[string][]string{"operations": {"restricted"}}, false},
		{map[string][]string{"product": {}}, false},
		{map[string][]string{"product": {"restricted", "private"}}, true},
	} {
		d.policy.AllowedClassifications = tc.byTeam
		s.Policy = digestOf(d.policy)
		if err := d.validateInputs(s, time.Now()); (err == nil) != tc.allowed {
			t.Errorf("classification rules %v returned %v", tc.byTeam, err)
		}
	}
}

func TestOrderPlannerResolutionMustMatchQuestion(t *testing.T) {
	d, key, _ := grantFixture(t)
	s, seq := orderReviewState(t, d)
	proposal := s.Draft.Proposal
	s.resetDraft()
	d.policy.Approvals.People["owner"] = OrderPerson{GitHub: "operator", Teams: "team-owner", Roles: []string{"owner"}}
	s.Policy = digestOf(d.policy)
	q := spec.Question{ID: "scope", Description: "Which key?", Sources: []string{"product/unique"}, Choices: []string{"A", "B"}}
	s.Draft.Questions = []spec.Question{q}
	if err := d.journal.append(s.ID, seq, "question", s); err != nil {
		t.Fatal(err)
	}
	if _, err := orderReviewVote(t, d, key, "owner", "owner", "resolve", OrderAnswer{Question: "scope", Choice: "A"}); err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{"same", "description", "source", "alternatives", "removed"} {
		state, _ := orderReviewState(t, d)
		next := q
		switch change {
		case "description":
			next.Description = "Which tolerance?"
		case "source":
			next.Sources = []string{"operations/unique"}
		case "alternatives":
			next.Choices = []string{"A", "C"}
		case "removed":
			proposal.Questions = nil
		}
		if change != "removed" {
			proposal.Questions = []spec.Question{next}
		}
		draft, err := state.compileProposal(proposal, d.policy.Catalog)
		if (state.Choices[q.ID] == "A") != (change == "same") {
			t.Fatalf("%s choices: %v", change, state.Choices)
		}
		if (err == nil && len(draft.Blockers) == 0) != (change == "same") {
			t.Fatalf("%s blockers: %v, error: %v", change, draft.Blockers, err)
		}
	}
}
func importPower(t *testing.T, d *OrderDesk) {
	t.Helper()
	input := forge.TeamInput{Order: "meter", Team: "product", Project: "power", Owner: "owner", Requester: "author", Sponsor: "bob", Revision: 1, Source: "req", Classification: "private", SignedAt: time.Now().UTC(), Statements: []forge.Statement{{ID: "unique", Text: "Persist each event once", Mandatory: true}}}
	if err := input.Sign(d.journal.key); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(input)
	for range 2 {
		r, err := d.Import("meter", b)
		if err != nil || r.Revision != 1 || r.Stage != "Draft" {
			t.Fatalf("import %+v %v", r, err)
		}
	}
}
func TestOrderPlannerAdmission(t *testing.T) {
	d := testOrderDesk(t)
	d.policy.Runtime = OrderRuntime{Template: "trusted", PolicyDigest: digestOf("policy"), UID: 1000, TimeoutSeconds: 30, AllowOut: []string{"approved.test"}}
	importPower(t, d)
	f := sandbox.NewFake()
	called := false
	err := d.withCube(context.Background(), f, "meter", "planning", func(_ context.Context, sb sandbox.Sandbox) error { called = true; return nil })
	if err == nil || called || len(f.Live()) != 0 || len(f.Created()) != 1 {
		t.Fatalf("unmeasured work or failed cleanup %v %v", called, err)
	}
	var s WorkOrder
	if _, err = d.journal.load("meter", &s); err != nil {
		t.Fatal(err)
	}
	if err = d.validateInputs(s, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err = d.validateInputs(s, time.Now().Add(2*time.Hour)); err == nil {
		t.Fatal("expired input accepted")
	}
	s.Policy = "obsolete"
	if err = d.validateInputs(s, time.Now()); err == nil {
		t.Fatal("policy change accepted")
	}
	if _, err = os.Stat(d.cfg.Orders.Root); err != nil {
		t.Fatal(err)
	}
}
