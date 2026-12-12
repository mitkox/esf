package factory

import (
	"crypto/ed25519"
	"testing"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/spec"
)

func orderReviewState(t *testing.T, d *OrderDesk) (WorkOrder, uint64) {
	t.Helper()
	var s WorkOrder
	seq, err := d.journal.load("meter", &s)
	if err != nil {
		t.Fatal(err)
	}
	return s, seq
}

func orderReviewVote(t *testing.T, d *OrderDesk, key ed25519.PrivateKey, user, role, decision string, content OrderAnswer) (string, error) {
	t.Helper()
	a := &testAccess{}
	c, err := d.Issue(t.Context(), a, "meter", user, role, content)
	if err != nil {
		return "", err
	}
	return d.Decide(t.Context(), a, "meter", OrderResponse{Event: confirmOrder(t, c, decision, key), Content: content})
}

func TestOrderReviewRechecksOperatorSettings(t *testing.T) {
	for _, change := range []string{"risk", "enrollment"} {
		d, key, a := grantFixture(t)
		c, err := d.Issue(t.Context(), a, "meter", "r1", "owner", OrderAnswer{})
		if err != nil {
			t.Fatal(err)
		}
		if change == "risk" {
			p := riskTestPolicy()
			p.DocsAllowlist = append(p.DocsAllowlist, "extra/")
			d.cfg.Policies["standard"] = p
		} else {
			d.cfg.Orders.Repositories = nil
		}
		if _, err = d.Decide(t.Context(), a, "meter", OrderResponse{Event: confirmOrder(t, c, "authorize", key)}); err == nil {
			t.Errorf("%s changed after issue", change)
		}
		if _, err = d.Issue(t.Context(), a, "meter", "r2", "owner", OrderAnswer{}); err == nil {
			t.Errorf("%s still issued a challenge", change)
		}
	}
}

func TestOrderReviewReviseClearsScope(t *testing.T) {
	d, key, _ := grantFixture(t)
	if stage, err := orderReviewVote(t, d, key, "r1", "owner", "revise", OrderAnswer{}); err != nil || stage != "Draft" {
		t.Fatalf("revise %s %v", stage, err)
	}
	s, _ := orderReviewState(t, d)
	if !s.Scope.IsZero() || s.RiskDigest != "" {
		t.Fatal("old sealed mandate still in draft")
	}
}

func TestOrderReviewDistinctRoleAssignment(t *testing.T) {
	d, _, _ := grantFixture(t)
	s, _ := orderReviewState(t, d)
	d.policy.Approvals.Final = map[string]int{"owner": 2, "review": 1}
	if err := d.freeze(&s); err == nil {
		t.Fatal("two people filled three seats")
	}
	d.policy.Approvals.People["alias1"] = OrderPerson{GitHub: "another", Teams: "a", Roles: []string{"review"}}
	if err := d.freeze(&s); err == nil {
		t.Fatal("one Teams account counted twice")
	}
	d.policy.Approvals.People["alias1"] = OrderPerson{GitHub: "FIRST", Teams: "other-user", Roles: []string{"review"}}
	if err := d.freeze(&s); err == nil {
		t.Fatal("one GitHub account counted twice")
	}
	d.policy.Approvals.People["third"] = OrderPerson{GitHub: "third", Teams: "third", Roles: []string{"owner"}}
	if err := d.freeze(&s); err != nil {
		t.Fatalf("valid role reassignment failed: %v", err)
	}
}

func TestOrderReviewEachPartialAttestation(t *testing.T) {
	d, key, a := grantFixture(t)
	s, seq := orderReviewState(t, d)
	d.policy.Approvals.Final = map[string]int{"review": 1, "owner": 1}
	d.policy.Catalog.Checks["manual-recovery"] = spec.Check{ManualRole: "review", Rubric: "Find recovery instructions", Expected: "found", Unit: "section"}
	c := s.Draft.Criteria[0]
	c.ID, c.Check, c.Expected, c.Unit = "instructions", "manual-recovery", "found", "section"
	s.Draft.Criteria = append(s.Draft.Criteria, c)
	s.Draft.Graph[0].Criteria = append(s.Draft.Graph[0].Criteria, c.ID)
	s.Policy = digestOf(d.policy)
	if err := d.freeze(&s); err != nil {
		t.Fatal(err)
	}
	if err := d.journal.append(s.ID, seq, "manual", s); err != nil {
		t.Fatal(err)
	}
	authorizeFixture(t, d, key, a)
	if err := testPackage(t, d, false); err != nil {
		t.Fatal(err)
	}
	for _, answers := range []map[string]bool{nil, {"instructions": false}, {"instructions": true, "extra": true}} {
		if _, err := orderReviewVote(t, d, key, "r1", "review", "attest", OrderAnswer{Answers: answers}); err == nil {
			t.Fatalf("invalid partial answers accepted: %v", answers)
		}
	}
	if _, err := orderReviewVote(t, d, key, "r2", "owner", "attest", OrderAnswer{Answers: map[string]bool{"instructions": true}}); err == nil {
		t.Fatal("manual judgment accepted from another role")
	}
	for _, reason := range []string{"first", "replacement"} {
		if stage, err := orderReviewVote(t, d, key, "r1", "review", "attest", OrderAnswer{Answers: map[string]bool{"instructions": true}, Reason: reason}); err != nil || stage != "ArtifactReady" {
			t.Fatalf("partial %s %v", stage, err)
		}
	}
	s, _ = orderReviewState(t, d)
	if len(s.Review.Votes) != 1 || s.Review.Votes[0].Content.Reason != "replacement" {
		t.Fatal("new confirmation did not replace previous vote")
	}
	if stage, err := orderReviewVote(t, d, key, "r2", "owner", "attest", OrderAnswer{}); err != nil || stage != "Attested" {
		t.Fatalf("final %s %v", stage, err)
	}
}

func TestOrderReviewPreservesReturnedOption(t *testing.T) {
	d, key, a := grantFixture(t)
	authorizeFixture(t, d, key, a)
	if err := testPackage(t, d, false); err != nil {
		t.Fatal(err)
	}
	f := OrderFeedback{ID: "sites", Text: "separate by site", Option: "B", Criterion: "once", Item: "storage", Check: "sites"}
	manual := OrderFeedback{ID: "instructions", Text: "explain recovery", Criterion: "once", Item: "storage", ManualRole: "review", Rubric: "can I reconcile missing events?"}
	if stage, err := orderReviewVote(t, d, key, "r1", "review", "return", OrderAnswer{Feedback: []OrderFeedback{f, manual}}); err != nil || stage != "Running" {
		t.Fatalf("return %s %v", stage, err)
	}
	if err := testPackage(t, d, false); err != nil {
		t.Fatal(err)
	}
	if stage, err := orderReviewVote(t, d, key, "r1", "review", "attest", OrderAnswer{Answers: map[string]bool{"instructions": true}}); err != nil || stage != "Attested" {
		t.Fatalf("attest %s %v", stage, err)
	}
	wantDigest := digestOf([]any{f.Option, returnedCheck{f.Check, d.policy.Catalog.Checks[f.Check]}})
	d.policy.Options["B"] = "store"
	d.policy.Catalog.Checks["sites"] = spec.Check{Expected: "new threshold", Unit: "new unit", ManualRole: "owner"}
	delete(d.policy.Catalog.Checks, "runbook")
	d.policy.Supersessions = map[string]map[string][]evidence.OrderSupersession{"meter": {"stale": {{ID: "sites", Authority: "other", Reason: "after the fact"}}}}
	view, err := d.View("meter")
	if err != nil || len(view.Criteria) != 3 {
		t.Fatalf("view: %v", err)
	}
	row := view.Criteria[1]
	if row["check"] != "sites" || row["expected"] != "by site" || row["unit"] != "row" || row["status"] != "PASS" || row["manual_role"] != "" || row["option"] != "B" || row["option_digest"] != wantDigest {
		t.Fatalf("historical condition changed: %v", row)
	}
	row = view.Criteria[2]
	if row["check"] != "runbook" || row["manual_role"] != "review" || row["rubric"] != manual.Rubric || row["status"] != "MANUAL_PASS" {
		t.Fatalf("historical manual check changed: %v", row)
	}
}
