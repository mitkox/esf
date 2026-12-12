package factory

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/spec"
)

func TestOrderViewMeasures(t *testing.T) {
	d, _, _ := grantFixture(t)
	s, seq := orderReviewState(t, d)
	candidate := func(unit, status string) evidence.OrderSeal {
		t.Helper()
		result := evidence.OrderResult{ID: "once", Status: status, Details: orderJSON(measuredValue{Actual: "one", Unit: unit})}
		seal, err := evidence.SealOrder("candidate", evidence.OrderCandidate{
			ScopeDigest: s.Scope.Digest, Generation: s.Generation, Results: []evidence.OrderResult{result},
		}, d.journal.key)
		if err != nil {
			t.Fatal(err)
		}
		return seal
	}
	s.Stage = "Held"
	s.Prior = []evidence.OrderSeal{candidate("row", "PASS")}
	s.Candidate = candidate("batch", "FAIL")
	if err := d.journal.append(s.ID, seq, "observed", s); err != nil {
		t.Fatal(err)
	}
	v, err := d.View(s.ID)
	if err != nil || len(v.Criteria) != 1 {
		t.Fatalf("view criteria = %v, %v", v.Criteria, err)
	}
	for field, want := range map[string]string{
		"unit": "row", "actual": "one", "actual_unit": "batch", "status": "FAIL",
		"previous": "one", "previous_unit": "row", "previous_status": "PASS",
	} {
		if got := v.Criteria[0][field]; got != want {
			t.Errorf("%s = %v, want %s", field, got, want)
		}
	}
}

func TestOrderViewDraftOwner(t *testing.T) {
	d, _, _ := grantFixture(t)
	s, seq := orderReviewState(t, d)
	d.policy.Approvals.People["owner"] = d.policy.Approvals.People["r1"]
	d.policy.Approvals.ReviewPath = "/review"
	s.Stage, s.Scope, s.Policy = "Draft", evidence.OrderSeal{}, digestOf(d.policy)
	s.Draft.Questions = []spec.Question{{ID: "choice", Sources: []string{"product/unique"}, Choices: []string{"A", "B"}}}
	if err := d.journal.append(s.ID, seq, "question", s); err != nil {
		t.Fatal(err)
	}
	check := func(user string, want bool) {
		t.Helper()
		v, err := d.ViewFor(s.ID, user, "owner")
		if err != nil || (v.DecisionURL != "") != want {
			t.Errorf("decision for %s = %q, %v, want available %v", user, v.DecisionURL, err, want)
		}
	}
	check("owner", true)
	check("r2", false)
	s.Choices = map[string]string{"choice": "A"}
	if err := d.journal.append(s.ID, seq+1, "resolved", s); err != nil {
		t.Fatal(err)
	}
	check("owner", false)
}

func TestOrderIndexLoadsOnlyRequestedJournals(t *testing.T) {
	d := testOrderDesk(t)
	importPower(t, d)
	if err := os.Mkdir(filepath.Join(d.journal.root, "zulu"), 0700); err != nil {
		t.Fatal(err)
	}
	rows, total, err := d.Index(0, 1)
	if err != nil || total != 2 || len(rows) != 1 || rows[0].ID != "meter" {
		t.Fatalf("first page = %+v, total %d, %v", rows, total, err)
	}
	if _, _, err := d.Index(1, 1); err == nil {
		t.Fatal("invalid journal on the requested page was accepted")
	}
}
