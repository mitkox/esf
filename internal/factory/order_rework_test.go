package factory

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/ordertest"
	"github.com/mitkox/esf/internal/spec"
)

func grantFixture(t *testing.T) (*OrderDesk, ed25519.PrivateKey, *testAccess) {
	t.Helper()
	d, key := reviewDesk(t)
	a := &testAccess{}
	var s WorkOrder
	seq, err := d.journal.load("meter", &s)
	if err != nil {
		t.Fatal(err)
	}
	repo := "https://github.com/acme/api"
	d.cfg.Orders.Repositories = []string{repo}
	d.policy.Repositories["api"] = OrderRepository{Source: repo, Base: strings.Repeat("a", 40), Slug: "acme/api"}
	d.policy.ReadPublicKey = d.journal.pub
	d.policy.MaxRisk = RiskTierHigh
	d.policy.Limits = OrderLimits{LifetimeSeconds: 3600, Parallel: 2, Repairs: 3, MaxAttempts: 10, MaxCostMicros: 1000, AttemptMicros: 50, VerificationMicros: 100}
	d.policy.Runtime.Model = "fixture-v1"
	d.policy.Runtime.Harness = "fixture"
	d.policy.Runtime.AgentDigest = digestOf("agent")
	d.policy.Runtime.HarnessDigest = digestOf(orderHarnessFixture())
	d.policy.Runtime.Verifier.Digest = digestOf("verify")
	d.policy.Runtime.Builder.Digest = digestOf("build")
	d.policy.Runtime.Installer.Digest = digestOf("install")
	check := spec.Check{Expected: "one", Unit: "row", Mandatory: true, ToolDigest: digestOf("verify"), FixtureDigest: digestOf("fixture")}
	option := check
	option.Expected = "by site"
	option.ReturnFor = "once"
	option.Mandatory = false
	d.policy.Catalog = spec.Catalog{Checks: map[string]spec.Check{"store": check, "sites": option, "runbook": {ReturnFor: "once", ManualRole: "review", Rubric: "can I reconcile missing events?"}}, Items: map[string]spec.Item{"storage": {Repository: "api", Paths: []string{"src"}}}}
	d.policy.Options = map[string]string{"B": "sites"}
	s.Policy = digestOf(d.policy)
	s.ContextDigest = digestOf("planner")
	proposal := spec.Proposal{Coverage: []spec.Disposition{{Source: "product/unique", Kind: "requirement"}}, Criteria: []spec.Criterion{{ID: "once", Given: "event", When: "replayed", Requirement: "one reading", Expected: "one", Unit: "row", Check: "store", Sources: []string{"product/unique"}, Items: []string{"storage"}}}}
	s.Draft, err = spec.Compile(s.Inputs, proposal, d.policy.Catalog, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = d.freeze(&s); err != nil {
		t.Fatal(err)
	}
	s.Stage = "SpecReview"
	if err = d.journal.append(s.ID, seq, "scope", s); err != nil {
		t.Fatal(err)
	}
	return d, key, a
}
func authorizeFixture(t *testing.T, d *OrderDesk, key ed25519.PrivateKey, a *testAccess) {
	t.Helper()
	c1, err := d.Issue(t.Context(), a, "meter", "r1", "owner", OrderAnswer{})
	if err != nil {
		t.Fatal(err)
	}
	c2, err := d.Issue(t.Context(), a, "meter", "r2", "owner", OrderAnswer{})
	if err != nil {
		t.Fatal(err)
	}
	vote1 := OrderResponse{Event: confirmOrder(t, c1, "authorize", key)}
	if stage, err := d.Decide(t.Context(), a, "meter", vote1); err != nil || stage != "SpecReview" {
		t.Fatalf("first vote %s %v", stage, err)
	}
	if _, err = d.Decide(t.Context(), a, "meter", vote1); err == nil {
		t.Fatal("replayed vote")
	}
	vote2 := OrderResponse{Event: confirmOrder(t, c2, "authorize", key)}
	a.revoke = "first"
	if _, err = d.Decide(t.Context(), a, "meter", vote2); err == nil {
		t.Fatal("ignored permission loss")
	}
	a.revoke = ""
	if stage, err := d.Decide(t.Context(), a, "meter", vote2); err != nil || stage != "Running" {
		t.Fatalf("quorum %s %v", stage, err)
	}
}
func testPackage(t *testing.T, d *OrderDesk, missing bool) error {
	t.Helper()
	var s WorkOrder
	seq, err := d.journal.load("meter", &s)
	if err != nil {
		t.Fatal(err)
	}
	files, qualification := ordertest.Package(d.policy.Repositories["api"].Base, d.policy.Runtime.Verifier.Digest)
	c := evidence.OrderCandidate{Generation: s.Generation, ScopeDigest: s.Scope.Digest, PreviousReceipt: s.previousReceipt(), Manifest: map[string]string{}, Details: qualification}
	for _, f := range s.Feedback {
		c.Returns = append(c.Returns, feedbackCondition(f))
	}
	for _, o := range d.obligations(s) {
		if missing && o.ID == "sites" {
			continue
		}
		r := evidence.OrderResult{ID: o.ID, Status: "PASS", Proof: "proof-" + o.ID + ".bin"}
		if o.ManualRole != "" {
			r.Status = "PENDING_HUMAN"
			r.Proof = ""
			r.Details = ordertest.Pending(files)
		} else {
			check := d.policy.Catalog.Checks[o.Check]
			r.Details = ordertest.Measurement(files, o.ID, check.Expected, check.Unit, check.ToolDigest)
		}
		c.Results = append(c.Results, r)
	}
	for name, raw := range files {
		if c.Manifest[name], err = d.storeBlob(s.ID, raw); err != nil {
			t.Fatal(err)
		}
	}
	s.Candidate, err = evidence.SealOrder("candidate", c, d.journal.key)
	if err != nil {
		t.Fatal(err)
	}
	s.Stage = "ArtifactReady"
	if err = d.verifyCandidate(s); err != nil {
		return err
	}
	return d.journal.append(s.ID, seq, "candidate:"+s.Candidate.Digest, s)
}
func TestOrderCumulativeRework(t *testing.T) {
	d, key, a := grantFixture(t)
	authorizeFixture(t, d, key, a)
	submit := func(verdict string, answer OrderAnswer) (string, error) {
		c, err := d.Issue(t.Context(), a, "meter", "r1", "review", answer)
		if err != nil {
			return "", err
		}
		return d.Decide(t.Context(), a, "meter", OrderResponse{Event: confirmOrder(t, c, verdict, key), Content: answer})
	}
	for i, f := range []OrderFeedback{
		{ID: "sites", Text: "separate by site", Option: "B", Criterion: "once", Item: "storage", Check: "sites"},
		{ID: "runbook", Text: "explain recovery", Criterion: "once", Item: "storage", ManualRole: "review", Rubric: "can I reconcile missing events?"},
	} {
		if err := testPackage(t, d, false); err != nil {
			t.Fatal(err)
		}
		if stage, err := submit("return", OrderAnswer{Feedback: []OrderFeedback{f}}); err != nil || stage != "Running" {
			t.Fatalf("return %d: %s %v", i, stage, err)
		}
	}
	if err := testPackage(t, d, true); err == nil {
		t.Fatal("lost prior option allowed")
	}
	if err := testPackage(t, d, false); err != nil {
		t.Fatal(err)
	}
	if _, err := submit("attest", OrderAnswer{}); err == nil {
		t.Fatal("unanswered manual criterion")
	}
	if stage, err := submit("attest", OrderAnswer{Answers: map[string]bool{"runbook": true}}); err != nil || stage != "Attested" {
		t.Fatalf("attest: %s %v", stage, err)
	}
	b, err := d.Export("meter")
	if err != nil {
		t.Fatal(err)
	}
	v, err := evidence.VerifyOrder(b, evidence.OrderVerifyOptions{PublicKeys: []ed25519.PublicKey{d.journal.pub}, AsOf: time.Now()})
	if err != nil || !v.Attested || len(b.History) != 2 {
		t.Fatalf("offline receipt %+v %v", v, err)
	}
}

func TestOrderNovelRubricNeedsAuthorization(t *testing.T) {
	d, _, _ := grantFixture(t)
	var s WorkOrder
	if _, err := d.journal.load("meter", &s); err != nil {
		t.Fatal(err)
	}
	f := OrderFeedback{ID: "new", Criterion: "once", Item: "storage", ManualRole: "review", Rubric: "Requires an additional storage engine"}
	if d.covered(s, f) {
		t.Fatal("unapproved rubric was in scope")
	}
}
