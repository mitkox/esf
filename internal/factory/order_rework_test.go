package factory

import (
	"crypto/ed25519"
	"slices"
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

// ── V2 correction retention and historical export (U13/KTD6/KTD9) ──────────

func v2ExportClone(bundle evidence.OrderV2Bundle) evidence.OrderV2Bundle {
	cloned := bundle
	cloned.Attachments = map[string][]byte{}
	for name, data := range bundle.Attachments {
		cloned.Attachments[name] = slices.Clone(data)
	}
	cloned.Trials = slices.Clone(bundle.Trials)
	cloned.History = slices.Clone(bundle.History)
	cloned.Scope.Payload = slices.Clone(bundle.Scope.Payload)
	cloned.Candidate.Payload = slices.Clone(bundle.Candidate.Payload)
	return cloned
}

func TestV2CorrectionSurvivesTwoReturns(t *testing.T) {
	f := newV2CloseFixture(t, 1, trialV2Assignments())
	route := f.route("route-one")
	f.mustLaunch("trial-ana", "trial-one")
	quoting := V2PackageAnswer{Verdict: "return", Criterion: "replay", Correction: "quote embedded commas and quotation marks"}
	first, err := f.vote(route, "ana", quoting, "return-quoting")
	if err != nil || first.Outcome != evidence.OrderV2OutcomeReturned || first.Correction == nil {
		t.Fatalf("first return: %+v %v", first, err)
	}
	// Replace the returned candidate, carrying the retained correction.
	secondSeal, _ := f.replacement(2, first.Seal.Digest, []string{first.Correction.ID})
	f.publishReplacement("package-two", secondSeal, 2)
	f.trialFor("trial-ana", "trial-two", f.qual.Bundle.Scope, secondSeal)
	secondRoute := f.route("route-two")
	ordering := V2PackageAnswer{Verdict: "return", Criterion: "page", Correction: "sort the rows by site"}
	second, err := f.vote(secondRoute, "ana", ordering, "return-ordering")
	if err != nil || second.Outcome != evidence.OrderV2OutcomeReturned || second.Correction == nil {
		t.Fatalf("second return: %+v %v", second, err)
	}
	if second.Correction.ID == first.Correction.ID {
		t.Fatal("two different failed obligations shared one correction")
	}
	// The third package carries both conditions and needs a fresh judgment.
	thirdSeal, _ := f.replacement(3, second.Seal.Digest, []string{first.Correction.ID, second.Correction.ID})
	f.publishReplacement("package-three", thirdSeal, 3)
	f.trialFor("trial-ana", "trial-three", f.qual.Bundle.Scope, thirdSeal)
	thirdRoute := f.route("route-three")
	fresh := V2PackageAnswer{Verdict: "accept", Answers: map[string]bool{"review": true}}
	accepted, err := f.vote(thirdRoute, "ana", fresh, "accept-three")
	if err != nil || accepted.Outcome != evidence.OrderV2OutcomeAccepted || len(accepted.Disposition.TrialRefs) != 1 {
		t.Fatalf("replacement acceptance: %+v %v", accepted, err)
	}
	verdict, err := f.verify(f.export(""), accepted.Candidate, accepted.Generation)
	if err != nil || !verdict.Current || verdict.Outcome != evidence.OrderV2OutcomeAccepted {
		t.Fatalf("current export: %+v %v", verdict, err)
	}
	// The original candidate stays addressable by digest and verifies only as
	// historical.
	historical := f.export(first.Candidate)
	verdict, err = f.verify(historical, accepted.Candidate, accepted.Generation)
	if err != nil || !verdict.Historical || verdict.Current || verdict.Outcome != evidence.OrderV2OutcomeReturned {
		t.Fatalf("historical export: %+v %v", verdict, err)
	}
	// Stripping the winning receipt, substituting a losing outcome for the
	// same candidate or omitting a required trial never verifies as current.
	stripped := v2ExportClone(f.export(""))
	stripped.Disposition = evidence.OrderSeal{}
	if _, err := f.verify(stripped, accepted.Candidate, accepted.Generation); err == nil {
		t.Fatal("verified a candidate export without its disposition")
	}
	substituted := v2ExportClone(f.export(""))
	var disposition evidence.OrderV2Disposition
	if err := evidence.VerifyOrderSeal(substituted.Disposition, evidence.OrderKindDispositionV2,
		[]ed25519.PublicKey{f.desk.journal.pub}, &disposition); err != nil {
		t.Fatal(err)
	}
	disposition.Outcome = evidence.OrderV2OutcomeRejected
	disposition.Corrections = nil
	disposition.HumanEvents = []evidence.OrderV2HumanEvent{{
		ID: "reject-1", Actor: "ana", Role: "reviewer", Purpose: "package_review",
		Subject: evidence.OrderV2OutcomeSubject, Answer: evidence.OrderV2AnswerReject, Digest: digestOf("reject"),
	}}
	loser, err := evidence.SealOrder(evidence.OrderKindDispositionV2, disposition, f.desk.journal.key)
	if err != nil {
		t.Fatal(err)
	}
	substituted.Disposition = loser
	if _, err := f.verify(substituted, accepted.Candidate, accepted.Generation); err == nil {
		t.Fatal("verified a substituted losing outcome for the winning candidate")
	}
	missingTrial := v2ExportClone(f.export(""))
	missingTrial.Trials = nil
	if _, err := f.verify(missingTrial, accepted.Candidate, accepted.Generation); err == nil {
		t.Fatal("verified an acceptance that omitted its required trial")
	}
}

func TestV2CorrectionOmissionFailsOffline(t *testing.T) {
	f := newV2CloseFixture(t, 1, trialV2Assignments())
	route := f.route("route-one")
	f.mustLaunch("trial-ana", "trial-one")
	quoting := V2PackageAnswer{Verdict: "return", Criterion: "replay", Correction: "quote embedded commas"}
	first, err := f.vote(route, "ana", quoting, "return-quoting")
	if err != nil || first.Correction == nil {
		t.Fatalf("return: %+v %v", first, err)
	}
	// The replacement claims the return but omits the covered correction.
	seal, _ := f.replacement(2, first.Seal.Digest, nil)
	f.publishReplacement("package-two", seal, 2)
	bundle := f.export(seal.Digest)
	if _, err := f.verify(bundle, seal.Digest, 2); err == nil {
		t.Fatal("verified a replacement that omitted a retained correction")
	}
}

func TestV2CorrectionSupersessionNeedsNamedReceipt(t *testing.T) {
	f := newV2CloseFixture(t, 1, trialV2Assignments())
	route := f.route("route-one")
	f.mustLaunch("trial-ana", "trial-one")
	quoting := V2PackageAnswer{Verdict: "return", Criterion: "replay", Correction: "quote embedded commas"}
	out, err := f.vote(route, "ana", quoting, "return-quoting")
	if err != nil || out.Correction == nil {
		t.Fatalf("return: %+v %v", out, err)
	}
	request := V2SupersessionRequest{
		Correction: out.Correction.ID, Receipt: out.Correction.Digest,
		Authority: "ops", Reason: "the reauthorized scope retires the check",
	}
	badReceipt := request
	badReceipt.Receipt = out.Seal.Digest
	if _, err := f.desk.V2SupersedeCorrection(f.orderID, f.event(v2ImpactSupersede, "supersede-bad-receipt"), badReceipt); err == nil {
		t.Fatal("superseded a correction without naming the correction or return receipt")
	}
	badAuthority := request
	badAuthority.Authority = "ana"
	if _, err := f.desk.V2SupersedeCorrection(f.orderID, f.event(v2ImpactSupersede, "supersede-bad-authority"), badAuthority); err == nil {
		t.Fatal("an unrelated reviewer retired a correction")
	}
	if _, err := f.desk.V2SupersedeCorrection(f.orderID, f.event(v2ImpactSupersede, "supersede-good"), request); err != nil {
		t.Fatalf("eligible owner could not retire the correction: %v", err)
	}
	if active, err := f.desk.V2ActiveCorrections(f.orderID); err != nil || len(active) != 0 {
		t.Fatalf("superseded correction still binds: %+v %v", active, err)
	}
	if _, err := f.desk.V2SupersedeCorrection(f.orderID, f.event(v2ImpactSupersede, "supersede-again"), request); err == nil {
		t.Fatal("superseded the same correction twice")
	}
}

func (f *v2CloseFixture) replacementWith(generation uint64, previous string, corrections []string, mutate func(*evidence.OrderV2Candidate)) (evidence.OrderSeal, evidence.OrderV2Candidate) {
	seal, candidate := f.replacement(generation, previous, corrections)
	if mutate != nil {
		mutate(&candidate)
		var err error
		if seal, err = evidence.SealOrder(evidence.OrderKindCandidateV2, candidate, f.desk.journal.key); err != nil {
			f.t.Fatal(err)
		}
	}
	return seal, candidate
}

func TestV2CorrectionThirdPackageBreaksQuoting(t *testing.T) {
	f := newV2CloseFixture(t, 1, trialV2Assignments())
	route := f.route("route-one")
	f.mustLaunch("trial-ana", "trial-one")
	quoting := V2PackageAnswer{Verdict: "return", Criterion: "replay", Correction: "quote embedded commas"}
	first, err := f.vote(route, "ana", quoting, "return-quoting")
	if err != nil || first.Correction == nil {
		t.Fatalf("return: %+v %v", first, err)
	}
	// The replacement carries the correction but its own check now fails.
	seal, _ := f.replacementWith(2, first.Seal.Digest, []string{first.Correction.ID}, func(candidate *evidence.OrderV2Candidate) {
		for index := range candidate.Results {
			if candidate.Results[index].ID == "replay" {
				candidate.Results[index].Status = evidence.OrderV2StatusFail
			}
		}
	})
	f.publishReplacement("package-two", seal, 2)
	f.trialFor("trial-ana", "trial-two", f.qual.Bundle.Scope, seal)
	route2 := f.route("route-two")
	accept := V2PackageAnswer{Verdict: "accept", Answers: map[string]bool{"review": true}}
	if _, err := f.vote(route2, "ana", accept, "accept-broken"); err == nil {
		t.Fatal("accepted a third package that broke the retained quoting correction")
	}
	if order, _, err := f.desk.Load(f.orderID); err != nil || order.Stage == V2StageAccepted {
		t.Fatalf("broken replacement was accepted: %q %v", order.Stage, err)
	}
}

func TestV2ExportFlagsUnknownFreshness(t *testing.T) {
	f := newV2CloseFixture(t, 1, trialV2Assignments())
	f.route("route-package")
	bundle := f.export("")
	verdict, err := VerifyV2OrderEvidence(bundle, V2EvidenceTrust{PublicKeys: []ed25519.PublicKey{f.desk.journal.pub}})
	if err != nil || verdict.Freshness != "unknown" || verdict.Current || verdict.Historical {
		t.Fatalf("unanchored candidate: %+v %v", verdict, err)
	}
	// A disposition without a trusted anchor is refused rather than guessed.
	closed := newV2CloseFixture(t, 1, trialV2Assignments())
	closedRoute := closed.route("route-package")
	if _, err := closed.vote(closedRoute, "ana", V2PackageAnswer{Verdict: "reject"}, "reject-closed"); err != nil {
		t.Fatal(err)
	}
	unanchored, err := VerifyV2OrderEvidence(closed.export(""), V2EvidenceTrust{PublicKeys: []ed25519.PublicKey{closed.desk.journal.pub}})
	if err == nil || unanchored.Freshness != "unknown" {
		t.Fatalf("disposition without an anchor: %+v %v", unanchored, err)
	}
}

func TestV2CorrectionSameObligationReturnedTwice(t *testing.T) {
	f := newV2CloseFixture(t, 1, trialV2Assignments())
	route := f.route("route-one")
	f.mustLaunch("trial-ana", "trial-one")
	firstAnswer := V2PackageAnswer{Verdict: "return", Criterion: "replay", Correction: "quote embedded commas"}
	first, err := f.vote(route, "ana", firstAnswer, "return-quoting-one")
	if err != nil || first.Correction == nil {
		t.Fatalf("first return: %+v %v", first, err)
	}
	secondSeal, _ := f.replacement(2, first.Seal.Digest, []string{first.Correction.ID})
	f.publishReplacement("package-two", secondSeal, 2)
	f.trialFor("trial-ana", "trial-two", f.qual.Bundle.Scope, secondSeal)
	secondRoute := f.route("route-two")
	secondAnswer := V2PackageAnswer{Verdict: "return", Criterion: "replay", Correction: "escape the quote character too"}
	second, err := f.vote(secondRoute, "ana", secondAnswer, "return-quoting-two")
	if err != nil || second.Correction == nil || second.Correction.ID == first.Correction.ID {
		t.Fatalf("second return on the same obligation: %+v %v", second, err)
	}
	if second.Correction.Prior != first.Correction.Digest {
		t.Fatalf("second correction does not record the earlier one: %+v", second.Correction)
	}
	// Both retained correction events stay verifiable in the export.
	thirdSeal, _ := f.replacement(3, second.Seal.Digest, []string{first.Correction.ID, second.Correction.ID})
	f.publishReplacement("package-three", thirdSeal, 3)
	verdict, err := f.verify(f.export(thirdSeal.Digest), thirdSeal.Digest, 3)
	if err != nil || !verdict.Current || !verdict.MachineReady {
		t.Fatalf("two corrections for one obligation: %+v %v", verdict, err)
	}
}
