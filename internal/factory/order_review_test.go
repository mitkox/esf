package factory

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/chat"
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

// ── V2 package disposition (U13/KTD2/KTD5/KTD9) ─────────────────────────────
//
// These tests drive the V2 disposition core with generated keys, the fake Cube
// provider and in-memory trial sessions. They prove acceptance gating, one
// winning outcome under a race, correction retention and offline export; they
// cannot establish live identity or the truth of a product measurement.

const v2CloseTenant = "11111111-2222-4333-8444-555555555555"

type v2CloseFixture struct {
	*trialV2Fixture
	gateway  ed25519.PrivateKey
	access   *testAccess
	frozen   spec.V2Frozen
	envelope spec.V2Envelope
	seats    int
	steps    int
	events   map[string]chat.V2DecisionEvent
	answers  map[string]V2PackageAnswer
}

func (f *v2CloseFixture) event(action, id string) V2Event {
	return f.eventBy(action, id, "gateway")
}

func (f *v2CloseFixture) eventBy(action, id, principal string) V2Event {
	f.steps++
	ev, err := NewV2Event(action, principal, f.desk.Project(), f.desk.Now(), map[string]string{"step": id})
	if err != nil {
		f.t.Fatal(err)
	}
	if err = ev.WithEventID(id); err != nil {
		f.t.Fatal(err)
	}
	return ev
}

func (f *v2CloseFixture) update(id string, fn func(*V2Order) (string, error)) {
	f.t.Helper()
	if _, err := f.desk.Update(f.orderID, f.event("setup", id), fn); err != nil {
		f.t.Fatalf("setup %s: %v", id, err)
	}
}

func newV2CloseFixture(t *testing.T, seats int, trials []evidence.OrderV2TrialAssignment) *v2CloseFixture {
	t.Helper()
	if seats < 1 || seats > 2 {
		t.Fatalf("unsupported package seat count %d", seats)
	}
	base := newTrialV2Fixture(t, trials)
	desk := base.desk
	gatewayPub, gateway, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	people := map[string]OrderPerson{
		"requester": {GitHub: "requester", Teams: "requester-teams", Roles: []string{"requester"}},
		"sponsor":   {GitHub: "sponsor", Teams: "sponsor-teams", Roles: []string{"owner"}},
		"ana":       {GitHub: "ana-gh", Teams: "team-ana", Roles: []string{"reviewer", V2RoleTrial}},
		"bo":        {GitHub: "bo-gh", Teams: "team-bo", Roles: []string{"reviewer"}},
		"ops":       {GitHub: "ops-gh", Teams: "team-ops", Roles: []string{"owner", "operator"}},
	}
	desk.policy.Approvals = OrderApprovals{
		DecisionKey: gatewayPub, Tenant: v2CloseTenant, Conversation: "conversation-1",
		People: people,
	}
	desk.cfg.Policies = riskTestConfig().Policies
	desk.policy.RiskPolicy, desk.policy.WorkType = "standard", "feature"
	desk.policy.MaxRisk = RiskTierHumanApproval

	request := V2Request{
		Text: "Add a CSV export of readings for the selected site", Author: "requester", Team: "core",
		Role: "requester", Sponsor: "sponsor", Tenant: v2CloseTenant, Conversation: "conversation-1",
		RequestID: "request-1", MessageID: "message-1", At: desk.Now(),
	}
	frozen := spec.V2Frozen{
		Schema: "esf/spec/v2/frozen", Project: desk.Project(),
		Examples: []spec.V2Example{{
			ID: "review", Requirement: "The export carries the reviewed rows",
			Given: "the approved site", When: "the reviewer exports", Then: "the rows are readable",
			Expected: "found", Unit: "section",
		}},
		Checks:  map[string]spec.V2CheckBinding{"review": {Family: "review", ManualRole: "reviewer", Rubric: "check quoting and row order"}},
		Roles:   map[string][]string{"reviewer": {"ana", "bo"}},
		MaxRisk: string(RiskTierLow),
	}
	frozen.Seal()
	envelope := spec.V2Envelope{
		Schema: spec.V2EnvelopeSchema, Project: desk.Project(), Digest: "",
		People: map[string]spec.V2Person{
			"ana":   {Roles: []string{"reviewer"}},
			"bo":    {Roles: []string{"reviewer"}},
			"ops":   {Roles: []string{"owner", "operator"}},
			"alice": {Roles: []string{"implementer"}},
		},
		Roles: map[string]int{"reviewer": seats},
	}
	envelope.Seal()

	fixture := &v2CloseFixture{
		trialV2Fixture: base, gateway: gateway, access: &testAccess{},
		frozen: frozen, envelope: envelope, seats: seats,
	}
	fixture.update("attributed-request", func(order *V2Order) (string, error) {
		return "amended", order.PutUnit("create", request)
	})
	fixture.update("frozen-proposal", func(order *V2Order) (string, error) {
		return "proposed", order.PutUnit(v2ProposalUnit, V2ProposalState{
			Schema: v2ProposalStateSchema, Envelope: envelope, Frozen: frozen,
		})
	})
	if _, err = desk.V2RecordCandidate(base.orderID, base.qual.Bundle.Scope, base.qual.Bundle.Candidate); err != nil {
		t.Fatalf("record candidate evidence: %v", err)
	}
	fixture.events = map[string]chat.V2DecisionEvent{}
	fixture.answers = map[string]V2PackageAnswer{}
	return fixture
}

func (f *v2CloseFixture) route(id string) V2PackageRoute {
	f.t.Helper()
	route, err := f.desk.V2RoutePackage(f.t.Context(), f.access, f.orderID, f.event(v2ClosureRoute, id))
	if err != nil {
		f.t.Fatalf("route package review: %v", err)
	}
	return route
}

func (f *v2CloseFixture) assignment(route V2PackageRoute, owner string) V2Assignment {
	f.t.Helper()
	for _, assignment := range route.Assignments {
		if assignment.Owner == owner {
			return assignment
		}
	}
	f.t.Fatalf("route has no assignment owned by %q: %+v", owner, route.Assignments)
	return V2Assignment{}
}

func (f *v2CloseFixture) issue(id string, assignment V2Assignment, answer V2PackageAnswer) chat.V2DecisionChallenge {
	f.t.Helper()
	challenge, _, err := f.desk.V2IssuePackage(f.t.Context(), f.access, f.orderID, f.eventBy(v2ClosureIssue, id, assignment.Owner), assignment.ID, assignment.Owner, answer)
	if err != nil {
		f.t.Fatalf("issue package invitation for %s: %v", assignment.Owner, err)
	}
	return challenge
}

func (f *v2CloseFixture) sign(challenge chat.V2DecisionChallenge, verdict string) chat.V2DecisionEvent {
	f.t.Helper()
	event := chat.V2DecisionEvent{
		Challenge: challenge, TenantID: challenge.Binding.TenantID,
		ConversationID: challenge.Binding.ConversationID, UserID: challenge.Binding.UserID,
		AccountType: chat.AccountTypeUser, Verdict: verdict, MessageID: "message-" + challenge.Nonce,
		ConfirmedAt: f.desk.Now(),
	}
	payload, err := chat.V2DecisionEventPayload(event)
	if err != nil {
		f.t.Fatal(err)
	}
	event.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(f.gateway, payload))
	return event
}

func (f *v2CloseFixture) vote(route V2PackageRoute, owner string, answer V2PackageAnswer, id string) (V2PackageOutcome, error) {
	assignment := f.assignment(route, owner)
	challenge := f.issue(id, assignment, answer)
	event := f.sign(challenge, answer.Verdict)
	f.events[id], f.answers[id] = event, answer
	return f.desk.V2Dispose(f.t.Context(), f.access, f.orderID, V2PackageResponse{Event: event, Answer: answer})
}

func (f *v2CloseFixture) replay(id string) (V2PackageOutcome, error) {
	f.t.Helper()
	event, ok := f.events[id]
	if !ok {
		f.t.Fatalf("no recorded package event %q", id)
	}
	return f.desk.V2Dispose(f.t.Context(), f.access, f.orderID, V2PackageResponse{Event: event, Answer: f.answers[id]})
}

func (f *v2CloseFixture) trialFor(assignment, eventID string, scopeSeal, candidateSeal evidence.OrderSeal) OrderV2TrialLaunchResult {
	f.t.Helper()
	in := f.input(assignment, eventID, f.runner())
	in.ScopeSeal, in.CandidateSeal = scopeSeal, candidateSeal
	result, err := f.desk.LaunchOrderV2Trial(f.t.Context(), f.provider, f.transport, in)
	if err != nil {
		f.t.Fatalf("launch trial %s: %v", assignment, err)
	}
	return result
}

func (f *v2CloseFixture) export(digest string) evidence.OrderV2Bundle {
	f.t.Helper()
	bundle, err := f.desk.V2ExportEvidence(f.orderID, digest)
	if err != nil {
		f.t.Fatalf("export candidate %q: %v", digest, err)
	}
	return bundle
}

func (f *v2CloseFixture) verify(bundle evidence.OrderV2Bundle, active string, generation uint64) (evidence.OrderV2Verdict, error) {
	f.t.Helper()
	return VerifyV2OrderEvidence(bundle, V2EvidenceTrust{
		PublicKeys: []ed25519.PublicKey{f.desk.journal.pub}, AsOf: time.Now(),
		ActiveCandidate: active, ActiveGeneration: generation,
	})
}

func (f *v2CloseFixture) replacement(generation uint64, previous string, corrections []string) (evidence.OrderSeal, evidence.OrderV2Candidate) {
	f.t.Helper()
	var candidate evidence.OrderV2Candidate
	if err := evidence.VerifyOrderSeal(f.qual.Bundle.Candidate, evidence.OrderKindCandidateV2,
		[]ed25519.PublicKey{f.desk.journal.pub}, &candidate); err != nil {
		f.t.Fatal(err)
	}
	candidate.Generation, candidate.PreviousReceipt, candidate.Corrections = generation, previous, corrections
	seal, err := evidence.SealOrder(evidence.OrderKindCandidateV2, candidate, f.desk.journal.key)
	if err != nil {
		f.t.Fatal(err)
	}
	return seal, candidate
}

func (f *v2CloseFixture) publishReplacement(id string, seal evidence.OrderSeal, generation uint64) {
	f.t.Helper()
	publish := f.event("candidate_publish", id+"-publish")
	if _, err := f.desk.PublishCandidate(f.orderID, publish, V2CandidateRef{
		Digest: seal.Digest, Generation: generation, At: f.desk.Now(),
	}); err != nil {
		f.t.Fatalf("publish replacement: %v", err)
	}
	verified := f.event("stage_verified", id+"-verified")
	if _, err := f.desk.Update(f.orderID, verified, func(order *V2Order) (string, error) {
		return "verified", order.Transition(V2StageVerified, "replacement candidate qualified", verified)
	}); err != nil {
		f.t.Fatalf("advance replacement: %v", err)
	}
	if _, err := f.desk.V2RecordCandidate(f.orderID, f.qual.Bundle.Scope, seal); err != nil {
		f.t.Fatalf("record replacement: %v", err)
	}
}

func TestV2DispositionAcceptRequiresCompleteQuorum(t *testing.T) {
	f := newV2CloseFixture(t, 2, trialV2Assignments())
	route := f.route("route-package")
	if len(route.Assignments) != 2 || len(route.Deliveries) != 2 || len(route.Blocked) != 0 {
		t.Fatalf("unexpected package route: %+v", route)
	}
	ana := f.assignment(route, "ana")
	accept := V2PackageAnswer{Verdict: "accept", Answers: map[string]bool{"review": true}}
	issue := func(id string, assignment V2Assignment, answer V2PackageAnswer) (chat.V2DecisionChallenge, error) {
		challenge, _, err := f.desk.V2IssuePackage(t.Context(), f.access, f.orderID, f.eventBy(v2ClosureIssue, id, assignment.Owner), assignment.ID, assignment.Owner, answer)
		return challenge, err
	}
	f.access.denyProof = "ana"
	if _, err := issue("proof-denied", ana, accept); err == nil {
		t.Fatal("issued an invitation without accessible proof")
	}
	f.access.denyProof = ""
	for name, answer := range map[string]V2PackageAnswer{
		"missing judgment":  {Verdict: "accept"},
		"negative judgment": {Verdict: "accept", Answers: map[string]bool{"review": false}},
		"extra judgment":    {Verdict: "accept", Answers: map[string]bool{"review": true, "extra": true}},
	} {
		if _, err := issue("bad-"+strings.ReplaceAll(name, " ", "-"), ana, answer); err == nil {
			t.Fatalf("accepted an invalid package answer: %s", name)
		}
	}
	if out, err := f.vote(route, "ana", accept, "package-accept-ana"); err != nil || out.Outcome != "" || out.Complete || len(out.Pending) != 1 || out.Pending[0] != "reviewer" {
		t.Fatalf("first of two seats: %+v %v", out, err)
	}
	// The last vote completes quorum but the trial is still missing.
	if _, err := f.vote(route, "bo", accept, "package-accept-bo"); err == nil {
		t.Fatal("accepted the candidate without a completed trial")
	}
	f.mustLaunch("trial-ana", "trial-one")
	out, err := f.vote(route, "bo", accept, "package-accept-bo-2")
	if err != nil {
		t.Fatal(err)
	}
	if out.Outcome != evidence.OrderV2OutcomeAccepted || !out.Complete || out.Stage != V2StageAccepted ||
		out.Disposition.Outcome != evidence.OrderV2OutcomeAccepted || len(out.Disposition.TrialRefs) != 1 ||
		len(out.Disposition.HumanEvents) != 2 || out.Counted != 2 {
		t.Fatalf("acceptance: %+v", out)
	}
	order, _, err := f.desk.Load(f.orderID)
	if err != nil || order.Stage != V2StageAccepted {
		t.Fatalf("accepted order stage: %q %v", order.Stage, err)
	}
	status, err := f.desk.V2PackageStatusFor(f.orderID)
	if err != nil || status.Outcome != evidence.OrderV2OutcomeAccepted || status.Candidate != out.Candidate {
		t.Fatalf("package status: %+v %v", status, err)
	}
	verdict, err := f.verify(f.export(""), out.Candidate, out.Generation)
	if err != nil || !verdict.Trusted || !verdict.MachineReady || !verdict.Current || verdict.Outcome != evidence.OrderV2OutcomeAccepted {
		t.Fatalf("offline accepted export: %+v %v", verdict, err)
	}
	replayed, err := f.replay("package-accept-bo-2")
	if err != nil || replayed.Seal.Digest != out.Seal.Digest || replayed.Outcome != out.Outcome {
		t.Fatalf("lost-response replay: %+v %v", replayed, err)
	}
}

func TestV2DispositionRefusesIncompleteAnswers(t *testing.T) {
	f := newV2CloseFixture(t, 1, trialV2Assignments())
	route := f.route("route-package")
	ana := f.assignment(route, "ana")
	for name, answer := range map[string]V2PackageAnswer{
		"return without a correction": {Verdict: "return"},
		"return blanks the text":      {Verdict: "return", Criterion: "replay", Correction: "   "},
		"return answers judgments": {Verdict: "return", Criterion: "replay", Correction: "fix quotes",
			Answers: map[string]bool{"review": true}},
		"reject with conditions": {Verdict: "reject", Criterion: "replay", Correction: "fix quotes"},
		"unknown verdict":        {Verdict: "maybe"},
	} {
		id := "bad-" + strings.ReplaceAll(name, " ", "-")
		if _, _, err := f.desk.V2IssuePackage(t.Context(), f.access, f.orderID, f.eventBy(v2ClosureIssue, id, ana.Owner), ana.ID, ana.Owner, answer); err == nil {
			t.Fatalf("issued an invitation for an invalid answer: %s", name)
		}
	}
	// A return that names no authorized obligation is refused when recorded.
	answer := V2PackageAnswer{Verdict: "return", Criterion: "not-a-criterion", Correction: "fix quotes"}
	challenge := f.issue("unscoped-return", ana, answer)
	event := f.sign(challenge, answer.Verdict)
	if _, err := f.desk.V2Dispose(t.Context(), f.access, f.orderID, V2PackageResponse{Event: event, Answer: answer}); err == nil {
		t.Fatal("retained a correction for an obligation the scope never authorized")
	}
}

func TestV2DispositionRejectClosesWithoutSuccess(t *testing.T) {
	f := newV2CloseFixture(t, 1, trialV2Assignments())
	route := f.route("route-package")
	reject := V2PackageAnswer{Verdict: "reject", Reason: "the export misses the selected site"}
	out, err := f.vote(route, "ana", reject, "package-reject")
	if err != nil {
		t.Fatal(err)
	}
	if out.Outcome != evidence.OrderV2OutcomeRejected || out.Stage != V2StageRejected ||
		out.Disposition.Outcome != evidence.OrderV2OutcomeRejected || len(out.Disposition.Corrections) != 0 ||
		len(out.Disposition.TrialRefs) != 0 || out.Correction != nil {
		t.Fatalf("rejection: %+v", out)
	}
	order, _, err := f.desk.Load(f.orderID)
	if err != nil || order.Stage != V2StageRejected {
		t.Fatalf("rejected order stage: %q %v", order.Stage, err)
	}
	verdict, err := f.verify(f.export(""), out.Candidate, out.Generation)
	if err != nil || verdict.Outcome != evidence.OrderV2OutcomeRejected || !verdict.Current {
		t.Fatalf("offline rejected export: %+v %v", verdict, err)
	}
	replayed, err := f.replay("package-reject")
	if err != nil || replayed.Seal.Digest != out.Seal.Digest {
		t.Fatalf("rejected replay: %+v %v", replayed, err)
	}
}

func TestV2DispositionReturnRetainsCorrection(t *testing.T) {
	f := newV2CloseFixture(t, 1, trialV2Assignments())
	route := f.route("route-package")
	answer := V2PackageAnswer{Verdict: "return", Criterion: "replay", Correction: "quote embedded commas and quotes"}
	out, err := f.vote(route, "ana", answer, "package-return")
	if err != nil {
		t.Fatal(err)
	}
	if out.Outcome != evidence.OrderV2OutcomeReturned || out.Stage != V2StageReturned ||
		len(out.Disposition.Corrections) != 1 || out.Correction == nil ||
		out.Disposition.Corrections[0].Criterion != "replay" || out.Disposition.Corrections[0].Check != "replay" {
		t.Fatalf("return: %+v", out)
	}
	active, err := f.desk.V2ActiveCorrections(f.orderID)
	if err != nil || len(active) != 1 || active[0].ID != out.Correction.ID || active[0].Requirement != "replay" {
		t.Fatalf("retained corrections: %+v %v", active, err)
	}
	replayed, err := f.replay("package-return")
	if err != nil || replayed.Seal.Digest != out.Seal.Digest {
		t.Fatalf("return replay: %+v %v", replayed, err)
	}
	active, err = f.desk.V2ActiveCorrections(f.orderID)
	if err != nil || len(active) != 1 {
		t.Fatalf("a lost reply duplicated the correction: %+v %v", active, err)
	}
	verdict, err := f.verify(f.export(""), out.Candidate, out.Generation)
	if err != nil || verdict.Outcome != evidence.OrderV2OutcomeReturned || !verdict.Current {
		t.Fatalf("offline returned export: %+v %v", verdict, err)
	}
}

func TestV2DispositionRaceLastVoteVersusReturn(t *testing.T) {
	accept := V2PackageAnswer{Verdict: "accept", Answers: map[string]bool{"review": true}}
	t.Run("acceptance wins", func(t *testing.T) {
		f := newV2CloseFixture(t, 2, trialV2Assignments())
		route := f.route("route-package")
		f.mustLaunch("trial-ana", "trial-one")
		if _, err := f.vote(route, "ana", accept, "race-accept-ana"); err != nil {
			t.Fatal(err)
		}
		// Issue the return invitation before the last required vote.
		ana := f.assignment(route, "ana")
		returnAnswer := V2PackageAnswer{Verdict: "return", Criterion: "replay", Correction: "quote embedded commas"}
		returnChallenge := f.issue("race-return", ana, returnAnswer)
		returnEvent := f.sign(returnChallenge, returnAnswer.Verdict)
		f.events["race-return"], f.answers["race-return"] = returnEvent, returnAnswer
		won, err := f.vote(route, "bo", accept, "race-accept-bo")
		if err != nil || won.Outcome != evidence.OrderV2OutcomeAccepted {
			t.Fatalf("last vote: %+v %v", won, err)
		}
		lost, err := f.replay("race-return")
		if err != nil || lost.Outcome != evidence.OrderV2OutcomeAccepted || !lost.Historical || lost.Seal.Digest != won.Seal.Digest {
			t.Fatalf("late return altered the closed decision: %+v %v", lost, err)
		}
		active, err := f.desk.V2ActiveCorrections(f.orderID)
		if err != nil || len(active) != 0 {
			t.Fatalf("late return retained a correction: %+v %v", active, err)
		}
		if again, err := f.replay("race-accept-bo"); err != nil || again.Seal.Digest != won.Seal.Digest {
			t.Fatalf("lost-response replay of the winner: %+v %v", again, err)
		}
		if again, err := f.replay("race-return"); err != nil || again.Seal.Digest != won.Seal.Digest {
			t.Fatalf("second replay of the loser: %+v %v", again, err)
		}
		order, _, err := f.desk.Load(f.orderID)
		if err != nil || order.Stage != V2StageAccepted {
			t.Fatalf("winning order stage: %q %v", order.Stage, err)
		}
		verdict, err := f.verify(f.export(""), won.Candidate, won.Generation)
		if err != nil || verdict.Outcome != evidence.OrderV2OutcomeAccepted {
			t.Fatalf("offline race winner: %+v %v", verdict, err)
		}
	})
	t.Run("return wins", func(t *testing.T) {
		f := newV2CloseFixture(t, 2, trialV2Assignments())
		route := f.route("route-package")
		ana := f.assignment(route, "ana")
		bo := f.assignment(route, "bo")
		if _, err := f.vote(route, "ana", accept, "race-return-ana-accept"); err != nil {
			t.Fatal(err)
		}
		// Both remaining invitations exist before either is confirmed.
		boChallenge := f.issue("race-return-bo-accept", bo, accept)
		returnChallenge := f.issue("race-return-return", ana, V2PackageAnswer{Verdict: "return", Criterion: "replay", Correction: "sort rows by site"})
		returnAnswer := V2PackageAnswer{Verdict: "return", Criterion: "replay", Correction: "sort rows by site"}
		returnEvent := f.sign(returnChallenge, "return")
		f.events["race-return-return"], f.answers["race-return-return"] = returnEvent, returnAnswer
		won, err := f.replay("race-return-return")
		if err != nil || won.Outcome != evidence.OrderV2OutcomeReturned {
			t.Fatalf("return: %+v %v", won, err)
		}
		lostEvent := f.sign(boChallenge, "accept")
		lost, err := f.desk.V2Dispose(t.Context(), f.access, f.orderID, V2PackageResponse{Event: lostEvent, Answer: accept})
		if err != nil || lost.Outcome != evidence.OrderV2OutcomeReturned || !lost.Historical || lost.Seal.Digest != won.Seal.Digest {
			t.Fatalf("late acceptance altered the returned candidate: %+v %v", lost, err)
		}
		order, _, err := f.desk.Load(f.orderID)
		if err != nil || order.Stage != V2StageReturned {
			t.Fatalf("returned order stage: %q %v", order.Stage, err)
		}
		active, err := f.desk.V2ActiveCorrections(f.orderID)
		if err != nil || len(active) != 1 {
			t.Fatalf("returned correction: %+v %v", active, err)
		}
	})
	t.Run("committed contribution prevents acceptance", func(t *testing.T) {
		f := newV2CloseFixture(t, 2, trialV2Assignments())
		route := f.route("route-package")
		f.mustLaunch("trial-ana", "trial-one")
		if _, err := f.vote(route, "ana", accept, "held-accept-ana"); err != nil {
			t.Fatal(err)
		}
		held := f.event("impact_hold", "impact-hold")
		if _, err := f.desk.Update(f.orderID, held, func(order *V2Order) (string, error) {
			if err := order.AddContribution(V2Contribution{
				ID: "late", Author: "ana", Text: "sort the rows by site", Digest: digestOf("sort the rows by site"),
				Revision: order.Revision + 1, At: f.desk.Now(),
			}); err != nil {
				return "", err
			}
			order.Hold = "impact:pending"
			return "held", nil
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.vote(route, "bo", accept, "held-accept-bo"); err == nil {
			t.Fatal("accepted while a committed contribution was unresolved")
		}
		if order, _, err := f.desk.Load(f.orderID); err != nil || order.Stage == V2StageAccepted {
			t.Fatalf("held order accepted: %q %v", order.Stage, err)
		}
	})
}

// TestV2DispositionReloadContentionCommitsOnce forces the journal head to move
// between the decision's validation and its conditional write. The bounded
// reload retry must revalidate the challenge, subject and current authority and
// commit exactly one disposition instead of denying the confirmation.
func TestV2DispositionReloadContentionCommitsOnce(t *testing.T) {
	f := newV2CloseFixture(t, 1, trialV2Assignments())
	route := f.route("route-package")
	ana := f.assignment(route, "ana")
	answer := V2PackageAnswer{Verdict: "reject", Reason: "the export misses the selected site"}
	challenge := f.issue("reload-dispose", ana, answer)
	event := f.sign(challenge, "reject")

	entered := make(chan struct{})
	release := make(chan struct{})
	var proofs int32
	var once sync.Once
	f.access.onProof = func() {
		atomic.AddInt32(&proofs, 1)
		once.Do(func() {
			close(entered)
			<-release
		})
	}
	type disposed struct {
		out V2PackageOutcome
		err error
	}
	done := make(chan disposed, 1)
	go func() {
		out, err := f.desk.V2Dispose(context.Background(), f.access, f.orderID, V2PackageResponse{Event: event, Answer: answer})
		done <- disposed{out: out, err: err}
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the disposition never reached its authority check")
	}
	// Move the head while the decision is between validation and the write.
	f.update("reload-contention", func(order *V2Order) (string, error) {
		return "touched", order.PutUnit("test_contention", map[string]string{"step": "reload"})
	})
	close(release)
	got := <-done
	if got.err != nil {
		t.Fatalf("a contended disposition was denied instead of retried: %v", got.err)
	}
	if got.out.Outcome != evidence.OrderV2OutcomeRejected || got.out.Stage != V2StageRejected {
		t.Fatalf("unexpected disposition: %+v", got.out)
	}
	if atomic.LoadInt32(&proofs) < 2 {
		t.Fatalf("the reload path did not recheck authority: %d checks", proofs)
	}
	// The same signed event now returns the recorded outcome, and the closed
	// stage remains unchanged.
	f.events["reload-dispose"], f.answers["reload-dispose"] = event, answer
	replayed, err := f.replay("reload-dispose")
	if err != nil || replayed.Outcome != evidence.OrderV2OutcomeRejected || replayed.Seal.Digest != got.out.Seal.Digest {
		t.Fatalf("recorded outcome: %+v %v", replayed, err)
	}
	order, _, err := f.desk.Load(f.orderID)
	if err != nil || order.Stage != V2StageRejected {
		t.Fatalf("closed order stage: %q %v", order.Stage, err)
	}
}
