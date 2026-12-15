package factory

// V2 feedback impact tests (U9/KTD6). These are state tests: they prove the
// classification, the signed correction, the checked affected set and the
// attempt fencing. Concurrent scheduling is U10's separate gate.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/spec"
)

// ── fixture helpers ─────────────────────────────────────────────────────────

// v2ImpactFixtureFor builds the committed U7/U8 fixture and optionally adds
// sealed mappings before the scope is authorized. Nothing here touches the
// network: repositories are local Git fixtures and every key is generated.
func v2ImpactFixtureFor(t *testing.T, extra func(*spec.V2Frozen)) *v2AttemptFixture {
	t.Helper()
	if extra == nil {
		return v2AttemptFixtureFor(t)
	}
	base := v2DecisionFixtureFor(t)
	fixture := &v2AttemptFixture{v2DecisionFixture: base, probeDigest: discoveryDigest("sample-probe")}
	base.desk.policy.Runtime.SampleProbe = OrderProgram{Path: "/opt/esf/sample-probe", Digest: fixture.probeDigest}
	fixture.mutateFrozen(t, "impact-mappings", extra)
	fixture.bindSampleFixture(t)
	base.authorizeScope(t, base.scopeRoute(t, "route-scope"))
	base.startRunning(t)
	return fixture
}

func (f *v2AttemptFixture) contribute(t *testing.T, id, author, text string) V2Contribution {
	t.Helper()
	event := f.eventBy(t, "contribute", id, author)
	contribution := V2Contribution{
		ID: id, Author: author, Text: text, Digest: discoveryDigest(text), At: event.At,
	}
	if _, err := f.desk.Update(f.order.ID, event, func(order *V2Order) (string, error) {
		contribution.Revision = order.Revision + 1
		return "contributed", order.AddContribution(contribution)
	}); err != nil {
		t.Fatalf("contribute %s: %v", id, err)
	}
	f.reload(t)
	return contribution
}

func (f *v2AttemptFixture) mutateFrozen(t *testing.T, id string, mutate func(*spec.V2Frozen)) {
	t.Helper()
	event := f.event(t, "scope_mapping", id)
	if _, err := f.desk.Update(f.order.ID, event, func(order *V2Order) (string, error) {
		var stored V2ProposalState
		if err := order.Unit(v2ProposalUnit, &stored); err != nil {
			return "", err
		}
		mutate(&stored.Frozen)
		stored.Frozen.Seal()
		return "mapped", order.PutUnit(v2ProposalUnit, stored)
	}); err != nil {
		t.Fatalf("mutate frozen scope: %v", err)
	}
	f.reload(t)
}

func (f *v2AttemptFixture) transition(t *testing.T, id, stage string) {
	t.Helper()
	event := f.event(t, "stage_transition", id)
	if _, err := f.desk.Update(f.order.ID, event, func(order *V2Order) (string, error) {
		return stage, order.Transition(stage, "fixture", event)
	}); err != nil {
		t.Fatalf("transition to %s: %v", stage, err)
	}
	f.reload(t)
}

func (f *v2AttemptFixture) publishCandidate(t *testing.T, id string, generation uint64) V2CandidateRef {
	t.Helper()
	ref := V2CandidateRef{Digest: discoveryDigest("candidate-" + id), Generation: generation}
	event := f.event(t, "candidate", id)
	if _, err := f.desk.PublishCandidate(f.order.ID, event, ref); err != nil {
		t.Fatalf("publish candidate: %v", err)
	}
	f.reload(t)
	return ref
}

func (f *v2AttemptFixture) classify(t *testing.T, claim V2FeedbackClaim) V2FeedbackClassification {
	t.Helper()
	got, err := f.desk.V2ClassifyFeedback(f.order.ID, claim)
	if err != nil {
		t.Fatalf("classify feedback: %v", err)
	}
	return got
}

func (f *v2AttemptFixture) reconcile(t *testing.T, id string, claim V2FeedbackClaim, advice V2FeedbackAdvice) V2FeedbackOutcome {
	t.Helper()
	out, err := f.desk.V2ReconcileFeedback(f.order.ID, f.event(t, v2ImpactReconcile, id), claim, advice)
	if err != nil {
		t.Fatalf("reconcile feedback: %v", err)
	}
	f.reload(t)
	return out
}

func (f *v2AttemptFixture) impactState(t *testing.T) V2ImpactState {
	t.Helper()
	order, _, err := f.desk.Load(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	state, err := v2ImpactStateFor(&order)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func (f *v2AttemptFixture) decisionState(t *testing.T) V2DecisionState {
	t.Helper()
	mem, err := f.desk.v2DecisionLoad(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	return mem.state
}

func (f *v2AttemptFixture) executionState(t *testing.T) V2ExecutionState {
	t.Helper()
	order, _, err := f.desk.Load(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	state, err := v2ExecutionState(&order)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func (f *v2AttemptFixture) attemptFor(t *testing.T, task string) V2Attempt {
	t.Helper()
	var found V2Attempt
	for _, attempt := range f.status(t).Attempts {
		if attempt.Task == task {
			found = attempt
		}
	}
	if found.ID == "" {
		t.Fatalf("no attempt for task %q", task)
	}
	return found
}

func v2ImpactDigest(seed string) string {
	return discoveryDigest(seed)
}

func v2Contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func v2ContainsText(values []string, want string) bool {
	for _, value := range values {
		if strings.Contains(value, want) {
			return true
		}
	}
	return false
}

// v2ImpactExtraMappings adds the timestamp work, its client consumer and an
// independent CSV escaping check used by AE3/AE9.
func v2ImpactExtraMappings(frozen *spec.V2Frozen) {
	frozen.Examples = append(frozen.Examples,
		spec.V2Example{
			ID: "date-boundary", Sources: []string{"request"},
			Requirement: "The export date range follows the approved time zone",
			Given:       "a reading at 00:30 site time", When: "the export groups by date",
			Then: "the local and UTC dates are shown explicitly", Expected: "site-local",
			Unit: "calendar date", Check: spec.V2CheckRequest{Family: "date-boundary"},
			Tasks: []string{"service-time"},
		},
		spec.V2Example{
			ID: "escaping", Sources: []string{"request"},
			Requirement: "CSV escaping preserves quotes and newlines",
			Given:       "a value with a quoted newline", When: "the CSV is written",
			Then: "the field is quoted exactly", Expected: "escaped", Unit: "csv field",
			Check: spec.V2CheckRequest{Family: "csv-escaping"}, Tasks: []string{"client-quote"},
		},
		spec.V2Example{
			ID: "timezone", Sources: []string{"request"},
			Requirement: "The export shows the reading time zone",
			Given:       "an export row", When: "the CSV is written",
			Then: "a time-zone column appears", Expected: "timezone", Unit: "column",
			Check: spec.V2CheckRequest{Family: "timezone-column"}, Tasks: []string{"client-timezone"},
		},
	)
	frozen.Tasks = append(frozen.Tasks,
		spec.V2Task{
			ID: "service-time", Kind: "code", Owner: "operator", Repository: "service",
			Summary: "Apply the site time zone to the export date range",
			Reads:   []string{"internal/ingest/replay.go"}, Writes: []string{"internal/ingest/time.go"},
			Risk: "low", Consumers: []string{"client export"},
		},
		spec.V2Task{
			ID: "client-quote", Kind: "check", Owner: "operator", Repository: "client",
			Summary: "Check CSV escaping independently of date logic",
			Reads:   []string{"web/src/export.js"}, Risk: "low", Consumers: []string{"csv escaping check"},
		},
		spec.V2Task{
			ID: "client-timezone", Kind: "code", Owner: "operator", Repository: "client",
			Summary: "Add the time-zone column to the export",
			Reads:   []string{"web/src/export.js"}, Writes: []string{"web/src/export.js"},
			Risk: "low",
		},
	)
	for idx := range frozen.Tasks {
		if frozen.Tasks[idx].ID != "client-export" {
			continue
		}
		frozen.Tasks[idx].Depends = append(frozen.Tasks[idx].Depends, "service-time")
	}
	frozen.Checkpoints = append(frozen.Checkpoints, spec.V2Checkpoint{
		ID: "time-gate", Description: "The owner reviews the time-zone behavior before integration",
		Owner: "operator", WaitsFor: []string{"service-time"},
	})
	if frozen.Checks == nil {
		frozen.Checks = map[string]spec.V2CheckBinding{}
	}
	for id, family := range map[string]string{
		"date-boundary": "date-boundary", "escaping": "csv-escaping", "timezone": "timezone-column",
	} {
		frozen.Checks[id] = spec.V2CheckBinding{
			Family: family, PublicExpected: "site-local", Expected: "private-" + family,
			Unit: "value", Measure: family, Mandatory: true,
			FixtureDigest: v2ImpactDigest("fixture-" + family), ToolDigest: v2ImpactDigest("tool-" + family),
		}
	}
}

// v2ImpactReplacementScope simulates U6 freezing the revised scope after the
// owner authorizes the time-zone column.
func v2ImpactReplacementScope(frozen *spec.V2Frozen) {
	frozen.Examples = append(frozen.Examples, spec.V2Example{
		ID: "timezone-replacement", Sources: []string{"request"},
		Requirement: "The export includes an explicit time-zone column",
		Given:       "an export row", When: "the CSV is written",
		Then: "the site time zone appears in a dedicated column", Expected: "timezone",
		Unit: "column", Check: spec.V2CheckRequest{Family: "timezone-column"},
		Tasks: []string{"client-timezone-replacement"},
	})
	frozen.Tasks = append(frozen.Tasks, spec.V2Task{
		ID: "client-timezone-replacement", Kind: "code", Owner: "operator", Repository: "client",
		Summary: "Add the approved time-zone column to the export",
		Reads:   []string{"web/src/export.js"}, Writes: []string{"web/src/export.js"},
		Risk: "low",
	})
	if frozen.Checks == nil {
		frozen.Checks = map[string]spec.V2CheckBinding{}
	}
	frozen.Checks["timezone-replacement"] = spec.V2CheckBinding{
		Family: "timezone-column", PublicExpected: "timezone", Expected: "private-timezone",
		Unit: "column", Measure: "timezone column", Mandatory: true,
		FixtureDigest: v2ImpactDigest("fixture-timezone-replacement"),
		ToolDigest:    v2ImpactDigest("tool-timezone-replacement"),
	}
}

// ── AE2: two people report one defect ───────────────────────────────────────

func TestV2FeedbackDuplicateReportsOneCorrection(t *testing.T) {
	f := v2ImpactFixtureFor(t, nil)
	alice := f.contribute(t, "fb-alice-1", "alice", "Replaying a backlog duplicates a row when two events share a site, device and sequence.")
	bob := f.contribute(t, "fb-bob-1", "bob", "After a restart the same reading appears twice; example: three events with identical site/device/sequence keys.")

	first := V2FeedbackClaim{
		Contributions: []string{alice.ID}, Kind: "defect", Requirement: "restart",
		Check: "restart-identities", Example: "two readings for one site-device-sequence",
	}
	classified := f.classify(t, first)
	if classified.Class != V2FeedbackCoveredCorrection {
		t.Fatalf("duplicate-row report was not a covered correction: %+v", classified)
	}
	if !v2Contains(classified.Impact.Held, "service-replay") ||
		!v2Contains(classified.Impact.Held, "client-export") ||
		!v2Contains(classified.Impact.Independent, "client-site") {
		t.Fatalf("affected set ignored the sealed dependents: %+v", classified.Impact)
	}
	applied := f.reconcile(t, "reconcile-alice", first, V2FeedbackAdvice{})
	if applied.Correction == nil || !applied.Correction.Sealed(f.desk.journal.pub) {
		t.Fatalf("covered correction was not signed: %+v", applied.Correction)
	}
	firstDigest := applied.Correction.Digest
	if applied.ReadinessWithdrawn || applied.Hold != "" {
		t.Fatalf("a covered correction paused unaffected work: %+v", applied)
	}
	fenced := map[string]bool{}
	for _, reopened := range applied.Fenced {
		fenced[reopened.Task] = true
	}
	if !fenced["service-replay"] || !fenced["client-export"] {
		t.Fatalf("affected tasks and dependents were not given a new generation: %+v", applied.Fenced)
	}

	// Both authors and examples are retained on one correction.
	duplicate := V2FeedbackClaim{
		Contributions: []string{bob.ID}, Kind: "defect", Requirement: "restart",
		Check: "restart-identities", Example: "three identical keys after a restart",
		DuplicateOf: alice.ID,
	}
	second := f.reconcile(t, "reconcile-bob", duplicate, V2FeedbackAdvice{})
	if second.Correction == nil || second.Correction.ID != applied.Correction.ID {
		t.Fatalf("the duplicate report created a second correction: %+v", second.Correction)
	}
	if !second.Duplicate || second.Correction.Prior != firstDigest {
		t.Fatalf("duplicate did not amend the original correction: %+v", second)
	}
	if !v2Contains(second.Correction.Authors, "alice") || !v2Contains(second.Correction.Authors, "bob") ||
		len(second.Correction.Examples) != 2 || !v2Contains(second.Correction.Contributions, bob.ID) {
		t.Fatalf("both authors and examples were not retained: %+v", second.Correction)
	}
	active, err := f.desk.V2ActiveCorrections(f.order.ID)
	if err != nil || len(active) != 1 {
		t.Fatalf("one defect produced %d corrections: %v", len(active), err)
	}

	// A repeated delivery recovers the recorded response without a second grant.
	replay := f.reconcile(t, "reconcile-retry", first, V2FeedbackAdvice{})
	if replay.Correction == nil || replay.Correction.ID != applied.Correction.ID {
		t.Fatalf("a transport retry changed the correction: %+v", replay)
	}
	corrections := f.impactState(t).Corrections
	if len(corrections) != 2 {
		t.Fatalf("a replay added correction events: %+v", corrections)
	}

	// An incompatible third example needs an owner decision instead of a second fix.
	carol := f.contribute(t, "fb-carol-1", "carol", "The site filter also returns rows from the neighbouring site.")
	third := V2FeedbackClaim{
		Contributions: []string{carol.ID}, Kind: "defect", Requirement: "site",
		Check: "restart-identities", Example: "rows for the neighbouring site",
	}
	classifiedThird := f.classify(t, third)
	if classifiedThird.Class != V2FeedbackCompetingInterpretation {
		t.Fatalf("an incompatible example did not open a decision: %+v", classifiedThird)
	}
	conflict := f.reconcile(t, "reconcile-carol", third, V2FeedbackAdvice{
		Recommendation: "Keep the approved site filter and file the neighbouring-site rows separately.",
	})
	if conflict.Decision == nil || conflict.Decision.Dispute.Question == "" ||
		conflict.Decision.Dispute.Consequence == "" || conflict.Decision.Dispute.Recommendation == "" {
		t.Fatalf("decision did not carry comparison, consequence and recommendation: %+v", conflict.Decision)
	}
	if !v2Contains(conflict.Impact.Held, "client-site") || !v2Contains(conflict.Impact.Held, "client-export") {
		t.Fatalf("the competing report did not hold its dependents: %+v", conflict.Impact)
	}

	// The signed correction stays durable even though no reviewer returned a
	// package: it is mirrored into the decision unit every replacement reads.
	decisions := f.decisionState(t)
	mirrored := false
	for _, correction := range decisions.Corrections {
		if correction.ID == applied.Correction.ID && strings.Contains(correction.Text, "Retain this obligation") {
			mirrored = true
		}
	}
	if !mirrored {
		t.Fatalf("covered correction did not reach the replacement packet path: %+v", decisions.Corrections)
	}
}

// ── AE3: UTC+02:00 boundary and the independent escaping check ──────────────

func TestV2FeedbackTimezoneBoundaryAndIndependence(t *testing.T) {
	f := v2ImpactFixtureFor(t, v2ImpactExtraMappings)
	carol := f.contribute(t, "fb-boundary", "carol", "A 00:30 reading belongs to the local date, not the UTC date.")

	claim := V2FeedbackClaim{
		Contributions: []string{carol.ID}, Kind: "interpretation", Requirement: "date-boundary",
		Options:  []string{"site-local date", "UTC date"},
		Boundary: &V2FeedbackBoundary{At: time.Date(2026, 12, 13, 22, 30, 0, 0, time.UTC), OffsetMinutes: 120},
		Example:  "a reading at 00:30 site time on 14 December",
	}
	classified := f.classify(t, claim)
	if classified.Class != V2FeedbackCompetingInterpretation {
		t.Fatalf("date-boundary reading did not need an owner: %+v", classified)
	}
	if !strings.Contains(classified.Comparison, "2026-12-14 00:30") ||
		!strings.Contains(classified.Comparison, "2026-12-13 22:30") ||
		!strings.Contains(classified.Comparison, "ahead of") {
		t.Fatalf("comparison did not show the previous UTC date: %q", classified.Comparison)
	}
	if !v2Contains(classified.Impact.Held, "service-time") ||
		!v2Contains(classified.Impact.Held, "client-export") {
		t.Fatalf("timestamp work or its consumer was not held: %+v", classified.Impact)
	}
	if !v2Contains(classified.Impact.Independent, "client-quote") {
		t.Fatalf("the independent escaping check was not proven independent: %+v", classified.Impact)
	}
	if evidence := classified.Impact.Evidence["client-quote"]; len(evidence) == 0 {
		t.Fatalf("independence carried no checked mapping evidence: %+v", classified.Impact.Evidence)
	}
	for _, edge := range classified.Impact.Mappings {
		if strings.Contains(edge, "example:escaping") {
			goto mapped
		}
	}
	t.Fatalf("the escaping check was not a checked mapping: %+v", classified.Impact.Mappings)
mapped:
	out := f.reconcile(t, "reconcile-boundary", claim, V2FeedbackAdvice{
		Recommendation: "Keep site-local dates and record UTC only as an implementation detail.",
		Recipient:      "operator",
	})
	if out.Decision == nil || !strings.Contains(out.Decision.Dispute.Consequence, "2026-12-13 22:30") {
		t.Fatalf("owner decision omitted the boundary consequence: %+v", out.Decision)
	}
	if out.Stage != V2StageHeld || out.Hold == "" {
		t.Fatalf("affected work was not paused immediately: %+v", out)
	}
	spend := f.executionState(t).Spend

	// The mapped owner receives exactly one packet with the comparison,
	// alternatives, consequences and recommendation.
	route, err := f.desk.V2AskOwner(t.Context(), f.access, f.order.ID, f.event(t, "decision_route", "ask-boundary"), out.Report)
	if err != nil {
		t.Fatalf("ask mapped owner: %v", err)
	}
	packet, err := f.desk.V2Presentation(f.order.ID, route.SubjectDigest)
	if err != nil {
		t.Fatal(err)
	}
	if packet.Dispute == nil || len(packet.Dispute.Options) != 2 ||
		!strings.Contains(packet.Dispute.Consequence, "2026-12-13 22:30") ||
		!strings.Contains(packet.Dispute.Recommendation, "site-local") ||
		len(route.Assignments) != 1 {
		t.Fatalf("dispute packet is incomplete: %+v", packet.Dispute)
	}
	assignment := v2RouteAssignment(t, route, "operator")
	answer := V2DecisionAnswer{Verdict: "uphold"}
	challenge := f.issue(t, "issue-boundary", assignment.ID, assignment.Owner, answer)
	if _, err = f.decide(t, challenge, answer); err != nil {
		t.Fatalf("uphold dispute: %v", err)
	}
	resolved, err := f.desk.V2ResolveFeedback(f.order.ID, f.event(t, v2ImpactResolve, "resolve-boundary"), V2FeedbackResolution{
		Report: out.Report, Verdict: "uphold", Reason: "The approved scope stands.",
	})
	if err != nil {
		t.Fatalf("resolve upheld feedback: %v", err)
	}
	if !resolved.Resumed || resolved.Stage != V2StageRunning || resolved.Hold != "" {
		t.Fatalf("upheld promise did not resume valid work: %+v", resolved)
	}
	if after := f.executionState(t).Spend; after != spend {
		t.Fatalf("resuming repeated a charge: %+v -> %+v", spend, after)
	}

	// If the mapping is incomplete, both sides wait and the missing fact is visible.
	unknown := V2FeedbackClaim{
		Contributions: []string{f.contribute(t, "fb-unknown", "carol", "The same duplicate appears on another path.").ID},
		Kind:          "defect", Requirement: "date-boundary", Paths: []string{"internal/ingest/unmapped.go"},
	}
	classifiedUnknown := f.classify(t, unknown)
	if classifiedUnknown.Class != V2FeedbackUnknownImpact || len(classifiedUnknown.Impact.Unknown) == 0 {
		t.Fatalf("incomplete mapping did not surface the missing fact: %+v", classifiedUnknown)
	}
	if len(classifiedUnknown.Impact.Independent) != 0 {
		t.Fatalf("an unknown mapping declared work independent: %+v", classifiedUnknown.Impact)
	}
	heldAll := f.reconcile(t, "reconcile-unknown", unknown, V2FeedbackAdvice{})
	if heldAll.Stage != V2StageHeld || len(heldAll.Impact.Held) != len(currentFrozen(t, f).Tasks) {
		t.Fatalf("unknown impact did not hold the remainder: %+v", heldAll)
	}
}

// ── AE4: the owner changes the promise ──────────────────────────────────────

func TestV2ImpactScopeChangeRejectsOldWorkAndReusesRevalidatedOutput(t *testing.T) {
	f := v2ImpactFixtureFor(t, nil)
	f.admit(t, "admit-impact")

	// One branch finishes and is retained.
	service := f.attemptFor(t, "service-replay")
	if _, err := f.run(t, service.ID, "service", v2ChangeExecutor(f.patch(t, "service", map[string]string{"internal/ingest/replay.go": v2ReplayTacticOne}))); err != nil {
		t.Fatalf("settle service replay: %v", err)
	}
	before := f.executionState(t)
	confirmed := before.Outputs["service-replay"]
	if confirmed.Attempt == "" || confirmed.OutputTree == "" {
		t.Fatalf("service replay was not confirmed: %+v", confirmed)
	}
	client := f.attemptFor(t, "client-site")

	// An old answer for the approved format is still outstanding when the
	// promise changes.
	checkpointRoute, err := f.checkpointRoute(t, "route-old-answer", "d")
	if err != nil {
		t.Fatalf("route old checkpoint: %v", err)
	}
	oldAssignment := v2RouteAssignment(t, checkpointRoute, "operator")
	oldChallenge := f.issue(t, "issue-old-answer", oldAssignment.ID, oldAssignment.Owner, V2DecisionAnswer{Verdict: "approve"})

	// A covered defect is signed even without a formal return, then the owner
	// asks for a new column. A comment alone leaves the format intact.
	defect := f.contribute(t, "fb-defect", "alice", "The export shows rows from another site.")
	defectOut := f.reconcile(t, "reconcile-defect", V2FeedbackClaim{
		Contributions: []string{defect.ID}, Kind: "defect", Requirement: "site",
		Check: "site-selection", Example: "north and south rows in one export",
	}, V2FeedbackAdvice{})
	if defectOut.Correction == nil {
		t.Fatal("covered defect produced no correction")
	}
	correctionText := defectOut.Correction.Text

	request := f.contribute(t, "fb-timezone", "alice", "Please add a time-zone column for every exported reading.")
	scope := f.reconcile(t, "reconcile-scope", V2FeedbackClaim{
		Contributions: []string{request.ID}, Kind: "request", Requirement: "site",
		Behavior: "add a time-zone column to the export",
	}, V2FeedbackAdvice{Recommendation: "Authorize the revised scope before changing the format."})
	if scope.Class != V2FeedbackNewScope || scope.Difference == nil {
		t.Fatalf("scope request did not freeze a difference: %+v", scope)
	}
	difference := *scope.Difference
	if difference.PriorScope == "" || difference.PriorFrozen.Digest != difference.PriorScope ||
		!v2Contains(difference.Rework, "client-site") || !v2Contains(difference.Rework, "client-export") ||
		difference.CostMaxMicros <= 0 {
		t.Fatalf("difference did not keep the prior scope and show rework/cost: %+v", difference)
	}
	reusable := false
	for _, candidate := range difference.Reusable {
		if candidate.Task == "service-replay" && candidate.Output == v2OutputDigest(confirmed) {
			reusable = true
		}
	}
	if !reusable {
		t.Fatalf("the unchanged confirmed output was not offered for reuse: %+v", difference.Reusable)
	}
	current, _ := f.desk.ProposalStatus(f.order.ID)
	if current.Frozen.Digest != difference.PriorScope {
		t.Fatalf("a comment changed the approved format: %s", current.Frozen.Digest)
	}
	if _, err := f.desk.V2SettleAttempt(f.order.ID, f.event(t, "settle", "late-credit"), V2AttemptResult{
		Attempt: client.ID, Outcome: V2OutcomeChange, Patch: f.patch(t, "client", map[string]string{"web/src/site-selector.jsx": "late"}),
	}); err == nil {
		t.Fatal("a late result credited affected work")
	}

	// U6 freezes the replacement; U9 drains the old generation and returns to
	// scope review under a new generation.
	f.mutateFrozen(t, "replacement-scope", v2ImpactReplacementScope)
	advanced, err := f.desk.V2AdvanceDifference(f.order.ID, f.event(t, v2ImpactAdvance, "advance-difference"))
	if err != nil {
		t.Fatalf("advance difference: %v", err)
	}
	if advanced.Replacement == "" || advanced.Status != "awaiting-authorization" {
		t.Fatalf("difference did not await fresh authorization: %+v", advanced)
	}
	f.reload(t)
	if f.order.Generation != difference.PriorGeneration+1 || f.order.Stage != V2StageScopeReview {
		t.Fatalf("scope change did not start a new generation: %d %s", f.order.Generation, f.order.Stage)
	}

	// The old answer cannot satisfy the new revision.
	if _, err := f.decide(t, oldChallenge, V2DecisionAnswer{Verdict: "approve"}); !errors.Is(err, errV2DecisionStale) {
		t.Fatalf("old checkpoint answer survived the new revision: %v", err)
	}
	if _, err := f.desk.V2SettleAttempt(f.order.ID, f.event(t, "settle", "late-after-scope"), V2AttemptResult{
		Attempt: client.ID, Outcome: V2OutcomeChange, Patch: f.patch(t, "client", map[string]string{"web/src/site-selector.jsx": "later"}),
	}); err == nil {
		t.Fatal("a late result credited work from the retired generation")
	}

	// Fresh authorization for the replacement scope.
	f.reload(t)
	route := f.scopeRoute(t, "route-scope-2")
	grant, _, _, _ := f.authorizeScope(t, route)
	if grant.Generation != f.order.Generation || grant.ScopeDigest != advanced.Replacement {
		t.Fatalf("fresh grant did not bind the replacement generation: %+v", grant)
	}
	if active, err := f.desk.V2ActiveCorrections(f.order.ID); err != nil || len(active) != 1 || active[0].ID != defectOut.Correction.ID {
		t.Fatalf("the signed correction did not survive reauthorization: %+v %v", active, err)
	}

	// Reuse is refused unless every compared dimension and the replay match.
	frozen := currentFrozen(t, f)
	task, ok := findV2Task(frozen.Tasks, "service-replay")
	if !ok {
		t.Fatal("replacement scope lost the confirmed task")
	}
	reuse := V2ReuseRequest{
		Difference: difference.ID, Task: "service-replay", Output: v2OutputDigest(confirmed),
		Inputs: confirmed.InputTree, Choices: digestOf(frozen.Choices),
		Checks: v2TaskChecksDigest(frozen, task), Base: f.desk.policy.Repositories["service"].Base,
		Paths: confirmed.Paths, Contracts: v2TaskContractsDigest(task),
		Model: difference.Model, Tools: difference.Tools, Policy: digestOf(f.desk.policy),
		Corrections: difference.Corrections, Replayed: confirmed.OutputTree,
	}
	spendBeforeReuse := f.executionState(t).Spend
	bad := reuse
	bad.Checks = digestOf("weakened-check")
	if _, err := f.desk.V2ReuseOutput(f.order.ID, f.event(t, v2ImpactReuse, "reuse-bad"), bad); !errors.Is(err, errV2ReuseMismatch) {
		t.Fatalf("reuse accepted a changed check: %v", err)
	}
	bad = reuse
	bad.Replayed = digestOf("different-tree")
	if _, err := f.desk.V2ReuseOutput(f.order.ID, f.event(t, v2ImpactReuse, "reuse-bad-replay"), bad); !errors.Is(err, errV2ReuseMismatch) {
		t.Fatalf("reuse accepted a failed replay: %v", err)
	}
	record, err := f.desk.V2ReuseOutput(f.order.ID, f.event(t, v2ImpactReuse, "reuse-good"), reuse)
	if err != nil {
		t.Fatalf("signed reuse: %v", err)
	}
	if !record.Sealed(f.desk.journal.pub) || record.Generation != f.order.Generation {
		t.Fatalf("reuse record is not signed for the new generation: %+v", record)
	}
	reusedState := f.executionState(t)
	if after := reusedState.Spend; after != spendBeforeReuse {
		t.Fatalf("reuse repeated a charge: %+v -> %+v", spendBeforeReuse, after)
	}
	if _, ok := reusedState.Outputs["service-replay"]; !ok || reusedState.Generation != f.order.Generation {
		t.Fatalf("reuse did not carry the confirmed output: %+v", reusedState)
	}

	// The new generation starts work and the replacement packet carries the
	// retained correction.
	f.transition(t, "start-after-reuse", V2StageRunning)
	if _, err := f.desk.V2AdmitAttempts(f.order.ID, f.event(t, "admit", "admit-after-reuse")); err != nil {
		t.Fatalf("admit after reuse: %v", err)
	}
	var packet V2WorkerPacket
	captured := v2ExecutorFunc(func(_ context.Context, req V2AttemptExecution) (V2AttemptResult, error) {
		packet = req.Packet
		return V2AttemptResult{
			Outcome: V2OutcomeChange, Packet: req.Packet.Digest,
			Patch:       f.patch(t, "client", map[string]string{"web/src/site-selector.jsx": "site selector with time zone"}),
			Observation: v2Observed("agent"), Usage: v2TestUsage(),
		}, nil
	})
	clientAgain := f.attemptFor(t, "client-site")
	if _, err := f.run(t, clientAgain.ID, "client", captured); err != nil {
		t.Fatalf("settle replacement attempt: %v", err)
	}
	if !v2ContainsText(packet.Corrections, correctionText) {
		t.Fatalf("replacement packet dropped the retained correction: %+v", packet.Corrections)
	}
}

func currentFrozen(t *testing.T, f *v2AttemptFixture) spec.V2Frozen {
	t.Helper()
	state, err := f.desk.ProposalStatus(f.order.ID)
	if err != nil || state.Frozen.Digest == "" {
		t.Fatalf("current frozen scope: %v", err)
	}
	return state.Frozen
}

// ── AE5: interrupted branch is held and accounted ───────────────────────────

func TestV2ImpactInterruptedBranchIsHeld(t *testing.T) {
	f := v2ImpactFixtureFor(t, nil)
	f.contribute(t, "fb-ae5", "alice", "The export repeats a row after a restart.")
	f.admit(t, "admit-ae5")

	sibling := f.attemptFor(t, "service-replay")
	if _, err := f.run(t, sibling.ID, "service", v2ChangeExecutor(f.patch(t, "service", map[string]string{"internal/ingest/replay.go": v2ReplayTacticOne}))); err != nil {
		t.Fatalf("settle sibling: %v", err)
	}
	interrupted := f.attemptFor(t, "client-site")
	if _, err := f.desk.v2ClaimAttempt(f.order.ID, interrupted.ID); err != nil {
		t.Fatalf("start interrupted branch: %v", err)
	}
	before := f.executionState(t)

	out := f.reconcile(t, "reconcile-ae5", V2FeedbackClaim{
		Contributions: []string{"fb-ae5"}, Kind: "defect", Requirement: "site",
		Check: "site-selection", Example: "north and south rows in one export",
	}, V2FeedbackAdvice{})
	if out.Correction == nil {
		t.Fatal("interrupted correction was not signed")
	}
	state := f.executionState(t)
	attempt := state.Attempts[interrupted.ID]
	if attempt.Status != V2AttemptCancelled || !attempt.Uncertain {
		t.Fatalf("interrupted branch was not held as uncertain: %+v", attempt)
	}
	if generation := state.Generations["client-site"]; generation <= 1 {
		t.Fatalf("affected task did not receive a new generation: %d", generation)
	}
	if _, err := f.desk.V2SettleAttempt(f.order.ID, f.event(t, "settle", "late-interrupted"), V2AttemptResult{
		Attempt: interrupted.ID, Outcome: V2OutcomeChange,
		Patch: f.patch(t, "client", map[string]string{"web/src/site-selector.jsx": "late"}),
	}); err == nil {
		t.Fatal("an interrupted branch credited a late result")
	}
	if _, ok := state.Outputs["service-replay"]; !ok {
		t.Fatalf("a confirmed sibling output was lost: %+v", state.Outputs)
	}
	accounted := state.Spend.AttemptSettled - before.Spend.AttemptSettled
	if accounted <= 0 {
		t.Fatalf("outstanding spend was not accounted: %+v -> %+v", before.Spend, state.Spend)
	}
	if _, err := f.desk.V2ReconcileAttempt(f.order.ID, f.event(t, "reconcile_attempt", "confirm-cleanup"), interrupted.ID, true); err != nil {
		t.Fatalf("cleanup report rejected: %v", err)
	}
	reconciled := f.executionState(t).Attempts[interrupted.ID]
	if reconciled.Uncertain || !reconciled.Observation.Cleanup {
		t.Fatalf("confirmed cleanup did not clear the uncertain hold: %+v", reconciled)
	}
}

// ── AE9: feedback during trial ──────────────────────────────────────────────

func v2ImpactTrialFixture(t *testing.T) (*v2AttemptFixture, V2CandidateRef, V2DecisionRoute) {
	t.Helper()
	f := v2ImpactFixtureFor(t, v2ImpactExtraMappings)
	ref := f.publishCandidate(t, "trial", 1)
	// One open checkpoint invitation on the affected timestamp work.
	subject := V2CheckpointSubject{
		Checkpoint: "time-gate", Sample: v2ImpactDigest("sample"), Producer: v2ImpactDigest("producer"),
		Fixture: v2ImpactDigest("fixture"),
	}
	route, err := f.route(t, "route-time-gate", V2DecisionTarget{Purpose: chat.V2DecisionCheckpoint, Checkpoint: subject})
	if err != nil {
		t.Fatalf("route time checkpoint: %v", err)
	}
	f.transition(t, "trial-stage", V2StageTrial)
	return f, ref, route
}

func TestV2FeedbackTrialDisputeUpheldResumesWithoutRecharge(t *testing.T) {
	f, candidate, checkpointRoute := v2ImpactTrialFixture(t)
	f.contribute(t, "fb-trial-dispute", "carol", "A 00:30 reading must belong to which day?")
	claim := V2FeedbackClaim{
		Contributions: []string{"fb-trial-dispute"}, Kind: "interpretation", Requirement: "date-boundary",
		Options:   []string{"site-local date", "UTC date"},
		Boundary:  &V2FeedbackBoundary{At: time.Date(2026, 12, 13, 22, 30, 0, 0, time.UTC), OffsetMinutes: 120},
		Candidate: candidate.Digest, Generation: candidate.Generation,
	}
	classified := f.classify(t, claim)
	if classified.Class != V2FeedbackCompetingInterpretation {
		t.Fatalf("trial dispute was not a competing interpretation: %+v", classified)
	}
	out := f.reconcile(t, "reconcile-trial", claim, V2FeedbackAdvice{
		Recommendation: "Keep the site-local boundary and record UTC only for storage.", Recipient: "operator",
	})
	if out.Stage != V2StageHeld || out.Hold == "" || out.ReadinessWithdrawn {
		t.Fatalf("acceptance was not blocked immediately: %+v", out)
	}
	state := f.impactState(t)
	if state.Reports[out.Report].ResumeStage != V2StageTrial {
		t.Fatalf("trial resume point was lost: %+v", state.Reports[out.Report])
	}
	spend := f.executionState(t).Spend
	attempts := len(f.executionState(t).Attempts)

	route, err := f.desk.V2AskOwner(t.Context(), f.access, f.order.ID, f.event(t, "decision_route", "ask-trial"), out.Report)
	if err != nil {
		t.Fatalf("ask owner during trial: %v", err)
	}
	assignment := v2RouteAssignment(t, route, "operator")
	answer := V2DecisionAnswer{Verdict: "uphold"}
	challenge := f.issue(t, "issue-trial", assignment.ID, assignment.Owner, answer)
	if _, err = f.decide(t, challenge, answer); err != nil {
		t.Fatalf("uphold during trial: %v", err)
	}
	resolved, err := f.desk.V2ResolveFeedback(f.order.ID, f.event(t, v2ImpactResolve, "resolve-trial"), V2FeedbackResolution{
		Report: out.Report, Verdict: "uphold", Reason: "The approved boundary stands.",
	})
	if err != nil {
		t.Fatalf("resolve trial dispute: %v", err)
	}
	if !resolved.Resumed || resolved.Stage != V2StageTrial || resolved.Hold != "" {
		t.Fatalf("valid trial did not resume: %+v", resolved)
	}
	if len(resolved.Refreshed) == 0 {
		t.Fatalf("affected invitations were not refreshed: %+v", resolved)
	}
	decisions := f.decisionState(t)
	refreshed := false
	for _, delivery := range decisions.Deliveries {
		if delivery.Assignment == v2RouteAssignment(t, checkpointRoute, "operator").ID &&
			delivery.Recipient == "operator" && delivery.Retired == "" {
			refreshed = true
		}
	}
	if !refreshed {
		t.Fatalf("affected checkpoint invitation was not reissued: %+v", decisions.Deliveries)
	}
	if after := f.executionState(t).Spend; after != spend {
		t.Fatalf("resuming the trial repeated a charge: %+v -> %+v", spend, after)
	}
	if after := len(f.executionState(t).Attempts); after != attempts {
		t.Fatalf("resuming the trial repeated an effect: %d -> %d", attempts, after)
	}
	current, ok, err := f.order.CurrentCandidate()
	if err != nil || !ok || current.Digest != candidate.Digest {
		t.Fatalf("a valid package was replaced: %+v %v", current, err)
	}
}

func TestV2FeedbackTrialDefectWithdrawsReadiness(t *testing.T) {
	f, candidate, _ := v2ImpactTrialFixture(t)
	f.contribute(t, "fb-trial-defect", "carol", "The export shows the reading under the previous day.")
	claim := V2FeedbackClaim{
		Contributions: []string{"fb-trial-defect"}, Kind: "defect", Requirement: "date-boundary",
		Check: "date-boundary", Example: "00:30 site time appears under 13 December",
		Candidate: candidate.Digest, Generation: candidate.Generation,
	}
	classified := f.classify(t, claim)
	if classified.Class != V2FeedbackTrialDefect {
		t.Fatalf("covered trial defect was misclassified: %+v", classified)
	}
	out := f.reconcile(t, "reconcile-trial-defect", claim, V2FeedbackAdvice{})
	if !out.ReadinessWithdrawn || out.Stage != V2StageHeld || out.Correction == nil {
		t.Fatalf("readiness was not withdrawn with a retained correction: %+v", out)
	}
	if !v2Contains(out.Requalify, "service-time") || !v2Contains(out.Requalify, "client-export") {
		t.Fatalf("the defect did not require requalification of its dependents: %+v", out.Requalify)
	}
	if !out.Correction.Sealed(f.desk.journal.pub) {
		t.Fatal("trial correction was not signed")
	}
	decisions := f.decisionState(t)
	pending := false
	for _, correction := range decisions.Corrections {
		if correction.ID == out.Correction.ID && correction.Pending {
			pending = true
		}
	}
	if !pending || f.order.Hold == "" {
		t.Fatalf("acceptance was not blocked by a pending correction: %+v", decisions.Corrections)
	}
	point, err := f.desk.V2ResumePoint(f.order.ID)
	if err != nil {
		t.Fatalf("resume point: %v", err)
	}
	if !v2Contains(point.Held, "service-time") || !v2Contains(point.Invalid, "service-time") {
		t.Fatalf("resume point did not mark the invalid work: %+v", point)
	}
}

// ── closed candidate, supersession and classification policy ────────────────

func TestV2FeedbackClosedCandidateReturnsRecordedStatus(t *testing.T) {
	f := v2ImpactFixtureFor(t, nil)
	ref := f.publishCandidate(t, "returned", 1)
	event := f.event(t, "disposition", "return-candidate")
	if _, err := f.desk.PublishCandidate(f.order.ID, event, V2CandidateRef{
		Digest: ref.Digest, Generation: ref.Generation, Disposition: "returned",
	}); err != nil {
		t.Fatalf("record return disposition: %v", err)
	}
	f.reload(t)
	f.contribute(t, "fb-closed", "alice", "One more thought on the old package.")
	claim := V2FeedbackClaim{
		Contributions: []string{"fb-closed"}, Kind: "defect", Requirement: "restart",
		Check: "restart-identities", Candidate: ref.Digest, Generation: ref.Generation,
	}
	classified := f.classify(t, claim)
	if classified.Class != V2FeedbackClosedCandidate {
		t.Fatalf("a closed candidate accepted new work: %+v", classified)
	}
	out := f.reconcile(t, "reconcile-closed", claim, V2FeedbackAdvice{})
	if out.Class != V2FeedbackClosedCandidate || out.Correction != nil || out.Hold != "" {
		t.Fatalf("closed candidate performed work: %+v", out)
	}
	if len(f.impactState(t).Corrections) != 0 {
		t.Fatal("closed feedback created a correction")
	}
}

func TestV2FeedbackSupersessionNeedsOwnerAndReceipt(t *testing.T) {
	f := v2ImpactFixtureFor(t, nil)
	f.contribute(t, "fb-super", "alice", "The export repeats a row after a restart.")
	out := f.reconcile(t, "reconcile-super", V2FeedbackClaim{
		Contributions: []string{"fb-super"}, Kind: "defect", Requirement: "restart",
		Check: "restart-identities", Example: "two identical keys",
	}, V2FeedbackAdvice{})
	if out.Correction == nil {
		t.Fatal("no correction to supersede")
	}
	base := V2SupersessionRequest{Correction: out.Correction.ID, Receipt: out.Correction.Digest, Authority: "operator", Reason: "the approved scope retires the check"}
	bad := base
	bad.Receipt = "not-the-receipt"
	if _, err := f.desk.V2SupersedeCorrection(f.order.ID, f.event(t, v2ImpactSupersede, "supersede-bad-receipt"), bad); err == nil {
		t.Fatal("supersession accepted an unrelated receipt")
	}
	bad = base
	bad.Authority = "alice"
	if _, err := f.desk.V2SupersedeCorrection(f.order.ID, f.event(t, v2ImpactSupersede, "supersede-bad-authority"), bad); err == nil {
		t.Fatal("a non-owner superseded a correction")
	}
	bad = base
	bad.Reason = ""
	if _, err := f.desk.V2SupersedeCorrection(f.order.ID, f.event(t, v2ImpactSupersede, "supersede-bad-reason"), bad); err == nil {
		t.Fatal("supersession without a reason was accepted")
	}
	superseded, err := f.desk.V2SupersedeCorrection(f.order.ID, f.event(t, v2ImpactSupersede, "supersede-good"), base)
	if err != nil {
		t.Fatalf("owner supersession: %v", err)
	}
	if superseded.ID != out.Correction.ID {
		t.Fatalf("superseded the wrong correction: %+v", superseded)
	}
	active, err := f.desk.V2ActiveCorrections(f.order.ID)
	if err != nil || len(active) != 0 {
		t.Fatalf("superseded correction still binds candidates: %+v %v", active, err)
	}
	events := f.impactState(t).Supersessions
	if len(events) != 1 || events[0].Authority != "operator" || !events[0].Sealed(f.desk.journal.pub) {
		t.Fatalf("supersession was not signed with authority and reason: %+v", events)
	}
}

func TestV2FeedbackTransportRetryRecoversResponse(t *testing.T) {
	f := v2ImpactFixtureFor(t, nil)
	f.contribute(t, "fb-retry", "alice", "The export repeats a row after a restart.")
	claim := V2FeedbackClaim{
		Contributions: []string{"fb-retry"}, Kind: "defect", Requirement: "restart",
		Check: "restart-identities", Example: "duplicate identity",
	}
	first := f.reconcile(t, "reconcile-first", claim, V2FeedbackAdvice{})
	second := f.reconcile(t, "reconcile-retry", claim, V2FeedbackAdvice{})
	if second.Correction == nil || second.Correction.ID != first.Correction.ID {
		t.Fatalf("retry changed the recorded response: %+v", second)
	}
	state := f.impactState(t)
	if len(state.Reports) != 1 || len(state.Corrections) != 1 {
		t.Fatalf("retry created a second report or correction: %+v", state)
	}
}
