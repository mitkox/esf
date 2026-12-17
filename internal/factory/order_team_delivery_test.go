package factory

// U16 team delivery exercise.
//
// This file joins the committed V2 units into one deterministic two-repository
// exercise. It uses the real intake, discovery, proposal, decision, execution,
// impact, qualification, trial and disposition paths; only the external
// boundary is replaced: local Git fixtures stand in for the pinned
// repositories, a deterministic planner stands in for the pinned model, a
// fixture clock stands in for wall time, fake providers stand in for Cube, and
// the gateway/decision signatures are generated test keys.
//
// The exercise is not a matched effort comparison and cannot establish model
// judgment, autonomy, usability or the 10x claim. docs/order-qualification.md
// records which evidence level each observation belongs to.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/spec"
)

// TestOrderTeamDelivery is the AE1-AE5/AE9 collaboration journey on one order:
// a plain prompt, pinned discovery on two exact commits, an owner-settled
// proposal, one scope authorization, two parallel attempts where one finishes
// and one is interrupted, a restart that resumes confirmed work, duplicate
// feedback, a disputed interpretation and a scope change under fresh authority.
// The candidate half (AE6-AE10) is exercised by the companion subtests.
func TestOrderTeamDelivery(t *testing.T) {
	journey := v2ImpactFixtureFor(t, v2ImpactExtraMappings)

	t.Run("plain prompt pins two repositories behind one authorized scope", func(t *testing.T) {
		order, _, err := journey.desk.Load(journey.order.ID)
		if err != nil {
			t.Fatal(err)
		}
		request, ok, err := order.Request()
		if err != nil || !ok {
			t.Fatalf("recorded request: %+v %v", request, err)
		}
		if request.Text != discoveryRequestText || request.Author != "alice" || request.RequestID != "request-1" {
			t.Fatalf("the recorded request is not the plain prompt: %+v", request)
		}
		for _, reference := range []string{"storage", "service-replay", "client-export", "internal/", "web/"} {
			if strings.Contains(request.Text, reference) {
				t.Fatalf("planner input carried reference work %q: %q", reference, request.Text)
			}
		}

		discovery, err := journey.desk.DiscoveryStatus(journey.order.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !discovery.Result.Sealed() || discovery.Result.Incomplete || len(discovery.Result.Sources) != 2 {
			t.Fatalf("discovery evidence is missing or incomplete: %+v", discovery.Result)
		}
		revisions := map[string]string{}
		for _, source := range discovery.Result.Sources {
			revisions[source.Repository] = source.Revision
		}
		cited := map[string]bool{}
		for _, citation := range discovery.Result.Citations {
			cited[citation.Repository] = true
		}
		for _, repository := range []string{"client", "service"} {
			enrolled := journey.desk.policy.Repositories[repository]
			if revisions[repository] != enrolled.Base {
				t.Fatalf("%s was read at %q, not the pinned %q", repository, revisions[repository], enrolled.Base)
			}
			if !cited[repository] {
				t.Fatalf("discovery cited nothing in %s", repository)
			}
			// The exercise also proves the upstream revisions were untouched.
			if head := discoveryGit(t, strings.TrimPrefix(enrolled.Source, "local:"), "rev-parse", "HEAD"); head != enrolled.Base {
				t.Fatalf("%s moved from its pinned commit: %s", repository, head)
			}
		}
		questions := 0
		for _, question := range discovery.Result.Unresolved {
			if question.ID == "event-key" {
				questions++
			}
		}
		if questions != 1 {
			t.Fatalf("the legacy event identity question is not visible: %+v", discovery.Result.Unresolved)
		}

		proposal, err := journey.desk.ProposalStatus(journey.order.ID)
		if err != nil || !proposal.Frozen.Sealed() {
			t.Fatalf("frozen proposal: %v", err)
		}
		if proposal.Frozen.Choices["event-key"] != "site-device-sequence" {
			t.Fatalf("the owner's event-key choice was not frozen: %+v", proposal.Frozen.Choices)
		}
		for _, task := range []string{"client-site", "service-replay", "client-export"} {
			if _, ok := findV2Task(proposal.Frozen.Tasks, task); !ok {
				t.Fatalf("the frozen scope lost %q", task)
			}
		}
		if order.Stage != V2StageRunning {
			t.Fatalf("authorized order is in %q", order.Stage)
		}

		decisions := journey.decisionState(t)
		grants := 0
		for _, grant := range decisions.Grants {
			if grant.ScopeDigest != proposal.Frozen.Digest {
				continue
			}
			grants++
			if grant.Generation != order.Generation || grant.Start == "" || len(grant.Principals) < 2 {
				t.Fatalf("scope grant is not bound to the frozen revision: %+v", grant)
			}
		}
		if grants != 1 {
			t.Fatalf("exactly one grant per authorized revision required, got %d", grants)
		}
	})

	t.Run("parallel attempts survive interruption and restart", func(t *testing.T) {
		admitted, err := journey.admit(t, "admit-parallel")
		if err != nil {
			t.Fatalf("parallel admission: %+v %v", admitted, err)
		}
		byTask := map[string]V2Attempt{}
		for _, attempt := range admitted {
			byTask[attempt.Task] = attempt
		}
		service, ok := byTask["service-replay"]
		if !ok {
			t.Fatalf("no service attempt in %+v", byTask)
		}
		client, ok := byTask["client-site"]
		if !ok {
			t.Fatalf("no client attempt in %+v", byTask)
		}
		if _, err = journey.run(t, service.ID, "service", v2ChangeExecutor(journey.patch(t, "service", map[string]string{"internal/ingest/replay.go": v2ReplayTacticOne}))); err != nil {
			t.Fatalf("settle the finishing branch: %v", err)
		}

		// One branch keeps working; a sibling handle can never interrupt it.
		if _, err = journey.desk.V2CancelAttempt(journey.order.ID, journey.event(t, "cancel", "cancel-wrong"), V2AttemptCancellation{
			Attempt: client.ID, Cancel: service.Cancel, Reason: "wrong handle",
		}); err == nil {
			t.Fatal("another attempt's cancellation handle was accepted")
		}
		cancelled, err := journey.desk.V2CancelAttempt(journey.order.ID, journey.event(t, "cancel", "cancel-client"), V2AttemptCancellation{
			Attempt: client.ID, Cancel: client.Cancel, Reason: "the worker was interrupted while the sibling finished",
			Usage: V2AttemptUsage{Micros: 100_000, Receipt: digestOfBytes([]byte("cancelled-usage"))},
		})
		if err != nil || cancelled.Status != V2AttemptCancelled {
			t.Fatalf("cancel the interrupted branch: %+v %v", cancelled, err)
		}
		status := journey.status(t)
		var interrupted V2Attempt
		for _, attempt := range status.Attempts {
			if attempt.ID == client.ID {
				interrupted = attempt
			}
		}
		if !interrupted.Uncertain || interrupted.Observation.Cleanup {
			t.Fatalf("an unconfirmed interruption did not stay uncertain: %+v", interrupted)
		}
		if len(status.Outputs) != 1 || status.Outputs[0].Task != "service-replay" {
			t.Fatalf("the confirmed sibling output was lost: %+v", status.Outputs)
		}
		if status.Spend.AttemptSettled != 350_000 {
			t.Fatalf("outstanding spend was not accounted: %+v", status.Spend)
		}

		// A fresh coordinator process reads the same durable progress and
		// resumptions; it never repeats the confirmed effect.
		restarted, err := OpenV2OrderDesk(journey.desk.cfg, true)
		if err != nil {
			t.Fatalf("restart the coordinator: %v", err)
		}
		restarted.now = journey.desk.now
		if err = restarted.Reconcile(); err != nil {
			t.Fatalf("reconcile after restart: %v", err)
		}
		point, err := restarted.V2ResumePoint(journey.order.ID)
		if err != nil {
			t.Fatalf("resume point: %v", err)
		}
		if point.Task != "client-site" || !slices.Contains(point.Confirmed, "service-replay") {
			t.Fatalf("restart lost the confirmed work or resumed the wrong task: %+v", point)
		}
		if spend := journey.status(t).Spend; spend.AttemptSettled != 350_000 {
			t.Fatalf("restart repeated or dropped a charge: %+v", spend)
		}

		// The interrupted branch is settled and reconciled before the wave is
		// refilled; the coordinator never credits the lost attempt and never
		// repeats the confirmed sibling.
		if _, err = journey.desk.V2ReconcileAttempt(journey.order.ID, journey.event(t, "reconcile_attempt", "confirm-client-cleanup"), client.ID, true); err != nil {
			t.Fatalf("confirm cleanup: %v", err)
		}
		fresh, err := journey.admit(t, "admit-after-cleanup")
		var retried V2Attempt
		for _, attempt := range fresh {
			if attempt.Task == "client-site" {
				retried = attempt
			}
		}
		if err != nil || retried.ID == "" || retried.ID == client.ID {
			t.Fatalf("a reconciled task did not return in a fresh attempt: %+v %v", fresh, err)
		}
		if _, err = journey.run(t, retried.ID, "client", v2ChangeExecutor(journey.patch(t, "client", map[string]string{"web/src/site-selector.jsx": v2ClientSiteTactic}))); err != nil {
			t.Fatalf("settle the retried branch: %v", err)
		}

		// The sample effect produces the checkpoint subject from trusted
		// staging; the owner approves that exact sample, not a stale one.
		var sample V2Attempt
		for _, attempt := range journey.status(t).Attempts {
			if attempt.Task == "sample-export" {
				sample = attempt
			}
		}
		if sample.ID == "" {
			t.Fatal("the sample effect was never admitted after its producer settled")
		}
		if _, err = journey.run(t, sample.ID, "service", journey.sampleExecutor()); err != nil {
			t.Fatalf("produce the sample: %v", err)
		}
		subject, err := journey.desk.V2SampleSubject(journey.order.ID, "sample-gate")
		if err != nil {
			t.Fatalf("sample subject: %v", err)
		}
		checkpoint, err := journey.route(t, "route-sample-gate", V2DecisionTarget{Purpose: chat.V2DecisionCheckpoint, Checkpoint: subject})
		if err != nil {
			t.Fatalf("route the sample checkpoint: %v", err)
		}
		operator := v2RouteAssignment(t, checkpoint, "operator")
		approve := V2DecisionAnswer{Verdict: "approve", Answers: map[string]bool{"sample": true}}
		challenge := journey.issue(t, "issue-sample-gate", operator.ID, operator.Owner, approve)
		if _, err = journey.decide(t, challenge, approve); err != nil {
			t.Fatalf("approve the exact sample: %v", err)
		}
		ready, record, err := journey.desk.V2CheckpointReady(journey.order.ID, "sample-gate")
		if err != nil || !ready || record.Sample != subject.Sample {
			t.Fatalf("checkpoint did not bind the approved sample: %+v %+v %v", ready, record, err)
		}

		// Every attempt is settled or explicitly reserved; nothing is
		// unaccounted, and every modeled guest is gone.
		final := journey.status(t)
		settledAttempts, reservedAttempts := int64(0), int64(0)
		settledEffects, reservedEffects := int64(0), int64(0)
		for _, attempt := range final.Attempts {
			switch attempt.Kind {
			case "code":
				if attempt.Status == V2AttemptSucceeded || attempt.Status == V2AttemptCancelled {
					settledAttempts += attempt.Usage.Micros
				} else {
					reservedAttempts += attempt.ReservedMicros
				}
			default:
				if attempt.Status == V2AttemptSucceeded || attempt.Status == V2AttemptCancelled {
					settledEffects += attempt.Usage.Micros
				} else {
					reservedEffects += attempt.ReservedMicros
				}
			}
		}
		if final.Spend.AttemptSettled != settledAttempts || final.Spend.AttemptReserved != reservedAttempts ||
			final.Spend.EffectSettled != settledEffects || final.Spend.EffectReserved != reservedEffects {
			t.Fatalf("spend does not reconcile: %+v, settled %d/%d reserved %d/%d",
				final.Spend, settledAttempts, settledEffects, reservedAttempts, reservedEffects)
		}
		if len(final.Samples) == 0 {
			t.Fatal("the checkpoint sample was not retained as evidence")
		}
	})

	t.Run("duplicate reports become one retained correction", func(t *testing.T) {
		f := v2ImpactFixtureFor(t, nil)
		alice := f.contribute(t, "fb-alice-1", "alice", "Replaying a backlog duplicates a row when two events share a site, device and sequence.")
		bob := f.contribute(t, "fb-bob-1", "bob", "After a restart the same reading appears twice; three events share one site/device/sequence key.")
		first := V2FeedbackClaim{
			Contributions: []string{alice.ID}, Kind: "defect", Requirement: "restart",
			Check: "restart-identities", Example: "two readings for one site-device-sequence",
		}
		classified := f.classify(t, first)
		if classified.Class != V2FeedbackCoveredCorrection {
			t.Fatalf("a covered defect was not classified as a correction: %+v", classified)
		}
		applied := f.reconcile(t, "reconcile-alice", first, V2FeedbackAdvice{})
		if applied.Correction == nil || !applied.Correction.Sealed(f.desk.journal.pub) {
			t.Fatalf("covered correction was not signed: %+v", applied)
		}
		if applied.ReadinessWithdrawn || applied.Hold != "" {
			t.Fatalf("a covered correction paused unaffected work: %+v", applied)
		}
		fenced := map[string]bool{}
		for _, reopened := range applied.Fenced {
			fenced[reopened.Task] = true
		}
		if !fenced["service-replay"] || !fenced["client-export"] {
			t.Fatalf("affected tasks and dependents did not receive a new generation: %+v", applied.Fenced)
		}
		duplicate := V2FeedbackClaim{
			Contributions: []string{bob.ID}, Kind: "defect", Requirement: "restart",
			Check: "restart-identities", Example: "three identical keys after a restart",
			DuplicateOf: alice.ID,
		}
		second := f.reconcile(t, "reconcile-bob", duplicate, V2FeedbackAdvice{})
		if second.Correction == nil || second.Correction.ID != applied.Correction.ID || !second.Duplicate {
			t.Fatalf("the duplicate report created a second correction: %+v", second)
		}
		if !v2Contains(second.Correction.Authors, "alice") || !v2Contains(second.Correction.Authors, "bob") || len(second.Correction.Examples) != 2 {
			t.Fatalf("both reports were not retained with attribution: %+v", second.Correction)
		}
		active, err := f.desk.V2ActiveCorrections(f.order.ID)
		if err != nil || len(active) != 1 {
			t.Fatalf("one defect produced %d corrections: %v", len(active), err)
		}
		replay := f.reconcile(t, "reconcile-retry", first, V2FeedbackAdvice{})
		if replay.Correction == nil || replay.Correction.ID != applied.Correction.ID {
			t.Fatalf("a transport retry changed the correction: %+v", replay)
		}
	})

	t.Run("disputed interpretation holds then resumes without recharge", func(t *testing.T) {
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
			t.Fatalf("a date-boundary reading did not need an owner: %+v", classified)
		}
		if !strings.Contains(classified.Comparison, "2026-12-14 00:30") || !strings.Contains(classified.Comparison, "2026-12-13 22:30") {
			t.Fatalf("comparison did not show the previous UTC date: %q", classified.Comparison)
		}
		if !v2Contains(classified.Impact.Held, "client-export") {
			t.Fatalf("the affected dependent was not held: %+v", classified.Impact)
		}
		out := f.reconcile(t, "reconcile-boundary", claim, V2FeedbackAdvice{
			Recommendation: "Keep site-local dates and record UTC only as an implementation detail.",
			Recipient:      "operator",
		})
		if out.Decision == nil || out.Stage != V2StageHeld || out.Hold == "" {
			t.Fatalf("affected work was not paused behind one decision: %+v", out)
		}
		spend := f.executionState(t).Spend
		route, err := f.desk.V2AskOwner(t.Context(), f.access, f.order.ID, f.event(t, "decision_route", "ask-boundary"), out.Report)
		if err != nil {
			t.Fatalf("ask the mapped owner: %v", err)
		}
		packet, err := f.desk.V2Presentation(f.order.ID, route.SubjectDigest)
		if err != nil || packet.Dispute == nil || len(packet.Dispute.Options) != 2 || len(route.Assignments) != 1 {
			t.Fatalf("the decision packet is incomplete: %+v %v", packet, err)
		}
		operator := v2RouteAssignment(t, route, "operator")
		uphold := V2DecisionAnswer{Verdict: "uphold"}
		challenge := f.issue(t, "issue-boundary", operator.ID, operator.Owner, uphold)
		if _, err = f.decide(t, challenge, uphold); err != nil {
			t.Fatalf("uphold the approved promise: %v", err)
		}
		resolved, err := f.desk.V2ResolveFeedback(f.order.ID, f.event(t, v2ImpactResolve, "resolve-boundary"), V2FeedbackResolution{
			Report: out.Report, Verdict: "uphold", Reason: "The approved scope stands.",
		})
		if err != nil || !resolved.Resumed || resolved.Stage != V2StageRunning || resolved.Hold != "" {
			t.Fatalf("an upheld promise did not resume valid work: %+v %v", resolved, err)
		}
		if after := f.executionState(t).Spend; after != spend {
			t.Fatalf("resolving repeated a charge: %+v -> %+v", spend, after)
		}
		// An incomplete mapping holds the remainder rather than guessing.
		unknown := V2FeedbackClaim{
			Contributions: []string{f.contribute(t, "fb-unknown", "carol", "The same duplicate appears on another path.").ID},
			Kind:          "defect", Requirement: "date-boundary", Paths: []string{"internal/ingest/unmapped.go"},
		}
		classifiedUnknown := f.classify(t, unknown)
		if classifiedUnknown.Class != V2FeedbackUnknownImpact || len(classifiedUnknown.Impact.Independent) != 0 {
			t.Fatalf("an incomplete mapping declared work independent: %+v", classifiedUnknown)
		}
	})

	t.Run("scope change retires old authority and preserves confirmed work", func(t *testing.T) {
		f := v2ImpactFixtureFor(t, nil)
		f.admit(t, "admit-scope")
		service := f.attemptFor(t, "service-replay")
		if _, err := f.run(t, service.ID, "service", v2ChangeExecutor(f.patch(t, "service", map[string]string{"internal/ingest/replay.go": v2ReplayTacticOne}))); err != nil {
			t.Fatalf("settle the service branch: %v", err)
		}
		before := f.executionState(t)
		confirmed := before.Outputs["service-replay"]
		if confirmed.Attempt == "" || confirmed.OutputTree == "" {
			t.Fatalf("service replay was not confirmed: %+v", confirmed)
		}
		client := f.attemptFor(t, "client-site")

		// An invitation for the old sample is outstanding when the owner
		// changes the promise.
		oldRoute, err := f.checkpointRoute(t, "route-old-sample", "d")
		if err != nil {
			t.Fatalf("route the old sample: %v", err)
		}
		oldAssignment := v2RouteAssignment(t, oldRoute, "operator")
		oldChallenge := f.issue(t, "issue-old-sample", oldAssignment.ID, oldAssignment.Owner, V2DecisionAnswer{Verdict: "approve"})

		defect := f.contribute(t, "fb-defect", "alice", "The export shows rows from another site.")
		defectOut := f.reconcile(t, "reconcile-defect", V2FeedbackClaim{
			Contributions: []string{defect.ID}, Kind: "defect", Requirement: "site",
			Check: "site-selection", Example: "north and south rows in one export",
		}, V2FeedbackAdvice{})
		if defectOut.Correction == nil {
			t.Fatal("covered defect produced no correction")
		}

		request := f.contribute(t, "fb-timezone", "alice", "Please add a time-zone column for every exported reading.")
		scope := f.reconcile(t, "reconcile-scope", V2FeedbackClaim{
			Contributions: []string{request.ID}, Kind: "request", Requirement: "site",
			Behavior: "add a time-zone column to the export",
		}, V2FeedbackAdvice{Recommendation: "Authorize the revised scope before changing the format."})
		if scope.Class != V2FeedbackNewScope || scope.Difference == nil {
			t.Fatalf("a scope request did not freeze a difference: %+v", scope)
		}
		difference := *scope.Difference
		if difference.PriorScope == "" || difference.PriorFrozen.Digest != difference.PriorScope ||
			!v2Contains(difference.Rework, "client-site") || difference.CostMaxMicros <= 0 {
			t.Fatalf("the difference did not show the prior scope, rework and cost: %+v", difference)
		}
		current, _ := f.desk.ProposalStatus(f.order.ID)
		if current.Frozen.Digest != difference.PriorScope {
			t.Fatalf("a comment alone changed the approved format: %s", current.Frozen.Digest)
		}
		if _, err = f.desk.V2SettleAttempt(f.order.ID, f.event(t, "settle", "late-credit"), V2AttemptResult{
			Attempt: client.ID, Outcome: V2OutcomeChange, Patch: f.patch(t, "client", map[string]string{"web/src/site-selector.jsx": "late"}),
		}); err == nil {
			t.Fatal("a late result credited affected work")
		}

		f.mutateFrozen(t, "replacement-scope", v2ImpactReplacementScope)
		advanced, err := f.desk.V2AdvanceDifference(f.order.ID, f.event(t, v2ImpactAdvance, "advance-difference"))
		if err != nil || advanced.Replacement == "" || advanced.Status != "awaiting-authorization" {
			t.Fatalf("scope change did not await fresh authorization: %+v %v", advanced, err)
		}
		f.reload(t)
		if f.order.Generation != difference.PriorGeneration+1 || f.order.Stage != V2StageScopeReview {
			t.Fatalf("scope change did not start a new generation: %d %s", f.order.Generation, f.order.Stage)
		}
		// No old answer, attempt or grant may satisfy the new revision.
		if _, err = f.decide(t, oldChallenge, V2DecisionAnswer{Verdict: "approve"}); !errors.Is(err, errV2DecisionStale) {
			t.Fatalf("an old sample answer survived the new revision: %v", err)
		}
		if _, err = f.desk.V2SettleAttempt(f.order.ID, f.event(t, "settle", "late-after-scope"), V2AttemptResult{
			Attempt: client.ID, Outcome: V2OutcomeChange, Patch: f.patch(t, "client", map[string]string{"web/src/site-selector.jsx": "later"}),
		}); err == nil {
			t.Fatal("a late result credited work from the retired generation")
		}
		if after := f.executionState(t); after.Outputs["client-site"].Attempt != "" || after.Spend.AttemptSettled != before.Spend.AttemptSettled {
			t.Fatalf("a late effect changed spend or credited old work: %+v", after.Spend)
		}

		f.reload(t)
		grant, dispatch, _, _ := f.authorizeScope(t, f.scopeRoute(t, "route-scope-2"))
		if grant.Generation != f.order.Generation || grant.ScopeDigest != advanced.Replacement || dispatch.Start == "" {
			t.Fatalf("fresh grant did not bind the replacement generation: %+v", grant)
		}
		// The signed correction survives the new authorization, so the
		// replacement still carries both conditions.
		active, err := f.desk.V2ActiveCorrections(f.order.ID)
		if err != nil || len(active) != 1 || active[0].ID != defectOut.Correction.ID {
			t.Fatalf("retained corrections did not survive reauthorization: %+v %v", active, err)
		}
		f.transition(t, "start-after-reuse", V2StageRunning)
		if _, err = f.desk.V2AdmitAttempts(f.order.ID, f.event(t, "admit", "admit-new-generation")); err != nil {
			t.Fatalf("admit under the new grant: %v", err)
		}
		if after := f.executionState(t); after.Generation != f.order.Generation || after.Grant != grant.ID {
			t.Fatalf("execution did not switch to the new grant: %+v", after)
		}
	})

	t.Run("independent qualification blocks defective and withheld evidence", func(t *testing.T) {
		t.Run("clean package ready", func(t *testing.T) {
			f := newQualifyV2Fixture(t)
			result, err := f.run(t)
			if err != nil {
				t.Fatal(err)
			}
			if !result.Decision.Ready || !result.Verdict.MachineReady || !result.Verdict.Integrity {
				t.Fatalf("clean package was not ready: %+v %+v", result.Decision, result.Verdict)
			}
			if live := f.fake.Live(); len(live) != 0 {
				t.Fatalf("qualification left modeled guests running: %v", live)
			}
		})
		t.Run("duplicate identity fails and can never be accepted", func(t *testing.T) {
			f := newQualifyV2Fixture(t)
			f.fake.faults.duplicate = true
			result, err := f.run(t)
			if err != nil {
				t.Fatal(err)
			}
			replay := qualifyV2ResultByID(t, result, "replay")
			if replay.Status != evidence.OrderV2StatusFail || replay.Actual != "A,A" {
				t.Fatalf("duplicate event did not fail identity: %+v", replay)
			}
			if !result.Verdict.Complete || result.Verdict.MachineReady || result.Decision.Ready || !result.Decision.ReworkEligible {
				t.Fatalf("a failed identity check was accepted or not routed to repair: %+v %+v", result.Decision, result.Verdict)
			}
			if live := f.fake.Live(); len(live) != 0 {
				t.Fatalf("a blocked qualification left modeled guests running: %v", live)
			}
		})
		t.Run("withheld mandatory evidence blocks readiness", func(t *testing.T) {
			f := newQualifyV2Fixture(t)
			f.fake.faults.omit = true
			result, err := f.run(t)
			if err != nil {
				t.Fatal(err)
			}
			replay := qualifyV2ResultByID(t, result, "replay")
			if replay.Status != evidence.OrderV2StatusMissing || replay.Actual != "" {
				t.Fatalf("an omitted check was not recorded as missing: %+v", replay)
			}
			if result.Verdict.Complete || result.Verdict.MachineReady || result.Decision.Ready || result.Decision.ReworkEligible {
				t.Fatalf("missing mandatory evidence did not block readiness: %+v %+v", result.Decision, result.Verdict)
			}
			if _, err := f.desk.Blob(result.Ref.ProofManifest["replay"]); err == nil {
				t.Fatal("a missing observation carried a raw proof")
			}
			if live := f.fake.Live(); len(live) != 0 {
				t.Fatalf("a blocked qualification left modeled guests running: %v", live)
			}
		})
	})

	t.Run("clean case needs only scope and package decisions", func(t *testing.T) {
		f := newCleanDeliveryFixture(t)
		if f.grant.Start == "" || f.dispatch.Status != "pending" {
			t.Fatalf("the clean scope decision did not produce one start request: %+v", f.grant)
		}
		out := f.packageDecision(V2PackageAnswer{Verdict: "accept", Answers: map[string]bool{"review": true}})
		if out.Outcome != evidence.OrderV2OutcomeAccepted || out.Stage != V2StageAccepted || !out.Complete ||
			len(out.Disposition.HumanEvents) != 2 || len(out.Disposition.TrialRefs) != 1 || len(out.Disposition.Corrections) != 0 {
			t.Fatalf("clean acceptance: %+v", out)
		}
		judged := map[string]bool{}
		for _, event := range out.Disposition.HumanEvents {
			judged[event.Subject] = true
		}
		if !judged[evidence.OrderV2OutcomeSubject] || !judged["review"] {
			t.Fatalf("the clean disposition did not record the decision and the manual judgment: %+v", out.Disposition.HumanEvents)
		}
		if done, err := f.desk.v2DecisionLoad(f.orderID); err != nil {
			t.Fatal(err)
		} else {
			scopes, packages := 0, 0
			for _, assignment := range done.state.Assignments {
				switch assignment.Purpose {
				case chat.V2DecisionScope:
					scopes++
				case chat.V2DecisionPackage:
					packages++
				}
			}
			if scopes != 1 || packages != 1 {
				t.Fatalf("the clean case needed %d scope and %d package decisions", scopes, packages)
			}
		}
		bundle, err := f.desk.V2ExportEvidence(f.orderID, "")
		if err != nil {
			t.Fatal(err)
		}
		verdict, err := VerifyV2OrderEvidence(bundle, V2EvidenceTrust{
			PublicKeys: []ed25519.PublicKey{f.desk.journal.pub}, AsOf: time.Now().UTC(),
			ActiveCandidate: out.Candidate, ActiveGeneration: out.Generation,
		})
		if err != nil || verdict.Outcome != evidence.OrderV2OutcomeAccepted || !verdict.Current || !verdict.MachineReady {
			t.Fatalf("clean export: %+v %v", verdict, err)
		}
		if live := f.provider.Live(); len(live) != 0 {
			t.Fatalf("the accepted trial left a modeled guest: %v", live)
		}
	})

	t.Run("two returns and a quoting regression decide on the full package", func(t *testing.T) {
		f := newV2CloseFixture(t, 1, trialV2Assignments())
		route := f.route("route-one")
		f.mustLaunch("trial-ana", "trial-one")
		quoting := V2PackageAnswer{Verdict: "return", Criterion: "replay", Correction: "quote embedded commas and quotation marks"}
		first, err := f.vote(route, "ana", quoting, "return-quoting")
		if err != nil || first.Outcome != evidence.OrderV2OutcomeReturned || first.Correction == nil {
			t.Fatalf("first return: %+v %v", first, err)
		}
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
		// The third package carries both corrections but its own check fails:
		// the regression must fail again instead of being accepted.
		broken, _ := f.replacementWith(3, second.Seal.Digest, []string{first.Correction.ID, second.Correction.ID}, func(candidate *evidence.OrderV2Candidate) {
			for index := range candidate.Results {
				if candidate.Results[index].ID == "replay" {
					candidate.Results[index].Status = evidence.OrderV2StatusFail
					candidate.Results[index].Actual = "A,A"
				}
			}
		})
		f.publishReplacement("package-three", broken, 3)
		f.trialFor("trial-ana", "trial-three", f.qual.Bundle.Scope, broken)
		brokenRoute := f.route("route-three")
		accept := V2PackageAnswer{Verdict: "accept", Answers: map[string]bool{"review": true}}
		if _, err = f.vote(brokenRoute, "ana", accept, "accept-broken"); err == nil {
			t.Fatal("accepted a package that broke the retained quoting correction")
		}
		if order, _, loadErr := f.desk.Load(f.orderID); loadErr != nil || order.Stage == V2StageAccepted {
			t.Fatalf("broken replacement was accepted: %q %v", order.Stage, loadErr)
		}
		// The regression is returned again, and the returned package still
		// verifies with intact evidence that is not machine ready.
		regressed := V2PackageAnswer{Verdict: "return", Criterion: "replay", Correction: "the quoting fix regressed; embedded quotes are no longer escaped"}
		third, err := f.vote(brokenRoute, "ana", regressed, "return-regressed")
		if err != nil || third.Outcome != evidence.OrderV2OutcomeReturned || third.Correction == nil || third.Correction.Prior != first.Correction.Digest {
			t.Fatalf("regression return: %+v %v", third, err)
		}
		brokenVerdict, err := f.verify(f.export(broken.Digest), third.Candidate, third.Generation)
		if err != nil || third.Outcome != evidence.OrderV2OutcomeReturned || brokenVerdict.MachineReady {
			t.Fatalf("a broken replacement verified as ready: %+v %v", brokenVerdict, err)
		}
		// The corrected replacement carries all three conditions and needs a
		// fresh trial and a fresh final decision.
		fixed, _ := f.replacement(4, third.Seal.Digest, []string{first.Correction.ID, second.Correction.ID, third.Correction.ID})
		f.publishReplacement("package-four", fixed, 4)
		f.trialFor("trial-ana", "trial-four", f.qual.Bundle.Scope, fixed)
		finalRoute := f.route("route-four")
		accepted, err := f.vote(finalRoute, "ana", accept, "accept-four")
		if err != nil || accepted.Outcome != evidence.OrderV2OutcomeAccepted || accepted.Stage != V2StageAccepted || len(accepted.Disposition.TrialRefs) != 1 {
			t.Fatalf("corrected acceptance: %+v %v", accepted, err)
		}
		bundle := f.export("")
		var reviewed evidence.OrderV2Candidate
		if err = evidence.VerifyOrderSeal(bundle.Candidate, evidence.OrderKindCandidateV2, []ed25519.PublicKey{f.desk.journal.pub}, &reviewed); err != nil {
			t.Fatal(err)
		}
		carried := map[string]bool{}
		for _, correction := range reviewed.Corrections {
			carried[correction] = true
		}
		for _, correction := range []string{first.Correction.ID, second.Correction.ID, third.Correction.ID} {
			if !carried[correction] {
				t.Fatalf("the accepted replacement omitted retained correction %s: %+v", correction, reviewed.Corrections)
			}
		}
		verdict, err := f.verify(f.export(""), accepted.Candidate, accepted.Generation)
		if err != nil || !verdict.Current || verdict.Outcome != evidence.OrderV2OutcomeAccepted {
			t.Fatalf("current export: %+v %v", verdict, err)
		}
		historical, err := f.verify(f.export(first.Candidate), accepted.Candidate, accepted.Generation)
		if err != nil || !historical.Historical || historical.Current || historical.Outcome != evidence.OrderV2OutcomeReturned {
			t.Fatalf("the first return did not stay historical: %+v %v", historical, err)
		}
		if live := f.provider.Live(); len(live) != 0 {
			t.Fatalf("the replacement trials left modeled guests: %v", live)
		}
	})

	t.Run("a valid return and the last vote commit exactly one disposition", func(t *testing.T) {
		accept := V2PackageAnswer{Verdict: "accept", Answers: map[string]bool{"review": true}}
		t.Run("acceptance wins", func(t *testing.T) {
			f := newV2CloseFixture(t, 2, trialV2Assignments())
			route := f.route("route-package")
			f.mustLaunch("trial-ana", "trial-one")
			if _, err := f.vote(route, "ana", accept, "race-accept-ana"); err != nil {
				t.Fatal(err)
			}
			ana := f.assignment(route, "ana")
			returnAnswer := V2PackageAnswer{Verdict: "return", Criterion: "replay", Correction: "quote embedded commas"}
			returnChallenge := f.issue("race-return", ana, returnAnswer)
			f.events["race-return"], f.answers["race-return"] = f.sign(returnChallenge, returnAnswer.Verdict), returnAnswer
			won, err := f.vote(route, "bo", accept, "race-accept-bo")
			if err != nil || won.Outcome != evidence.OrderV2OutcomeAccepted {
				t.Fatalf("last vote: %+v %v", won, err)
			}
			lost, err := f.replay("race-return")
			if err != nil || lost.Outcome != evidence.OrderV2OutcomeAccepted || !lost.Historical || lost.Seal.Digest != won.Seal.Digest {
				t.Fatalf("a late return altered the closed decision: %+v %v", lost, err)
			}
			if active, err := f.desk.V2ActiveCorrections(f.orderID); err != nil || len(active) != 0 {
				t.Fatalf("a late return retained a correction: %+v %v", active, err)
			}
			if order, _, err := f.desk.Load(f.orderID); err != nil || order.Stage != V2StageAccepted {
				t.Fatalf("winning order stage: %q %v", order.Stage, err)
			}
			if verdict, err := f.verify(f.export(""), won.Candidate, won.Generation); err != nil || verdict.Outcome != evidence.OrderV2OutcomeAccepted {
				t.Fatalf("offline race winner: %+v %v", verdict, err)
			}
		})
		t.Run("return wins", func(t *testing.T) {
			f := newV2CloseFixture(t, 2, trialV2Assignments())
			route := f.route("route-package")
			ana, bo := f.assignment(route, "ana"), f.assignment(route, "bo")
			if _, err := f.vote(route, "ana", accept, "race-return-ana-accept"); err != nil {
				t.Fatal(err)
			}
			boChallenge := f.issue("race-return-bo-accept", bo, accept)
			returnAnswer := V2PackageAnswer{Verdict: "return", Criterion: "replay", Correction: "sort rows by site"}
			returnChallenge := f.issue("race-return-return", ana, returnAnswer)
			f.events["race-return-return"], f.answers["race-return-return"] = f.sign(returnChallenge, returnAnswer.Verdict), returnAnswer
			won, err := f.replay("race-return-return")
			if err != nil || won.Outcome != evidence.OrderV2OutcomeReturned {
				t.Fatalf("return: %+v %v", won, err)
			}
			lostEvent := f.sign(boChallenge, "accept")
			lost, err := f.desk.V2Dispose(t.Context(), f.access, f.orderID, V2PackageResponse{Event: lostEvent, Answer: accept})
			if err != nil || lost.Outcome != evidence.OrderV2OutcomeReturned || !lost.Historical || lost.Seal.Digest != won.Seal.Digest {
				t.Fatalf("a late acceptance altered the returned candidate: %+v %v", lost, err)
			}
			if order, _, err := f.desk.Load(f.orderID); err != nil || order.Stage != V2StageReturned {
				t.Fatalf("returned order stage: %q %v", order.Stage, err)
			}
			if active, err := f.desk.V2ActiveCorrections(f.orderID); err != nil || len(active) != 1 {
				t.Fatalf("returned correction: %+v %v", active, err)
			}
		})
	})

	t.Run("rejection closes without success", func(t *testing.T) {
		f := newV2CloseFixture(t, 1, trialV2Assignments())
		route := f.route("route-package")
		out, err := f.vote(route, "ana", V2PackageAnswer{Verdict: "reject", Reason: "the export misses the selected site"}, "package-reject")
		if err != nil {
			t.Fatal(err)
		}
		if out.Outcome != evidence.OrderV2OutcomeRejected || out.Stage != V2StageRejected || len(out.Disposition.Corrections) != 0 || len(out.Disposition.TrialRefs) != 0 {
			t.Fatalf("rejection: %+v", out)
		}
		if order, _, err := f.desk.Load(f.orderID); err != nil || order.Stage != V2StageRejected {
			t.Fatalf("rejected order stage: %q %v", order.Stage, err)
		}
		if verdict, err := f.verify(f.export(""), out.Candidate, out.Generation); err != nil || verdict.Outcome != evidence.OrderV2OutcomeRejected || !verdict.Current {
			t.Fatalf("offline rejected export: %+v %v", verdict, err)
		}
	})
}

// cleanDeliveryFixture is the clean AE1 case: a plain request, one scope
// decision and one package decision on the same order, with the committed
// qualification and trial stand-ins as the only external effects.
//
// A qualification seal names one order, so the candidate half runs on its own
// order instead of relabelling the collaboration journey. The frozen proposal
// is written directly, as the committed U13 fixture does; running discovery and
// proposal compilation on this same order would repeat the main journey without
// changing what the clean case proves.
type cleanDeliveryFixture struct {
	t         *testing.T
	desk      *V2Desk
	orderID   string
	qual      OrderV2Qualification
	grant     V2Grant
	dispatch  V2Dispatch
	gateway   ed25519.PrivateKey
	access    *testAccess
	transport *V2TrialTransport
	provider  *trialTestProvider
	observer  ed25519.PrivateKey
}

func newCleanDeliveryFixture(t *testing.T) *cleanDeliveryFixture {
	t.Helper()
	qf := newQualifyV2Fixture(t)
	desk := qf.desk
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	desk.now = func() time.Time { return base }
	desk.policy.Limits = OrderLimits{
		LifetimeSeconds: 3600, Parallel: 4, MaxAttempts: 24, Repairs: 2,
		MaxCostMicros: 60_000_000, AttemptMicros: 10_000_000, VerificationMicros: 10_000_000,
	}
	desk.policy.MaxRisk, desk.policy.WorkType = RiskTierHumanApproval, "feature"
	decisionPub, decisionKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	desk.policy.Approvals = OrderApprovals{
		DecisionKey: decisionPub, Tenant: v2CloseTenant, Conversation: "conversation-1",
		People: map[string]OrderPerson{
			"requester": {GitHub: "requester-gh", Teams: "requester-teams", Roles: []string{"requester"}},
			"sponsor":   {GitHub: "sponsor-gh", Teams: "sponsor-teams", Roles: []string{"owner"}},
			"ana":       {GitHub: "ana-gh", Teams: "team-ana", Roles: []string{"reviewer", V2RoleTrial}},
			"ops":       {GitHub: "ops-gh", Teams: "team-ops", Roles: []string{"owner", "operator"}},
		},
	}
	order, _, err := desk.Create(v2CreateEvent(t, "create", "requester", desk.Project(), "req-clean"))
	if err != nil {
		t.Fatalf("create the clean order: %v", err)
	}
	f := &cleanDeliveryFixture{
		t: t, desk: desk, orderID: order.ID, gateway: decisionKey, access: &testAccess{},
	}
	f.update("attributed-request", func(o *V2Order, _ V2Event) (string, error) {
		return "amended", o.PutUnit("create", V2Request{
			Text: "Add a CSV export of readings for the selected site", Author: "requester", Team: "core",
			Role: "requester", Sponsor: "sponsor", Tenant: v2CloseTenant, Conversation: "conversation-1",
			RequestID: "request-1", MessageID: "message-1", At: base,
		})
	})
	frozen := spec.V2Frozen{
		Schema: "esf/spec/v2/frozen", Project: desk.Project(),
		Examples: []spec.V2Example{{
			ID: "review", Requirement: "The export carries the reviewed rows",
			Given: "the approved site", When: "the reviewer exports", Then: "the rows are readable",
			Expected: "found", Unit: "section",
		}},
		Checks:  map[string]spec.V2CheckBinding{"review": {Family: "review", ManualRole: "reviewer", Rubric: "check quoting and row order"}},
		Roles:   map[string][]string{"reviewer": {"ana"}},
		MaxRisk: string(RiskTierLow),
	}
	frozen.Seal()
	envelope := spec.V2Envelope{
		Schema: spec.V2EnvelopeSchema, Project: desk.Project(),
		People: map[string]spec.V2Person{
			"ana": {Roles: []string{"reviewer"}}, "ops": {Roles: []string{"owner", "operator"}},
			"requester": {Roles: []string{"implementer"}}, "sponsor": {Roles: []string{"owner"}},
		},
		Roles: map[string]int{"reviewer": 1},
	}
	envelope.Seal()
	f.update("frozen-proposal", func(o *V2Order, _ V2Event) (string, error) {
		return "proposed", o.PutUnit(v2ProposalUnit, V2ProposalState{Schema: v2ProposalStateSchema, Envelope: envelope, Frozen: frozen})
	})
	f.update("scope-review", func(o *V2Order, event V2Event) (string, error) {
		return "review", o.Transition(V2StageScopeReview, "one clean scope decision", event)
	})
	order, _, err = desk.Load(order.ID)
	if err != nil {
		t.Fatal(err)
	}
	decision := &v2DecisionFixture{desk: desk, gateway: decisionKey, access: f.access, clock: &base, order: order, env: envelope, frozen: frozen}
	route := decision.scopeRoute(t, "route-clean-scope")
	grant, dispatch, _, _ := decision.authorizeScope(t, route)
	f.grant, f.dispatch = grant, dispatch

	qf.input.OrderID = order.ID
	qf.input.Revision = 2
	qf.input.Scope.OrderID = order.ID
	qf.input.Scope.Revision = 2
	qf.input.Scope.Trials = trialV2Assignments()
	qual, err := qf.run(t)
	if err != nil {
		t.Fatalf("qualify the clean candidate: %v", err)
	}
	if !qual.Decision.Ready {
		t.Fatalf("the clean candidate was not ready: %+v", qual.Decision)
	}
	f.qual = qual
	publish := f.event("candidate_publish", "clean-publish")
	if _, err = desk.PublishCandidate(order.ID, publish, V2CandidateRef{
		Digest: qual.Bundle.Candidate.Digest, Generation: qual.Candidate.Generation, At: base,
	}); err != nil {
		t.Fatalf("publish the clean candidate: %v", err)
	}
	f.update("verified", func(o *V2Order, event V2Event) (string, error) {
		return "verified", o.Transition(V2StageVerified, "qualification sealed the candidate", event)
	})
	if _, err = desk.V2RecordCandidate(order.ID, qual.Bundle.Scope, qual.Bundle.Candidate); err != nil {
		t.Fatalf("record the clean candidate evidence: %v", err)
	}
	observerPub, observerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.observer = observerKey
	desk.policy.Runtime = OrderRuntime{
		Template: "trial-template", TimeoutSeconds: 600, AllowOut: []string{trialV2Relay},
		ObserverKey: observerPub, PolicyDigest: digestOfBytes([]byte("clean trial meter policy")), Model: "trial-model",
	}
	f.transport = &V2TrialTransport{
		RelayAddress: trialV2Relay, AllowedRelays: []string{trialV2Relay},
		Limits: v2TrialTestLimits(), Now: func() time.Time { return base },
	}
	f.provider = newTrialTestProvider()
	t.Cleanup(func() {
		for _, id := range f.provider.Live() {
			_ = f.provider.Fake.Destroy(context.Background(), id)
		}
	})
	return f
}

func (f *cleanDeliveryFixture) lastEvent(id string) V2Event {
	event, err := NewV2Event("setup", "coordinator", f.desk.Project(), f.desk.Now(), map[string]string{"id": id})
	if err != nil {
		f.t.Fatal(err)
	}
	if err = event.WithEventID(id); err != nil {
		f.t.Fatal(err)
	}
	return event
}

func (f *cleanDeliveryFixture) update(id string, fn func(*V2Order, V2Event) (string, error)) {
	f.t.Helper()
	event := f.lastEvent(id)
	if _, err := f.desk.Update(f.orderID, event, func(order *V2Order) (string, error) {
		return fn(order, event)
	}); err != nil {
		f.t.Fatalf("setup %s: %v", id, err)
	}
}

func (f *cleanDeliveryFixture) event(action, id string) V2Event {
	event, err := NewV2Event(action, "coordinator", f.desk.Project(), f.desk.Now(), map[string]string{"id": id})
	if err != nil {
		f.t.Fatal(err)
	}
	if err = event.WithEventID(id); err != nil {
		f.t.Fatal(err)
	}
	return event
}

func (f *cleanDeliveryFixture) eventBy(action, id, principal string) V2Event {
	event, err := NewV2Event(action, principal, f.desk.Project(), f.desk.Now(), map[string]string{"id": id})
	if err != nil {
		f.t.Fatal(err)
	}
	if err = event.WithEventID(id); err != nil {
		f.t.Fatal(err)
	}
	return event
}

func (f *cleanDeliveryFixture) sign(challenge chat.V2DecisionChallenge, verdict string) chat.V2DecisionEvent {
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

func (f *cleanDeliveryFixture) accessRecord(s V2TrialSession) V2TrialAccessRecord {
	opened := f.desk.Now()
	return V2TrialAccessRecord{
		Session: s.Session, Principal: s.Reviewer, Guest: s.Guest, Relay: s.Relay,
		ViewerOrigin: s.Origin, Fixture: s.Fixture, PackageDigest: s.PackageDigest,
		InstructionsDigest: s.InstructionsDigest, EvidenceDigest: s.EvidenceDigest,
		OpenedAt: opened, ClosedAt: opened.Add(2 * time.Minute),
		DisplayFrames: 6, InputFrames: 4, CloseReason: "reviewer closed the session",
	}
}

func (f *cleanDeliveryFixture) runner() V2TrialRunner {
	return func(ctx context.Context, session V2TrialSession) (V2TrialUse, error) {
		pkg, err := session.Sandbox.ReadFile(ctx, v2TrialPackagePath)
		if err != nil || digestOfBytes(pkg) != session.PackageDigest {
			return V2TrialUse{}, errors.New("the guest did not receive the exact candidate bytes")
		}
		instructions, err := session.Sandbox.ReadFile(ctx, v2TrialInstructionsPath)
		if err != nil || digestOfBytes(instructions) != session.InstructionsDigest {
			return V2TrialUse{}, errors.New("the guest did not receive the exact trial instructions")
		}
		runtime := f.desk.policy.Runtime
		limit := session.ReserveMicros
		if limit <= 0 {
			limit = 1
		}
		spent := min(int64(limit), int64(1))
		req, reqErr := runtime.meterRequest(session.Guest, session.Session, runtime.Model, limit)
		if reqErr != nil {
			return V2TrialUse{}, reqErr
		}
		now := time.Now().UTC()
		req.Deadline = now.Add(time.Duration(runtime.TimeoutSeconds) * time.Second)
		req.Nonce = meterNonce()
		reservationReport := meterReport{
			Request: req, At: now, ReservedMicros: limit, Cost: "reserved", Integrity: "armed", Behavior: "armed",
		}
		reservationRaw, err := json.Marshal(reservationReport)
		if err != nil {
			return V2TrialUse{}, err
		}
		reservation := meterProof{Report: reservationReport, Signature: ed25519.Sign(f.observer, reservationRaw)}
		if err = req.finish(reservation, meterNonce()); err != nil {
			return V2TrialUse{}, err
		}
		completionReport := meterReport{
			Request: req, At: time.Now().UTC(), ReservedMicros: limit, SpentMicros: spent,
			Cost: "reconciled", Integrity: "pass", Behavior: "pass",
		}
		completionRaw, err := json.Marshal(completionReport)
		if err != nil {
			return V2TrialUse{}, err
		}
		completion := meterProof{Report: completionReport, Signature: ed25519.Sign(f.observer, completionRaw)}
		return V2TrialUse{
			Access: f.accessRecord(session), Inputs: slices.Clone(session.AllowedInputs),
			Usage: &OrderUsage{Reservation: reservation, Completion: completion},
		}, nil
	}
}

func (f *cleanDeliveryFixture) mustLaunch(assignment, eventID string) OrderV2TrialLaunchResult {
	f.t.Helper()
	result, err := f.desk.LaunchOrderV2Trial(f.t.Context(), f.provider, f.transport, OrderV2TrialLaunchInput{
		OrderID: f.orderID, EventID: eventID, Principal: "coordinator", Assignment: assignment,
		ScopeSeal: f.qual.Bundle.Scope, CandidateSeal: f.qual.Bundle.Candidate,
		Instructions:  f.qual.Bundle.Attachments[evidence.OrderV2TrialInstructionsFile],
		AllowedInputs: []string{digestOfBytes([]byte("approved trial input"))},
		Fixtures:      []string{"synthetic-north"}, Origin: trialV2Origin, IdleSeconds: 30, Run: f.runner(),
	})
	if err != nil {
		f.t.Fatalf("launch trial %s: %v", assignment, err)
	}
	return result
}

func (f *cleanDeliveryFixture) packageDecision(answer V2PackageAnswer) V2PackageOutcome {
	f.t.Helper()
	f.mustLaunch("trial-ana", "trial-clean")
	route, err := f.desk.V2RoutePackage(f.t.Context(), f.access, f.orderID, f.event(v2ClosureRoute, "route-clean-package"))
	if err != nil {
		f.t.Fatalf("route the clean package: %v", err)
	}
	if len(route.Assignments) != 1 {
		f.t.Fatalf("the clean package needs one decision, got %+v", route.Assignments)
	}
	assignment := route.Assignments[0]
	challenge, _, err := f.desk.V2IssuePackage(f.t.Context(), f.access, f.orderID, f.eventBy(v2ClosureIssue, "issue-clean-package", assignment.Owner), assignment.ID, assignment.Owner, answer)
	if err != nil {
		f.t.Fatalf("issue the clean package decision: %v", err)
	}
	out, err := f.desk.V2Dispose(f.t.Context(), f.access, f.orderID, V2PackageResponse{Event: f.sign(challenge, answer.Verdict), Answer: answer})
	if err != nil {
		f.t.Fatalf("dispose the clean package: %v", err)
	}
	return out
}
