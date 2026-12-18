package factory

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestV2ActivationCapabilitiesMatrix(t *testing.T) {
	shadow, err := V2ActivationCapabilitiesFor(V2Shadow)
	if err != nil {
		t.Fatal(err)
	}
	for _, allowed := range []V2ActivationCapability{
		V2CapabilityNewOrder, V2CapabilityPlanning, V2CapabilityDecision,
		V2CapabilityCleanup, V2CapabilityCancellation, V2CapabilityReconciliation,
		V2CapabilityTrialRetirement, V2CapabilitySettlement, V2CapabilityExport,
	} {
		if !shadow.Allows(allowed) || shadow.Require(allowed) != nil {
			t.Fatalf("shadow should permit %s", allowed)
		}
	}
	for _, refused := range []V2ActivationCapability{
		V2CapabilityProtectedAttempt, V2CapabilityQualification, V2CapabilityTrial, V2CapabilityGuestCreation,
	} {
		if shadow.Allows(refused) {
			t.Fatalf("shadow allowed %s", refused)
		}
		err := shadow.Require(refused)
		if !errors.Is(err, ErrV2ActivationRefused) || !strings.Contains(err.Error(), "shadow") {
			t.Fatalf("shadow refusal for %s = %v", refused, err)
		}
	}

	protected, err := V2ActivationCapabilitiesFor(V2Protected)
	if err != nil {
		t.Fatal(err)
	}
	for _, cap := range []V2ActivationCapability{
		V2CapabilityNewOrder, V2CapabilityPlanning, V2CapabilityProtectedAttempt,
		V2CapabilityQualification, V2CapabilityTrial, V2CapabilityGuestCreation,
		V2CapabilityDecision, V2CapabilityCleanup, V2CapabilityCancellation,
		V2CapabilityReconciliation, V2CapabilityTrialRetirement, V2CapabilitySettlement, V2CapabilityExport,
	} {
		if !protected.Allows(cap) || protected.Require(cap) != nil {
			t.Fatalf("protected should permit %s", cap)
		}
	}

	drain, err := V2ActivationCapabilitiesFor(V2Drain)
	if err != nil {
		t.Fatal(err)
	}
	for _, allowed := range []V2ActivationCapability{
		V2CapabilityDecision, V2CapabilityCleanup, V2CapabilityCancellation,
		V2CapabilityReconciliation, V2CapabilityTrialRetirement, V2CapabilitySettlement, V2CapabilityExport,
	} {
		if !drain.Allows(allowed) {
			t.Fatalf("drain should permit %s", allowed)
		}
	}
	for _, refused := range []V2ActivationCapability{
		V2CapabilityNewOrder, V2CapabilityPlanning, V2CapabilityProtectedAttempt,
		V2CapabilityQualification, V2CapabilityTrial, V2CapabilityGuestCreation,
	} {
		if drain.Allows(refused) {
			t.Fatalf("drain allowed %s", refused)
		}
		if err := drain.Require(refused); !errors.Is(err, ErrV2ActivationRefused) || !strings.Contains(err.Error(), "drain") {
			t.Fatalf("drain refusal for %s = %v", refused, err)
		}
	}
	disabled, err := V2ActivationCapabilitiesFor("")
	if err != nil || disabled.Mode != V2Disabled {
		t.Fatalf("empty mode capabilities = %+v, %v", disabled, err)
	}
	for _, cap := range []V2ActivationCapability{
		V2CapabilityNewOrder, V2CapabilityPlanning, V2CapabilityProtectedAttempt, V2CapabilityQualification,
		V2CapabilityTrial, V2CapabilityGuestCreation, V2CapabilityDecision, V2CapabilityCleanup,
		V2CapabilityCancellation, V2CapabilityReconciliation, V2CapabilityTrialRetirement,
		V2CapabilitySettlement, V2CapabilityExport,
	} {
		if disabled.Allows(cap) {
			t.Fatalf("disabled allowed %s", cap)
		}
	}
	if _, err := V2ActivationCapabilitiesFor("enabled"); err == nil {
		t.Fatal("unknown mode resolved capabilities")
	}
}

func TestV2DeskCreateHonorsActivationMode(t *testing.T) {
	desk, cfg := v2TestDesk(t)
	// Shadow accepts planning/draft work (new orders enter Intake).
	shadowCfg := cfg
	shadowCfg.Orders.V2Mode = V2Shadow
	shadow, err := OpenV2OrderDesk(shadowCfg, true)
	if err != nil {
		t.Fatal(err)
	}
	shadowOrder, _, err := shadow.Create(v2CreateEvent(t, "create", "alice", "proj", "shadow-plan"))
	if err != nil || shadowOrder.Stage != V2StageIntake {
		t.Fatalf("shadow create = %+v, %v", shadowOrder, err)
	}

	// Drain refuses a genuinely new order but replays an already recorded
	// request idempotently.
	existing, _, err := desk.Create(v2CreateEvent(t, "create", "alice", "proj", "drain-existing"))
	if err != nil {
		t.Fatal(err)
	}
	drainCfg := cfg
	drainCfg.Orders.V2Mode = V2Drain
	drain, err := OpenV2OrderDesk(drainCfg, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = drain.Create(v2CreateEvent(t, "create", "alice", "proj", "drain-new")); !errors.Is(err, ErrV2ActivationRefused) || !strings.Contains(err.Error(), "new-order") {
		t.Fatalf("drain accepted a new order: %v", err)
	}
	replayed, receipt, err := drain.Create(v2CreateEvent(t, "create", "alice", "proj", "drain-existing"))
	if err != nil || replayed.ID != existing.ID || receipt.Sequence != 1 {
		t.Fatalf("drain replay of recorded order = %+v %+v, %v", replayed, receipt, err)
	}
}

func TestV2ShadowRefusesProtectedEffectsWithoutGuest(t *testing.T) {
	flow, cfg, harness := v2WorkerFixtureFor(t)
	provider := newV2WorkerTestProvider(t)
	protectedActs := v2WorkerActivities(t, cfg, flow, provider, harness, v2WorkerMeter(100_000))
	// Admit work under the protected grant before flipping the activation row.
	admission, err := protectedActs.V2FlowAdmit(t.Context(), V2FlowAdmitRequest{Order: flow.order.ID, Seed: "shadow-admit", At: flow.now()})
	if err != nil || admission.Reason != "" || len(admission.Attempts) == 0 {
		t.Fatalf("protected admission: %+v %v", admission, err)
	}

	// Shadow wiring does not wire the protected attempt host at all.
	shadowCfg := cfg
	shadowCfg.Orders.V2Mode = V2Shadow
	desk, err := OpenV2OrderDesk(shadowCfg, false)
	if err != nil {
		t.Fatal(err)
	}
	deps := v2WorkerHostDeps(shadowCfg, flow, provider, harness)
	deps.Desk = desk
	shadowActs, err := v2FlowWorkerWiring(shadowCfg, desk, deps)
	if err != nil {
		t.Fatalf("shadow wiring: %v", err)
	}
	if shadowActs.Attempts != nil {
		t.Fatal("shadow wiring installed a protected attempt seam")
	}

	// Existing admitted attempts and seeded seams still refuse protected
	// effects explicitly, and no guest is created.
	flow.desk.cfg.Orders.V2Mode = V2Shadow
	target := admission.Attempts[0]
	if _, err = protectedActs.V2FlowRunAttempt(t.Context(), V2FlowOutcomeRequest{Order: flow.order.ID, Attempt: target.ID}); !errors.Is(err, ErrV2ActivationRefused) {
		t.Fatalf("shadow run attempt = %v, want activation refusal", err)
	}
	if provider.createdCount() != 0 {
		t.Fatalf("shadow created %d protected guests", provider.createdCount())
	}
	if _, err = protectedActs.V2FlowAdmit(t.Context(), V2FlowAdmitRequest{Order: flow.order.ID, Seed: "shadow-admit-2", At: flow.now()}); !errors.Is(err, ErrV2ActivationRefused) {
		t.Fatalf("shadow admit = %v, want activation refusal", err)
	}
	seals, trials := 0, 0
	fake := &V2FlowActivities{Desk: flow.desk,
		Qualify: v2FlowSealFunc(func(_ context.Context, req V2FlowSealRequest) (V2FlowSealResult, error) {
			seals++
			return V2FlowSealResult{Order: req.Order, Ready: true, Configured: true}, nil
		}),
		Trial: v2FlowTrialFunc(func(_ context.Context, req V2FlowTrialRequest) (V2FlowTrialResult, error) {
			trials++
			return V2FlowTrialResult{Order: req.Order, Opened: true, Configured: true}, nil
		}),
	}
	if _, err = fake.V2FlowSeal(t.Context(), V2FlowSealRequest{Order: flow.order.ID, Seed: "shadow-seal"}); !errors.Is(err, ErrV2ActivationRefused) {
		t.Fatalf("shadow seal = %v, want activation refusal", err)
	}
	if _, err = fake.V2FlowTrial(t.Context(), V2FlowTrialRequest{Order: flow.order.ID, Candidate: "candidate", Seed: "shadow-trial"}); !errors.Is(err, ErrV2ActivationRefused) {
		t.Fatalf("shadow trial = %v, want activation refusal", err)
	}
	if seals != 0 || trials != 0 {
		t.Fatalf("shadow dispatched protected seams: seals=%d trials=%d", seals, trials)
	}

	// Shadow accepts planning/draft work and exposes it to the durable scan.
	shadow, err := OpenV2OrderDesk(shadowCfg, true)
	if err != nil {
		t.Fatal(err)
	}
	order, _, err := shadow.Create(v2CreateEvent(t, "create", "alice", "proj", "shadow-planning"))
	if err != nil {
		t.Fatal(err)
	}
	starts, err := shadow.FlowStarts()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, start := range starts {
		if start.Order == order.ID && start.Reason == "planning" {
			found = true
		}
	}
	if !found {
		t.Fatalf("shadow planning order missing from FlowStarts: %+v", starts)
	}

	// Shadow refuses a protected dispatch start even if an approved order and
	// grant already exist in the journal.
	approved := v2DecisionFixtureFor(t)
	if _, _, _, _ = approved.authorizeScope(t, approved.scopeRoute(t, "shadow-scope")); approved.order.Stage != V2StageApproved {
		t.Fatalf("fixture did not reach Approved: %s", approved.order.Stage)
	}
	approved.desk.cfg.Orders.V2Mode = V2Shadow
	beginActs := &V2FlowActivities{Desk: approved.desk}
	if _, err = beginActs.V2FlowBegin(t.Context(), V2FlowBeginRequest{Order: approved.order.ID, At: approved.now()}); !errors.Is(err, ErrV2ActivationRefused) {
		t.Fatalf("shadow begin = %v, want activation refusal", err)
	}
}

func TestV2DrainRefusesNewEffectsButRunsRecoveryAndCleanup(t *testing.T) {
	flow, cfg, harness := v2WorkerFixtureFor(t)
	provider := newV2WorkerTestProvider(t)
	acts := v2WorkerActivities(t, cfg, flow, provider, harness, v2WorkerMeter(100_000))
	// Protected mode begins/admits under the current grant.
	caps, err := flow.desk.ActivationCapabilities()
	if err != nil || !caps.Allows(V2CapabilityProtectedAttempt) {
		t.Fatalf("protected capabilities = %+v, %v", caps, err)
	}
	admission, err := acts.V2FlowAdmit(t.Context(), V2FlowAdmitRequest{Order: flow.order.ID, Seed: "drain-admit", At: flow.now()})
	if err != nil || admission.Reason != "" || len(admission.Attempts) == 0 {
		t.Fatalf("protected admission: %+v %v", admission, err)
	}
	target := admission.Attempts[0]

	// Flip the activation row to drain. New attempts, qualification, trials
	// and guest creation are refused; recovery and cleanup still run.
	flow.desk.cfg.Orders.V2Mode = V2Drain
	if _, err = acts.V2FlowAdmit(t.Context(), V2FlowAdmitRequest{Order: flow.order.ID, Seed: "drain-admit-2", At: flow.now()}); !errors.Is(err, ErrV2ActivationRefused) {
		t.Fatalf("drain admit = %v, want activation refusal", err)
	}
	if _, err = acts.V2FlowRunAttempt(t.Context(), V2FlowOutcomeRequest{Order: flow.order.ID, Attempt: target.ID}); !errors.Is(err, ErrV2ActivationRefused) {
		t.Fatalf("drain run attempt = %v, want activation refusal", err)
	}
	if provider.createdCount() != 0 {
		t.Fatalf("drain created %d guests", provider.createdCount())
	}
	if _, err = acts.V2FlowSeal(t.Context(), V2FlowSealRequest{Order: flow.order.ID, Seed: "drain-seal"}); !errors.Is(err, ErrV2ActivationRefused) {
		t.Fatalf("drain seal = %v, want activation refusal", err)
	}
	if _, err = acts.V2FlowTrial(t.Context(), V2FlowTrialRequest{Order: flow.order.ID, Candidate: "candidate", Seed: "drain-trial"}); !errors.Is(err, ErrV2ActivationRefused) {
		t.Fatalf("drain trial = %v, want activation refusal", err)
	}
	recovery, err := acts.V2FlowRecover(t.Context(), V2FlowRef{Order: flow.order.ID})
	if err != nil || !recovery.Configured {
		t.Fatalf("drain recovery = %+v, %v", recovery, err)
	}
	reconciled, err := acts.V2FlowReconcileClaims(t.Context(), V2FlowReconcileRequest{Order: flow.order.ID})
	if err != nil || reconciled.Reconciled == 0 {
		t.Fatalf("drain cleanup/reconciliation = %+v, %v", reconciled, err)
	}
	drainCaps, err := flow.desk.ActivationCapabilities()
	if err != nil || !drainCaps.Allows(V2CapabilityTrialRetirement) || !drainCaps.Allows(V2CapabilitySettlement) || !drainCaps.Allows(V2CapabilityExport) {
		t.Fatalf("drain capabilities lost retirement/settlement/export: %+v %v", drainCaps, err)
	}
	if exported, exportErr := flow.desk.Export(flow.order.ID); exportErr != nil || len(exported) == 0 {
		t.Fatalf("drain refused journal export: %v", exportErr)
	}
	if err = acts.V2FlowHold(t.Context(), V2FlowHoldRequest{Order: flow.order.ID, Fence: v2FenceOperatorStop, At: flow.now()}); err != nil {
		t.Fatalf("drain hold/cancellation = %v", err)
	}
	held, _, err := flow.desk.Load(flow.order.ID)
	if err != nil || held.Stage != V2StageHeld {
		t.Fatalf("drain hold was not durable: %+v %v", held, err)
	}

	// Drain refuses an approved dispatch start as well.
	approved := v2DecisionFixtureFor(t)
	if _, _, _, _ = approved.authorizeScope(t, approved.scopeRoute(t, "drain-scope")); approved.order.Stage != V2StageApproved {
		t.Fatalf("fixture did not reach Approved: %s", approved.order.Stage)
	}
	approved.desk.cfg.Orders.V2Mode = V2Drain
	beginActs := &V2FlowActivities{Desk: approved.desk}
	if _, err = beginActs.V2FlowBegin(t.Context(), V2FlowBeginRequest{Order: approved.order.ID, At: approved.now()}); !errors.Is(err, ErrV2ActivationRefused) {
		t.Fatalf("drain begin = %v, want activation refusal", err)
	}
}

func TestV2ProtectedModeBeginsAndAdmits(t *testing.T) {
	fixture := v2DecisionFixtureFor(t)
	if _, _, _, _ = fixture.authorizeScope(t, fixture.scopeRoute(t, "protected-scope")); fixture.order.Stage != V2StageApproved {
		t.Fatalf("fixture did not reach Approved: %s", fixture.order.Stage)
	}
	acts := &V2FlowActivities{Desk: fixture.desk}
	begin, err := acts.V2FlowBegin(t.Context(), V2FlowBeginRequest{Order: fixture.order.ID, At: fixture.now()})
	if err != nil || begin.Stage != V2StageRunning {
		t.Fatalf("protected begin = %+v, %v", begin, err)
	}
}
