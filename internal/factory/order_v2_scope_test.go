package factory

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/spec"
)

func v2ScopePlanFixture(t *testing.T, id string) (*v2ProfileDeskFixture, *v2FixtureLifecyclePlanner, V2Order, V2LifecycleResult) {
	t.Helper()
	f := v2ProfileDesk(t)
	planner := newV2FixtureLifecyclePlanner()
	order := f.createOrderRequest(t, id)
	res, err := f.desk.PlanV2Order(t.Context(), order.ID, planner, V2LifecycleOptions{At: f.clock})
	if err != nil {
		t.Fatalf("plan to scope: %v", err)
	}
	if res.Stage != V2StageScopeReview || res.ScopeSeal == "" {
		t.Fatalf("scope not built: %+v", res)
	}
	return f, planner, order, res
}

func TestV2ScopeBuilderTrialDocumentFailures(t *testing.T) {
	t.Run("missing trial document", func(t *testing.T) {
		f := v2ProfileDesk(t)
		if err := os.Remove(f.trialFile); err != nil {
			t.Fatal(err)
		}
		order := f.createOrderRequest(t, "request-trial-missing")
		res, err := f.desk.PlanV2Order(t.Context(), order.ID, newV2FixtureLifecyclePlanner(), V2LifecycleOptions{At: f.clock})
		if err == nil || !strings.Contains(err.Error(), "trial instructions") {
			t.Fatalf("missing trial document = %v", err)
		}
		if res.Action != "held" || res.Hold != "lifecycle:scope-blocked" {
			t.Fatalf("missing trial document result = %+v", res)
		}
		loaded, _, _ := f.desk.Load(order.ID)
		if loaded.Hold == "" {
			t.Fatal("missing trial document did not hold the order")
		}
		state, _ := f.desk.V2ScopeState(order.ID)
		if !state.Current.Seal.IsZero() {
			t.Fatalf("scope was sealed with a missing trial document: %+v", state.Current)
		}
	})
	t.Run("changed trial document", func(t *testing.T) {
		f, _, order, _ := v2ScopePlanFixture(t, "request-trial-changed")
		if err := os.WriteFile(f.trialFile, []byte("tampered trial instructions\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := f.desk.CurrentOrderV2Scope(order.ID); err == nil || !strings.Contains(err.Error(), "trial instructions") {
			t.Fatalf("changed trial document did not block current scope: %v", err)
		}
		res, err := f.desk.PlanV2Order(t.Context(), order.ID, newV2FixtureLifecyclePlanner(), V2LifecycleOptions{At: f.clock})
		if err == nil || !strings.Contains(err.Error(), "trial instructions") {
			t.Fatalf("changed trial document plan = %v", err)
		}
		if res.Action != "held" || res.Hold != "lifecycle:scope-blocked" {
			t.Fatalf("changed trial document result = %+v", res)
		}
	})
	t.Run("oversized trial document", func(t *testing.T) {
		f := v2ProfileDesk(t)
		oversized := strings.Repeat("x", OrderV2TrialInstructionsMaxBytes+1)
		if err := os.WriteFile(f.trialFile, []byte(oversized), 0600); err != nil {
			t.Fatal(err)
		}
		order := f.createOrderRequest(t, "request-trial-oversized")
		res, err := f.desk.PlanV2Order(t.Context(), order.ID, newV2FixtureLifecyclePlanner(), V2LifecycleOptions{At: f.clock})
		if err == nil || !strings.Contains(err.Error(), "oversized") {
			t.Fatalf("oversized trial document = %v", err)
		}
		if res.Action != "held" || res.Hold != "lifecycle:scope-blocked" {
			t.Fatalf("oversized trial document result = %+v", res)
		}
	})
	t.Run("changed profile digest blocks stale proposal and scope", func(t *testing.T) {
		f, _, order, _ := v2ScopePlanFixture(t, "request-profile-change")
		changed := f.profile
		changed.Interfaces = maps.Clone(changed.Interfaces)
		changed.Interfaces["readings-api"] = "v2"
		raw, err := json.Marshal(changed)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(f.profileFile, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err = f.desk.CurrentOrderV2Scope(order.ID); err == nil {
			t.Fatal("same desk accepted a changed profile digest for the stale scope")
		}
		if _, err = f.desk.V2Profile(); err == nil || !strings.Contains(err.Error(), "changed after startup") {
			t.Fatalf("profile reload = %v", err)
		}
		fresh := f.reopen()
		if _, err = fresh.CurrentOrderV2Scope(order.ID); err == nil || !strings.Contains(err.Error(), "profile changed") {
			t.Fatalf("fresh desk accepted stale scope under changed profile: %v", err)
		}
		// The changed profile produces a different envelope digest, so the
		// stale frozen proposal no longer binds the profile.
		freshEnv, err := fresh.V2Envelope()
		if err != nil {
			t.Fatal(err)
		}
		proposal, err := fresh.ProposalStatus(order.ID)
		if err != nil || freshEnv.Digest == proposal.Envelope.Digest {
			t.Fatalf("profile envelope did not change: %v", err)
		}
		res, err := fresh.PlanV2Order(t.Context(), order.ID, newV2FixtureLifecyclePlanner(), V2LifecycleOptions{At: f.clock})
		if err == nil {
			t.Fatalf("stale proposal was accepted under changed profile: %+v", res)
		}
	})
}

func TestV2ScopeApprovalBindsBuiltSubjectAndBlocksTampering(t *testing.T) {
	f := v2ProfileDesk(t)
	order := f.createOrderRequest(t, "request-tamper")
	res, err := f.desk.PlanV2Order(t.Context(), order.ID, newV2FixtureLifecyclePlanner(), V2LifecycleOptions{
		Authority: f.access, RouteScope: true, At: f.clock,
	})
	if err != nil || !res.Routed || res.Route == nil {
		t.Fatalf("route scope: %+v %v", res, err)
	}
	record, err := f.desk.CurrentOrderV2Scope(order.ID)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := f.desk.V2Presentation(order.ID, res.Route.SubjectDigest)
	if err != nil {
		t.Fatal(err)
	}
	if packet.OrderV2ScopeSeal != record.Seal.Digest || packet.OrderV2ScopeBlob != record.Blob ||
		packet.TrialInstructionsDigest != record.TrialInstructionsDigest ||
		packet.Detail["scope"] != record.FrozenDigest || packet.SubjectDigest == "" {
		t.Fatalf("packet does not bind the built scope subject: %+v", packet)
	}
	// Changing trial.md after routing blocks approval: the stored challenge
	// cannot authorize a scope whose instructions changed.
	if err = os.WriteFile(f.trialFile, []byte("changed after routing\n"), 0600); err != nil {
		t.Fatal(err)
	}
	assignment := res.Route.Assignments[0]
	_, _, err = f.decideAs(t, order.ID, assignment.ID, assignment.Owner, V2DecisionAnswer{Verdict: "authorize"}, "issue-tampered")
	if err == nil {
		t.Fatal("scope approval accepted a changed trial document")
	}
	status, _ := f.desk.V2DecisionStatusFor(order.ID)
	if len(status.Grants) != 0 {
		t.Fatalf("tampered trial authorized a grant: %+v", status.Grants)
	}
}

func TestV2ScopeVisibleCheckAddsCapturePhase(t *testing.T) {
	f := v2ProfileDesk(t)
	planner := newV2FixtureLifecyclePlanner()
	planner.proposeFunc = func(_ context.Context, _ string, in V2PlannerContext) (spec.V2Proposal, error) {
		proposal := v2FixtureProposal(in)
		proposal.Examples = append(proposal.Examples, spec.V2Example{
			ID: "visible-check", Sources: []string{"request"},
			Requirement: "Candidate page shows the selected site", Given: "the site selector is visible",
			When: "the page opens", Then: "the selected site is shown", Expected: "north shown", Unit: "page",
			Check: spec.V2CheckRequest{Family: "visible-page"},
			Tasks: []string{"web-ui"},
		})
		return proposal, nil
	}
	order := f.createOrderRequest(t, "request-visible")
	if _, err := f.desk.PlanV2Order(t.Context(), order.ID, planner, V2LifecycleOptions{At: f.clock}); err != nil {
		t.Fatalf("visible plan: %v", err)
	}
	record, err := f.desk.CurrentOrderV2Scope(order.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(record.Scope.Phases, []string{"builder", "target", "verifier", "capture"}) {
		t.Fatalf("visible scope phases = %v", record.Scope.Phases)
	}
	if check := record.Scope.Checks["visible-check"]; check.Family != "visible" ||
		check.FixtureDigest != digestOfBytes([]byte("fixture-visible")) ||
		check.ToolDigest != f.profile.Programs.Verifier.Digest {
		t.Fatalf("visible check binding = %+v", check)
	}
	if record.Scope.Programs.Observer != f.profile.Programs.Observer.Digest ||
		record.Scope.Programs.Sanitizer != f.profile.Programs.Sanitizer.Digest {
		t.Fatalf("visible scope observer/sanitizer = %+v", record.Scope.Programs)
	}
}

func TestV2ScopeRevisionRetiresOldGrantAndAuthority(t *testing.T) {
	f := v2ProfileDesk(t)
	planner := newV2FixtureLifecyclePlanner()
	variant := 0
	planner.proposeFunc = func(_ context.Context, _ string, in V2PlannerContext) (spec.V2Proposal, error) {
		proposal := v2FixtureProposal(in)
		if variant > 0 {
			proposal.Tasks = append(proposal.Tasks, spec.V2Task{
				ID: "web-docs", Kind: "code", Owner: "alice", Repository: "web",
				Summary: "Document the exported rows", Citations: proposal.Tasks[1].Citations,
				Reads: []string{"docs/ui.md"}, Writes: []string{"src/ui.js"}, Risk: "low",
				Depends: []string{"web-ui"},
			})
			proposal.Examples = append(proposal.Examples, spec.V2Example{
				ID: "docs-check", Sources: []string{"request"},
				Requirement: "Docs mention exported rows", Given: "the UI docs", When: "the export ships",
				Then: "docs describe rows", Expected: "north", Unit: "site",
				Check: spec.V2CheckRequest{Family: "site-selection", Parameters: map[string]string{"site": "north"}},
				Tasks: []string{"web-docs"},
			})
		}
		return proposal, nil
	}
	order := f.createOrderRequest(t, "request-retire")
	first, err := f.desk.PlanV2Order(t.Context(), order.ID, planner, V2LifecycleOptions{
		Authority: f.access, RouteScope: true, At: f.clock,
	})
	if err != nil || first.Route == nil {
		t.Fatalf("first plan: %+v %v", first, err)
	}
	oldRecord, err := f.desk.CurrentOrderV2Scope(order.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, oldGrant, _, _ := f.authorizeScope(t, order.ID, first.Route)
	if oldGrant.OrderV2ScopeSeal != oldRecord.Seal.Digest {
		t.Fatalf("first grant seal = %q, want %q", oldGrant.OrderV2ScopeSeal, oldRecord.Seal.Digest)
	}
	scope, seal, _, err := f.desk.OrderV2ScopeForGrant(order.ID)
	if err != nil || seal.Digest != oldRecord.Seal.Digest || digestOf(scope) != digestOf(oldRecord.Scope) {
		t.Fatalf("first grant scope resolution: %v", err)
	}

	// A scope revision starts with an amend back to planning and a revised
	// proposal. Building the new revision appends the old seal to immutable
	// history and retires the old grant authority.
	amend := v2ProfileEvent(t, "amend", "alice", "proj", "amend-revision", f.clock.Add(time.Minute), map[string]string{"field": "scope"})
	if _, err = f.desk.Update(order.ID, amend, func(o *V2Order) (string, error) {
		return "draft", o.Transition(V2StageDraft, "scope revision requested", amend)
	}); err != nil {
		t.Fatal(err)
	}
	variant = 1
	second, err := f.desk.PlanV2Order(t.Context(), order.ID, planner, V2LifecycleOptions{
		Authority: f.access, RouteScope: true, At: f.clock.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("revised scope plan: %v", err)
	}
	if second.Route == nil || second.ScopeSeal == "" || second.ScopeSeal == oldRecord.Seal.Digest {
		t.Fatalf("revised plan did not build a new scope seal: %+v", second)
	}
	newRecord, err := f.desk.CurrentOrderV2Scope(order.ID)
	if err != nil {
		t.Fatal(err)
	}
	if newRecord.Revision != 2 || newRecord.Seal.Digest == oldRecord.Seal.Digest {
		t.Fatalf("revised scope record = rev %d seal %s", newRecord.Revision, newRecord.Seal.Digest)
	}
	scopeState, err := f.desk.V2ScopeState(order.ID)
	if err != nil || len(scopeState.History) != 1 || scopeState.History[0].Seal.Digest != oldRecord.Seal.Digest {
		t.Fatalf("prior scope seal not retained in immutable history: %+v %v", scopeState.History, err)
	}
	// The prior grant was retired and the old grant cannot resolve the new
	// scope.
	status, err := f.desk.V2DecisionStatusFor(order.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(status.Grants) != 1 || len(status.RetiredGrants) != 1 ||
		status.RetiredGrants[0].ID != oldGrant.ID ||
		len(status.RetiredGrants[0].OrderV2ScopeSeal) == 0 {
		t.Fatalf("grant retirement = grants %+v retired %+v", status.Grants, status.RetiredGrants)
	}
	if _, seal, _, err = f.desk.OrderV2ScopeForGrant(order.ID); err == nil {
		t.Fatalf("retired grant still resolved a scope (seal %s)", seal.Digest)
	}
	// Authorize the revised scope: one current grant bound to the new seal.
	_, newGrant, _, _ := f.authorizeScope(t, order.ID, second.Route)
	if newGrant.OrderV2ScopeSeal != newRecord.Seal.Digest || newGrant.ID == oldGrant.ID {
		t.Fatalf("revised grant = %+v", newGrant)
	}
	_, seal, _, err = f.desk.OrderV2ScopeForGrant(order.ID)
	if err != nil || seal.Digest != newRecord.Seal.Digest || seal.Digest == oldRecord.Seal.Digest {
		t.Fatalf("current grant scope seal = %v %v", seal.Digest, err)
	}
	// An old scope binding cannot authorize work against the new grant.
	orderNow, _, _ := f.desk.Load(order.ID)
	proposal, _ := f.desk.ProposalStatus(order.ID)
	oldAssignment := V2Assignment{
		ID: "old-assignment", Purpose: "scope", ScopeDigest: oldRecord.FrozenDigest,
		OrderV2ScopeSeal: oldRecord.Seal.Digest, OrderV2ScopeBlob: oldRecord.Blob,
		TrialInstructionsDigest: oldRecord.TrialInstructionsDigest,
	}
	if err = f.desk.v2RequireDecisionScope(orderNow, proposal, oldAssignment); !errors.Is(err, errV2DecisionStale) {
		t.Fatalf("old scope assignment accepted: %v", err)
	}
	oldScope := V2Assignment{
		ID: "new-assignment", Purpose: "scope", ScopeDigest: newRecord.FrozenDigest,
		OrderV2ScopeSeal: newRecord.Seal.Digest, OrderV2ScopeBlob: newRecord.Blob,
		TrialInstructionsDigest: newRecord.TrialInstructionsDigest,
	}
	if err = f.desk.v2RequireDecisionScope(orderNow, proposal, oldScope); err != nil {
		t.Fatalf("new scope assignment rejected: %v", err)
	}
	// The evidence contract requires a candidate to bind the exact scope
	// trial-instructions digest; an old candidate's digest differs here.
	if oldRecord.Scope.TrialInstructionsDigest == "" {
		t.Fatal("scope has no trial-instructions digest binding")
	}
}

func TestV2FlowLifecycleActivity(t *testing.T) {
	f := v2ProfileDesk(t)
	planner := newV2FixtureLifecyclePlanner()
	acts := &V2FlowActivities{Desk: f.desk, Gates: f.access, Lifecycle: planner}
	order := f.createOrderRequest(t, "request-activity")
	res, err := acts.V2FlowLifecycle(t.Context(), V2FlowLifecycleRequest{Order: order.ID, Seed: "seed", At: f.clock})
	if err != nil {
		t.Fatalf("lifecycle activity: %v", err)
	}
	if res.Stage != V2StageScopeReview || res.Action != "scope_routed" || !res.Changed || res.ScopeSeal == "" {
		t.Fatalf("lifecycle activity result = %+v", res)
	}
	second, err := acts.V2FlowLifecycle(t.Context(), V2FlowLifecycleRequest{Order: order.ID, Seed: "seed-2", At: f.clock})
	if err != nil || second.Changed || second.Stage != V2StageScopeReview {
		t.Fatalf("second lifecycle activity = %+v %v", second, err)
	}
	// Drain mode refuses new planning before invoking the program.
	drainCfg := f.cfg
	drainCfg.Orders.V2Mode = V2Drain
	drain, err := OpenV2OrderDesk(drainCfg, true)
	if err != nil {
		t.Fatal(err)
	}
	acts.Desk = drain
	if _, err = acts.V2FlowLifecycle(t.Context(), V2FlowLifecycleRequest{Order: order.ID, At: f.clock}); !errors.Is(err, ErrV2ActivationRefused) {
		t.Fatalf("drain lifecycle activity = %v", err)
	}
}

func TestV2PlanningAdapterFailsClosedAndHolds(t *testing.T) {
	t.Run("malformed program output", func(t *testing.T) {
		f := v2ProfileDesk(t)
		obs := f.preparePlanning(t, 17, 0)
		v2BindProfileCutover(t, f, obs.key, 0)
		provider, guarded := newV2PlanTestProvider(t, f.profile, func(req V2PlanningProgramRequest, guest *v2PlanTestGuest) (any, error) {
			if req.Mode == v2PlanningProgramModePropose {
				return "not-json", nil
			}
			return v2TestProgram(req, guest)
		})
		planner, err := NewV2ProgramPlanner(f.desk, f.profile, guarded)
		if err != nil {
			t.Fatal(err)
		}
		order := f.createOrderRequest(t, "request-malformed")
		res, err := f.desk.PlanV2Order(t.Context(), order.ID, planner, V2LifecycleOptions{At: f.clock})
		if err == nil || res.Action != "held" || res.Hold != "lifecycle:planning-failed" {
			t.Fatalf("malformed output = %+v %v", res, err)
		}
		if provider.liveCount() != 0 || len(provider.createdSpecs()) != 3 {
			t.Fatalf("guests created=%d live=%d", len(provider.createdSpecs()), provider.liveCount())
		}
		if budget, _ := f.desk.Budget(); !budget.Balanced() || budget.SettledMicros != 3*17 || budget.OpenMicros != 0 {
			t.Fatalf("failed proposal charge = %+v", budget)
		}
	})
	t.Run("unmeasured usage holds reservation", func(t *testing.T) {
		f := v2ProfileDesk(t)
		obs := f.preparePlanning(t, 17, 0)
		v2BindProfileCutover(t, f, obs.key, 0)
		provider, guarded := newV2PlanTestProvider(t, f.profile, v2TestProgram)
		planner, err := NewV2ProgramPlanner(f.desk, f.profile, guarded)
		if err != nil {
			t.Fatal(err)
		}
		planner.meter = func(context.Context, *V2Desk, string, string, string, string, func(context.Context) error) (OrderUsage, error) {
			return OrderUsage{}, nil
		}
		order := f.createOrderRequest(t, "request-unmeasured")
		res, err := f.desk.PlanV2Order(t.Context(), order.ID, planner, V2LifecycleOptions{At: f.clock})
		if err == nil || res.Action != "held" || !strings.Contains(err.Error(), "not settled by a signed final measurement") {
			t.Fatalf("unmeasured usage = %+v %v", res, err)
		}
		if provider.liveCount() != 0 {
			t.Fatal("unmeasured guest was not cleaned up")
		}
		budget, _ := f.desk.Budget()
		if budget.OpenMicros != 30 || budget.SettledMicros != 0 || !budget.Balanced() {
			t.Fatalf("unmeasured usage did not keep ceiling held: %+v", budget)
		}
	})
	t.Run("cleanup uncertainty fails closed", func(t *testing.T) {
		f := v2ProfileDesk(t)
		obs := f.preparePlanning(t, 17, 0)
		v2BindProfileCutover(t, f, obs.key, 0)
		provider, guarded := newV2PlanTestProvider(t, f.profile, v2TestProgram)
		provider.destroyErr = errors.New("destroy refused")
		planner, err := NewV2ProgramPlanner(f.desk, f.profile, guarded)
		if err != nil {
			t.Fatal(err)
		}
		order := f.createOrderRequest(t, "request-cleanup")
		res, err := f.desk.PlanV2Order(t.Context(), order.ID, planner, V2LifecycleOptions{At: f.clock})
		if err == nil || !strings.Contains(err.Error(), "cleanup") || res.Action != "held" {
			t.Fatalf("cleanup uncertainty = %+v %v", res, err)
		}
		if provider.liveCount() != 1 {
			t.Fatalf("uncertain cleanup reported guest gone: live=%d", provider.liveCount())
		}
	})
	t.Run("plan count exhaustion blocks second program run", func(t *testing.T) {
		f := v2ProfileDesk(t)
		obs := f.preparePlanning(t, 17, 0)
		v2BindProfileCutover(t, f, obs.key, 0)
		budgetPolicy, err := f.desk.BudgetPolicy()
		if err != nil {
			t.Fatal(err)
		}
		budgetPolicy.MaxPlans = 1
		f.desk.policy.Options = map[string]string{v2BudgetPolicyOption: string(orderJSON(budgetPolicy))}
		if err = os.WriteFile(f.cfg.Orders.PolicyFile, orderJSON(f.desk.policy), 0600); err != nil {
			t.Fatal(err)
		}
		provider, guarded := newV2PlanTestProvider(t, f.profile, v2TestProgram)
		planner, err := NewV2ProgramPlanner(f.desk, f.profile, guarded)
		if err != nil {
			t.Fatal(err)
		}
		order := f.createOrderRequest(t, "request-plan-count")
		res, err := f.desk.PlanV2Order(t.Context(), order.ID, planner, V2LifecycleOptions{At: f.clock})
		if err == nil || res.Action != "held" {
			t.Fatalf("plan count exhaustion = %+v %v", res, err)
		}
		if len(provider.createdSpecs()) != 1 || provider.liveCount() != 0 {
			t.Fatalf("plan count exhaustion created=%d live=%d", len(provider.createdSpecs()), provider.liveCount())
		}
		budget, _ := f.desk.Budget()
		if budget.SettledMicros != 17 || budget.OpenMicros != 0 || !budget.Balanced() {
			t.Fatalf("plan count exhaustion budget = %+v", budget)
		}
	})
}
