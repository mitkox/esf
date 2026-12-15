package factory

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"slices"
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

// ── V2 proposal compilation (U6) ────────────────────────────────────────────

type v2ProposalScenario struct {
	desk     *V2Desk
	order    V2Order
	result   V2DiscoveryResult
	env      spec.V2Envelope
	proposal spec.V2Proposal
	resolver spec.V2CheckResolver
}

func v2ProposalRevision(t *testing.T, result V2DiscoveryResult, repository string) string {
	t.Helper()
	for _, source := range result.Sources {
		if source.Repository == repository {
			return source.Revision
		}
	}
	t.Fatalf("discovery has no source for %q", repository)
	return ""
}

func v2ProposalScenarioFor(t *testing.T) v2ProposalScenario {
	t.Helper()
	client, service := discoveryClientAndService(t)
	desk := discoveryDesk(t, client, service)
	desk.policy.Limits = OrderLimits{
		LifetimeSeconds: 3600, Parallel: 4, MaxAttempts: 24, Repairs: 2,
		MaxCostMicros: 60_000_000, AttemptMicros: 10_000_000, VerificationMicros: 10_000_000,
	}
	desk.policy.PlanningMicros = 1_000_000
	desk.policy.MaxPlans = 10
	desk.policy.MaxRisk = RiskTierHumanApproval
	verifierDigest := "sha256:" + strings.Repeat("a", 64)
	fixtureDigest := "sha256:" + strings.Repeat("b", 64)
	desk.policy.Runtime.Verifier.Digest = verifierDigest
	desk.policy.Catalog = spec.Catalog{Checks: map[string]spec.Check{
		"restart-identities": {
			Family: "restart-identities", PublicExpected: "0", Expected: "private-expectation-2f9c",
			Unit: "duplicate event identity", FixtureDigest: fixtureDigest, ToolDigest: verifierDigest, Mandatory: true,
		},
		"site-selection": {
			Family: "site-selection", PublicExpected: "north", Expected: "north", Unit: "site",
			FixtureDigest: fixtureDigest, ToolDigest: verifierDigest, Mandatory: true,
		},
		"sample-export": {
			Family: "sample-export", PublicExpected: "presented", Unit: "sample", Mandatory: true,
			ManualRole: "operator", Rubric: "Every row, quote and date matches the request.",
		},
	}}
	create, err := NewV2Event("create", "alice", desk.Project(), discoveryAt, V2Request{
		Text: discoveryRequestText, Author: "alice", Team: "core", Role: "requester",
		Tenant: "acme", RequestID: "request-1", At: discoveryAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = create.WithEventID("request-1"); err != nil {
		t.Fatal(err)
	}
	order, _, err := desk.Create(create)
	if err != nil {
		t.Fatal(err)
	}
	contribute, err := NewV2Event("contribute", "carol", desk.Project(), discoveryAt.Add(time.Minute), map[string]string{"text": "Include the device identity in the export."})
	if err != nil {
		t.Fatal(err)
	}
	if err = contribute.WithEventID("contribute-1"); err != nil {
		t.Fatal(err)
	}
	if _, err = desk.Update(order.ID, contribute, func(o *V2Order) (string, error) {
		return "contribution", o.AddContribution(V2Contribution{
			ID: "device", Author: "carol", Text: "Include the device identity in the export.",
			Digest: discoveryDigest("Include the device identity in the export."), Revision: 1, At: contribute.At,
		})
	}); err != nil {
		t.Fatal(err)
	}
	opts := V2DiscoveryOptions{Roots: map[string][]string{"client": {"web"}, "service": {"internal", "docs"}}}
	result, _, err := desk.Discover(t.Context(), order.ID, discoveryNewEvent(t, desk, "discover", "discover-1"), opts, V2HostSources{Provider: discoveryProvider(client, service)}, consumerPlanner{t})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = desk.PublishDiscoveryDraft(t.Context(), order.ID, discoveryNewEvent(t, desk, "draft", "draft-1"), taskDraftPlanner{}); err != nil {
		t.Fatal(err)
	}
	env := spec.V2Envelope{
		Schema: spec.V2EnvelopeSchema, Project: desk.Project(),
		Repositories: map[string]spec.V2Repository{
			"client":  {Base: v2ProposalRevision(t, result, "client"), Read: []string{"web"}, Write: []string{"web"}},
			"service": {Base: v2ProposalRevision(t, result, "service"), Read: []string{"internal", "docs"}, Write: []string{"internal"}},
		},
		Interfaces: map[string]spec.V2Interface{"readings-api": {Version: "1"}},
		Checks: map[string]spec.V2CheckFamily{
			"restart-identities": {
				Description: "a restart replay preserves every event identity exactly once",
				Measure:     "distinct event identities after restart",
				Parameters:  map[string]spec.V2Parameter{"window_seconds": {Type: "integer", Min: v2Int64Ptr(60), Max: v2Int64Ptr(3600)}},
				Mandatory:   true,
			},
			"site-selection": {
				Description: "the export contains only the selected site",
				Measure:     "selected site in the exported rows",
				Parameters:  map[string]spec.V2Parameter{"site": {Type: "string", MaxLength: 64}},
				Mandatory:   true,
			},
			"sample-export": {
				Description: "an eligible owner reviews a sample export before integration",
				Measure:     "reviewed sample export", Mandatory: true, Manual: true, ManualRole: "operator",
			},
		},
		People: map[string]spec.V2Person{
			"alice":    {Roles: []string{"implementer", "reviewer"}},
			"bob":      {Roles: []string{"implementer"}},
			"operator": {Roles: []string{"operator"}},
		},
		Roles:           map[string]int{"operator": 1, "reviewer": 1},
		CapabilityOwner: "operator",
		Limits: spec.V2Limits{
			Parallel: 4, MaxTasks: 12, MaxAttempts: 24, Repairs: 2, LifetimeSeconds: 3600,
			AttemptMicros: 1_000_000, VerificationMicros: 2_000_000, TrialMicros: 1_000_000, MaxCostMicros: 60_000_000,
		},
		Budget: spec.V2Budget{
			PlanningMicros: 1_000_000, AttemptMicros: 10_000_000, VerificationMicros: 10_000_000,
			RepairMicros: 10_000_000, TrialMicros: 3_000_000, TotalMicros: 20_000_000,
		},
		Risk: spec.V2Risk{Tiers: []string{"low", "human-approval", "high"}, Max: "human-approval"},
	}
	proposal := spec.V2Proposal{
		Dispositions: []spec.V2Disposition{
			{Source: "request", Kind: "requirement"},
			{Source: "contribution/device", Kind: "requirement"},
		},
		Questions: []spec.V2Question{{
			ID: "event-key", Description: "How does a legacy reading without an event identifier get its replay identity?",
			Sources: []string{"request", "contribution/device"}, Choices: []string{"site-device-sequence", "refuse-legacy"},
		}},
		Tasks: []spec.V2Task{
			{
				ID: "client-site", Kind: "code", Owner: "alice", Repository: "client",
				Summary:   "Thread the selected site from the client selector into the export",
				Citations: []int{0}, Reads: []string{"web/src/export.js"}, Writes: []string{"web/src/site-selector.jsx"},
				Risk: "low", Consumers: []string{"client export"},
			},
			{
				ID: "service-replay", Kind: "code", Owner: "bob", Repository: "service",
				Summary:   "Retain each reading once when a backlog is replayed after restart",
				Citations: []int{1, 2}, Reads: []string{"internal/ingest/replay.go"},
				Writes: []string{"internal/ingest/replay.go"}, Provides: map[string]string{"readings-api": "1"},
				Risk: "low", Consumers: []string{"service replay", "client export"},
			},
			{
				ID: "client-export", Kind: "code", Owner: "alice", Repository: "client",
				Summary:   "Export the selected readings as CSV",
				Citations: []int{0}, Reads: []string{"web/src/site-selector.jsx"}, Writes: []string{"web/src/export.js"},
				Depends: []string{"client-site", "service-replay"}, Requires: map[string]string{"readings-api": "1"},
				Prerequisites: []string{"sample-gate"}, Risk: "human-approval", Consumers: []string{"client export", "team trial"},
			},
			{
				ID: "sample-export", Kind: "sample", Owner: "operator", Repository: "service",
				Summary:   "Produce the sample export for the owner checkpoint",
				Citations: []int{1}, Reads: []string{"internal/ingest/replay.go"},
				Prerequisites: []string{"service-replay"}, Risk: "low",
				Artifacts: []string{"sample-1"}, Consumers: []string{"team trial"},
			},
		},
		Checkpoints: []spec.V2Checkpoint{{
			ID: "sample-gate", Description: "The owner reviews the sample export before client integration",
			Owner: "operator", WaitsFor: []string{"sample-export"},
		}},
		Examples: []spec.V2Example{
			{
				ID: "restart", Sources: []string{"request", "contribution/device"},
				Requirement: "A restart replay keeps one row per stored event identity",
				Given:       "a device backlog replayed after a restart", When: "the backlog has no event identifier", Then: "identities are compared by site, device and sequence",
				Expected: "0", Unit: "duplicate event identity",
				Check: spec.V2CheckRequest{Family: "restart-identities", Parameters: map[string]string{"window_seconds": "300"}},
				Tasks: []string{"service-replay"},
			},
			{
				ID: "site", Sources: []string{"request"},
				Requirement: "The export contains only the selected site's readings",
				Given:       "a client export for one site", When: "the CSV is opened", Then: "only rows for the chosen site appear",
				Expected: "north", Unit: "site",
				Check: spec.V2CheckRequest{Family: "site-selection", Parameters: map[string]string{"site": "north"}},
				Tasks: []string{"client-site", "client-export"},
			},
			{
				ID: "sample", Sources: []string{"request"},
				Requirement: "The owner reviews a sample export before client integration",
				Given:       "a confirmed service replay", When: "integration is requested", Then: "an eligible owner sees the sample first",
				Expected: "presented", Unit: "sample",
				Check: spec.V2CheckRequest{Family: "sample-export"},
				Tasks: []string{"sample-export"},
			},
		},
	}
	return v2ProposalScenario{
		desk: desk, order: order, result: result, env: env, proposal: proposal,
		resolver: newV2CatalogCheckResolver(env, desk.policy.Catalog.Checks),
	}
}

func v2Int64Ptr(v int64) *int64 { return &v }

func v2ProposalEnvelopeCopy(env spec.V2Envelope) spec.V2Envelope {
	env.Repositories = maps.Clone(env.Repositories)
	env.Interfaces = maps.Clone(env.Interfaces)
	env.Checks = maps.Clone(env.Checks)
	env.People = maps.Clone(env.People)
	env.Roles = maps.Clone(env.Roles)
	env.Risk.Tiers = slices.Clone(env.Risk.Tiers)
	return env
}

func (s v2ProposalScenario) propose(t *testing.T) (spec.V2Draft, V2Receipt) {
	t.Helper()
	draft, receipt, err := s.desk.CompileProposal(t.Context(), s.order.ID, discoveryNewEvent(t, s.desk, "propose", "propose-1"), s.env, s.proposal, s.resolver)
	if err != nil {
		t.Fatalf("compile proposal: %v", err)
	}
	return draft, receipt
}

func TestV2ProposalCompilesAgainstSealedDiscovery(t *testing.T) {
	scenario := v2ProposalScenarioFor(t)
	draft, receipt := scenario.propose(t)
	if receipt.Outcome != "proposed" || !draft.Sealed() {
		t.Fatalf("proposal was not compiled: %+v %+v", draft, receipt)
	}
	// The discovery question is a visible blocker until the owner answers it.
	if len(draft.Blockers) != 1 || draft.Blockers[0] != "event-key: resolution required" {
		t.Fatalf("unexpected proposal blockers: %+v", draft.Blockers)
	}
	if draft.EvidenceDigest != scenario.result.Digest || draft.EnvelopeDigest == "" || len(draft.Tasks) != 4 {
		t.Fatalf("proposal is not bound to the sealed evidence: %+v", draft)
	}
	state, err := scenario.desk.ProposalStatus(scenario.order.ID)
	if err != nil || state.Draft.Digest != draft.Digest || state.DiscoveryDigest != scenario.result.Digest {
		t.Fatalf("proposal state not durable: %+v %v", state, err)
	}
	binding, ok := draft.Checks["restart"]
	if !ok || binding.Expected != "private-expectation-2f9c" || binding.PublicExpected != "0" {
		t.Fatalf("private expectation was not bound: %+v", binding)
	}
	// The proposal binds a legacy identity question the discovery could not answer.
	if len(draft.Questions) != 1 || draft.Questions[0].ID != "event-key" || len(draft.EvidenceUnresolved) != 1 {
		t.Fatalf("discovery question was not carried: %+v", draft)
	}
	// A replayed proposal event returns the recorded outcome without recomputing.
	again, againReceipt, err := scenario.desk.CompileProposal(t.Context(), scenario.order.ID, discoveryNewEvent(t, scenario.desk, "propose", "propose-1"), scenario.env, scenario.proposal, scenario.resolver)
	if err != nil || again.Digest != draft.Digest || againReceipt != receipt {
		t.Fatalf("replayed proposal reran: %v %+v", err, againReceipt)
	}
	frozen, freezeReceipt, err := scenario.desk.FreezeProposal(t.Context(), scenario.order.ID, discoveryNewEvent(t, scenario.desk, "freeze", "freeze-1"), map[string]string{"event-key": "site-device-sequence"}, scenario.resolver)
	if err != nil {
		t.Fatalf("freeze: %v", err)
	}
	if freezeReceipt.Outcome != "frozen" || !frozen.Sealed() || frozen.DraftDigest == "" {
		t.Fatalf("proposal was not frozen: %+v %+v", frozen, freezeReceipt)
	}
	if len(frozen.Roles["reviewer"]) != 1 || frozen.Roles["reviewer"][0] != "alice" || frozen.Roles["operator"][0] != "operator" {
		t.Fatalf("roles were not assigned distinctly: %+v", frozen.Roles)
	}
	loaded, _, err := scenario.desk.Load(scenario.order.ID)
	if err != nil || loaded.Stage != V2StageScopeReview {
		t.Fatalf("frozen proposal did not await scope authorization: %+v %v", loaded, err)
	}
	state, err = scenario.desk.ProposalStatus(scenario.order.ID)
	if err != nil || state.Frozen.Digest != frozen.Digest || state.Draft.Digest != frozen.DraftDigest || state.Draft.Choices["event-key"] != "site-device-sequence" {
		t.Fatalf("frozen proposal not durable: %+v %v", state, err)
	}
}

// The planner sees check families and their parameter schema, never the
// private expected result, fixture digest or verifier digest.
func TestV2PlannerContextKeepsPrivateExpectations(t *testing.T) {
	scenario := v2ProposalScenarioFor(t)
	context, err := scenario.desk.PlannerContext(scenario.order.ID, scenario.env)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(context)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, secret := range []string{"private-expectation-2f9c", strings.Repeat("b", 64), strings.Repeat("a", 64)} {
		if strings.Contains(text, secret) {
			t.Fatalf("planner context disclosed private expectation %q", secret)
		}
	}
	for _, want := range []string{"restart-identities", "distinct event identities", "window_seconds", "site-selector.jsx", "event-key", "alice"} {
		if !strings.Contains(text, want) {
			t.Fatalf("planner context missing %q: %s", want, text)
		}
	}
	if context.DiscoveryDigest != scenario.result.Digest || len(context.Sources) != 2 {
		t.Fatalf("planner context is not bound to the sealed inputs: %+v", context)
	}
	approved, ok := context.Checks["restart-identities"]
	if !ok || len(approved.Parameters) != 1 || approved.Measure == "" {
		t.Fatalf("check family schema was not exposed: %+v", context.Checks)
	}
}

func TestV2ProposalRejectsStaleDiscovery(t *testing.T) {
	scenario := v2ProposalScenarioFor(t)
	scenario.propose(t)
	contribute, err := NewV2Event("contribute", "dave", scenario.desk.Project(), discoveryAt.Add(2*time.Minute), map[string]string{"text": "Also include the device identity."})
	if err != nil {
		t.Fatal(err)
	}
	if err = contribute.WithEventID("contribute-2"); err != nil {
		t.Fatal(err)
	}
	if _, err = scenario.desk.Update(scenario.order.ID, contribute, func(o *V2Order) (string, error) {
		return "contribution", o.AddContribution(V2Contribution{
			ID: "device-2", Author: "dave", Text: "Also include the device identity.",
			Digest: discoveryDigest("Also include the device identity."), Revision: 2, At: contribute.At,
		})
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err = scenario.desk.CompileProposal(t.Context(), scenario.order.ID, discoveryNewEvent(t, scenario.desk, "propose", "propose-2"), scenario.env, scenario.proposal, scenario.resolver); !errors.Is(err, ErrV2DiscoverySuperseded) {
		t.Fatalf("stale discovery was compiled: %v", err)
	}
	if _, _, err = scenario.desk.FreezeProposal(t.Context(), scenario.order.ID, discoveryNewEvent(t, scenario.desk, "freeze", "freeze-1"), map[string]string{"event-key": "site-device-sequence"}, scenario.resolver); !errors.Is(err, ErrV2DiscoverySuperseded) {
		t.Fatalf("stale discovery was frozen: %v", err)
	}
}

// The operator envelope still gates repositories, trusted actions, limits,
// budget and risk even when the planner supplies the envelope.
func TestV2ScopeRejectsWidenedEnvelope(t *testing.T) {
	scenario := v2ProposalScenarioFor(t)
	compile := func(env spec.V2Envelope) error {
		_, _, err := scenario.desk.CompileProposal(t.Context(), scenario.order.ID, discoveryNewEvent(t, scenario.desk, "propose", "propose-scope"), env, scenario.proposal, newV2CatalogCheckResolver(env, scenario.desk.policy.Catalog.Checks))
		return err
	}
	t.Run("unpinned repository", func(t *testing.T) {
		env := v2ProposalEnvelopeCopy(scenario.env)
		repo := env.Repositories["client"]
		repo.Base = strings.Repeat("f", 40)
		env.Repositories["client"] = repo
		if err := compile(env); err == nil || !strings.Contains(err.Error(), "not pinned to the operator base") {
			t.Fatalf("unpinned repository accepted: %v", err)
		}
	})
	t.Run("parallel limit", func(t *testing.T) {
		env := v2ProposalEnvelopeCopy(scenario.env)
		env.Limits.Parallel = 8
		if err := compile(env); err == nil || !strings.Contains(err.Error(), "operator limits") {
			t.Fatalf("widened limit accepted: %v", err)
		}
	})
	t.Run("budget ceiling", func(t *testing.T) {
		env := v2ProposalEnvelopeCopy(scenario.env)
		env.Budget.AttemptMicros = 20_000_000
		if err := compile(env); err == nil || !strings.Contains(err.Error(), "operator phase ceilings") {
			t.Fatalf("widened budget accepted: %v", err)
		}
	})
	t.Run("risk tier", func(t *testing.T) {
		env := v2ProposalEnvelopeCopy(scenario.env)
		env.Risk.Max = "high"
		if err := compile(env); err == nil || !strings.Contains(err.Error(), "risk exceeds") {
			t.Fatalf("risk above the operator ceiling accepted: %v", err)
		}
	})
	t.Run("invented check family", func(t *testing.T) {
		env := v2ProposalEnvelopeCopy(scenario.env)
		env.Checks["planner-check"] = spec.V2CheckFamily{Description: "planner-invented", Measure: "planner-invented", Mandatory: true}
		if err := compile(env); err == nil || !strings.Contains(err.Error(), "operator bindings") {
			t.Fatalf("invented check family accepted: %v", err)
		}
	})
}
