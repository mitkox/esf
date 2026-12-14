package factory

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/spec"
)

func TestOrderApprovalChangesLocalPaths(t *testing.T) {
	c := Config{Orders: OrderConfig{Repositories: []string{"https://github.com/acme/api"}}}
	for _, remote := range []string{"https://gitlab.example:444/group/nested/repo.git", "ssh://git@gitlab.example/team/service.git", "git://gitlab.example/team/nested/repo.git"} {
		if err := c.AllowLegacy(remote, ""); err != nil {
			t.Fatal(err)
		}
	}
	path := t.TempDir()
	a, b := c.AllowLegacy("", path), c.AllowLegacy("", filepath.Join(path, "absent"))
	if a == nil || b == nil || a.Error() != b.Error() {
		t.Fatal("unregistered path disclosed", a, b)
	}
}
func TestOrderRepairPreservesUnaffectedInputs(t *testing.T) {
	s := WorkOrder{Generation: 1, Run: orderRun{Generation: 1, Outputs: map[string]string{"base": "1", "left": "2", "right": "3", "join": "4"}, Sizes: map[string]int{"base": 10, "left": 20, "right": 30, "join": 40}, OutputBytes: 100}}
	s.Draft.Graph = []spec.Task{{ID: "base"}, {ID: "left", Ancestors: []string{"base"}}, {ID: "right", Ancestors: []string{"base"}}, {ID: "join", Item: spec.Item{Depends: []string{"left", "right"}}, Ancestors: []string{"left", "right", "base"}}}
	s.repair(map[string]bool{"right": true})
	ready := readyTasks(s.Draft.Graph, s.Run.Outputs, 3)
	if s.Generation != 2 || s.Run.OutputBytes != 30 || len(ready) != 1 || ready[0] != "right" || len(s.Run.Outputs) != 2 || s.Run.Previous["join"] != "4" {
		t.Fatal(s.Run, ready)
	}
}
func TestOrderScopedSupersession(t *testing.T) {
	d, _, _ := grantFixture(t)
	s, _ := orderReviewState(t, d)
	d.policy.Supersessions = map[string]map[string][]evidence.OrderSupersession{"other": {"unknown": {{ID: "requested", Authority: "owner", Reason: "split"}}}}
	if d.policyDigest(s.ID) != s.Policy || len(d.supersessions(s)) != 0 || d.validateSupersessions(s) != nil {
		t.Fatal("another order changed scope")
	}
	d.policy.Supersessions[s.ID] = d.policy.Supersessions["other"]
	if d.validateSupersessions(s) == nil {
		t.Fatal("unknown receipt")
	}
}

type stoppedPlanningProvider struct {
	sandbox.Provider
	desk *OrderDesk
}

func (p stoppedPlanningProvider) Create(ctx context.Context, spec sandbox.Spec) (sandbox.Sandbox, error) {
	if _, err := p.desk.Plan(ctx, p.Provider, "meter"); err == nil {
		return nil, errors.New("concurrent plan admitted")
	}
	if err := p.desk.Stop(ctx, "meter"); err != nil {
		return nil, err
	}
	return p.Provider.Create(ctx, spec)
}

func TestOrderMeteredPlan(t *testing.T) {
	for _, mode := range []string{"shadow", "protected", "stop", "missing"} {
		t.Run(mode, func(t *testing.T) {
			d, _, _ := grantFixture(t)
			s, seq := orderReviewState(t, d)
			proposal := s.Draft.Proposal
			proposal.Criteria[0].Expected = "example"
			s.resetDraft()
			dir, err := os.MkdirTemp("", "plan-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			pub, key, _ := ed25519.GenerateKey(nil)
			p := &d.policy
			p.ContextBytes = 64 << 10
			p.PlanningMicros = 100
			p.MaxPlans = 1
			p.Runtime = OrderRuntime{Template: "trusted", UID: 1000, TimeoutSeconds: 10, AllowOut: []string{"approved.test"}, ObserverKey: pub, SocketPath: filepath.Join(dir, "observer.sock"), ControlURL: "https://allowed.test/health", PolicyDigest: digestOf("policy"), Model: "fixture-v1", Harness: "fixture", AgentDigest: digestOf("agent"), HarnessDigest: digestOf(orderHarnessFixture()), PromptVersion: "v1", Builder: OrderProgram{"/opt/build", digestOf("build")}, Installer: OrderProgram{"/opt/install", digestOf("install")}, Planner: OrderProgram{"/opt/plan", digestOf("plan")}, Verifier: OrderProgram{"/opt/verify", digestOf("verify")}}
			c := p.Catalog.Checks["store"]
			c.Expected = "PRIVATE-ORACLE"
			c.PublicExpected = "example"
			p.Catalog.Checks["store"] = c
			if mode == "missing" {
				p.Runtime.ObserverKey = d.journal.pub
				p.Runtime.TimeoutSeconds = 1
			}
			if mode == "shadow" {
				d.cfg.Orders.Mode = mode
			}
			s.Policy = d.policyDigest(s.ID)
			if err = d.journal.append(s.ID, seq, "fixture:draft", s); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(orderJSON(d.planContext(s))), "PRIVATE-ORACLE") {
				t.Fatal("planner received verifier answer")
			}
			if mode == "missing" {
				key = nil
			}
			fake := &qualificationProvider{Fake: sandbox.NewFake(), t: t, d: d, plan: string(orderJSON(proposal)), meterKey: key}
			var provider sandbox.Provider = fake
			if mode == "stop" {
				provider = stoppedPlanningProvider{fake, d}
			}
			draft, err := d.Plan(t.Context(), provider, s.ID)
			saved, _ := orderReviewState(t, d)
			if mode == "stop" || mode == "missing" {
				files, readErr := os.ReadDir(filepath.Join(d.cfg.Orders.Root, s.Project, "isolation", s.ID))
				if err == nil || saved.Stage != "Held" || fake.planCalls != 0 || readErr != nil || len(files) != 1 {
					t.Fatal("unsafe planner", saved.Stage, err)
				}
			} else if err != nil || len(draft.Blockers) > 0 || draft.Criteria[0].Expected != "PRIVATE-ORACLE" || (mode == "protected") != (saved.Stage == "SpecReview") {
				t.Fatal("unconfirmed planner", err, saved.Stage, draft.Blockers)
			}
			if _, err = d.Plan(t.Context(), fake, s.ID); err == nil || len(fake.Created()) != 1 || len(fake.Live()) != 0 || saved.Plans != 1 {
				t.Fatal("reservation escaped bounds", err)
			}
		})
	}
}

func TestOrderCumulativeOutput(t *testing.T) {
	r := orderRun{Outputs: map[string]string{}, Sizes: map[string]int{}}
	for _, id := range []string{"a", "b"} {
		if err := r.recordOutput(id, "hash", orderExportBytes/2); err != nil {
			t.Fatal(err)
		}
	}
	if r.recordOutput("c", "hash", 1) == nil || r.OutputBytes != orderExportBytes || len(r.Outputs) != 2 {
		t.Fatal("excess materialized", r)
	}
}

type changedTemplate struct {
	sandbox.Provider
	reported string
}

func (p changedTemplate) Create(ctx context.Context, spec sandbox.Spec) (sandbox.Sandbox, error) {
	spec.Template = p.reported
	return p.Provider.Create(ctx, spec)
}

func TestOrderRejectsTemplateMismatch(t *testing.T) {
	d, _, _ := grantFixture(t)
	d.policy.Runtime = OrderRuntime{Template: "trusted", TimeoutSeconds: 10, AllowOut: []string{"approved.test"}}
	for _, template := range []string{"", "wrong"} {
		p := sandbox.NewFake()
		err := d.withCube(t.Context(), changedTemplate{p, template}, "meter", "agent", func(context.Context, sandbox.Sandbox) error {
			t.Fatal("started workload")
			return nil
		})
		if err == nil || !strings.Contains(err.Error(), "template") || len(p.Live()) != 0 {
			t.Fatal("template mismatch", template, err, p.Live())
		}
	}
}

func TestOrderReservedFeedbackIDs(t *testing.T) {
	d, _, _ := grantFixture(t)
	s, _ := orderReviewState(t, d)
	s.Feedback = []OrderFeedback{{ID: "sites", Text: "per site", Criterion: "once", Item: "storage", Option: "B", Check: "sites"}}
	if err := d.freeze(&s); err != nil {
		t.Fatal(err)
	}
	row := s.Draft.Criteria[0]
	row.ID = "sites"
	s.Draft.Criteria = append(s.Draft.Criteria, row)
	if err := d.freeze(&s); err == nil || !strings.Contains(err.Error(), "reserved feedback") {
		t.Fatal("duplicate return ID admitted", err)
	}
}

func TestOrderPlannerCarriesReviewGuidance(t *testing.T) {
	d, key, _ := grantFixture(t)
	if _, err := orderReviewVote(t, d, key, "r1", "owner", "revise", OrderAnswer{Reason: "use the existing interface"}); err != nil {
		t.Fatal(err)
	}
	s, _ := orderReviewState(t, d)
	s.Feedback = []OrderFeedback{{ID: "earlier"}, {ID: "active", Text: "retain option B"}}
	s.History = []evidence.OrderSeal{{Digest: "prior"}}
	d.policy.Supersessions = map[string]map[string][]evidence.OrderSupersession{s.ID: {"prior": {{ID: "earlier"}}}}
	input := d.planContext(s)
	if len(input.Revisions) != 1 || input.Revisions[0] != "use the existing interface" || len(input.Returns) != 1 || input.Returns[0] != s.Feedback[1] {
		t.Fatal("omitted reason or incorrect obligations", input)
	}
}

func TestOrderProtectedAgent(t *testing.T) {
	h := orderHarnessFixture()
	cfg := Default()
	cfg.Harnesses = map[string]HarnessConfig{"fixture": h}
	if _, err := cfg.BuildHarnesses(); err != nil {
		t.Fatal(err)
	}
	profile := OrderRuntime{Harness: "fixture", Model: h.Model, HarnessDigest: digestOf(h), AgentDigest: digestOf("agent")}
	program, err := profile.agentProgram(cfg)
	if err != nil || program.Path != h.Executable {
		t.Fatal(program, err)
	}
	p := sandbox.NewFake()
	sb, err := p.Create(t.Context(), sandbox.Spec{Template: "trusted"})
	if err != nil {
		t.Fatal(err)
	}
	if program.verify(t.Context(), sb) == nil {
		t.Fatal("missing binary matched")
	}
	for _, change := range []func(*HarnessConfig){
		func(c *HarnessConfig) { c.PassEnv = []string{"TOKEN"} },
		func(c *HarnessConfig) { c.CredentialMode = "environment" },
		func(c *HarnessConfig) { c.CredentialMode = "cube_egress" },
		func(c *HarnessConfig) { c.ProviderFiles = map[string]string{"dst": "src"} },
		func(c *HarnessConfig) { c.APIKeyFile = "/token" },
		func(c *HarnessConfig) { c.Binary = "/host/agent" },
		func(c *HarnessConfig) { c.Executable = "/opt/../workspace/agent" },
		func(c *HarnessConfig) { c.Type = "opencode" },
		func(c *HarnessConfig) { c.Args = nil },
		func(c *HarnessConfig) { c.PromptMode = "argv" },
		func(c *HarnessConfig) { c.Model = "other" },
		func(c *HarnessConfig) { c.Model = " fixture-v1"; profile.Model = c.Model },
	} {
		bad := h
		change(&bad)
		cfg.Harnesses["fixture"] = bad
		profile.HarnessDigest = digestOf(bad)
		if _, err = profile.agentProgram(cfg); err == nil {
			t.Fatal("unsafe protected agent accepted", bad)
		}
	}
}

// U9 adds V2 types and an "impact" unit to the V2 order record. The V1 attempt
// repair path keeps its own generation and output-retention semantics, and a V1
// WorkOrder cannot acquire the V2 impact unit.
func TestOrderRepairsV1ImpactIsolation(t *testing.T) {
	s := WorkOrder{Generation: 1, Run: orderRun{
		Generation:  1,
		Outputs:     map[string]string{"base": "1", "left": "2", "right": "3", "join": "4"},
		Sizes:       map[string]int{"base": 10, "left": 20, "right": 30, "join": 40},
		OutputBytes: 100,
	}}
	s.Draft.Graph = []spec.Task{
		{ID: "base"},
		{ID: "left", Ancestors: []string{"base"}},
		{ID: "right", Ancestors: []string{"base"}},
		{ID: "join", Item: spec.Item{Depends: []string{"left", "right"}}, Ancestors: []string{"left", "right", "base"}},
	}
	s.repair(map[string]bool{"left": true})
	ready := readyTasks(s.Draft.Graph, s.Run.Outputs, 3)
	if s.Generation != 2 || s.Run.Outputs["right"] != "3" || s.Run.Outputs["base"] != "1" ||
		len(ready) != 1 || ready[0] != "left" || s.Run.Previous["join"] != "4" {
		t.Fatalf("V1 repair behavior changed: %+v %+v", s.Run, ready)
	}
	order := V2Order{}
	if err := order.PutUnit(v2ImpactUnit, V2ImpactState{Schema: v2ImpactState}); err != nil {
		t.Fatalf("V2 impact unit: %v", err)
	}
	if _, ok := order.Data[v2ImpactUnit]; !ok || len(order.Data) != 1 {
		t.Fatalf("V2 impact unit is not isolated on the V2 order: %+v", order.Data)
	}
}
