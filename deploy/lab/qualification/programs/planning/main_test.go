package main

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/mitkox/esf/deploy/lab/qualification/programs/internal/lab"
	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/spec"
)

func testContext() factory.V2PlannerContext {
	return factory.V2PlannerContext{
		Project: "power", Request: "Serve the selected site north",
		Sources:      []factory.V2PlannerSource{{ID: "request", Author: "alice", Revision: 1, Text: "Serve the selected site north"}},
		Repositories: map[string]string{"api": "0123456789abcdef0123456789abcdef01234567"},
		Interfaces:   map[string]string{"site-data": "v1"},
		Checks: map[string]factory.V2PlannerCheckFamily{
			"replay":       {Description: "replay", Measure: "site value served by candidate", Mandatory: true},
			"visible-page": {Description: "visible", Measure: "visible selected site"},
		},
		DiscoveryDigest: "sha256:" + "1111111111111111111111111111111111111111111111111111111111111111",
		Citations: []factory.V2DiscoveryCitation{{
			Repository: "api", Revision: "0123456789abcdef0123456789abcdef01234567",
			Path: "src/site.txt", Digest: "sha256:" + "2222222222222222222222222222222222222222222222222222222222222222",
			StartLine: 1, EndLine: 1,
		}},
	}
}

type testResolver struct{}

func (testResolver) ResolveV2Check(req spec.V2CheckRequest) (spec.V2CheckBinding, error) {
	switch req.Family {
	case "replay":
		return spec.V2CheckBinding{
			Family: "replay", PublicExpected: "north", Expected: "north", Unit: "site",
			Measure: "site value served by candidate", Mandatory: true,
			FixtureDigest: lab.FixtureDigest, ToolDigest: "sha256:" + "3333333333333333333333333333333333333333333333333333333333333333",
		}, nil
	case "visible-page":
		return spec.V2CheckBinding{
			Family: "visible-page", PublicExpected: "north shown", Expected: "north shown", Unit: "page",
			Measure: "visible selected site", Mandatory: false,
			FixtureDigest: lab.FixtureDigest, ToolDigest: "sha256:" + "3333333333333333333333333333333333333333333333333333333333333333",
		}, nil
	default:
		return spec.V2CheckBinding{}, nil
	}
}

func TestProposeCompilesAgainstProductionCompiler(t *testing.T) {
	ctx := testContext()
	proposal := propose(ctx)
	raw, err := lab.MarshalCompact(proposal)
	if err != nil {
		t.Fatal(err)
	}
	var decoded spec.V2Proposal
	if err := lab.DecodeStrict(raw, &decoded); err != nil {
		t.Fatalf("proposal JSON is not strict: %v\n%s", err, raw)
	}
	env := spec.V2Envelope{
		Schema: spec.V2EnvelopeSchema, Project: "power",
		Repositories: map[string]spec.V2Repository{"api": {Base: "0123456789abcdef0123456789abcdef01234567", Read: []string{"docs", "src"}, Write: []string{"src"}}},
		Interfaces:   map[string]spec.V2Interface{"site-data": {Version: "v1"}},
		Checks: map[string]spec.V2CheckFamily{
			"replay":       {Description: "replay", Measure: "site value served by candidate", Mandatory: true},
			"visible-page": {Description: "visible", Measure: "visible selected site"},
		},
		People: map[string]spec.V2Person{"alice": {Roles: []string{"implementer"}}, "bob": {Roles: []string{"implementer", "reviewer"}}, "carol": {Roles: []string{"operator", "reviewer"}}},
		Roles:  map[string]int{"operator": 1, "reviewer": 1}, CapabilityOwner: "carol",
		Limits: spec.V2Limits{Parallel: 2, MaxTasks: 4, MaxAttempts: 8, Repairs: 1, LifetimeSeconds: 1800, AttemptMicros: 100, VerificationMicros: 60, TrialMicros: 20, MaxCostMicros: 1000},
		Budget: spec.V2Budget{PlanningMicros: 120, AttemptMicros: 400, VerificationMicros: 200, RepairMicros: 100, TrialMicros: 80, TotalMicros: 900},
		Risk:   spec.V2Risk{Tiers: []string{"low", "human-approval", "high"}, Max: "human-approval"},
	}
	env.Seal()
	evidence := spec.V2Evidence{
		Digest: ctx.DiscoveryDigest, Repositories: map[string]string{"api": "0123456789abcdef0123456789abcdef01234567"},
		Citations: []spec.V2Citation{{Repository: "api", Revision: "0123456789abcdef0123456789abcdef01234567", Path: "src/site.txt", Digest: "sha256:" + "2222222222222222222222222222222222222222222222222222222222222222", StartLine: 1, EndLine: 1}},
	}
	sources := map[string]spec.V2Source{"request": {Text: "Serve the selected site north", Author: "alice", Revision: 0, Mandatory: true}}
	draft, err := spec.CompileV2(spec.V2Input{Sources: sources, Evidence: evidence, Envelope: env, Proposal: decoded}, testResolver{})
	if err != nil {
		t.Fatal(err)
	}
	if len(draft.Blockers) != 0 {
		t.Fatalf("compile blockers: %v", draft.Blockers)
	}
	if len(draft.Tasks) != 1 || draft.Tasks[0].ID != "api-export" || draft.Tasks[0].Owner != "alice" {
		t.Fatalf("unexpected tasks: %+v", draft.Tasks)
	}
	if len(draft.Examples) != 2 || draft.Examples[0].Expected != "north" || draft.Examples[1].Expected != "north shown" {
		t.Fatalf("unexpected examples: %+v", draft.Examples)
	}
	frozen, err := spec.FreezeV2(env, draft, nil)
	if err != nil {
		t.Fatalf("freeze: %v", err)
	}
	if !frozen.Sealed() {
		t.Fatal("frozen proposal not sealed")
	}
}

func TestDiscoveryAndDraftShapes(t *testing.T) {
	req := factory.V2PlanningProgramRequest{
		Schema: programSchema, Mode: "discover", Order: "order-1",
		Input:      &factory.V2DiscoveryInput{Order: "order-1", Repositories: []string{"api"}},
		SourceRoot: lab.Workspace + "/sources",
		Sources:    []factory.V2PlanningSourceEntry{{Repository: "api", Path: "src/site.txt", Digest: "sha256:" + "2222222222222222222222222222222222222222222222222222222222222222", Size: 6}},
	}
	proposal := discover(req)
	raw, err := json.Marshal(proposal)
	if err != nil || len(raw) == 0 {
		t.Fatalf("discover marshal: %v", err)
	}
	var decoded factory.V2DiscoveryProposal
	if err := lab.DecodeStrict(raw, &decoded); err != nil {
		t.Fatalf("discover JSON strict decode: %v %s", err, raw)
	}
	if len(decoded.Citations) != 1 || decoded.Citations[0].Path != "src/site.txt" || len(decoded.Findings) != 1 {
		t.Fatalf("unexpected discovery output: %+v", decoded)
	}
	result := factory.V2DiscoveryResult{
		Schema: factory.V2DiscoveryResultSchema, Order: "order-1",
		InputDigest: "sha256:" + "4444444444444444444444444444444444444444444444444444444444444444",
		Digest:      "sha256:" + "5555555555555555555555555555555555555555555555555555555555555555",
		Sources:     []factory.V2DiscoverySourceEvidence{{Repository: "api"}},
		Citations:   []factory.V2DiscoveryCitation{{Repository: "api", Path: "src/site.txt"}},
	}
	draftReq := factory.V2PlanningProgramRequest{Schema: programSchema, Mode: "draft", Order: "order-1", Discovery: &result}
	draft := draftFromResult(draftReq)
	rawDraft, err := json.Marshal(draft)
	if err != nil {
		t.Fatal(err)
	}
	var decodedDraft factory.V2DiscoveryDraft
	if err := lab.DecodeStrict(rawDraft, &decodedDraft); err != nil {
		t.Fatalf("draft JSON strict decode: %v %s", err, rawDraft)
	}
	if len(decodedDraft.Tasks) != 1 || decodedDraft.Tasks[0].Repository != "api" ||
		decodedDraft.DiscoveryDigest != result.Digest || decodedDraft.InputDigest != result.InputDigest {
		t.Fatalf("unexpected draft: %s", rawDraft)
	}
	// Ensure the marshaled bytes are valid JSON and contain no unexpected
	// PascalCase schema keys for discovery.
	if bytes.Contains(raw, []byte(`"Schema"`)) {
		t.Fatalf("discovery output used wrong field casing: %s", raw)
	}
}
