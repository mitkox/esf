package spec

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

// v2Fixture is the pinned telemetry scenario shared with the qualification
// exercise. It carries the recorded request and contributions, the two exact
// repository revisions and the discovery citations a proposal may bind to.
type v2Fixture struct {
	Project      string `json:"project"`
	Request      string `json:"request"`
	Repositories map[string]struct {
		Revision string `json:"revision"`
	} `json:"repositories"`
	Sources   map[string]V2Source `json:"sources"`
	Citations []struct {
		Repository string `json:"repository"`
		Revision   string `json:"revision"`
		Path       string `json:"path"`
		Digest     string `json:"digest"`
		StartLine  int    `json:"start_line"`
		EndLine    int    `json:"end_line"`
	} `json:"citations"`
}

func v2LoadFixture(t *testing.T) v2Fixture {
	t.Helper()
	raw, err := os.ReadFile("testdata/telemetry-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture v2Fixture
	if err = json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func v2Int64(v int64) *int64 { return &v }

func v2TelemetryEnvelope(f v2Fixture) V2Envelope {
	return V2Envelope{
		Schema:  V2EnvelopeSchema,
		Project: f.Project,
		Repositories: map[string]V2Repository{
			"client":  {Base: f.Repositories["client"].Revision, Read: []string{"web/src", "web/test"}, Write: []string{"web/src"}},
			"service": {Base: f.Repositories["service"].Revision, Read: []string{"internal/ingest", "docs"}, Write: []string{"internal/ingest"}},
		},
		Interfaces: map[string]V2Interface{
			"event-key":    {Version: "1"},
			"readings-api": {Version: "1"},
		},
		Checks: map[string]V2CheckFamily{
			"site-selection": {
				Description: "the export contains only the selected site",
				Measure:     "selected site in the exported rows",
				Parameters:  map[string]V2Parameter{"site": {Type: "string", MaxLength: 64}},
				Mandatory:   true,
			},
			"date-boundary": {
				Description: "readings fall on the correct local date",
				Measure:     "reading date under the site timezone",
				Parameters:  map[string]V2Parameter{"timezone": {Type: "string", Enum: []string{"UTC+02:00", "UTC"}}},
				Mandatory:   true,
			},
			"restart-identities": {
				Description: "a restart replay preserves every event identity exactly once",
				Measure:     "distinct event identities after restart",
				Parameters:  map[string]V2Parameter{"window_seconds": {Type: "integer", Min: v2Int64(60), Max: v2Int64(3600)}},
				Mandatory:   true,
			},
			"csv-quoting": {
				Description: "quoted fields survive the export",
				Measure:     "quoted field values",
				Parameters:  map[string]V2Parameter{"mode": {Type: "string", Enum: []string{"preserve"}}},
				Mandatory:   true,
			},
			"csv-order": {
				Description: "rows are chronologically ordered",
				Measure:     "row order",
				Parameters:  map[string]V2Parameter{"direction": {Type: "string", Enum: []string{"chronological"}}},
				Mandatory:   true,
			},
			"sample-export": {
				Description: "an eligible owner reviews a sample export before integration",
				Measure:     "reviewed sample export",
				Mandatory:   true,
				Manual:      true,
				ManualRole:  "operator",
			},
		},
		People: map[string]V2Person{
			"alice":    {Roles: []string{"implementer", "reviewer"}},
			"bob":      {Roles: []string{"implementer", "reviewer"}},
			"carol":    {Roles: []string{"reviewer"}},
			"operator": {Roles: []string{"operator"}},
		},
		Roles:           map[string]int{"operator": 1, "reviewer": 1},
		CapabilityOwner: "operator",
		Limits: V2Limits{
			Parallel: 4, MaxTasks: 12, MaxAttempts: 24, Repairs: 2, LifetimeSeconds: 3600,
			AttemptMicros: 1_000_000, VerificationMicros: 2_000_000, TrialMicros: 1_000_000, MaxCostMicros: 60_000_000,
		},
		Budget: V2Budget{
			PlanningMicros: 1_000_000, AttemptMicros: 10_000_000, VerificationMicros: 20_000_000,
			RepairMicros: 10_000_000, TrialMicros: 5_000_000, TotalMicros: 60_000_000,
		},
		Risk: V2Risk{Tiers: []string{"low", "human-approval", "high"}, Max: "human-approval"},
	}
}

func v2TelemetrySources(f v2Fixture) map[string]V2Source { return f.Sources }

func v2TelemetryEvidence(f v2Fixture) V2Evidence {
	evidence := V2Evidence{
		Digest:       "sha256:" + strings.Repeat("3", 64),
		Repositories: map[string]string{"client": f.Repositories["client"].Revision, "service": f.Repositories["service"].Revision},
		Unresolved:   []string{"event-key"},
		Assumptions:  []string{"Both discovered revisions are the exact commits the request was planned against."},
	}
	for _, citation := range f.Citations {
		evidence.Citations = append(evidence.Citations, V2Citation{
			Repository: citation.Repository, Revision: citation.Revision, Path: citation.Path,
			Digest: citation.Digest, StartLine: citation.StartLine, EndLine: citation.EndLine,
		})
	}
	return evidence
}

func v2TelemetryProposal() V2Proposal {
	return V2Proposal{
		Dispositions: []V2Disposition{
			{Source: "contribution-quoting", Kind: "requirement"},
			{Source: "request", Kind: "requirement"},
			{Source: "contribution-site", Kind: "requirement"},
			{Source: "contribution-legacy", Kind: "requirement"},
			{Source: "contribution-date", Kind: "requirement"},
			{Source: "contribution-order", Kind: "requirement"},
			{Source: "contribution-restart", Kind: "requirement"},
		},
		Questions: []V2Question{{
			ID:          "event-key",
			Description: "How does a legacy reading without an event identifier get its replay identity?",
			Sources:     []string{"request", "contribution-legacy"},
			Choices:     []string{"site-device-sequence", "refuse-legacy"},
		}},
		Tasks: []V2Task{
			{
				ID: "service-key", Kind: "code", Owner: "alice", Repository: "service",
				Summary:   "Identify a legacy event by site, device and sequence",
				Citations: []int{3}, Reads: []string{"internal/ingest/replay.go", "docs/event-contract.md"},
				Writes:   []string{"internal/ingest/key.go"},
				Provides: map[string]string{"event-key": "1"},
				Risk:     "low", Consumers: []string{"service replay", "backlog import"},
			},
			{
				ID: "service-replay", Kind: "code", Owner: "alice", Repository: "service",
				Summary:   "Replay a backlog by event identity after restart",
				Citations: []int{2}, Reads: []string{"internal/ingest/key.go"},
				Writes: []string{"internal/ingest/replay.go"}, Depends: []string{"service-key"},
				Requires: map[string]string{"event-key": "1"}, Provides: map[string]string{"readings-api": "1"},
				Risk: "human-approval", Consumers: []string{"service replay", "client export"},
			},
			{
				ID: "client-site", Kind: "code", Owner: "bob", Repository: "client",
				Summary:   "Drive the export from the client site selector",
				Citations: []int{0}, Reads: []string{"web/src/export.js"},
				Writes: []string{"web/src/site-selector.jsx"}, Risk: "low",
				Consumers: []string{"client export"},
			},
			{
				ID: "client-export", Kind: "code", Owner: "bob", Repository: "client",
				Summary:   "Export selected readings as CSV with quoting and chronological order",
				Citations: []int{0, 1}, Reads: []string{"web/src/export.js", "web/src/site-selector.jsx"},
				Writes: []string{"web/src/export.js"}, Depends: []string{"client-site", "service-replay"},
				Requires: map[string]string{"readings-api": "1"}, Prerequisites: []string{"sample-gate"},
				Risk: "human-approval", Consumers: []string{"client export", "team trial"},
			},
			{
				ID: "sample-export", Kind: "sample", Owner: "operator", Repository: "service",
				Summary:   "Produce the sample export for the owner checkpoint",
				Citations: []int{2}, Reads: []string{"internal/ingest/replay.go"},
				Prerequisites: []string{"service-replay"}, Risk: "low",
				Artifacts: []string{"sample-export-1"}, Consumers: []string{"team trial"},
			},
		},
		Checkpoints: []V2Checkpoint{{
			ID: "sample-gate", Description: "The owner reviews the sample export before client integration",
			Owner: "operator", WaitsFor: []string{"sample-export"},
		}},
		Examples: []V2Example{
			{
				ID: "site", Sources: []string{"contribution-site"},
				Requirement: "The export contains only the selected site's readings",
				Given:       "a client export for one site", When: "the export is opened", Then: "only rows for the chosen site appear",
				Expected: "north", Unit: "site", Check: V2CheckRequest{Family: "site-selection", Parameters: map[string]string{"site": "north"}},
				Tasks: []string{"client-site", "client-export"},
			},
			{
				ID: "dates", Sources: []string{"contribution-date"},
				Requirement: "Readings are filtered on the site's local date",
				Given:       "a reading at 00:30 local time", When: "the export is filtered by date", Then: "the reading falls on the local date",
				Expected: "2026-12-14", Unit: "date", Check: V2CheckRequest{Family: "date-boundary", Parameters: map[string]string{"timezone": "UTC+02:00"}},
				Tasks: []string{"service-replay", "client-export"},
			},
			{
				ID: "restart", Sources: []string{"request", "contribution-restart", "contribution-legacy"},
				Requirement: "A restart replay keeps one row per stored event identity",
				Given:       "a device backlog replayed after a restart", When: "the backlog contains an event without an ID", Then: "event identities are compared by site, device and sequence",
				Expected: "0", Unit: "duplicate event identity", Check: V2CheckRequest{Family: "restart-identities", Parameters: map[string]string{"window_seconds": "300"}},
				Tasks: []string{"service-key", "service-replay"},
			},
			{
				ID: "quoting", Sources: []string{"contribution-quoting"},
				Requirement: "Quoted CSV fields preserve commas, quotes and newlines",
				Given:       "a reading containing a comma and a newline", When: "the CSV export is opened", Then: "the field stays one quoted value",
				Expected: "quoted", Unit: "field", Check: V2CheckRequest{Family: "csv-quoting", Parameters: map[string]string{"mode": "preserve"}},
				Tasks: []string{"client-export"},
			},
			{
				ID: "order", Sources: []string{"contribution-order"},
				Requirement: "Exported rows follow chronological order",
				Given:       "readings from several timestamps", When: "the CSV export is written", Then: "rows appear in chronological order",
				Expected: "chronological", Unit: "row order", Check: V2CheckRequest{Family: "csv-order", Parameters: map[string]string{"direction": "chronological"}},
				Tasks: []string{"client-export"},
			},
			{
				ID: "sample", Sources: []string{"request"},
				Requirement: "The owner reviews a sample export before client integration",
				Given:       "a confirmed service replay", When: "integration is requested", Then: "an eligible owner sees the sample first",
				Expected: "presented", Unit: "sample", Check: V2CheckRequest{Family: "sample-export"},
				Tasks: []string{"sample-export"},
			},
		},
		Risks: []string{"The client export touches the site selector used by every view."},
	}
}

func v2TelemetryInput(f v2Fixture) V2Input {
	return V2Input{
		Sources:  v2TelemetrySources(f),
		Evidence: v2TelemetryEvidence(f),
		Envelope: v2TelemetryEnvelope(f),
		Proposal: v2TelemetryProposal(),
		Choices:  map[string]string{"event-key": "site-device-sequence"},
	}
}

func v2PinnedBinding(family string) V2CheckBinding {
	bindings := map[string]V2CheckBinding{
		"site-selection":     {PublicExpected: "north", Expected: "north", Unit: "site", Measure: "selected site in the exported rows"},
		"date-boundary":      {PublicExpected: "2026-12-14", Expected: "2026-12-14", Unit: "date", Measure: "reading date under the site timezone"},
		"restart-identities": {PublicExpected: "0", Expected: "0", Unit: "duplicate event identity", Measure: "distinct event identities after restart"},
		"csv-quoting":        {PublicExpected: "quoted", Expected: "quoted", Unit: "field", Measure: "quoted field values"},
		"csv-order":          {PublicExpected: "chronological", Expected: "chronological", Unit: "row order", Measure: "row order"},
	}
	binding := bindings[family]
	binding.Family = family
	binding.FixtureDigest = "sha256:" + strings.Repeat("1", 64)
	binding.ToolDigest = "sha256:" + strings.Repeat("2", 64)
	binding.Mandatory = true
	return binding
}

type v2ResolverFunc func(V2CheckRequest) (V2CheckBinding, error)

func (f v2ResolverFunc) ResolveV2Check(request V2CheckRequest) (V2CheckBinding, error) {
	return f(request)
}

func v2TelemetryResolver() V2CheckResolver {
	return v2ResolverFunc(func(request V2CheckRequest) (V2CheckBinding, error) {
		switch request.Family {
		case "sample-export":
			return V2CheckBinding{
				Family: "sample-export", PublicExpected: "presented", Unit: "sample", Measure: "reviewed sample export",
				ManualRole: "operator", Rubric: "Every row, quote and date matches the requested behavior.",
				Mandatory: true,
			}, nil
		default:
			return v2PinnedBinding(request.Family), nil
		}
	})
}

func v2CompileTelemetry(t *testing.T) (v2Fixture, V2Draft) {
	t.Helper()
	fixture := v2LoadFixture(t)
	draft, err := CompileV2(v2TelemetryInput(fixture), v2TelemetryResolver())
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if len(draft.Blockers) != 0 {
		t.Fatalf("unexpected blockers: %+v", draft.Blockers)
	}
	return fixture, draft
}

func v2Task(draft V2Draft, id string) (V2Task, bool) {
	for _, task := range draft.Tasks {
		if task.ID == id {
			return task, true
		}
	}
	return V2Task{}, false
}

func v2Example(draft V2Draft, id string) (V2Example, bool) {
	for _, example := range draft.Examples {
		if example.ID == id {
			return example, true
		}
	}
	return V2Example{}, false
}

func v2Clone[T any](t *testing.T, v T) T {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out T
	if err = json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func v2HasGap(draft V2Draft, id string) bool {
	for _, gap := range draft.Gaps {
		if gap.ID == id {
			return true
		}
	}
	return false
}

// Covers AE1. The planner chooses the site, date, restart, quoting and order
// items from the discovered sources; there is no operator item list and the
// legacy event key is resolved through the owner's answer.
func TestV2ProposalCompilesTelemetryExamples(t *testing.T) {
	fixture, draft := v2CompileTelemetry(t)
	if !draft.Sealed() || draft.EnvelopeDigest == "" || draft.EvidenceDigest == "" {
		t.Fatalf("draft is not sealed: %+v", draft)
	}
	if !slicesEqual(draft.Sources, []string{"contribution-date", "contribution-legacy", "contribution-order", "contribution-quoting", "contribution-restart", "contribution-site", "request"}) {
		t.Fatalf("sources not normalized: %+v", draft.Sources)
	}
	if len(draft.Coverage) != 7 || draft.Coverage[0].Source != "contribution-date" {
		t.Fatalf("coverage not normalized: %+v", draft.Coverage)
	}
	examples := []string{"dates", "order", "quoting", "restart", "sample", "site"}
	gotExamples := make([]string, 0, len(draft.Examples))
	for _, example := range draft.Examples {
		gotExamples = append(gotExamples, example.ID)
	}
	if !slicesEqual(gotExamples, examples) {
		t.Fatalf("examples not deterministic: %+v", gotExamples)
	}
	tasks := []string{"client-site", "service-key", "service-replay", "sample-export", "client-export"}
	gotTasks := make([]string, 0, len(draft.Tasks))
	for _, task := range draft.Tasks {
		gotTasks = append(gotTasks, task.ID)
	}
	if !slicesEqual(gotTasks, tasks) {
		t.Fatalf("graph order not deterministic: %+v", gotTasks)
	}
	if len(draft.Checkpoints) != 1 || draft.Checkpoints[0].ID != "sample-gate" || draft.Checkpoints[0].WaitsFor[0] != "sample-export" {
		t.Fatalf("sample checkpoint lost: %+v", draft.Checkpoints)
	}
	if draft.Choices["event-key"] != "site-device-sequence" {
		t.Fatalf("owner resolution lost: %+v", draft.Choices)
	}
	key, _ := v2Task(draft, "service-key")
	if !strings.Contains(key.Summary, "site, device and sequence") {
		t.Fatalf("legacy key task does not resolve the question: %+v", key)
	}
	if draft.MaxRisk != "human-approval" {
		t.Fatalf("risk was not evaluated: %q", draft.MaxRisk)
	}
	if draft.Cost.Attempt != 4_000_000 || draft.Cost.Verification != 12_000_000 || draft.Cost.Repair != 2_000_000 || draft.Cost.Total() != 18_000_000 {
		t.Fatalf("unexpected cost estimate: %+v", draft.Cost)
	}
	restart, _ := v2Example(draft, "restart")
	binding, ok := draft.Checks["restart"]
	if !ok || binding.Expected != "0" || binding.Unit != "duplicate event identity" || restart.Expected != binding.PublicExpected {
		t.Fatalf("private expectation is not bound: %+v %+v", restart, binding)
	}
	if len(draft.Gaps) != 0 {
		t.Fatalf("unexpected gaps: %+v", draft.Gaps)
	}
	frozen, err := FreezeV2(draftEnvelope(fixture), draft, nil)
	if err != nil {
		t.Fatalf("freeze: %v", err)
	}
	if !frozen.Sealed() || frozen.DraftDigest != draft.Digest || len(frozen.Checks) != 6 {
		t.Fatalf("unexpected frozen proposal: %+v", frozen)
	}
	if len(frozen.Roles["reviewer"]) != 1 || len(frozen.Roles["operator"]) != 1 || frozen.Roles["operator"][0] != "operator" {
		t.Fatalf("roles were not assigned distinctly: %+v", frozen.Roles)
	}
	if len(frozen.Exclusions) != 0 || len(frozen.Risks) != 1 || frozen.MaxRisk != "human-approval" {
		t.Fatalf("frozen detail lost: %+v", frozen)
	}
}

func draftEnvelope(f v2Fixture) V2Envelope {
	env := v2TelemetryEnvelope(f)
	env.Seal()
	return env
}

func slicesEqual(a, b []string) bool { return reflect.DeepEqual(a, b) }

func TestV2ProposalDeterministicAcrossInputOrder(t *testing.T) {
	fixture := v2LoadFixture(t)
	first, err := CompileV2(v2TelemetryInput(fixture), v2TelemetryResolver())
	if err != nil {
		t.Fatal(err)
	}
	in := v2TelemetryInput(fixture)
	reverse := func(n int, swap func(i, j int)) {
		for i, j := 0, n-1; i < j; i, j = i+1, j-1 {
			swap(i, j)
		}
	}
	reverse(len(in.Proposal.Dispositions), func(i, j int) {
		in.Proposal.Dispositions[i], in.Proposal.Dispositions[j] = in.Proposal.Dispositions[j], in.Proposal.Dispositions[i]
	})
	reverse(len(in.Proposal.Examples), func(i, j int) {
		in.Proposal.Examples[i], in.Proposal.Examples[j] = in.Proposal.Examples[j], in.Proposal.Examples[i]
	})
	reverse(len(in.Proposal.Tasks), func(i, j int) {
		in.Proposal.Tasks[i], in.Proposal.Tasks[j] = in.Proposal.Tasks[j], in.Proposal.Tasks[i]
	})
	reverse(len(in.Proposal.Questions), func(i, j int) {
		in.Proposal.Questions[i], in.Proposal.Questions[j] = in.Proposal.Questions[j], in.Proposal.Questions[i]
	})
	second, err := CompileV2(in, v2TelemetryResolver())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("output depends on input order")
	}
}

// Covers AE6. The replay capability is withheld: the missed promise stays
// visible with a proposed test and the responsible operator, and neither an
// invented check nor a manual substitute clears the mandatory machine check.
func TestV2ProposalWithheldReplayCapabilityShowsGap(t *testing.T) {
	fixture := v2LoadFixture(t)
	withheld := v2ResolverFunc(func(request V2CheckRequest) (V2CheckBinding, error) {
		if request.Family == "restart-identities" {
			return V2CheckBinding{}, errors.New("capability withheld")
		}
		return v2TelemetryResolver().ResolveV2Check(request)
	})
	in := v2TelemetryInput(fixture)
	for i := range in.Proposal.Examples {
		if in.Proposal.Examples[i].ID == "restart" {
			in.Proposal.Examples[i].ProposedTest = "Compare event identities and values after restart."
		}
	}
	draft, err := CompileV2(in, withheld)
	if err != nil {
		t.Fatalf("withheld capability should stay visible, not fail compilation: %v", err)
	}
	if len(draft.Blockers) == 0 || !strings.Contains(strings.Join(draft.Blockers, ";"), "restart-identities") {
		t.Fatalf("withheld replay capability was not blocked: %+v", draft.Blockers)
	}
	if !v2HasGap(draft, "example:restart") {
		t.Fatalf("missing visible coverage gap: %+v", draft.Gaps)
	}
	for _, gap := range draft.Gaps {
		if gap.ID == "example:restart" {
			if !gap.Mandatory || gap.Owner != "operator" || gap.ProposedTest != "Compare event identities and values after restart." {
				t.Fatalf("gap is not actionable: %+v", gap)
			}
		}
	}
	if _, err = FreezeV2(draftEnvelope(fixture), draft, nil); err == nil {
		t.Fatal("froze a proposal with a mandatory capability withheld")
	}
	// A model-authored "check" task is supporting evidence only.
	supporting := v2Clone(t, in)
	supporting.Proposal.Tasks = append(supporting.Proposal.Tasks, V2Task{
		ID: "model-check", Kind: "check", Owner: "alice", Repository: "service", Summary: "Model-authored replay comparison",
		Reads: []string{"internal/ingest/replay.go"}, Risk: "low",
	})
	supporting.Proposal.Checkpoints[0].WaitsFor = append(supporting.Proposal.Checkpoints[0].WaitsFor, "model-check")
	if draft, err = CompileV2(supporting, withheld); err != nil {
		t.Fatal(err)
	}
	if len(draft.Blockers) == 0 {
		t.Fatal("a model-authored check cleared a mandatory machine capability")
	}
	// A manual substitute cannot clear the mandatory machine family either.
	manual := v2ResolverFunc(func(request V2CheckRequest) (V2CheckBinding, error) {
		if request.Family == "restart-identities" {
			return V2CheckBinding{Family: "restart-identities", PublicExpected: "0", Unit: "duplicate event identity", Measure: "manual review", ManualRole: "operator", Rubric: "Compare by hand.", Mandatory: true}, nil
		}
		return v2TelemetryResolver().ResolveV2Check(request)
	})
	substituted, err := CompileV2(v2TelemetryInput(fixture), manual)
	if err != nil {
		t.Fatal(err)
	}
	if joined := strings.Join(substituted.Blockers, "; "); !strings.Contains(joined, "manual substitute") {
		t.Fatalf("manual substitute was not refused: %+v", substituted.Blockers)
	}
	if _, err = FreezeV2(draftEnvelope(fixture), substituted, nil); err == nil {
		t.Fatal("manual substitute cleared a mandatory machine check")
	}
	// An invented check family is outside the operator envelope.
	invented := v2TelemetryInput(fixture)
	invented.Proposal.Examples[2].Check.Family = "planner-invented-verification"
	if _, err = CompileV2(invented, v2TelemetryResolver()); err == nil || !strings.Contains(err.Error(), "outside the operator envelope") {
		t.Fatalf("invented check family accepted: %v", err)
	}
	// A planner-selected executable is never accepted.
	executable := v2TelemetryInput(fixture)
	executable.Proposal.Examples[2].Check.Executable = "/usr/bin/verify-replay"
	if _, err = CompileV2(executable, v2TelemetryResolver()); err == nil || !strings.Contains(err.Error(), "planner-selected executable") {
		t.Fatalf("planner-selected executable accepted: %v", err)
	}
}

// Covers AE10. The sample producer feeds a gate, and integration waits for the
// gate; a producer that waits on its own gate is a cycle, not a schedule.
func TestV2ProposalSampleGateOrdersIntegration(t *testing.T) {
	fixture := v2LoadFixture(t)
	draft, err := CompileV2(v2TelemetryInput(fixture), v2TelemetryResolver())
	if err != nil {
		t.Fatal(err)
	}
	pos := map[string]int{}
	for i, task := range draft.Tasks {
		pos[task.ID] = i
	}
	if pos["sample-export"] <= pos["service-replay"] || pos["client-export"] <= pos["sample-export"] {
		t.Fatalf("sample gate did not order integration: %+v", pos)
	}
	cyclic := v2TelemetryInput(fixture)
	for i := range cyclic.Proposal.Tasks {
		if cyclic.Proposal.Tasks[i].ID == "sample-export" {
			cyclic.Proposal.Tasks[i].Prerequisites = []string{"sample-gate"}
		}
	}
	_, err = CompileV2(cyclic, v2TelemetryResolver())
	if err == nil || !strings.Contains(err.Error(), "scheduling cycle") || !strings.Contains(err.Error(), "sample-export") {
		t.Fatalf("sample producer waiting on its own gate was accepted: %v", err)
	}
}

func TestV2ProposalRejectsCyclesAndUnorderedWrites(t *testing.T) {
	fixture := v2LoadFixture(t)
	t.Run("code ancestry cycle", func(t *testing.T) {
		in := v2TelemetryInput(fixture)
		for i := range in.Proposal.Tasks {
			if in.Proposal.Tasks[i].ID == "service-key" {
				in.Proposal.Tasks[i].Depends = []string{"service-replay"}
			}
		}
		if _, err := CompileV2(in, v2TelemetryResolver()); err == nil || !strings.Contains(err.Error(), "code ancestry cycle") {
			t.Fatalf("ancestry cycle accepted: %v", err)
		}
	})
	t.Run("scheduling cycle across code ancestry", func(t *testing.T) {
		in := v2TelemetryInput(fixture)
		for i := range in.Proposal.Tasks {
			if in.Proposal.Tasks[i].ID == "service-key" {
				in.Proposal.Tasks[i].Prerequisites = []string{"sample-gate"}
			}
		}
		// sample-gate waits for sample-export, which depends on service-replay,
		// which depends on service-key: service-key now waits on its own build.
		_, err := CompileV2(in, v2TelemetryResolver())
		if err == nil || !strings.Contains(err.Error(), "scheduling cycle") || !strings.Contains(err.Error(), "service-key") {
			t.Fatalf("mixed graph cycle accepted: %v", err)
		}
	})
	t.Run("unordered overlapping writes", func(t *testing.T) {
		in := v2TelemetryInput(fixture)
		in.Proposal.Tasks = append(in.Proposal.Tasks, V2Task{
			ID: "client-export-copy", Kind: "code", Owner: "bob", Repository: "client",
			Summary: "A second unordered export edit", Writes: []string{"web/src/export.js"}, Risk: "low",
		})
		in.Proposal.Examples[0].Tasks = append(in.Proposal.Examples[0].Tasks, "client-export-copy")
		_, err := CompileV2(in, v2TelemetryResolver())
		if err == nil || !strings.Contains(err.Error(), "unordered writes") {
			t.Fatalf("unordered overlapping writes accepted: %v", err)
		}
	})
}

func TestV2ProposalRejectsIncompatibleInterfaces(t *testing.T) {
	fixture := v2LoadFixture(t)
	t.Run("requires another version", func(t *testing.T) {
		in := v2TelemetryInput(fixture)
		for i := range in.Proposal.Tasks {
			if in.Proposal.Tasks[i].ID == "client-export" {
				in.Proposal.Tasks[i].Requires = map[string]string{"readings-api": "2"}
			}
		}
		_, err := CompileV2(in, v2TelemetryResolver())
		if err == nil || !strings.Contains(err.Error(), "operator approved") {
			t.Fatalf("incompatible consumer version accepted: %v", err)
		}
	})
	t.Run("provider another version", func(t *testing.T) {
		in := v2TelemetryInput(fixture)
		for i := range in.Proposal.Tasks {
			if in.Proposal.Tasks[i].ID == "service-replay" {
				in.Proposal.Tasks[i].Provides = map[string]string{"readings-api": "2"}
			}
		}
		_, err := CompileV2(in, v2TelemetryResolver())
		if err == nil || !strings.Contains(err.Error(), "unapproved interface") {
			t.Fatalf("incompatible provider version accepted: %v", err)
		}
	})
	t.Run("provider outside code ancestry", func(t *testing.T) {
		in := v2TelemetryInput(fixture)
		for i := range in.Proposal.Tasks {
			if in.Proposal.Tasks[i].ID == "client-export" {
				in.Proposal.Tasks[i].Depends = []string{"client-site"}
			}
		}
		_, err := CompileV2(in, v2TelemetryResolver())
		if err == nil || !strings.Contains(err.Error(), "outside its code ancestry") {
			t.Fatalf("interface provider outside ancestry accepted: %v", err)
		}
	})
}

func TestV2ProposalRejectsUnresolvedOwnershipAndExecutables(t *testing.T) {
	fixture := v2LoadFixture(t)
	t.Run("unknown task owner", func(t *testing.T) {
		in := v2TelemetryInput(fixture)
		in.Proposal.Tasks[0].Owner = "mallory"
		if _, err := CompileV2(in, v2TelemetryResolver()); err == nil || !strings.Contains(err.Error(), "unresolved ownership") {
			t.Fatalf("unknown owner accepted: %v", err)
		}
	})
	t.Run("unknown checkpoint owner", func(t *testing.T) {
		in := v2TelemetryInput(fixture)
		in.Proposal.Checkpoints[0].Owner = "mallory"
		if _, err := CompileV2(in, v2TelemetryResolver()); err == nil || !strings.Contains(err.Error(), "unresolved ownership") {
			t.Fatalf("unknown checkpoint owner accepted: %v", err)
		}
	})
	t.Run("planner-selected executable", func(t *testing.T) {
		in := v2TelemetryInput(fixture)
		in.Proposal.Tasks[0].Executable = "/usr/bin/ingest-check"
		if _, err := CompileV2(in, v2TelemetryResolver()); err == nil || !strings.Contains(err.Error(), "planner-selected executable") {
			t.Fatalf("planner-selected executable accepted: %v", err)
		}
	})
}

func TestV2ProposalIncompleteCoverageBlocksFreeze(t *testing.T) {
	fixture := v2LoadFixture(t)
	in := v2TelemetryInput(fixture)
	in.Proposal.Examples = in.Proposal.Examples[:3]
	draft, err := CompileV2(in, v2TelemetryResolver())
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(draft.Blockers, "; ")
	if !strings.Contains(joined, "missing disposition or proof") {
		t.Fatalf("uncited requirement was not visible: %+v", draft.Blockers)
	}
	if _, err = FreezeV2(draftEnvelope(fixture), draft, nil); err == nil {
		t.Fatal("incomplete coverage froze")
	}
	// A resolved question is required before freezing.
	unresolved := v2TelemetryInput(fixture)
	unresolved.Choices = nil
	blocked, err := CompileV2(unresolved, v2TelemetryResolver())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(blocked.Blockers, "; "), "event-key: resolution required") {
		t.Fatalf("unresolved question not visible: %+v", blocked.Blockers)
	}
	if _, err = FreezeV2(draftEnvelope(fixture), blocked, nil); err == nil {
		t.Fatal("unresolved question froze")
	}
	// A mandatory clause cannot be demoted to context.
	demoted := v2TelemetryInput(fixture)
	for i := range demoted.Proposal.Dispositions {
		if demoted.Proposal.Dispositions[i].Source == "request" {
			demoted.Proposal.Dispositions[i] = V2Disposition{Source: "request", Kind: "context", Reason: "Design background only"}
		}
	}
	draft, err = CompileV2(demoted, v2TelemetryResolver())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(draft.Blockers, "; "), "required or unjustified omission") {
		t.Fatalf("mandatory clause demotion not visible: %+v", draft.Blockers)
	}
	// Incomplete discovery blocks freezing.
	incomplete := v2TelemetryInput(fixture)
	incomplete.Evidence.Incomplete = true
	incomplete.Evidence.IncompleteReasons = []string{"read of service/internal/ingest was truncated"}
	partial, err := CompileV2(incomplete, v2TelemetryResolver())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = FreezeV2(draftEnvelope(fixture), partial, nil); err == nil {
		t.Fatal("incomplete discovery froze")
	}
}

// Covers later weakening: removing a mandatory clause, weakening a unit or
// changing a resolved question blocks the revision and names what changed.
func TestV2FrozenProposalBlocksWeakening(t *testing.T) {
	fixture := v2LoadFixture(t)
	_, draft := v2CompileTelemetry(t)
	env := draftEnvelope(fixture)
	frozen, err := FreezeV2(env, draft, nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		mutate func(*V2Draft)
		want   string
	}{
		{"removed example", func(d *V2Draft) {
			d.Examples = slicesDelete(d.Examples, "restart")
			d.Seal()
		}, `mandatory example "restart" was removed`},
		{"weakened unit", func(d *V2Draft) {
			b := d.Checks["restart"]
			b.Unit = "row"
			d.Checks["restart"] = b
			d.Seal()
		}, `example "restart" unit changed from "duplicate event identity" to "row"`},
		{"weakened expected result", func(d *V2Draft) {
			b := d.Checks["restart"]
			b.Expected = "1"
			d.Checks["restart"] = b
			d.Seal()
		}, `example "restart" expected result changed from "0" to "1"`},
		{"machine replaced by manual", func(d *V2Draft) {
			b := d.Checks["restart"]
			b.ManualRole = "operator"
			b.Rubric = "Compare by hand."
			d.Checks["restart"] = b
			d.Seal()
		}, `example "restart" replaced a machine check with manual judgment`},
		{"changed question", func(d *V2Draft) {
			for i := range d.Questions {
				if d.Questions[i].ID == "event-key" {
					d.Questions[i].Description = "Which key identifies a legacy reading?"
				}
			}
			d.Seal()
		}, `question "event-key" changed after resolution`},
		{"changed resolution answer", func(d *V2Draft) {
			d.Choices["event-key"] = "refuse-legacy"
			d.Seal()
		}, `resolved answer for question "event-key" changed from "site-device-sequence" to "refuse-legacy"`},
		{"removed mandatory clause", func(d *V2Draft) {
			d.Coverage = slicesDeleteDisposition(d.Coverage, "contribution-legacy")
			d.Seal()
		}, `mandatory clause "contribution-legacy" was removed`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			weaker := v2Clone(t, draft)
			tc.mutate(&weaker)
			_, err := FreezeV2(env, weaker, &frozen)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("weakening not named: want %q got %v", tc.want, err)
			}
		})
	}
	// The unchanged proposal still freezes.
	if again, err := FreezeV2(env, draft, &frozen); err != nil || again.Digest != frozen.Digest {
		t.Fatalf("unchanged proposal did not freeze: %v", err)
	}
}

func slicesDelete(examples []V2Example, id string) []V2Example {
	out := examples[:0]
	for _, example := range examples {
		if example.ID != id {
			out = append(out, example)
		}
	}
	return out
}

func slicesDeleteDisposition(dispositions []V2Disposition, source string) []V2Disposition {
	out := dispositions[:0]
	for _, disposition := range dispositions {
		if disposition.Source != source {
			out = append(out, disposition)
		}
	}
	return out
}

func TestV2EnvelopeRejectsWidening(t *testing.T) {
	fixture := v2LoadFixture(t)
	t.Run("unpinned repository", func(t *testing.T) {
		env := v2TelemetryEnvelope(fixture)
		repo := env.Repositories["service"]
		repo.Base = "main"
		env.Repositories["service"] = repo
		if _, err := CompileV2(withEnvelope(v2TelemetryInput(fixture), env), v2TelemetryResolver()); err == nil || !strings.Contains(err.Error(), "pinned base revision") {
			t.Fatalf("mutable base accepted: %v", err)
		}
	})
	t.Run("unknown parameter type", func(t *testing.T) {
		env := v2TelemetryEnvelope(fixture)
		family := env.Checks["csv-order"]
		family.Parameters["direction"] = V2Parameter{Type: "shell"}
		env.Checks["csv-order"] = family
		if _, err := CompileV2(withEnvelope(v2TelemetryInput(fixture), env), v2TelemetryResolver()); err == nil || !strings.Contains(err.Error(), "unknown type") {
			t.Fatalf("invented parameter type accepted: %v", err)
		}
	})
	t.Run("parameter outside approved range", func(t *testing.T) {
		in := v2TelemetryInput(fixture)
		in.Proposal.Examples = []V2Example{in.Proposal.Examples[2]}
		for i := range in.Proposal.Examples {
			in.Proposal.Examples[i].Check.Parameters = map[string]string{"window_seconds": "5"}
		}
		if _, err := CompileV2(in, v2TelemetryResolver()); err == nil || !strings.Contains(err.Error(), "below its approved range") {
			t.Fatalf("out-of-range parameter accepted: %v", err)
		}
	})
	t.Run("changed envelope", func(t *testing.T) {
		in := v2TelemetryInput(fixture)
		in.Envelope = draftEnvelope(fixture)
		in.Envelope.Limits.Parallel = 8
		if _, err := CompileV2(in, v2TelemetryResolver()); err == nil || !strings.Contains(err.Error(), "changed after sealing") {
			t.Fatalf("tampered envelope accepted: %v", err)
		}
	})
}

func withEnvelope(in V2Input, env V2Envelope) V2Input {
	in.Envelope = env
	return in
}
