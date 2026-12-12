package spec

import (
	"reflect"
	"testing"

	"github.com/mitkox/esf/internal/forge"
)

func telemetry() (map[string]forge.TeamInput, Proposal, Catalog) {
	inputs := map[string]forge.TeamInput{
		"product":     {Statements: []forge.Statement{{ID: "unique", Text: "Persist each event once", Mandatory: true}}},
		"integration": {Statements: []forge.Statement{{ID: "legacy", Text: "Old clients may omit event ID", Mandatory: true}}},
	}
	c := Criterion{ID: "replay", Sources: []string{"product/unique", "integration/legacy"}, Requirement: "Deduplicate on device, site and sequence", Given: "Older client", When: "Replay after restart", Expected: "1", Unit: "row", Check: "stored", Items: []string{"storage", "adapter"}}
	p := Proposal{Criteria: []Criterion{c}, Coverage: []Disposition{{Source: "product/unique", Kind: "requirement"}, {Source: "integration/legacy", Kind: "requirement"}}}
	cat := Catalog{Checks: map[string]Check{"stored": {Unit: "row", Expected: "1", Mandatory: true}}, Items: map[string]Item{
		"contract": {Repository: "api", Paths: []string{"contract"}},
		"adapter":  {Repository: "api", Paths: []string{"adapter"}, Depends: []string{"contract"}},
		"storage":  {Repository: "api", Paths: []string{"storage"}, Depends: []string{"contract"}},
	}}
	return inputs, p, cat
}

func TestSpecification(t *testing.T) {
	in, p, cat := telemetry()
	got, err := Compile(in, p, cat, nil)
	if err != nil || len(got.Blockers) != 0 || len(got.Graph) != 3 || got.Graph[0].ID != "contract" {
		t.Fatalf("combined plan %+v %v", got, err)
	}
	p.Coverage[0], p.Coverage[1] = p.Coverage[1], p.Coverage[0]
	again, err := Compile(in, p, cat, nil)
	if err != nil || !reflect.DeepEqual(got, again) {
		t.Fatal("unstable specification")
	}
}

func TestSpecRejectsWeakenedClauses(t *testing.T) {
	for _, key := range []string{"context", "missing", "invented", "threshold", "units", "cycle", "overlap", "optional", "conflict", "uncited"} {
		t.Run(key, func(t *testing.T) {
			in, p, cat := telemetry()
			switch key {
			case "context":
				p.Coverage[1].Kind = "context"
			case "missing":
				p.Coverage = p.Coverage[:1]
			case "invented":
				p.Criteria[0].Sources = append(p.Criteria[0].Sources, "missing/x")
			case "uncited":
				p.Criteria[0].Sources = p.Criteria[0].Sources[:1]
			case "threshold":
				p.Criteria[0].Expected = "2"
			case "units":
				p.Criteria[0].Unit = "seconds"
			case "cycle":
				c := cat.Items["contract"]
				c.Depends = []string{"storage"}
				cat.Items["contract"] = c
			case "overlap":
				s := cat.Items["storage"]
				s.Paths = []string{"adapter/x"}
				cat.Items["storage"] = s
			case "optional":
				cat.Checks["stored"] = Check{Unit: "row", Expected: "1"}
			case "conflict":
				p.Questions = []Question{{ID: "key", Sources: []string{"product/unique", "integration/legacy"}, Choices: []string{"sequence", "reject"}}}
			}
			d, err := Compile(in, p, cat, nil)
			if err == nil && len(d.Blockers) == 0 {
				t.Fatal("offered unsafe specification")
			}
		})
	}
}

func TestMandatoryContextWithReason(t *testing.T) {
	in, p, cat := telemetry()
	p.Coverage[1] = Disposition{Source: "integration/legacy", Kind: "context", Reason: "Useful for design only"}
	p.Criteria[0].Sources = p.Criteria[0].Sources[:1]
	draft, err := Compile(in, p, cat, nil)
	if err == nil && len(draft.Blockers) == 0 {
		t.Fatal("demoted a mandatory clause despite a valid context explanation")
	}
}
