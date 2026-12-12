// Package spec checks a planner's interpretation against the complete signed
// input set and the operator's catalog. The planner has no execution authority.
package spec

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/mitkox/esf/internal/forge"
)

type Criterion struct {
	ID, Requirement, Given, When, Expected, Unit, Check string
	Sources, Items                                      []string
}
type Disposition struct{ Source, Kind, Reason, DuplicateOf string }
type Question struct {
	ID, Description  string
	Sources, Choices []string
}
type Proposal struct {
	Coverage  []Disposition
	Criteria  []Criterion
	Questions []Question
}
type Check struct {
	PublicExpected string
	// ReturnFor names the approved criterion that a reviewer may refine.
	ReturnFor                                         string
	Expected, Unit, Family, FixtureDigest, ToolDigest string
	Mandatory                                         bool
	ManualRole, Rubric                                string
}
type Catalog struct {
	Checks map[string]Check
	Items  map[string]Item
}
type Draft struct {
	Proposal
	Graph    []Task
	Blockers []string
	Choices  map[string]string
}

var validID = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$")

func Compile(inputs map[string]forge.TeamInput, p Proposal, cat Catalog, choices map[string]string) (Draft, error) {
	d := Draft{Proposal: p, Choices: choices}
	block := func(s string) { d.Blockers = append(d.Blockers, s) }
	sources := map[string]forge.Statement{}
	for team, input := range inputs {
		for _, s := range input.Statements {
			sources[team+"/"+s.ID] = s
		}
	}
	if len(sources) == 0 || len(p.Criteria) == 0 {
		return d, errors.New("no source statements or criteria")
	}
	covered := map[string]Disposition{}
	d.Coverage = slices.Clone(p.Coverage)
	slices.SortFunc(d.Coverage, func(a, b Disposition) int { return cmp.Compare(a.Source, b.Source) })
	for _, v := range d.Coverage {
		s, ok := sources[v.Source]
		if !ok || covered[v.Source].Source != "" {
			return d, fmt.Errorf("unknown or repeated source %q", v.Source)
		}
		covered[v.Source] = v
		switch v.Kind {
		case "requirement":
		case "duplicate":
			if v.DuplicateOf == v.Source || sources[v.DuplicateOf].Text != s.Text {
				block(v.Source + ": inaccurate duplicate")
			}
		case "context", "excluded":
			if s.Mandatory || strings.TrimSpace(v.Reason) == "" {
				block(v.Source + ": required or unjustified omission")
			}
		case "unresolved":
			block(v.Source + ": unresolved")
		default:
			return d, errors.New("unknown source disposition")
		}
	}
	questions := map[string]bool{}
	for _, q := range p.Questions {
		if !validID.MatchString(q.ID) || questions[q.ID] || len(q.Sources) == 0 || len(q.Choices) < 2 {
			return d, errors.New("invalid resolution alternatives")
		}
		questions[q.ID] = true
		for _, src := range q.Sources {
			if _, ok := sources[src]; !ok {
				return d, errors.New("unknown question source")
			}
		}
		if choices[q.ID] == "" || !slices.Contains(q.Choices, choices[q.ID]) {
			block(q.ID + ": resolution required")
		}
	}
	for id := range choices {
		if !questions[id] {
			block(id + ": obsolete resolution")
		}
	}
	ids, used, checks := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, r := range p.Criteria {
		if !validID.MatchString(r.ID) || ids[r.ID] || len(r.Sources) == 0 || len(r.Items) == 0 {
			return d, errors.New("invalid, duplicate or unassigned criterion")
		}
		ids[r.ID] = true
		for _, src := range r.Sources {
			if covered[src].Kind != "requirement" {
				block(src + ": citation does not name a requirement")
			}
			used[src] = true
		}
		check, ok := cat.Checks[r.Check]
		if !ok || r.Expected != check.Expected || r.Unit != check.Unit || check.Unit == "" || check.Expected == "" {
			block(r.ID + ": no matching acceptance oracle")
		}
		if strings.TrimSpace(r.Given) == "" || strings.TrimSpace(r.When) == "" || strings.TrimSpace(r.Requirement) == "" {
			block(r.ID + ": missing behavior example")
		}
		if check.ManualRole != "" && check.Rubric == "" {
			block(r.ID + ": missing judgment rubric")
		}
		checks[r.Check] = true
	}
	for src := range sources {
		v := covered[src]
		if v.Source == "" || v.Kind == "requirement" && !used[src] || v.Kind == "duplicate" && !used[v.DuplicateOf] {
			block(src + ": missing disposition or proof")
		}
	}
	mandatory := false
	for id, c := range cat.Checks {
		if c.Mandatory {
			if c.ManualRole == "" {
				mandatory = true
			}
			if !checks[id] {
				block(id + ": mandatory check omitted")
			}
		}
	}
	if !mandatory {
		block("no mandatory automated check")
	}
	slices.Sort(d.Blockers)
	var err error
	d.Graph, err = graph(p.Criteria, cat.Items)
	return d, err
}
