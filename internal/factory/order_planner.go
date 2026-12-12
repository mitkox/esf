package factory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/spec"
)

// Recheck every signature, including retained submissions, after a policy
// or source change. A different team's revision cannot renew expired input.
func (d *OrderDesk) validateInputs(s WorkOrder, now time.Time) error {
	if s.Project != d.policy.Project || s.Policy != digestOf(d.policy) || len(s.Inputs) != len(d.policy.Teams) {
		return errors.New("missing inputs or changed policy")
	}
	for team, src := range s.Inputs {
		raw, err := json.Marshal(src)
		if err != nil {
			return err
		}
		if src.Team != team {
			return errors.New("team mismatch")
		}
		if _, err = forge.ImportTeam(raw, s.ID, s.Project, d.policy.Teams, s.Inputs, now); err != nil {
			return err
		}
	}
	return nil
}

type plannerInput struct {
	Sources              map[string][]forge.Statement
	Catalog              spec.Catalog
	Model, PromptVersion string
	Resolutions          map[string]string
}

func (d *OrderDesk) Plan(ctx context.Context, p sandbox.Provider, id string) (spec.Draft, error) {
	var s WorkOrder
	seq, err := d.journal.load(id, &s)
	if err != nil {
		return s.Draft, err
	}
	if s.Stage != "Draft" || s.ID != id {
		return s.Draft, errors.New("order is not awaiting planning")
	}
	if err = d.validateInputs(s, time.Now()); err != nil {
		return s.Draft, err
	}
	r := d.policy.Runtime
	req := plannerInput{Sources: map[string][]forge.Statement{}, Catalog: d.policy.Catalog, Model: r.Model, PromptVersion: r.PromptVersion, Resolutions: s.Choices}
	for team, src := range s.Inputs {
		req.Sources[team] = src.Statements
	}
	raw, err := json.Marshal(req)
	if err != nil || len(raw) > d.policy.ContextBytes || r.Model == "" || r.PromptVersion == "" {
		return s.Draft, errors.New("unapproved planner context or unpinned model")
	}
	var proposal spec.Proposal
	err = d.withCube(ctx, p, id, "planning", func(ctx context.Context, sb sandbox.Sandbox) error {
		result, err := r.Planner.run(ctx, sb, req)
		if err != nil {
			return err
		}
		if err = decodeOrder([]byte(result), &proposal); err != nil {
			return fmt.Errorf("invalid planner output: %w", err)
		}
		return nil
	})
	if err != nil {
		return s.Draft, err
	}
	draft, err := spec.Compile(s.Inputs, proposal, d.policy.Catalog, s.Choices)
	if err != nil {
		return draft, err
	}
	s.Draft = draft
	s.ContextDigest = digestOfBytes(raw)
	s.Updated = time.Now().UTC()
	if len(draft.Blockers) == 0 && d.cfg.Orders.Mode == "protected" {
		if err = d.freeze(&s); err != nil {
			return draft, err
		}
		s.Stage = "SpecReview"
	}
	return draft, d.journal.append(id, seq, "plan:"+digestOf(s), s)
}
