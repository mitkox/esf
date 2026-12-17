package factory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/spec"
)

// Recheck every signature, including retained submissions, after a policy
// or source change. A different team's revision cannot renew expired input.
func (d *OrderDesk) validateInputs(s WorkOrder, now time.Time) error {
	if s.Project != d.policy.Project || s.Policy != d.policyDigest(s.ID) || len(s.Inputs) != len(d.policy.Teams) {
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
		allowed := d.policy.AllowedClassifications[team]
		if d.policy.AllowedClassifications == nil {
			allowed = []string{"private"}
		}
		if !slices.Contains(allowed, src.Classification) {
			return errors.New("source classification not permitted for this planning team")
		}
	}
	return nil
}

// A planner can reuse a question ID while changing its meaning, source
// owners or alternatives. Only the exact question the owner saw carries over.
func (s *WorkOrder) compileProposal(proposal spec.Proposal, catalog spec.Catalog) (spec.Draft, error) {
	current := map[string]string{}
	for _, q := range proposal.Questions {
		current[q.ID] = digestOf(q)
	}
	prior := len(s.Choices)
	for id := range s.Choices {
		if current[id] == "" || s.ChoiceDigests[id] != current[id] {
			delete(s.Choices, id)
			delete(s.ChoiceDigests, id)
		}
	}
	draft, err := spec.Compile(s.Inputs, proposal, catalog, s.Choices)
	if prior != len(s.Choices) && len(draft.Blockers) == 0 && err == nil {
		// The proposal consumed a choice for a question it no longer cites.
		draft.Blockers = append(draft.Blockers, "replan without obsolete owner answers")
	}
	return draft, err
}

type plannerInput struct {
	Sources              map[string][]forge.Statement
	Catalog              spec.Catalog
	Model, PromptVersion string
	Resolutions          map[string]string
	Revisions            []string
	Returns              []OrderFeedback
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
	req := d.planContext(s)
	raw, err := json.Marshal(req)
	if err != nil || len(raw) > d.policy.ContextBytes || r.Model == "" || r.Model != strings.TrimSpace(r.Model) || r.PromptVersion == "" {
		return s.Draft, errors.New("unapproved planner context or unpinned model")
	}
	if d.policy.MaxPlans < 1 || d.policy.MaxPlans > 100 || s.Plans >= d.policy.MaxPlans || d.policy.PlanningMicros <= 0 {
		return s.Draft, errors.New("planning allowance exhausted or unavailable")
	}
	s.Plans++
	s.PlanningToken = digestOf([]any{s.ID, s.Revision, seq, s.Policy, digestOfBytes(raw)})
	s.Stage = "Planning"
	s.Updated = time.Now().UTC()
	if err = d.journal.append(id, seq, "reserve-plan:"+s.PlanningToken, s); err != nil {
		return spec.Draft{}, err
	}
	seq++
	worker := *d
	worker.attempt = &orderAttempt{Job: OrderJob{Token: s.PlanningToken}, Observations: map[string]orderObservation{}}
	completed := false
	defer func() {
		if !completed {
			var now WorkOrder
			if n, e := d.journal.load(id, &now); e == nil && n == seq && now.Stage == "Planning" {
				now.Stage, now.Hold, now.Updated = "Held", "Planner failed. Reconcile consumption and check the planning program before retrying.", time.Now().UTC()
				_ = d.journal.append(id, seq, "failed-plan:"+now.PlanningToken, now)
			}
		}
	}()
	var proposal spec.Proposal
	err = worker.withCube(ctx, p, id, "planning", func(ctx context.Context, sb sandbox.Sandbox) error {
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
	if err := worker.planningActive(id); err != nil {
		return s.Draft, err
	}
	for i, c := range proposal.Criteria {
		check, ok := d.policy.Catalog.Checks[c.Check]
		if !ok || c.Expected != check.PublicExpected {
			return s.Draft, errors.New("planner changed the public acceptance example")
		}
		proposal.Criteria[i].Expected = check.Expected
	}
	s.Stage = "Draft"
	s.PlanningToken = ""
	draft, err := s.compileProposal(proposal, d.policy.Catalog)
	if err != nil {
		return draft, err
	}
	s.Draft = draft
	s.Review = ReviewWindow{}
	s.ContextDigest = digestOfBytes(raw)
	s.Updated = time.Now().UTC()
	if len(draft.Blockers) == 0 && d.cfg.Orders.Mode == "protected" {
		if err = d.freeze(&s); err != nil {
			return draft, err
		}
		s.Stage = "SpecReview"
	}
	err = d.journal.append(id, seq, "plan:"+digestOf(s), s)
	completed = err == nil
	return draft, err
}

func (d *OrderDesk) planContext(s WorkOrder) plannerInput {
	r := d.policy.Runtime
	cat := spec.Catalog{Checks: map[string]spec.Check{}, Items: d.policy.Catalog.Items}
	for name, c := range d.policy.Catalog.Checks {
		c.Expected, c.ToolDigest, c.FixtureDigest = c.PublicExpected, "", ""
		cat.Checks[name] = c
	}
	req := plannerInput{Sources: map[string][]forge.Statement{}, Catalog: cat, Model: r.Model, PromptVersion: r.PromptVersion, Resolutions: s.Choices}
	for team, src := range s.Inputs {
		req.Sources[team] = src.Statements
	}
	for _, vote := range s.Audit {
		if vote.Event.Verdict == "revise" && vote.Content.Reason != "" {
			req.Revisions = append(req.Revisions, vote.Content.Reason)
		}
	}
	for _, f := range s.Feedback {
		if !d.superseded(s, f.ID) {
			req.Returns = append(req.Returns, f)
		}
	}
	return req
}
func (d *OrderDesk) planningActive(id string) error {
	var s WorkOrder
	if _, err := d.journal.load(id, &s); err != nil {
		return err
	}
	if d.attempt == nil || s.Stage != "Planning" || s.PlanningToken != d.attempt.Job.Token || s.PlanningToken == "" {
		return errors.New("planning reservation invalidated")
	}
	return d.validateInputs(s, time.Now())
}

// ── V2 proposal compilation (KTD3/KTD8) ─────────────────────────────────────

const (
	v2ProposalUnit        = "proposal"
	v2ProposalStateSchema = "esf/order/proposal/state/v2"
)

// V2ProposalDiscard records a superseded draft by digest only. The discarded
// content stays out of durable state; its usage was already accounted.
type V2ProposalDiscard struct {
	InputDigest     string    `json:"input_digest"`
	DiscoveryDigest string    `json:"discovery_digest"`
	DraftDigest     string    `json:"draft_digest,omitempty"`
	Reason          string    `json:"reason"`
	At              time.Time `json:"at"`
}

// V2ProposalState is the durable proposal unit state. It binds the compiled
// draft and the frozen proposal to the sealed discovery and the exact inputs.
// A prior Frozen is retained so a later revision can be compared against it.
type V2ProposalState struct {
	Schema          string              `json:"schema"`
	InputDigest     string              `json:"input_digest"`
	DiscoveryDigest string              `json:"discovery_digest"`
	Envelope        spec.V2Envelope     `json:"envelope"`
	Proposal        spec.V2Proposal     `json:"proposal"`
	Draft           spec.V2Draft        `json:"draft"`
	Frozen          spec.V2Frozen       `json:"frozen"`
	Discards        []V2ProposalDiscard `json:"discards,omitempty"`
	// OrderV2ScopeSeal and OrderV2ScopeBlob link the frozen proposal to the
	// coordinator-sealed evidence.OrderV2Scope that scope review authorized.
	OrderV2ScopeSeal string            `json:"order_v2_scope_seal,omitempty"`
	OrderV2ScopeBlob string            `json:"order_v2_scope_blob,omitempty"`
	Usage            []V2PlanningUsage `json:"usage,omitempty"`
	// OrderRevision is the order revision immediately before the proposal
	// compilation transition that stored this state. A restart can recover the
	// stored proposal without invoking the planning program a second time.
	OrderRevision uint64 `json:"order_revision,omitempty"`
}

// V2PlannerSource is the public attribution of one recorded source.
type V2PlannerSource struct {
	ID       string `json:"id"`
	Author   string `json:"author"`
	Revision uint64 `json:"revision"`
	Text     string `json:"text"`
}

// V2PlannerCheckFamily is the public check-family schema. It deliberately has
// no expected result, fixture digest or tool digest: only the trusted resolver
// binds those, and a model-authored test can never fill a mandatory machine
// check.
type V2PlannerCheckFamily struct {
	Description string                      `json:"description"`
	Measure     string                      `json:"measure,omitempty"`
	Parameters  map[string]spec.V2Parameter `json:"parameters,omitempty"`
	Mandatory   bool                        `json:"mandatory"`
	Manual      bool                        `json:"manual,omitempty"`
	ManualRole  string                      `json:"manual_role,omitempty"`
}

// V2PlannerContext is the bounded planning request for the V2 split planner.
// It carries the sealed discovery evidence and the operator envelope's public
// schema, never private expectations, fixtures or tool digests.
type V2PlannerContext struct {
	Project         string                          `json:"project"`
	Request         string                          `json:"request"`
	Sources         []V2PlannerSource               `json:"sources"`
	Repositories    map[string]string               `json:"repositories"`
	Interfaces      map[string]string               `json:"interfaces"`
	Checks          map[string]V2PlannerCheckFamily `json:"checks"`
	Limits          spec.V2Limits                   `json:"limits"`
	Risk            spec.V2Risk                     `json:"risk"`
	DiscoveryDigest string                          `json:"discovery_digest"`
	Citations       []V2DiscoveryCitation           `json:"citations"`
	Findings        []V2DiscoveryFinding            `json:"findings,omitempty"`
	Unresolved      []V2DiscoveryQuestion           `json:"unresolved,omitempty"`
	Assumptions     []string                        `json:"assumptions,omitempty"`
	Omissions       []string                        `json:"omissions,omitempty"`
	Incomplete      bool                            `json:"incomplete,omitempty"`
}

// ProposalStatus returns the stored proposal state, or a zero state when the
// order has no proposal yet.
func (d *V2Desk) ProposalStatus(id string) (V2ProposalState, error) {
	order, _, err := d.Load(id)
	if err != nil {
		return V2ProposalState{}, err
	}
	var state V2ProposalState
	if err = order.Unit(v2ProposalUnit, &state); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return V2ProposalState{}, nil
		}
		return V2ProposalState{}, err
	}
	return state, nil
}

// PlannerContext returns the bounded request for the pinned planning model. It
// verifies the sealed discovery is still current and that the operator envelope
// cannot widen the enrolled repositories, checks, limits, budget or risk.
func (d *V2Desk) PlannerContext(id string, env spec.V2Envelope) (V2PlannerContext, error) {
	var context V2PlannerContext
	order, _, err := d.Load(id)
	if err != nil {
		return context, err
	}
	if order.Stage != V2StageDraft && order.Stage != V2StageScopeReview {
		return context, errors.New("V2 order is not awaiting a proposal")
	}
	state, evidence, err := d.v2CurrentDiscovery(order)
	if err != nil {
		return context, err
	}
	if err = d.validateV2Envelope(&env, evidence); err != nil {
		return context, err
	}
	request, ok, err := order.Request()
	if err != nil {
		return context, err
	}
	if !ok {
		return context, errors.New("V2 order has no attributed request")
	}
	sources, err := v2ProposalSources(order)
	if err != nil {
		return context, err
	}
	context = V2PlannerContext{
		Project: d.policy.Project, Request: request.Text,
		Repositories: map[string]string{}, Interfaces: map[string]string{},
		Checks: map[string]V2PlannerCheckFamily{}, Limits: env.Limits, Risk: env.Risk,
		DiscoveryDigest: state.Result.Digest,
		Citations:       slices.Clone(state.Result.Citations),
		Findings:        slices.Clone(state.Result.Findings),
		Unresolved:      slices.Clone(state.Result.Unresolved),
		Assumptions:     slices.Clone(state.Result.Assumptions),
		Omissions:       slices.Clone(state.Result.Omissions),
		Incomplete:      state.Result.Incomplete,
	}
	for _, repo := range slices.Sorted(maps.Keys(env.Repositories)) {
		context.Repositories[repo] = env.Repositories[repo].Base
	}
	for _, name := range slices.Sorted(maps.Keys(env.Interfaces)) {
		context.Interfaces[name] = env.Interfaces[name].Version
	}
	for _, name := range slices.Sorted(maps.Keys(env.Checks)) {
		family := env.Checks[name]
		context.Checks[name] = V2PlannerCheckFamily{
			Description: family.Description, Measure: family.Measure,
			Parameters: family.Parameters, Mandatory: family.Mandatory,
			Manual: family.Manual, ManualRole: family.ManualRole,
		}
	}
	for _, id := range slices.Sorted(maps.Keys(sources)) {
		context.Sources = append(context.Sources, V2PlannerSource{
			ID: id, Author: sources[id].Author, Revision: sources[id].Revision, Text: sources[id].Text,
		})
	}
	return context, nil
}

// CompileProposal validates the planner's proposal against the sealed discovery
// evidence and the operator envelope, then stores the compiled draft. The
// planner chooses items; the operator catalog still gates checks and the
// section bounds. Structural violations fail; owner-actionable gaps stay
// visible as blockers and coverage gaps.
func (d *V2Desk) CompileProposal(ctx context.Context, id string, ev V2Event, env spec.V2Envelope, proposal spec.V2Proposal, resolver spec.V2CheckResolver) (spec.V2Draft, V2Receipt, error) {
	var draft spec.V2Draft
	var receipt V2Receipt
	if err := ev.Validate(); err != nil {
		return draft, receipt, err
	}
	if ev.Project != d.policy.Project || ev.Action != "propose" {
		return draft, receipt, errors.New("invalid V2 proposal event")
	}
	order, _, err := d.Load(id)
	if err != nil {
		return draft, receipt, err
	}
	if order.Stage != V2StageDraft {
		return draft, receipt, errors.New("V2 order is not awaiting a proposal")
	}
	state, evidence, err := d.v2CurrentDiscovery(order)
	if err != nil {
		return draft, receipt, err
	}
	if err = d.validateV2Envelope(&env, evidence); err != nil {
		return draft, receipt, err
	}
	sources, err := v2ProposalSources(order)
	if err != nil {
		return draft, receipt, err
	}
	draft, err = spec.CompileV2(spec.V2Input{Sources: sources, Evidence: evidence, Envelope: env, Proposal: proposal}, resolver)
	if err != nil {
		return draft, receipt, err
	}
	if err = d.validateV2CheckBindings(env, draft.Checks); err != nil {
		return draft, receipt, err
	}
	receipt, err = d.Update(id, ev, func(o *V2Order) (string, error) {
		var stored V2DiscoveryState
		if unitErr := o.Unit(v2DiscoveryUnit, &stored); unitErr != nil {
			return "", errors.New("V2 order has no discovery evidence")
		}
		if stored.Pending != "" {
			return "", ErrV2DiscoveryBusy
		}
		if stored.Result.Digest != state.Result.Digest {
			return "", ErrV2DiscoverySuperseded
		}
		current, inputErr := d.v2DiscoveryInputForStored(o, stored.Envelope, stored.Result.InputDigest)
		if inputErr != nil {
			return "", inputErr
		}
		if current.Digest != stored.Result.InputDigest {
			return "", ErrV2DiscoverySuperseded
		}
		if stored.Result.Digest != draft.EvidenceDigest || draft.EnvelopeDigest != env.Digest {
			return "", ErrV2DiscoverySuperseded
		}
		var storedProposal V2ProposalState
		unitErr := o.Unit(v2ProposalUnit, &storedProposal)
		if unitErr != nil && !errors.Is(unitErr, os.ErrNotExist) {
			return "", unitErr
		}
		if storedProposal.Draft.Digest != "" && storedProposal.Draft.Digest != draft.Digest {
			storedProposal.Discards = append(storedProposal.Discards, V2ProposalDiscard{
				InputDigest: current.Digest, DiscoveryDigest: stored.Result.Digest,
				DraftDigest: storedProposal.Draft.Digest, Reason: "proposal replaced", At: ev.At.UTC(),
			})
		}
		storedProposal.Schema = v2ProposalStateSchema
		storedProposal.InputDigest = current.Digest
		storedProposal.DiscoveryDigest = stored.Result.Digest
		storedProposal.Envelope = env
		storedProposal.Proposal = proposal
		storedProposal.Draft = draft
		storedProposal.OrderRevision = o.Revision
		if putErr := o.PutUnit(v2ProposalUnit, storedProposal); putErr != nil {
			return "", putErr
		}
		return "proposed", nil
	})
	if err != nil {
		return draft, receipt, err
	}
	return draft, receipt, nil
}

// FreezeProposal binds the complete proposal only after required inputs, risk,
// distinct roles, capability pins, budget and coverage pass. It refuses a
// revision that removes or weakens a mandatory clause, unit or resolved
// question from the prior freeze.
func (d *V2Desk) FreezeProposal(ctx context.Context, id string, ev V2Event, choices map[string]string, resolver spec.V2CheckResolver) (spec.V2Frozen, V2Receipt, error) {
	var frozen spec.V2Frozen
	var receipt V2Receipt
	if err := ev.Validate(); err != nil {
		return frozen, receipt, err
	}
	if ev.Project != d.policy.Project || ev.Action != "freeze" {
		return frozen, receipt, errors.New("invalid V2 proposal freeze event")
	}
	order, _, err := d.Load(id)
	if err != nil {
		return frozen, receipt, err
	}
	if order.Stage != V2StageDraft && order.Stage != V2StageScopeReview {
		return frozen, receipt, errors.New("V2 order is not awaiting a frozen proposal")
	}
	if _, _, err = d.v2CurrentDiscovery(order); err != nil {
		return frozen, receipt, err
	}
	state, err := d.ProposalStatus(id)
	if err != nil {
		return frozen, receipt, err
	}
	if state.Draft.Digest == "" || !state.Draft.Sealed() || state.Proposal.Tasks == nil {
		return frozen, receipt, errors.New("V2 order has no sealed proposal draft")
	}
	env := state.Envelope
	discovery, discoveryErr := d.DiscoveryStatus(id)
	if discoveryErr != nil {
		return frozen, receipt, discoveryErr
	}
	evidence := v2ProposalEvidence(discovery)
	if err = d.validateV2Envelope(&env, evidence); err != nil {
		return frozen, receipt, err
	}
	if env.Digest != state.Envelope.Digest {
		return frozen, receipt, errors.New("stored V2 envelope changed")
	}
	// Recompile the stored proposal with the owner's answers so a resolution
	// clears its visible blocker without weakening any other requirement.
	sources, err := v2ProposalSources(order)
	if err != nil {
		return frozen, receipt, err
	}
	draft, err := spec.CompileV2(spec.V2Input{
		Sources: sources, Evidence: evidence, Envelope: env,
		Proposal: state.Proposal, Choices: choices,
	}, resolver)
	if err != nil {
		return frozen, receipt, err
	}
	if err = d.validateV2CheckBindings(env, draft.Checks); err != nil {
		return frozen, receipt, err
	}
	var prior *spec.V2Frozen
	if state.Frozen.Digest != "" {
		prior = &state.Frozen
	}
	frozen, err = spec.FreezeV2(env, draft, prior)
	if err != nil {
		return frozen, receipt, err
	}
	if err = d.validateV2CheckBindings(env, frozen.Checks); err != nil {
		return frozen, receipt, err
	}
	receipt, err = d.Update(id, ev, func(o *V2Order) (string, error) {
		var stored V2ProposalState
		if unitErr := o.Unit(v2ProposalUnit, &stored); unitErr != nil {
			return "", errors.New("V2 order has no proposal draft")
		}
		if stored.Draft.Digest != state.Draft.Digest || stored.Proposal.Tasks == nil {
			return "", errors.New("V2 proposal changed during freeze")
		}
		if stored.Frozen.Digest != state.Frozen.Digest {
			return "", errors.New("V2 proposal freeze changed concurrently")
		}
		var discoveryState V2DiscoveryState
		if unitErr := o.Unit(v2DiscoveryUnit, &discoveryState); unitErr != nil {
			return "", errors.New("V2 order has no discovery evidence")
		}
		current, inputErr := d.v2DiscoveryInputForStored(o, discoveryState.Envelope, stored.InputDigest)
		if inputErr != nil {
			return "", inputErr
		}
		if current.Digest != stored.InputDigest || discoveryState.Result.Digest != stored.DiscoveryDigest || !discoveryState.Result.Sealed() {
			return "", ErrV2DiscoverySuperseded
		}
		stored.Envelope = env
		stored.Draft = draft
		stored.Frozen = frozen
		if putErr := o.PutUnit(v2ProposalUnit, stored); putErr != nil {
			return "", putErr
		}
		if transitionErr := o.Transition(V2StageScopeReview, "proposal frozen for scope authorization", ev); transitionErr != nil {
			return "", transitionErr
		}
		return "frozen", nil
	})
	if err != nil {
		return frozen, receipt, err
	}
	return frozen, receipt, nil
}

// v2CurrentDiscovery returns the sealed discovery state only while it still
// matches the order's current inputs.
func (d *V2Desk) v2CurrentDiscovery(order V2Order) (V2DiscoveryState, spec.V2Evidence, error) {
	state, evidence, _, err := d.v2CurrentDiscoveryForInputs(order)
	return state, evidence, err
}

// v2CurrentDiscoveryForInputs is the U8 post-authorization feedback hook. An
// order contribution recorded after the sealed discovery result is feedback
// for a future replan, not a change to the inputs the authorized scope was
// discovered from. When the current scope record names the exact contribution
// membership its discovery evidence covered, that membership is rechecked
// byte-for-byte; any other input change still reports discovery as superseded.
func (d *V2Desk) v2CurrentDiscoveryForInputs(order V2Order) (V2DiscoveryState, spec.V2Evidence, []string, error) {
	var state V2DiscoveryState
	if err := order.Unit(v2DiscoveryUnit, &state); err != nil {
		return state, spec.V2Evidence{}, nil, errors.New("V2 order has no discovery evidence")
	}
	if state.Pending != "" {
		return state, spec.V2Evidence{}, nil, ErrV2DiscoveryBusy
	}
	if !state.Envelope.Sealed() || !state.Result.Sealed() {
		return state, spec.V2Evidence{}, nil, fmt.Errorf("%w: stored discovery evidence changed", ErrV2DiscoveryEvidence)
	}
	request, err := v2OrderRequest(order)
	if err != nil {
		return state, spec.V2Evidence{}, nil, err
	}
	current, err := d.discoveryInput(order, state.Envelope, request)
	if err != nil {
		return state, spec.V2Evidence{}, nil, err
	}
	if current.Digest == state.Result.InputDigest {
		return state, v2ProposalEvidence(state), sortedV2InputIDs(order.Inputs), nil
	}
	var scopes V2OrderV2ScopeState
	if scopeErr := order.Unit(v2OrderScopeUnit, &scopes); scopeErr == nil &&
		scopes.Current.Seal.Digest != "" && scopes.Current.DiscoveryInputsBound {
		members := scopes.Current.DiscoveryInputs
		filtered := order
		filtered.Inputs = make(map[string]V2Contribution, len(members))
		for _, id := range members {
			if contribution, ok := order.Inputs[id]; ok {
				filtered.Inputs[id] = contribution
			}
		}
		filteredRequest, requestErr := v2OrderRequest(filtered)
		if requestErr != nil {
			return state, spec.V2Evidence{}, nil, requestErr
		}
		current, err = d.discoveryInput(filtered, state.Envelope, filteredRequest)
		if err == nil && current.Digest == state.Result.InputDigest {
			return state, v2ProposalEvidence(state), slices.Clone(members), nil
		}
	}
	return state, spec.V2Evidence{}, nil, ErrV2DiscoverySuperseded
}

func sortedV2InputIDs(inputs map[string]V2Contribution) []string {
	ids := make([]string, 0, len(inputs))
	for id := range inputs {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// v2DiscoveryInputForStored rechecks the stored discovery input inside a
// conditional transition. Contributions added after the authorized scope's
// discovery result are excluded using the recorded membership; without a
// bounded membership the full current input must match exactly.
func (d *V2Desk) v2DiscoveryInputForStored(order *V2Order, env V2DiscoveryEnvelope, expected string) (v2DiscoveryInput, error) {
	current, err := d.discoveryInputFor(order, env)
	if err == nil && current.Digest == expected {
		return current, nil
	}
	var scopes V2OrderV2ScopeState
	if scopeErr := order.Unit(v2OrderScopeUnit, &scopes); scopeErr == nil &&
		scopes.Current.Seal.Digest != "" && scopes.Current.DiscoveryInputsBound {
		filtered := *order
		filtered.Inputs = make(map[string]V2Contribution, len(scopes.Current.DiscoveryInputs))
		for _, id := range scopes.Current.DiscoveryInputs {
			if contribution, ok := order.Inputs[id]; ok {
				filtered.Inputs[id] = contribution
			}
		}
		request, requestErr := v2OrderRequest(filtered)
		if requestErr == nil {
			filteredInput, inputErr := d.discoveryInput(filtered, env, request)
			if inputErr == nil && filteredInput.Digest == expected {
				return filteredInput, nil
			}
		}
	}
	if err != nil {
		return current, err
	}
	return current, ErrV2DiscoverySuperseded
}

func v2ProposalSources(order V2Order) (map[string]spec.V2Source, error) {
	request, ok, err := order.Request()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("V2 order has no attributed request")
	}
	// The original request is revision zero; later order transitions must not
	// change the compiled proposal's binding to its recorded input.
	sources := map[string]spec.V2Source{
		"request": {Text: request.Text, Author: request.Author, Revision: 0, Mandatory: true},
	}
	for _, id := range slices.Sorted(maps.Keys(order.Inputs)) {
		contribution := order.Inputs[id]
		sources["contribution/"+id] = spec.V2Source{
			Text: contribution.Text, Author: contribution.Author,
			Revision: contribution.Revision, Mandatory: false,
		}
	}
	return sources, nil
}

func v2ProposalEvidence(state V2DiscoveryState) spec.V2Evidence {
	evidence := spec.V2Evidence{
		Digest: state.Result.Digest, Repositories: map[string]string{},
		Incomplete: state.Result.Incomplete, IncompleteReasons: slices.Clone(state.Result.IncompleteReasons),
		Assumptions: slices.Clone(state.Result.Assumptions),
	}
	for _, source := range state.Result.Sources {
		evidence.Repositories[source.Repository] = source.Revision
	}
	for _, citation := range state.Result.Citations {
		evidence.Citations = append(evidence.Citations, spec.V2Citation{
			Repository: citation.Repository, Revision: citation.Revision, Path: citation.Path,
			Digest: citation.Digest, StartLine: citation.StartLine, EndLine: citation.EndLine,
		})
	}
	for _, question := range state.Result.Unresolved {
		evidence.Unresolved = append(evidence.Unresolved, question.ID)
	}
	slices.Sort(evidence.Unresolved)
	return evidence
}
