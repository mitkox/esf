package factory

// Production V2 planning lifecycle and pinned program adapter (KTD4, KTD8).
//
// Discovery, draft and proposal production run from the validated profile and
// policy, with one production-built spec.V2Envelope, through the profile-pinned
// lifecycle program in a fresh guarded planning guest. Planning spend is
// reserved in the pre-grant planning window, metered through the admitted
// meter boundary and settled only by the signed final measurement. The scope
// is built from the frozen proposal and hashed into the durable journal before
// scope review.

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/repository"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/sandbox/cube"
	"github.com/mitkox/esf/internal/spec"
)

const (
	v2LifecycleUnit        = "lifecycle"
	v2LifecycleStateSchema = "esf/order/lifecycle/state/v2"

	v2PlanningProgramSchema       = "esf/order/planning/program/v2"
	v2PlanningProgramModeDiscover = "discover"
	v2PlanningProgramModeDraft    = "draft"
	v2PlanningProgramModePropose  = "propose"
	v2PlanningProgramMaxOutput    = 1 << 20
	v2PlanningProgramMaxInput     = 4 << 20
	v2PlanningProjectionMaxBytes  = 64 << 20
	v2PlanningProgramSourceRoot   = "/workspace/sources"
	v2LifecycleMaxTransitions     = 8

	// V2PlanningGrantSchema versions the coordinator-signed planning/feedback
	// grant delivered to a planning guest. The host model gateway verifies it
	// with the coordinator public key and binds a short-lived capability to the
	// exact order, stage and active request digest.
	V2PlanningGrantSchema      = "esf/order/planning/grant/v2"
	V2PlanningGrantVersion     = 1
	V2PlanningGrantPath        = "/run/esf/planning/grant.json"
	v2PlanningGrantDomain      = "esf.order.planning.grant.v2\x00"
	v2PlanningGrantMaxLifetime = 15 * time.Minute
	v2PlanningGrantMaxBytes    = 16 << 10

	// Order-prefixed aliases for the public planning grant contract names.
	OrderV2PlanningGrantSchema = V2PlanningGrantSchema
	OrderV2PlanningGrantPath   = V2PlanningGrantPath
)

// V2PlanningGrant is the only authority material delivered into a planning
// guest. It carries no provider credential or capability secret: the gateway
// verifies the coordinator signature and issues the capability bound to the
// grant's order, stage and request digest.
type V2PlanningGrant struct {
	Schema        string    `json:"schema"`
	Version       int       `json:"version"`
	Project       string    `json:"project"`
	Order         string    `json:"order"`
	Stage         string    `json:"stage"`
	RequestDigest string    `json:"request_digest"`
	Model         string    `json:"model,omitempty"`
	IssuedAt      time.Time `json:"issued_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	Signature     []byte    `json:"signature,omitempty"`
}

func v2PlanningStageValid(stage string) bool {
	switch stage {
	case v2PlanningProgramModeDiscover, v2PlanningProgramModeDraft, v2PlanningProgramModePropose, "feedback":
		return true
	}
	return false
}

func (g V2PlanningGrant) payload() ([]byte, error) {
	g.Signature = nil
	return json.Marshal(g)
}

func (g V2PlanningGrant) validate() error {
	if g.Schema != V2PlanningGrantSchema || g.Version != V2PlanningGrantVersion ||
		!orderName.MatchString(g.Project) || !orderName.MatchString(g.Order) || !v2PlanningStageValid(g.Stage) ||
		!evidenceDigestShapePattern.MatchString(g.RequestDigest) ||
		len(g.Model) > 256 ||
		g.IssuedAt.IsZero() || g.ExpiresAt.IsZero() || !g.ExpiresAt.After(g.IssuedAt) ||
		g.ExpiresAt.Sub(g.IssuedAt) > v2PlanningGrantMaxLifetime {
		return errors.New("invalid V2 planning grant")
	}
	return nil
}

// SignV2PlanningGrant signs the canonical grant bytes with the coordinator
// journal key.
func SignV2PlanningGrant(g *V2PlanningGrant, key ed25519.PrivateKey) error {
	if g == nil || len(key) != ed25519.PrivateKeySize {
		return errors.New("V2 planning grant requires the coordinator signing key")
	}
	if err := g.validate(); err != nil {
		return err
	}
	raw, err := g.payload()
	if err != nil {
		return err
	}
	g.Signature = ed25519.Sign(key, append([]byte(v2PlanningGrantDomain), raw...))
	return nil
}

// VerifyV2PlanningGrant authenticates one planning/feedback grant and binds it
// to the expected project, order, stage and active request digest. A missing,
// tampered, expired or cross-stage grant is refused.
func VerifyV2PlanningGrant(g V2PlanningGrant, key ed25519.PublicKey, project, order, stage, requestDigest string, now time.Time) error {
	if err := g.validate(); err != nil {
		return err
	}
	if project != "" && g.Project != project {
		return errors.New("V2 planning grant names another project")
	}
	if order != "" && g.Order != order {
		return errors.New("V2 planning grant names another order")
	}
	if stage != "" && g.Stage != stage {
		return errors.New("V2 planning grant names another stage")
	}
	if requestDigest != "" && g.RequestDigest != requestDigest {
		return errors.New("V2 planning grant names another request digest")
	}
	if len(key) != ed25519.PublicKeySize || len(g.Signature) != ed25519.SignatureSize {
		return errors.New("unauthenticated V2 planning grant")
	}
	raw, err := g.payload()
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, append([]byte(v2PlanningGrantDomain), raw...), g.Signature) {
		return errors.New("unauthenticated V2 planning grant")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if now.Add(v2TrialClockSkew).Before(g.IssuedAt) {
		return errors.New("V2 planning grant is not yet valid")
	}
	if !now.Before(g.ExpiresAt) {
		return errors.New("V2 planning grant has expired")
	}
	return nil
}

// V2LifecyclePlanner is the pinned lifecycle program seam. The production
// implementation is V2ProgramPlanner, which runs the profile-pinned planning
// program in a fresh planning guest. Tests inject a fixture implementation.
type V2LifecyclePlanner interface {
	V2DiscoveryPlanner
	V2DiscoveryDraftPlanner
	Propose(ctx context.Context, orderID string, in V2PlannerContext) (spec.V2Proposal, error)
}

// V2LifecycleOptions bounds one planning lifecycle advance.
type V2LifecycleOptions struct {
	// Authority routes the sealed scope decision when RouteScope is set.
	Authority OrderAuthority
	// RouteScope routes the exact sealed scope to eligible owners as soon as
	// it is recorded. Route only opens a decision; it grants no authority.
	RouteScope bool
	// At is the deterministic workflow time for lifecycle transitions. Zero
	// uses the desk clock (tests use a fixed clock).
	At time.Time
	// Discovery narrows the readable projection (roots, excludes, mirrors).
	// Empty roots use the profile repository read roots.
	Discovery V2DiscoveryOptions
}

// V2LifecycleState is the durable lifecycle hold/resolution record.
type V2LifecycleState struct {
	Schema     string            `json:"schema"`
	Hold       string            `json:"hold,omitempty"`
	Missing    []string          `json:"missing,omitempty"`
	Unresolved []string          `json:"unresolved,omitempty"`
	Blockers   []string          `json:"blockers,omitempty"`
	Eligible   []string          `json:"eligible_owners,omitempty"`
	Routed     []string          `json:"routed_owners,omitempty"`
	Choices    map[string]string `json:"choices,omitempty"`
	At         time.Time         `json:"at,omitempty"`
}

// V2LifecycleResult reports one deterministic lifecycle advance. It carries no
// prompts, source text or credentials.
type V2LifecycleResult struct {
	Order                   string           `json:"order"`
	Stage                   string           `json:"stage"`
	Action                  string           `json:"action"`
	Changed                 bool             `json:"changed,omitempty"`
	Hold                    string           `json:"hold,omitempty"`
	EnvelopeDigest          string           `json:"envelope_digest,omitempty"`
	DiscoveryDigest         string           `json:"discovery_digest,omitempty"`
	DraftDigest             string           `json:"draft_digest,omitempty"`
	ProposalDigest          string           `json:"proposal_digest,omitempty"`
	FrozenDigest            string           `json:"frozen_digest,omitempty"`
	ScopeSeal               string           `json:"scope_seal,omitempty"`
	ScopeBlob               string           `json:"scope_blob,omitempty"`
	TrialInstructionsDigest string           `json:"trial_instructions_digest,omitempty"`
	Grant                   string           `json:"grant,omitempty"`
	Missing                 []string         `json:"missing,omitempty"`
	Unresolved              []string         `json:"unresolved,omitempty"`
	Blockers                []string         `json:"blockers,omitempty"`
	EligibleOwners          []string         `json:"eligible_owners,omitempty"`
	RoutedOwners            []string         `json:"routed_owners,omitempty"`
	Routed                  bool             `json:"routed,omitempty"`
	Route                   *V2DecisionRoute `json:"route,omitempty"`
}

func v2LifecycleEventID(kind string, parts ...string) string {
	raw := kind + "\x00" + strings.Join(parts, "\x00")
	sum := strings.TrimPrefix(digestOfBytes([]byte("esf/order/lifecycle/v2\x00"+raw)), "sha256:")
	id := kind + "-" + sum[:24]
	if len(id) > 96 {
		id = id[:96]
	}
	return id
}

func v2LifecycleEvent(d *V2Desk, action, eventID string, at time.Time, payload any) (V2Event, error) {
	ev, err := NewV2Event(action, "coordinator", d.policy.Project, at, payload)
	if err != nil {
		return V2Event{}, err
	}
	if err = ev.WithEventID(eventID); err != nil {
		return V2Event{}, err
	}
	return ev, nil
}

func v2ProfileEligibleOwners(profile OrderV2Profile) []string {
	roles := map[string]bool{}
	for role := range profile.Roles {
		roles[role] = true
	}
	var owners []string
	for person, entry := range profile.People {
		for _, role := range entry.Roles {
			if roles[role] {
				owners = append(owners, person)
				break
			}
		}
	}
	if len(owners) == 0 && profile.CapabilityOwner != "" {
		owners = append(owners, profile.CapabilityOwner)
	}
	slices.Sort(owners)
	return slices.Compact(owners)
}

func (d *V2Desk) v2LifecycleState(id string) (V2LifecycleState, error) {
	var state V2LifecycleState
	order, _, err := d.Load(id)
	if err != nil {
		return state, err
	}
	if err = order.Unit(v2LifecycleUnit, &state); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return V2LifecycleState{}, nil
		}
		return V2LifecycleState{}, err
	}
	return state, nil
}

func (d *V2Desk) v2HoldLifecycle(id, code string, missing, unresolved, blockers, eligible []string, at time.Time) (V2LifecycleResult, error) {
	var res V2LifecycleResult
	project := d.policy.Project
	payload := map[string]string{"code": code, "digest": digestOf(struct {
		Missing, Unresolved, Blockers, Eligible []string
	}{missing, unresolved, blockers, eligible})}
	evID := v2LifecycleEventID("hold", id, code, payload["digest"])
	ev, err := NewV2Event("hold", "coordinator", project, at, payload)
	if err != nil {
		return res, err
	}
	if err = ev.WithEventID(evID); err != nil {
		return res, err
	}
	_, err = d.Update(id, ev, func(order *V2Order) (string, error) {
		var state V2LifecycleState
		unitErr := order.Unit(v2LifecycleUnit, &state)
		if unitErr != nil && !errors.Is(unitErr, os.ErrNotExist) {
			return "", unitErr
		}
		state.Schema = v2LifecycleStateSchema
		state.Hold = code
		state.Missing = slices.Clone(missing)
		state.Unresolved = slices.Clone(unresolved)
		state.Blockers = slices.Clone(blockers)
		state.Eligible = slices.Clone(eligible)
		state.Routed = slices.Clone(eligible)
		state.At = at.UTC()
		if putErr := order.PutUnit(v2LifecycleUnit, state); putErr != nil {
			return "", putErr
		}
		if order.Hold == "" {
			order.Hold = "lifecycle:" + code
		}
		return "held", nil
	})
	if err != nil {
		return res, err
	}
	order, _, _ := d.Load(id)
	res = V2LifecycleResult{
		Order: id, Stage: order.Stage, Action: "held", Changed: true, Hold: "lifecycle:" + code,
		Missing: slices.Clone(missing), Unresolved: slices.Clone(unresolved),
		Blockers: slices.Clone(blockers), EligibleOwners: slices.Clone(eligible),
		RoutedOwners: slices.Clone(eligible),
	}
	return res, nil
}

// ResolveV2Lifecycle records an eligible owner's resolution of the current
// lifecycle hold. It clears the hold and stores choices for the next planner
// run. Only an owner in the durable eligible set may resolve it.
func (d *V2Desk) ResolveV2Lifecycle(ctx context.Context, id string, ev V2Event, choices map[string]string) (V2LifecycleResult, error) {
	var res V2LifecycleResult
	if ctx == nil {
		return res, errors.New("V2 lifecycle resolution requires a context")
	}
	if err := ev.Validate(); err != nil {
		return res, err
	}
	if ev.Project != d.policy.Project || ev.Action != "resolve" || ev.ID == "" {
		return res, errors.New("invalid V2 lifecycle resolution event")
	}
	if len(choices) == 0 || len(choices) > 64 {
		return res, errors.New("V2 lifecycle resolution needs bounded choices")
	}
	for question, choice := range choices {
		if !orderName.MatchString(question) || strings.TrimSpace(choice) == "" || len(choice) > 256 ||
			strings.TrimSpace(choice) != choice {
			return res, errors.New("invalid V2 lifecycle resolution choice")
		}
	}
	profile, err := d.V2Profile()
	if err != nil {
		return res, err
	}
	if _, ok := profile.People[ev.Principal]; !ok {
		return res, errors.New("V2 lifecycle resolver is not an eligible profile person")
	}
	order, _, err := d.Load(id)
	if err != nil {
		return res, err
	}
	state, err := d.v2LifecycleState(id)
	if err != nil {
		return res, err
	}
	if state.Hold == "" {
		return res, errors.New("V2 lifecycle has no active hold")
	}
	if !slices.Contains(state.Eligible, ev.Principal) {
		return res, errors.New("V2 lifecycle resolver is not an eligible owner")
	}
	_, err = d.Update(id, ev, func(current *V2Order) (string, error) {
		var stored V2LifecycleState
		unitErr := current.Unit(v2LifecycleUnit, &stored)
		if unitErr != nil || stored.Hold == "" {
			return "", errors.New("V2 lifecycle hold changed")
		}
		if !slices.Contains(stored.Eligible, ev.Principal) {
			return "", errors.New("V2 lifecycle resolver is not an eligible owner")
		}
		if stored.Choices == nil {
			stored.Choices = map[string]string{}
		}
		for question, choice := range choices {
			stored.Choices[question] = choice
		}
		stored.Hold = ""
		stored.Missing = nil
		stored.Unresolved = nil
		stored.Blockers = nil
		stored.Routed = nil
		stored.At = ev.At.UTC()
		if putErr := current.PutUnit(v2LifecycleUnit, stored); putErr != nil {
			return "", putErr
		}
		current.Hold = ""
		return "resolved", nil
	})
	if err != nil {
		return res, err
	}
	order, _, _ = d.Load(id)
	res = V2LifecycleResult{Order: id, Stage: order.Stage, Action: "resolved", Changed: true}
	return res, nil
}

// ValidateV2Planning runs the pre-discovery profile validation and envelope
// checks, then post-discovery validation when sealed discovery evidence exists.
func (d *V2Desk) ValidateV2Planning(id string) (spec.V2Envelope, error) {
	env, err := d.V2Envelope()
	if err != nil {
		return spec.V2Envelope{}, err
	}
	order, _, err := d.Load(id)
	if err != nil {
		return spec.V2Envelope{}, err
	}
	if state, ev, currentErr := d.v2CurrentDiscovery(order); currentErr == nil && state.Result.Sealed() {
		if err = d.validateV2Envelope(&env, ev); err != nil {
			return spec.V2Envelope{}, err
		}
	}
	return env, nil
}

// lifecycleScopeRouted reports whether a scope decision for this exact sealed
// scope was already routed.
func (d *V2Desk) lifecycleScopeRouted(id string, record V2OrderV2ScopeRecord) bool {
	order, _, err := d.Load(id)
	if err != nil {
		return false
	}
	var state V2DecisionState
	if err := order.Unit(v2DecisionUnit, &state); err != nil {
		return false
	}
	for _, assignment := range state.Assignments {
		if assignment.Purpose == chat.V2DecisionScope && assignment.ScopeDigest == record.FrozenDigest &&
			assignment.OrderV2ScopeSeal == record.Seal.Digest && assignment.Retired == "" {
			return true
		}
	}
	return false
}

func (d *V2Desk) lifecyclePolicyMatches(order V2Order) bool {
	return order.PolicyDigest == "" || order.PolicyDigest == digestOf(d.policy)
}

// PlanV2Order advances an order from Intake through sealed discovery, draft,
// frozen proposal and sealed evidence scope to ScopeReview, using only the
// validated profile, production-built envelope, pinned lifecycle program and
// pre-grant planning accounting. It is deterministic and idempotent: a restart
// recovers recorded state without a second guest or charge.
func (d *V2Desk) PlanV2Order(ctx context.Context, id string, planner V2LifecyclePlanner, opts V2LifecycleOptions) (V2LifecycleResult, error) {
	var res V2LifecycleResult
	if ctx == nil {
		return res, errors.New("V2 lifecycle planning requires a context")
	}
	if planner == nil {
		return res, errors.New("V2 lifecycle planning requires the pinned lifecycle program")
	}
	if len(d.journal.key) == 0 {
		return res, errors.New("V2 lifecycle planning requires the coordinator signing key")
	}
	caps, err := d.ActivationCapabilities()
	if err != nil {
		return res, err
	}
	if err = caps.Require(V2CapabilityPlanning); err != nil {
		return res, err
	}
	profile, err := d.V2Profile()
	if err != nil {
		return res, err
	}
	env, err := d.V2Envelope()
	if err != nil {
		return res, err
	}
	res.Order, res.EnvelopeDigest = id, env.Digest
	at := opts.At
	if at.IsZero() {
		at = d.Now()
	}
	eligible := v2ProfileEligibleOwners(profile)
	resolver := newV2CatalogCheckResolver(env, d.policy.Catalog.Checks)
	for step := 0; step < v2LifecycleMaxTransitions; step++ {
		order, _, err := d.Load(id)
		if err != nil {
			return res, err
		}
		res.Stage = order.Stage
		if v2FlowTerminal(order.Stage) {
			res.Action = "terminal"
			return res, nil
		}
		if !d.lifecyclePolicyMatches(order) {
			return res, errors.New("V2 order policy changed; fresh planning is required")
		}
		if order.Hold != "" {
			state, stateErr := d.v2LifecycleState(id)
			if stateErr != nil {
				return res, stateErr
			}
			res.Action = "held"
			res.Hold = order.Hold
			res.Missing = slices.Clone(state.Missing)
			res.Unresolved = slices.Clone(state.Unresolved)
			res.Blockers = slices.Clone(state.Blockers)
			res.EligibleOwners = slices.Clone(state.Eligible)
			res.RoutedOwners = slices.Clone(state.Routed)
			return res, nil
		}
		switch order.Stage {
		case V2StageIntake:
			request, requestErr := v2OrderRequest(order)
			if requestErr != nil || strings.TrimSpace(request) == "" {
				return d.v2HoldLifecycle(id, "missing-input", []string{"request"}, nil, nil, eligible, at)
			}
			state, _, currentErr := d.v2CurrentDiscovery(order)
			if currentErr != nil {
				// Pre-discovery validation was run above. Run discovery through
				// the pinned program adapter with deterministic identity.
				discOpts, optErr := lifecycleDiscoveryOptions(profile, opts.Discovery)
				if optErr != nil {
					return res, optErr
				}
				eventID := v2LifecycleEventID("discover", id, fmt.Sprint(order.Revision))
				ev, evErr := v2LifecycleEvent(d, "discover", eventID, at, map[string]string{"envelope": env.Digest})
				if evErr != nil {
					return res, evErr
				}
				sources := V2HostSources{Provider: repository.New(d.cfg.Repositories.Allowed, repository.WithLocalPaths(d.cfg.Repositories.LocalPaths))}
				result, _, discoverErr := d.Discover(ctx, id, ev, discOpts, sources, planner)
				if discoverErr != nil {
					held, holdErr := d.v2HoldLifecycle(id, "planning-failed", nil, nil, []string{"discovery"}, eligible, at)
					if holdErr != nil {
						return res, errors.Join(discoverErr, holdErr)
					}
					held.EnvelopeDigest = env.Digest
					return held, discoverErr
				}
				res.Action, res.Changed, res.DiscoveryDigest = "discovered", true, result.Digest
				continue
			}
			// Discovery is current. Publish its sealed draft once; the draft
			// transition moves the order to Draft.
			if !state.Draft.Sealed() || state.Draft.DiscoveryDigest != state.Result.Digest ||
				state.Draft.InputDigest != state.Result.InputDigest {
				if _, _, draftErr := d.PublishDiscoveryDraftForLifecycle(ctx, id, planner, at, order.Revision, state); draftErr != nil {
					held, holdErr := d.v2HoldLifecycle(id, "planning-failed", nil, nil, []string{"draft"}, eligible, at)
					if holdErr != nil {
						return res, errors.Join(draftErr, holdErr)
					}
					held.EnvelopeDigest = env.Digest
					return held, draftErr
				}
				res.Action, res.Changed = "drafted", true
				continue
			}
			return res, errors.New("V2 order holds a sealed draft outside the Draft stage")
		case V2StageDraft:
			state, discoveryErr := d.DiscoveryStatus(id)
			if discoveryErr != nil || state.Result.Digest == "" || !state.Result.Sealed() {
				return d.v2HoldLifecycle(id, "missing-input", []string{"discovery"}, nil, nil, eligible, at)
			}
			if !state.Draft.Sealed() || state.Draft.DiscoveryDigest != state.Result.Digest ||
				state.Draft.InputDigest != state.Result.InputDigest {
				if _, _, draftErr := d.PublishDiscoveryDraftForLifecycle(ctx, id, planner, at, order.Revision, state); draftErr != nil {
					return res, draftErr
				}
				res.Action, res.Changed = "drafted", true
				continue
			}
			// Post-discovery validation against the sealed discovery evidence.
			discoveryState, sealedEvidence, currentErr := d.v2CurrentDiscovery(order)
			if currentErr != nil {
				return res, currentErr
			}
			if err = d.validateV2Envelope(&env, sealedEvidence); err != nil {
				return res, err
			}
			res.DiscoveryDigest = discoveryState.Result.Digest
			lifecycleState, stateErr := d.v2LifecycleState(id)
			if stateErr != nil {
				return res, stateErr
			}
			choices := maps.Clone(lifecycleState.Choices)
			if choices == nil {
				choices = map[string]string{}
			}
			// A restart after a stored proposal recovers it without invoking
			// the planning program a second time.
			proposalState, psErr := d.ProposalStatus(id)
			if psErr != nil {
				return res, psErr
			}
			reuse := proposalState.Draft.Digest != "" && proposalState.Draft.Sealed() &&
				proposalState.DiscoveryDigest == discoveryState.Result.Digest &&
				proposalState.Envelope.Digest == env.Digest &&
				proposalState.OrderRevision > 0 && order.Revision == proposalState.OrderRevision+1
			if !reuse {
				pctx, ctxErr := d.PlannerContext(id, env)
				if ctxErr != nil {
					return res, ctxErr
				}
				proposal, proposeErr := planner.Propose(ctx, id, pctx)
				if proposeErr != nil {
					held, holdErr := d.v2HoldLifecycle(id, "planning-failed", nil, nil, []string{"proposal"}, eligible, at)
					if holdErr != nil {
						return res, errors.Join(proposeErr, holdErr)
					}
					held.EnvelopeDigest = env.Digest
					return held, proposeErr
				}
				proposeID := v2LifecycleEventID("propose", id, fmt.Sprint(order.Revision), digestOf(proposal))
				proposeEv, evErr := v2LifecycleEvent(d, "propose", proposeID, at, map[string]string{"digest": digestOf(proposal)})
				if evErr != nil {
					return res, evErr
				}
				draft, _, compileErr := d.CompileProposal(ctx, id, proposeEv, env, proposal, resolver)
				if compileErr != nil {
					return res, compileErr
				}
				if usage := lifecyclePlanningUsage(planner); len(usage) > 0 {
					if usageErr := d.recordProposalUsage(id, at, order.Revision, draft.Digest, usage); usageErr != nil {
						return res, usageErr
					}
				}
				res.Action, res.Changed, res.ProposalDigest = "proposed", true, draft.Digest
				if len(draft.Blockers) > 0 {
					unresolved, remaining := v2LifecyclePendingBlockers(draft, choices)
					if len(unresolved) > 0 || len(remaining) > 0 {
						blockers := remaining
						if len(blockers) == 0 {
							blockers = draft.Blockers
						}
						held, holdErr := d.v2HoldLifecycle(id, "unresolved-questions", nil, unresolved, blockers, eligible, at)
						if holdErr != nil {
							return res, holdErr
						}
						held.EnvelopeDigest, held.DiscoveryDigest, held.ProposalDigest = env.Digest, discoveryState.Result.Digest, draft.Digest
						return held, nil
					}
				}
				res.ProposalDigest, res.DraftDigest = draft.Digest, draft.Digest
			} else {
				// Recovered sealed draft; proceed directly to freeze without
				// invoking the planning program a second time.
				res.ProposalDigest = proposalState.Draft.Digest
				res.DraftDigest = proposalState.Draft.Digest
				if len(proposalState.Draft.Blockers) > 0 {
					unresolved, remaining := v2LifecyclePendingBlockers(proposalState.Draft, choices)
					if len(unresolved) > 0 || len(remaining) > 0 {
						blockers := remaining
						if len(blockers) == 0 {
							blockers = proposalState.Draft.Blockers
						}
						held, holdErr := d.v2HoldLifecycle(id, "unresolved-questions", nil, unresolved, blockers, eligible, at)
						if holdErr != nil {
							return res, holdErr
						}
						return held, nil
					}
				}
			}
			freezeID := v2LifecycleEventID("freeze", id, res.DraftDigest)
			freezeEv, evErr := v2LifecycleEvent(d, "freeze", freezeID, at, map[string]string{"draft": res.DraftDigest})
			if evErr != nil {
				return res, evErr
			}
			frozen, _, freezeErr := d.FreezeProposal(ctx, id, freezeEv, choices, resolver)
			if freezeErr != nil {
				var unresolved []string
				for _, question := range discoveryState.Result.Unresolved {
					unresolved = append(unresolved, question.ID)
				}
				held, holdErr := d.v2HoldLifecycle(id, "unresolved-questions", nil, unresolved, []string{"freeze-blocked"}, eligible, at)
				if holdErr != nil {
					return res, errors.Join(freezeErr, holdErr)
				}
				return held, freezeErr
			}
			res.Action, res.Changed = "frozen", true
			res.FrozenDigest, res.ProposalDigest, res.DraftDigest = frozen.Digest, frozen.DraftDigest, frozen.DraftDigest
			continue
		case V2StageScopeReview:
			proposalState, psErr := d.ProposalStatus(id)
			if psErr != nil {
				return res, psErr
			}
			if proposalState.Frozen.Digest == "" || !proposalState.Frozen.Sealed() {
				return d.v2HoldLifecycle(id, "missing-input", []string{"frozen-proposal"}, nil, nil, eligible, at)
			}
			res.FrozenDigest = proposalState.Frozen.Digest
			res.ProposalDigest = proposalState.Draft.Digest
			record, scopeErr := d.CurrentOrderV2Scope(id)
			if scopeErr != nil {
				scopeState, stateErr := d.V2ScopeState(id)
				if stateErr != nil {
					return res, stateErr
				}
				if !scopeState.Current.Seal.IsZero() && scopeState.Current.FrozenDigest == proposalState.Frozen.Digest {
					// An existing scope that no longer verifies (changed
					// trial.md, profile, policy or discovery) blocks approval;
					// it is never silently rebuilt into a fresh authorization.
					held, holdErr := d.v2HoldLifecycle(id, "scope-blocked", nil, nil, []string{"sealed-scope"}, eligible, at)
					if holdErr != nil {
						return res, errors.Join(scopeErr, holdErr)
					}
					return held, scopeErr
				}
				scopeID := v2LifecycleEventID("scope-build", id, proposalState.Frozen.Digest)
				scopeEv, evErr := v2LifecycleEvent(d, v2OrderScopeAction, scopeID, at, map[string]string{"frozen": proposalState.Frozen.Digest})
				if evErr != nil {
					return res, evErr
				}
				built, _, buildErr := d.BuildOrderV2Scope(ctx, id, scopeEv)
				if buildErr != nil {
					held, holdErr := d.v2HoldLifecycle(id, "scope-blocked", nil, nil, []string{"scope"}, eligible, at)
					if holdErr != nil {
						return res, errors.Join(buildErr, holdErr)
					}
					return held, buildErr
				}
				record = built
				res.Action, res.Changed = "scope_built", true
			}
			res.Stage = V2StageScopeReview
			res.ScopeSeal = record.Seal.Digest
			res.ScopeBlob = record.Blob
			res.TrialInstructionsDigest = record.TrialInstructionsDigest
			if opts.RouteScope && opts.Authority != nil {
				if d.lifecycleScopeRouted(id, record) {
					if res.Action == "" {
						res.Action = "waiting"
					}
					return res, nil
				}
				routeID := v2LifecycleEventID("route-scope", id, proposalState.Frozen.Digest, record.Seal.Digest)
				routeEv, evErr := v2LifecycleEvent(d, v2DecisionRoutes, routeID, at, map[string]string{"scope": record.Seal.Digest})
				if evErr != nil {
					return res, evErr
				}
				route, routeErr := d.V2Route(ctx, opts.Authority, id, routeEv, V2DecisionTarget{Purpose: chat.V2DecisionScope})
				if routeErr != nil {
					held, holdErr := d.v2HoldLifecycle(id, "unroutable", nil, nil, []string{"scope-owners"}, eligible, at)
					if holdErr != nil {
						return res, errors.Join(routeErr, holdErr)
					}
					return held, routeErr
				}
				res.Route = &route
				res.Routed = true
				res.Action, res.Changed = "scope_routed", true
				return res, nil
			}
			if res.Action == "" {
				res.Action = "scope_ready"
			} else if res.Action == "scope_built" {
				res.Action = "scope_ready"
			}
			return res, nil
		default:
			res.Action = "waiting"
			return res, nil
		}
	}
	return res, errors.New("V2 lifecycle planning exceeded its transition bound")
}

// PublishDiscoveryDraftForLifecycle publishes the discovery draft with a
// deterministic event identity derived from the recorded state.
func (d *V2Desk) PublishDiscoveryDraftForLifecycle(ctx context.Context, id string, planner V2DiscoveryDraftPlanner, at time.Time, orderRevision uint64, state V2DiscoveryState) (V2DiscoveryDraft, V2Receipt, error) {
	var draft V2DiscoveryDraft
	var receipt V2Receipt
	eventID := v2LifecycleEventID("draft", id, fmt.Sprint(orderRevision), state.Result.Digest)
	ev, err := v2LifecycleEvent(d, "draft", eventID, at, map[string]string{"discovery": state.Result.Digest})
	if err != nil {
		return draft, receipt, err
	}
	return d.PublishDiscoveryDraft(ctx, id, ev, planner)
}

func lifecycleDiscoveryOptions(profile OrderV2Profile, opts V2DiscoveryOptions) (V2DiscoveryOptions, error) {
	if len(opts.Roots) == 0 {
		opts.Roots = map[string][]string{}
		for name, repo := range profile.Repositories {
			opts.Roots[name] = slices.Clone(repo.Read)
		}
		return opts, nil
	}
	for name, roots := range opts.Roots {
		repo, ok := profile.Repositories[name]
		if !ok {
			return V2DiscoveryOptions{}, fmt.Errorf("V2 discovery roots name unenrolled repository %q", name)
		}
		for _, root := range roots {
			allowed := false
			for _, approved := range repo.Read {
				if root == approved || strings.HasPrefix(root, approved+"/") {
					allowed = true
					break
				}
			}
			if !allowed {
				return V2DiscoveryOptions{}, fmt.Errorf("V2 discovery root %q for %q is outside the profile read roots", root, name)
			}
		}
	}
	for name := range opts.Roots {
		if _, ok := profile.Repositories[name]; !ok {
			return V2DiscoveryOptions{}, fmt.Errorf("V2 discovery roots name unknown repository %q", name)
		}
	}
	for name := range opts.Exclude {
		if _, ok := profile.Repositories[name]; !ok {
			return V2DiscoveryOptions{}, fmt.Errorf("V2 discovery exclusions name unknown repository %q", name)
		}
	}
	for name := range opts.Mirrors {
		if _, ok := profile.Repositories[name]; !ok {
			return V2DiscoveryOptions{}, fmt.Errorf("V2 discovery mirror names unknown repository %q", name)
		}
	}
	return opts, nil
}

func lifecyclePlanningUsage(planner V2LifecyclePlanner) []V2PlanningUsage {
	if reporter, ok := planner.(V2DiscoveryUsageReporter); ok {
		return appendPlanningUsage(nil, reporter.PlanningUsage())
	}
	return nil
}

// v2LifecyclePendingBlockers separates unresolved owner questions (or missing
// resolution blockers) from other proposal blockers. Questions that have a
// valid stored owner choice are considered resolved; FreezeProposal recompiles
// with those choices to prove the draft is otherwise complete.
func v2LifecyclePendingBlockers(draft spec.V2Draft, choices map[string]string) ([]string, []string) {
	questions := map[string]spec.V2Question{}
	for _, q := range draft.Questions {
		questions[q.ID] = q
	}
	validChoice := func(id string) bool {
		q, ok := questions[id]
		if !ok {
			return false
		}
		choice := choices[id]
		return choice != "" && slices.Contains(q.Choices, choice)
	}
	var unresolved []string
	seen := map[string]bool{}
	add := func(id string) {
		if id == "" || seen[id] || validChoice(id) {
			return
		}
		seen[id] = true
		unresolved = append(unresolved, id)
	}
	for _, id := range draft.EvidenceUnresolved {
		if _, ok := questions[id]; !ok {
			add(id)
		}
	}
	for _, q := range draft.Questions {
		add(q.ID)
	}
	var remaining []string
	for _, blocker := range draft.Blockers {
		switch {
		case strings.HasSuffix(blocker, ": resolution required"):
			id := strings.TrimSuffix(blocker, ": resolution required")
			if validChoice(id) {
				continue
			}
			add(id)
		case strings.HasPrefix(blocker, "discovery question ") && strings.HasSuffix(blocker, ": missing resolution"):
			id := strings.TrimSuffix(strings.TrimPrefix(blocker, "discovery question "), ": missing resolution")
			if validChoice(id) {
				continue
			}
			add(id)
		default:
			remaining = append(remaining, blocker)
		}
	}
	slices.Sort(unresolved)
	unresolved = slices.Compact(unresolved)
	slices.Sort(remaining)
	remaining = slices.Compact(remaining)
	return unresolved, remaining
}

// recordProposalUsage stores signed planning usage with the proposal state
// while preserving the restart-recovery revision invariant.
func (d *V2Desk) recordProposalUsage(id string, at time.Time, orderRevision uint64, draftDigest string, usage []V2PlanningUsage) error {
	evID := v2LifecycleEventID("plan-usage", id, fmt.Sprint(orderRevision), draftDigest, digestOf(usage))
	ev, err := v2LifecycleEvent(d, "plan_usage", evID, at, map[string]string{"draft": draftDigest})
	if err != nil {
		return err
	}
	_, err = d.Update(id, ev, func(order *V2Order) (string, error) {
		var state V2ProposalState
		if unitErr := order.Unit(v2ProposalUnit, &state); unitErr != nil {
			return "", errors.New("V2 order has no proposal state")
		}
		if state.Draft.Digest != draftDigest {
			return "", errors.New("V2 proposal changed before usage was recorded")
		}
		state.Usage = appendPlanningUsage(state.Usage, usage)
		state.OrderRevision = order.Revision
		if putErr := order.PutUnit(v2ProposalUnit, state); putErr != nil {
			return "", putErr
		}
		return "usage", nil
	})
	return err
}

// ── production pinned program adapter ───────────────────────────────────────

// V2PlanningProgramRequest is the trusted JSON input given to the profile-
// pinned lifecycle program. Source text is untrusted data and reaches the
// program only through the materialized projection files and the bounded
// discovery/planner context.
type V2PlanningProgramRequest struct {
	Schema     string                  `json:"schema"`
	Mode       string                  `json:"mode"`
	Order      string                  `json:"order,omitempty"`
	Input      *V2DiscoveryInput       `json:"input,omitempty"`
	Discovery  *V2DiscoveryResult      `json:"discovery,omitempty"`
	Context    *V2PlannerContext       `json:"context,omitempty"`
	SourceRoot string                  `json:"source_root,omitempty"`
	Sources    []V2PlanningSourceEntry `json:"sources,omitempty"`
	// GrantPath and GrantDigest name the coordinator-signed planning grant
	// written into the guest before the program starts. The gateway reads the
	// grant, verifies its signature and issues a capability bound to the exact
	// order/stage/request digest.
	GrantPath   string `json:"grant_path,omitempty"`
	GrantDigest string `json:"grant_digest,omitempty"`
}

// V2PlanningSourceEntry is one materialized projection file entry.
type V2PlanningSourceEntry struct {
	Repository string `json:"repository"`
	Path       string `json:"path"`
	Digest     string `json:"digest"`
	Size       int64  `json:"size"`
}

type v2PlanningSourceFile struct {
	repository, path string
	data             []byte
}

// V2ProgramPlanner implements V2LifecyclePlanner by running the profile-pinned
// lifecycle program in a fresh guarded planning guest with U9 planning
// reservation, first-use admission, metering and cleanup confirmation.
type V2ProgramPlanner struct {
	desk     *V2Desk
	profile  OrderV2Profile
	provider V2GuardedProvider
	guard    *V2CreateGuard
	program  OrderProgram
	meter    func(ctx context.Context, desk *V2Desk, orderID, effectID, lease, cubeID string, run func(context.Context) error) (OrderUsage, error)
	now      func() time.Time

	mu    sync.Mutex
	usage []V2PlanningUsage
}

// NewV2ProgramPlanner builds the production adapter around an already-guarded
// provider. Every call verifies the profile's pinned planning program digest
// before running it.
func NewV2ProgramPlanner(desk *V2Desk, profile OrderV2Profile, provider V2GuardedProvider) (*V2ProgramPlanner, error) {
	if desk == nil || provider == nil {
		return nil, errors.New("V2 planning program requires a desk and guarded provider")
	}
	if err := profile.Validate(); err != nil {
		return nil, fmt.Errorf("V2 profile: %w", err)
	}
	if desk.profile == nil || desk.profile.Digest() != profile.Digest() {
		return nil, errors.New("V2 planning program profile differs from the coordinator desk profile")
	}
	if err := profile.Programs.Planning.pinnedProgram(); err != nil {
		return nil, fmt.Errorf("V2 planning program pin: %w", err)
	}
	guard, err := v2CreateGuardFor(provider)
	if err != nil {
		return nil, err
	}
	p := &V2ProgramPlanner{
		desk: desk, profile: profile, provider: provider, guard: guard,
		program: profile.Programs.Planning.program(),
		now:     func() time.Time { return desk.Now() },
	}
	p.meter = func(ctx context.Context, desk *V2Desk, orderID, effectID, lease, _ string, run func(context.Context) error) (OrderUsage, error) {
		return desk.policy.Runtime.MeterAdmitted(ctx, desk, orderID, effectID, lease, run)
	}
	return p, nil
}

// NewV2ProductionLifecyclePlanner builds the shipped Cube-backed adapter from
// the worker configuration and the validated desk profile.
func NewV2ProductionLifecyclePlanner(cfg Config, desk *V2Desk) (*V2ProgramPlanner, error) {
	if desk == nil || desk.profile == nil {
		return nil, errors.New("V2 production lifecycle planner requires the configured profile")
	}
	profile, err := desk.V2Profile()
	if err != nil {
		return nil, err
	}
	raw, err := cube.New(cfg.Cube)
	if err != nil {
		return nil, errors.New("V2 planning requires a reachable Cube provider")
	}
	guard := NewV2CreateGuard()
	guarded, err := NewV2GuardedProvider(raw, guard)
	if err != nil {
		return nil, err
	}
	return NewV2ProgramPlanner(desk, profile, guarded)
}

// PlanningUsage returns the signed usage records gathered by this adapter.
func (p *V2ProgramPlanner) PlanningUsage() []V2PlanningUsage {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.usage)
}

func (p *V2ProgramPlanner) recordUsage(effectID, stage, status string, usage OrderUsage, settled int64) {
	entry := V2PlanningUsage{EffectID: effectID, Stage: stage, Status: status, SettledMicros: settled, At: p.now().UTC()}
	if len(usage.Completion.Signature) > 0 {
		entry.UsageDigest = digestOf(usage)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.usage {
		if p.usage[i].EffectID == effectID {
			p.usage[i] = entry
			return
		}
	}
	p.usage = appendPlanningUsage(p.usage, []V2PlanningUsage{entry})
}

func v2PlanningEffectID(stage, orderID, binding string) string {
	sum := strings.TrimPrefix(digestOf([]string{"esf/order/planning/effect/v2", stage, orderID, binding}), "sha256:")
	return stage + "-" + sum[:20]
}

func (p *V2ProgramPlanner) writeSources(ctx context.Context, sb sandbox.Sandbox, files []v2PlanningSourceFile) error {
	for _, file := range files {
		full := path.Join(v2PlanningProgramSourceRoot, file.repository, file.path)
		if !strings.HasPrefix(full, v2PlanningProgramSourceRoot+"/") {
			return errors.New("V2 planning source path escapes the projection root")
		}
		if err := sb.WriteFile(ctx, full, file.data); err != nil {
			return err
		}
	}
	return nil
}

func (p *V2ProgramPlanner) runProgram(ctx context.Context, sb sandbox.Sandbox, request V2PlanningProgramRequest) ([]byte, error) {
	if err := p.program.verify(ctx, sb); err != nil {
		return nil, err
	}
	raw, err := jsonMarshalBounded(request, v2PlanningProgramMaxInput)
	if err != nil {
		return nil, err
	}
	const inputFile = "/workspace/.esf-input.json"
	if err = sb.WriteFile(ctx, inputFile, raw); err != nil {
		return nil, err
	}
	ex, err := sb.Execute(ctx, sandbox.Command{Argv: []string{p.program.Path}, StdinPath: inputFile, Dir: "/workspace"})
	if err != nil {
		return nil, err
	}
	if !ex.Succeeded() {
		return nil, errors.New("V2 planning program failed")
	}
	out := []byte(ex.Stdout)
	if len(out) == 0 || len(out) > v2PlanningProgramMaxOutput {
		return nil, errors.New("V2 planning program output is empty or oversized")
	}
	return out, nil
}

func (p *V2ProgramPlanner) cleanupGuest(ctx context.Context, sb sandbox.Sandbox) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	if err := p.provider.Destroy(cleanupCtx, sb.ID()); err != nil {
		return errors.Join(errors.New("V2 planning guest cleanup failed"), err)
	}
	live, err := p.provider.List(cleanupCtx)
	if err != nil {
		return errors.Join(errors.New("V2 planning guest cleanup could not be confirmed"), err)
	}
	for _, info := range live {
		if info.ID == sb.ID() {
			return errors.New("V2 planning guest cleanup is unconfirmed")
		}
	}
	return nil
}

func (p *V2ProgramPlanner) execute(ctx context.Context, orderID, stage, binding string, request V2PlanningProgramRequest, sources []v2PlanningSourceFile) ([]byte, error) {
	if _, err := p.desk.V2Profile(); err != nil {
		return nil, err
	}
	if p.profile.Programs.Planning.program() != p.program {
		return nil, errors.New("V2 planning program pin differs from the profile")
	}
	if err := p.profile.Programs.Planning.pinnedProgram(); err != nil {
		return nil, err
	}
	caps, err := p.desk.ActivationCapabilities()
	if err != nil {
		return nil, err
	}
	if err = caps.Require(V2CapabilityPlanning); err != nil {
		return nil, err
	}
	spec, err := p.profile.PlanningGuestSpec()
	if err != nil {
		return nil, err
	}
	effectID := v2PlanningEffectID(stage, orderID, binding)
	lease := effectID
	if existing, rerr := p.desk.Reservation(orderID, effectID); rerr == nil {
		if existing.Status == V2ReservationSettled {
			return nil, errors.New("V2 planning effect already settled; recover the recorded result from the journal")
		}
		if existing.Status != V2ReservationOpen {
			return nil, errors.New("V2 planning effect is not open")
		}
		if claim, cerr := p.desk.FirstUseStatus(orderID, V2ClaimCreation, effectID); cerr == nil && claim.EffectID != "" {
			return nil, errors.New("V2 planning guest already claimed; reconcile before retry")
		}
	} else if !errors.Is(rerr, errV2UnknownEffect) {
		return nil, rerr
	}
	policy, err := p.desk.BudgetPolicy()
	if err != nil {
		return nil, err
	}
	micros := p.desk.profilePlanningMicros(p.profile)
	if _, err = p.desk.ReservePlanning(V2ReserveRequest{
		Order: orderID, EffectID: effectID, Phase: V2PhasePlanning, Lease: lease,
		Account: policy.Account, Principal: "coordinator", Micros: micros, At: p.now(),
	}); err != nil {
		return nil, err
	}
	spec.Metadata = map[string]string{
		v2MetadataOrigin: v2OriginV2, v2MetadataOrder: orderID, v2MetadataEffect: effectID,
		v2MetadataPurpose: V2PhasePlanning,
	}
	adapter := V2CreationAdapter{Provider: p.provider, Authority: p.desk, Guard: p.guard, Account: policy.Account, Now: p.now}
	sb, err := p.desk.OpenPlanningGuest(ctx, adapter, orderID, effectID, lease, spec)
	if err != nil {
		p.recordUsage(effectID, stage, "held", OrderUsage{}, 0)
		return nil, err
	}
	grant, err := p.v2PlanningGrant(orderID, stage, binding)
	if err != nil {
		_ = p.cleanupGuest(ctx, sb)
		p.recordUsage(effectID, stage, "held", OrderUsage{}, 0)
		return nil, err
	}
	grantRaw, err := json.Marshal(grant)
	if err != nil || len(grantRaw) == 0 || len(grantRaw) > v2PlanningGrantMaxBytes {
		_ = p.cleanupGuest(ctx, sb)
		p.recordUsage(effectID, stage, "held", OrderUsage{}, 0)
		return nil, errors.New("V2 planning grant exceeds its bound")
	}
	grantDigest := digestOfBytes(grantRaw)
	var output []byte
	run := func(runCtx context.Context) error {
		if err := writeV2PlanningGrant(runCtx, sb, grantRaw, grantDigest); err != nil {
			return err
		}
		if err := p.writeSources(runCtx, sb, sources); err != nil {
			return err
		}
		request.GrantPath = V2PlanningGrantPath
		request.GrantDigest = grantDigest
		out, err := p.runProgram(runCtx, sb, request)
		if err != nil {
			return err
		}
		output = out
		return nil
	}
	usage, meterErr := p.meter(ctx, p.desk, orderID, effectID, lease, sb.ID(), run)
	status, settled := "held", int64(0)
	var settledReservation V2Reservation
	if reservation, rerr := p.desk.Reservation(orderID, effectID); rerr == nil && reservation.Status == V2ReservationSettled {
		settledReservation = reservation
		status, settled = "settled", reservation.SettledMicros
	}
	p.recordUsage(effectID, stage, status, usage, settled)
	cleanupErr := p.cleanupGuest(ctx, sb)
	if meterErr != nil {
		return nil, errors.Join(meterErr, cleanupErr)
	}
	if cleanupErr != nil {
		return nil, cleanupErr
	}
	if status != "settled" || len(usage.Completion.Signature) == 0 || len(usage.Reservation.Signature) == 0 {
		return nil, errors.New("V2 planning usage was not settled by a signed final measurement")
	}
	if err := p.desk.policy.Runtime.VerifyUsage(usage, sb.ID(), lease, p.desk.policy.Runtime.Model, settledReservation.Micros); err != nil {
		return nil, fmt.Errorf("V2 planning signed usage rejected: %w", err)
	}
	if len(output) == 0 {
		return nil, errors.New("V2 planning program produced no result")
	}
	return output, nil
}

// v2PlanningGrant builds and signs the short-lived grant for one planning stage.
func (p *V2ProgramPlanner) v2PlanningGrant(orderID, stage, requestDigest string) (V2PlanningGrant, error) {
	var grant V2PlanningGrant
	if p == nil || p.desk == nil || len(p.desk.journal.key) != ed25519.PrivateKeySize {
		return grant, errors.New("V2 planning grant requires the coordinator signing key")
	}
	if !orderName.MatchString(orderID) || !v2PlanningStageValid(stage) || !evidenceDigestShapePattern.MatchString(requestDigest) {
		return grant, errors.New("V2 planning grant identity is incomplete")
	}
	now := p.now().UTC()
	lifetime := time.Duration(p.profile.Trial.TimeoutSeconds) * time.Second
	if lifetime < time.Second || lifetime > v2PlanningGrantMaxLifetime {
		lifetime = v2PlanningGrantMaxLifetime
	}
	grant = V2PlanningGrant{
		Schema: V2PlanningGrantSchema, Version: V2PlanningGrantVersion,
		Project: p.desk.policy.Project, Order: orderID, Stage: stage,
		RequestDigest: requestDigest, Model: p.desk.policy.Runtime.Model,
		IssuedAt: now, ExpiresAt: now.Add(lifetime),
	}
	if err := SignV2PlanningGrant(&grant, p.desk.journal.key); err != nil {
		return V2PlanningGrant{}, err
	}
	return grant, nil
}

// writeV2PlanningGrant writes the signed grant at the fixed planning grant
// path and verifies the exact bytes are readable back. A missing or tampered
// grant refuses the planning program before it can present anything.
func writeV2PlanningGrant(ctx context.Context, sb sandbox.Sandbox, raw []byte, digest string) error {
	if sb == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("V2 planning grant requires a live planning guest")
	}
	if len(raw) == 0 || len(raw) > v2PlanningGrantMaxBytes || digestOfBytes(raw) != digest || !evidenceDigestShapePattern.MatchString(digest) {
		return errors.New("V2 planning grant bytes do not match their digest")
	}
	var grant V2PlanningGrant
	if err := decodeOrder(raw, &grant); err != nil {
		return errors.New("V2 planning grant is malformed")
	}
	if err := grant.validate(); err != nil {
		return err
	}
	if err := sb.WriteFile(ctx, V2PlanningGrantPath, raw); err != nil {
		return fmt.Errorf("write V2 planning grant: %w", err)
	}
	got, err := sb.ReadFile(ctx, V2PlanningGrantPath)
	if err != nil || digestOfBytes(got) != digest {
		return errors.New("planning guest did not retain the exact signed grant")
	}
	return nil
}

// Discover runs the pinned program in discover mode over the materialized
// projection and strictly decodes its bounded proposal output.
func (p *V2ProgramPlanner) Discover(ctx context.Context, in V2DiscoveryInput, sources []*V2DiscoverySource) (V2DiscoveryProposal, error) {
	var proposal V2DiscoveryProposal
	var files []v2PlanningSourceFile
	entries := []V2PlanningSourceEntry{}
	total := int64(0)
	for _, view := range sources {
		if view == nil {
			return proposal, errors.New("V2 discovery projection is missing")
		}
		for _, entry := range view.Files() {
			data, err := view.proj.Read(entry.Path)
			if err != nil {
				return proposal, err
			}
			total += int64(len(data))
			if total > v2PlanningProjectionMaxBytes {
				return proposal, errors.New("V2 planning projection exceeds the byte bound")
			}
			files = append(files, v2PlanningSourceFile{repository: view.Repository, path: entry.Path, data: data})
			entries = append(entries, V2PlanningSourceEntry{Repository: view.Repository, Path: entry.Path, Digest: entry.Digest, Size: int64(len(data))})
		}
	}
	request := V2PlanningProgramRequest{
		Schema: v2PlanningProgramSchema, Mode: v2PlanningProgramModeDiscover,
		Order: in.Order, Input: &in, SourceRoot: v2PlanningProgramSourceRoot, Sources: entries,
	}
	out, err := p.execute(ctx, in.Order, v2PlanningProgramModeDiscover, in.InputDigest, request, files)
	if err != nil {
		return proposal, err
	}
	if err = decodeOrder(out, &proposal); err != nil {
		return V2DiscoveryProposal{}, fmt.Errorf("invalid V2 planning program discovery output: %w", err)
	}
	return proposal, nil
}

// Draft runs the pinned program in draft mode over the sealed discovery result.
func (p *V2ProgramPlanner) Draft(ctx context.Context, result V2DiscoveryResult) (V2DiscoveryDraft, error) {
	var draft V2DiscoveryDraft
	if !result.Sealed() {
		return draft, errors.New("V2 discovery draft requires sealed discovery evidence")
	}
	request := V2PlanningProgramRequest{
		Schema: v2PlanningProgramSchema, Mode: v2PlanningProgramModeDraft,
		Order: result.Order, Discovery: &result,
	}
	out, err := p.execute(ctx, result.Order, v2PlanningProgramModeDraft, result.Digest, request, nil)
	if err != nil {
		return draft, err
	}
	if err = decodeOrder(out, &draft); err != nil {
		return V2DiscoveryDraft{}, fmt.Errorf("invalid V2 planning program draft output: %w", err)
	}
	return draft, nil
}

// Propose runs the pinned program in propose mode over the bounded planner
// context and strictly decodes its spec.V2Proposal output.
func (p *V2ProgramPlanner) Propose(ctx context.Context, orderID string, in V2PlannerContext) (spec.V2Proposal, error) {
	var proposal spec.V2Proposal
	if !orderName.MatchString(orderID) {
		return proposal, errors.New("invalid V2 proposal order")
	}
	request := V2PlanningProgramRequest{
		Schema: v2PlanningProgramSchema, Mode: v2PlanningProgramModePropose,
		Order: orderID, Context: &in,
	}
	out, err := p.execute(ctx, orderID, v2PlanningProgramModePropose, digestOf(in), request, nil)
	if err != nil {
		return proposal, err
	}
	if err = decodeOrder(out, &proposal); err != nil {
		return spec.V2Proposal{}, fmt.Errorf("invalid V2 planning program proposal output: %w", err)
	}
	return proposal, nil
}

// jsonMarshalBounded encodes one bounded request without accepting oversized
// documents.
func jsonMarshalBounded(v any, limit int) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw) > limit {
		return nil, errors.New("V2 planning request is empty or oversized")
	}
	return raw, nil
}

// V2FlowLifecycleRequest names one coordinator lifecycle advance.
type V2FlowLifecycleRequest struct {
	Order string    `json:"order"`
	Seed  string    `json:"seed,omitempty"`
	At    time.Time `json:"at"`
}

// V2FlowLifecycleResult reports the compact lifecycle outcome.
type V2FlowLifecycleResult struct {
	Order     string `json:"order"`
	Stage     string `json:"stage"`
	Action    string `json:"action"`
	Changed   bool   `json:"changed,omitempty"`
	Held      bool   `json:"held,omitempty"`
	ScopeSeal string `json:"scope_seal,omitempty"`
	Grant     string `json:"grant,omitempty"`
	// Decision lifecycle outcomes (U8).
	PackageReview bool     `json:"package_review,omitempty"`
	TrialsPending bool     `json:"trials_pending,omitempty"`
	PendingTriage []string `json:"pending_triage,omitempty"`
	Rework        bool     `json:"rework,omitempty"`
}

// V2FlowLifecycle is the coordinator activity that advances Intake/Draft/
// ScopeReview. A legacy desk without a profile leaves the stage untouched.
func (a *V2FlowActivities) V2FlowLifecycle(ctx context.Context, req V2FlowLifecycleRequest) (V2FlowLifecycleResult, error) {
	result := V2FlowLifecycleResult{Order: req.Order, Action: "waiting"}
	if a.Desk == nil {
		return result, errV2FlowUnavailable
	}
	if !a.Desk.hasV2Profile() {
		order, _, err := a.Desk.Load(req.Order)
		if err != nil {
			return result, errV2FlowUnavailable
		}
		result.Stage = order.Stage
		return result, nil
	}
	caps, err := a.Desk.ActivationCapabilities()
	if err != nil {
		return result, errV2FlowUnavailable
	}
	if err = caps.Require(V2CapabilityPlanning); err != nil {
		return result, err
	}
	at := req.At.UTC()
	if at.IsZero() {
		return result, errV2FlowUnavailable
	}
	order, _, loadErr := a.Desk.Load(req.Order)
	if loadErr != nil {
		return result, errV2FlowUnavailable
	}
	if !oneOf(order.Stage, V2StageIntake, V2StageDraft, V2StageScopeReview) {
		if err = caps.Require(V2CapabilityDecision); err != nil {
			return result, err
		}
		out, decisionErr := a.advanceDecisionLifecycle(ctx, req, at)
		if decisionErr != nil {
			return result, decisionErr
		}
		result = out
		return result, nil
	}
	if a.Lifecycle == nil {
		return result, fmt.Errorf("%w: planning lifecycle program is not configured", ErrV2LifecycleUnavailable)
	}
	superseded, superErr := a.Desk.v2RetireSupersededCandidate(req.Order, "replan-scope", at)
	if superErr != nil {
		return result, superErr
	}
	out, err := a.Desk.PlanV2Order(ctx, req.Order, a.Lifecycle, V2LifecycleOptions{
		Authority: a.Gates, RouteScope: a.Gates != nil, At: at,
	})
	if err != nil {
		return result, err
	}
	result.Order, result.Stage, result.Action = out.Order, out.Stage, out.Action
	result.Changed, result.Held = out.Changed || superseded, out.Action == "held"
	result.ScopeSeal, result.Grant = out.ScopeSeal, out.Grant
	return result, nil
}

var _ V2LifecyclePlanner = (*V2ProgramPlanner)(nil)
