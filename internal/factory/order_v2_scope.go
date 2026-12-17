package factory

// Coordinator-built, sealed V2 evidence scope (KTD4). The evidence scope is the
// exact review subject qualification, trial launch and package acceptance
// resolve. It binds the frozen proposal and sealed envelope, discovery
// evidence, profile pins, check bindings, limits, phases, required files, trial
// assignments and the exact operator-approved trial.md bytes.

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/spec"
)

const (
	v2OrderScopeUnit        = "order_v2_scope"
	v2OrderScopeStateSchema = "esf/order/scope/state/v2"
	v2OrderScopeAction      = "scope_build"
)

var v2OrderScopeBuilderFiles = []string{"sbom.json", "provenance.json", "reproduction.json", "runbook.md", "rollback.md"}

// V2OrderV2ScopeRecord is one immutable sealed scope revision. Every record is
// retained in ScopeState.History when a newer revision supersedes it.
type V2OrderV2ScopeRecord struct {
	Schema                  string                `json:"schema"`
	Order                   string                `json:"order"`
	Revision                uint64                `json:"revision"`
	FrozenDigest            string                `json:"frozen_digest"`
	EnvelopeDigest          string                `json:"envelope_digest"`
	EvidenceDigest          string                `json:"evidence_digest"`
	DraftDigest             string                `json:"draft_digest"`
	PolicyDigest            string                `json:"policy_digest"`
	ProfileDigest           string                `json:"profile_digest"`
	ContextDigest           string                `json:"context_digest"`
	TrialInstructionsDigest string                `json:"trial_instructions_digest"`
	Scope                   evidence.OrderV2Scope `json:"scope"`
	Seal                    evidence.OrderSeal    `json:"seal"`
	Blob                    string                `json:"blob"`
	BuiltAt                 time.Time             `json:"built_at"`
	// DiscoveryInputs are the exact contribution IDs covered by the sealed
	// discovery result the authorized scope was derived from. Later feedback
	// contributions are kept outside that evidence until a new discovery runs.
	DiscoveryInputs []string `json:"discovery_inputs"`
	// DiscoveryInputsBound distinguishes an explicitly empty membership set
	// from records written before the membership was recorded.
	DiscoveryInputsBound bool `json:"discovery_inputs_bound,omitempty"`
}

// V2OrderV2ScopeState holds the current signed scope and immutable prior
// revisions for audit. Only Current may authorize new work.
type V2OrderV2ScopeState struct {
	Schema  string                 `json:"schema"`
	Current V2OrderV2ScopeRecord   `json:"current,omitempty"`
	History []V2OrderV2ScopeRecord `json:"history,omitempty"`
}

// V2ScopeState returns the stored scope state for an order.
func (d *V2Desk) V2ScopeState(id string) (V2OrderV2ScopeState, error) {
	var state V2OrderV2ScopeState
	order, _, err := d.Load(id)
	if err != nil {
		return state, err
	}
	if err = order.Unit(v2OrderScopeUnit, &state); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return V2OrderV2ScopeState{}, nil
		}
		return V2OrderV2ScopeState{}, err
	}
	return state, nil
}

// v2ScopeContextDigest binds every input the scope was derived from, including
// the profile digest. A changed profile, proposal, envelope or discovery
// evidence therefore cannot satisfy an old sealed scope.
func v2ScopeContextDigest(profileDigest, policyDigest, orderID string, orderRevision, generation uint64, env spec.V2Envelope, frozen spec.V2Frozen, discoveryDigest, draftDigest, trialDigest string) string {
	return digestOf(struct {
		Profile, Policy, Envelope, Frozen, Discovery, Draft, Trial string
		Order                                                      string
		Revision, Generation                                       uint64
	}{
		profileDigest, policyDigest, env.Digest, frozen.Digest, discoveryDigest, draftDigest, trialDigest,
		orderID, orderRevision, generation,
	})
}

func v2ScopeObligationID(example, task string, multi bool) string {
	if !multi {
		return example
	}
	id := example + "-" + task
	if len(id) <= 96 {
		return id
	}
	sum := strings.TrimPrefix(digestOf([]string{example, task}), "sha256:")
	return id[:40] + "-" + sum[:20]
}

func v2ScopeCheckFamilyKind(profile OrderV2Profile, family spec.V2CheckFamily, binding spec.V2CheckBinding) string {
	if binding.ManualRole != "" || family.Manual {
		return evidence.OrderV2FamilyManual
	}
	if cf, ok := profile.CheckFamilies[binding.Family]; ok && cf.Visible {
		return evidence.OrderV2FamilyVisible
	}
	return evidence.OrderV2FamilyProgrammatic
}

// BuildOrderV2Scope derives, validates, seals and records the evidence scope
// for the order's current frozen proposal. It reads the exact approved trial.md
// bytes from the profile and refuses a missing, changed or oversized document.
// A new scope revision is appended to immutable history and retires old grants.
func (d *V2Desk) BuildOrderV2Scope(ctx context.Context, id string, ev V2Event) (V2OrderV2ScopeRecord, V2Receipt, error) {
	var record V2OrderV2ScopeRecord
	var receipt V2Receipt
	if ctx == nil {
		return record, receipt, errors.New("V2 scope build requires a context")
	}
	if len(d.journal.key) != ed25519.PrivateKeySize {
		return record, receipt, errors.New("V2 scope build requires the coordinator signing key")
	}
	if err := ev.Validate(); err != nil {
		return record, receipt, err
	}
	if ev.Project != d.policy.Project || ev.Action != v2OrderScopeAction {
		return record, receipt, errors.New("invalid V2 scope build event")
	}
	profile, err := d.V2Profile()
	if err != nil {
		return record, receipt, err
	}
	env, err := d.V2Envelope()
	if err != nil {
		return record, receipt, err
	}
	order, _, err := d.Load(id)
	if err != nil {
		return record, receipt, err
	}
	if order.Stage != V2StageScopeReview {
		return record, receipt, errors.New("V2 scope can only be built after the frozen proposal reaches scope review")
	}
	proposal, err := d.ProposalStatus(id)
	if err != nil {
		return record, receipt, err
	}
	if proposal.Frozen.Digest == "" || !proposal.Frozen.Sealed() || proposal.Draft.Digest == "" || !proposal.Draft.Sealed() {
		return record, receipt, errors.New("V2 order has no sealed frozen proposal")
	}
	if !proposal.Envelope.Sealed() || proposal.Envelope.Digest != env.Digest ||
		proposal.Frozen.EnvelopeDigest != env.Digest || proposal.Frozen.DraftDigest != proposal.Draft.Digest {
		return record, receipt, errors.New("stored V2 envelope or proposal binding changed")
	}
	state, sealedEvidence, discoveryInputs, err := d.v2CurrentDiscoveryForInputs(order)
	if err != nil {
		return record, receipt, err
	}
	if state.Result.Digest != proposal.Frozen.EvidenceDigest {
		return record, receipt, ErrV2DiscoverySuperseded
	}
	// Post-discovery validation: the shared contract must accept the envelope
	// against the sealed discovery evidence before any scope is sealed.
	if err = d.validateV2Envelope(&env, sealedEvidence); err != nil {
		return record, receipt, err
	}
	if env.Digest != proposal.Envelope.Digest {
		return record, receipt, errors.New("V2 envelope changed before scope building")
	}
	trialBytes, err := profile.TrialInstructions()
	if err != nil {
		return record, receipt, err
	}
	trialDigest := digestOfBytes(trialBytes)
	if trialDigest != profile.Trial.Instructions.Digest {
		return record, receipt, errors.New("trial instructions differ from the approved profile digest")
	}
	policyDigest := digestOf(d.policy)
	scope, err := d.deriveOrderV2Scope(profile, policyDigest, order, env, proposal.Frozen, proposal.Draft, state, trialDigest)
	if err != nil {
		return record, receipt, err
	}
	if err = evidence.ValidateOrderV2Scope(scope); err != nil {
		return record, receipt, fmt.Errorf("V2 scope contract: %w", err)
	}
	seal, err := evidence.SealOrder(evidence.OrderKindScopeV2, scope, d.journal.key)
	if err != nil {
		return record, receipt, err
	}
	if err = evidence.VerifyOrderSeal(seal, evidence.OrderKindScopeV2, []ed25519.PublicKey{d.journal.pub}, new(evidence.OrderV2Scope)); err != nil {
		return record, receipt, err
	}
	raw, err := json.Marshal(scope)
	if err != nil {
		return record, receipt, err
	}
	blob, err := d.StoreBlob(raw)
	if err != nil {
		return record, receipt, err
	}
	built := V2OrderV2ScopeRecord{
		Schema: v2OrderScopeStateSchema, Order: id,
		FrozenDigest: proposal.Frozen.Digest, EnvelopeDigest: env.Digest,
		EvidenceDigest: state.Result.Digest, DraftDigest: proposal.Draft.Digest,
		PolicyDigest: policyDigest, ProfileDigest: profile.Digest(),
		ContextDigest: scope.ContextDigest, TrialInstructionsDigest: trialDigest,
		Scope: scope, Seal: seal, Blob: blob, BuiltAt: ev.At.UTC(),
		DiscoveryInputs: discoveryInputs, DiscoveryInputsBound: true,
	}
	if built.DiscoveryInputs == nil {
		built.DiscoveryInputs = []string{}
	}
	resolved := built
	receipt, err = d.Update(id, ev, func(o *V2Order) (string, error) {
		if o.ID != id || o.Stage != V2StageScopeReview {
			return "", errV2Stale
		}
		var stored V2ProposalState
		if unitErr := o.Unit(v2ProposalUnit, &stored); unitErr != nil || stored.Frozen.Digest != built.FrozenDigest ||
			stored.Draft.Digest != built.DraftDigest || stored.Envelope.Digest != built.EnvelopeDigest {
			return "", errors.New("V2 frozen proposal changed during scope building")
		}
		var discoveryState V2DiscoveryState
		if unitErr := o.Unit(v2DiscoveryUnit, &discoveryState); unitErr != nil || discoveryState.Pending != "" ||
			discoveryState.Result.Digest != built.EvidenceDigest {
			return "", ErrV2DiscoverySuperseded
		}
		var state V2OrderV2ScopeState
		if unitErr := o.Unit(v2OrderScopeUnit, &state); unitErr != nil && !errors.Is(unitErr, os.ErrNotExist) {
			return "", unitErr
		}
		outcome := "scope"
		if state.Current.Seal.Digest != "" {
			if state.Current.FrozenDigest == built.FrozenDigest && state.Current.ProfileDigest == built.ProfileDigest &&
				state.Current.TrialInstructionsDigest == built.TrialInstructionsDigest &&
				state.Current.ContextDigest == built.ContextDigest && state.Current.Seal.Digest == built.Seal.Digest {
				// An identical scope rebuild is idempotent and keeps the history.
				resolved = state.Current
				if !resolved.DiscoveryInputsBound && built.DiscoveryInputsBound {
					resolved.DiscoveryInputs = slices.Clone(built.DiscoveryInputs)
					resolved.DiscoveryInputsBound = true
					state.Current = resolved
					if putErr := o.PutUnit(v2OrderScopeUnit, state); putErr != nil {
						return "", putErr
					}
				}
				return "scope", nil
			}
			prior := state.Current
			state.History = append(state.History, prior)
			if len(state.History) > 32 {
				state.History = state.History[len(state.History)-32:]
			}
			resolved.Revision = max(prior.Revision, uint64(len(state.History))) + 1
			outcome = "scope-revised"
		} else {
			resolved.Revision = 1
		}
		state.Schema = v2OrderScopeStateSchema
		state.Current = resolved
		if putErr := o.PutUnit(v2OrderScopeUnit, state); putErr != nil {
			return "", putErr
		}
		// Link the exact seal and immutable blob into the proposal state too.
		stored.OrderV2ScopeSeal = resolved.Seal.Digest
		stored.OrderV2ScopeBlob = resolved.Blob
		if putErr := o.PutUnit(v2ProposalUnit, stored); putErr != nil {
			return "", putErr
		}
		// A scope revision retires old grant authority for new work while
		// keeping the prior grants in immutable decision-state history.
		var decisions V2DecisionState
		if unitErr := o.Unit(v2DecisionUnit, &decisions); unitErr == nil {
			var retired []V2Grant
			for subject, grant := range decisions.Grants {
				if grant.Order == o.ID && grant.OrderV2ScopeSeal != resolved.Seal.Digest {
					retired = append(retired, grant)
					delete(decisions.Grants, subject)
				}
			}
			if len(retired) > 0 {
				slices.SortFunc(retired, func(a, b V2Grant) int { return strings.Compare(a.ID, b.ID) })
				decisions.RetiredGrants = append(decisions.RetiredGrants, retired...)
				if len(decisions.RetiredGrants) > 64 {
					decisions.RetiredGrants = decisions.RetiredGrants[len(decisions.RetiredGrants)-64:]
				}
				if putErr := o.PutUnit(v2DecisionUnit, decisions); putErr != nil {
					return "", putErr
				}
			}
		}
		return outcome, nil
	})
	if err != nil {
		return record, receipt, err
	}
	return resolved, receipt, nil
}

// deriveOrderV2Scope maps the trusted frozen proposal, sealed envelope and
// profile pins into the evidence contract.
func (d *V2Desk) deriveOrderV2Scope(profile OrderV2Profile, policyDigest string, order V2Order, env spec.V2Envelope, frozen spec.V2Frozen, draft spec.V2Draft, discovery V2DiscoveryState, trialDigest string) (evidence.OrderV2Scope, error) {
	scope := evidence.OrderV2Scope{
		OrderID:                 order.ID,
		Revision:                max(order.Revision, 1),
		Generation:              max(order.Generation, 1),
		PolicyDigest:            policyDigest,
		Repositories:            map[string]evidence.OrderV2Repository{},
		Checks:                  map[string]evidence.OrderV2Check{},
		Programs:                evidence.OrderV2Programs{},
		Trials:                  slices.Clone(profile.Trial.Assignments),
		TrialInstructionsDigest: trialDigest,
	}
	scope.ContextDigest = v2ScopeContextDigest(profile.Digest(), policyDigest, order.ID, scope.Revision, scope.Generation, env, frozen, discovery.Result.Digest, draft.Digest, trialDigest)
	for _, name := range slices.Sorted(maps.Keys(env.Repositories)) {
		repo := env.Repositories[name]
		scope.Repositories[name] = evidence.OrderV2Repository{Base: repo.Base}
	}
	tasks := map[string]spec.V2Task{}
	for _, task := range frozen.Tasks {
		tasks[task.ID] = task
	}
	for _, task := range frozen.Tasks {
		depends := slices.Clone(task.Depends)
		for _, prerequisite := range task.Prerequisites {
			if prerequisite != task.ID {
				if _, ok := tasks[prerequisite]; ok && !slices.Contains(depends, prerequisite) {
					depends = append(depends, prerequisite)
				}
			}
		}
		slices.Sort(depends)
		depends = slices.Compact(depends)
		interfaces := map[string]string{}
		for name, version := range task.Provides {
			interfaces[name] = version
		}
		for name, version := range task.Requires {
			if prior, ok := interfaces[name]; ok && prior != version {
				return evidence.OrderV2Scope{}, fmt.Errorf("task %q has conflicting interface versions for %q", task.ID, name)
			}
			interfaces[name] = version
		}
		if len(interfaces) == 0 {
			interfaces = nil
		}
		scope.Tasks = append(scope.Tasks, evidence.OrderV2Task{
			ID: task.ID, Repository: task.Repository, Owner: task.Owner,
			ReadPaths: slices.Clone(task.Reads), WritePaths: slices.Clone(task.Writes),
			Interfaces: interfaces, DependsOn: depends,
		})
	}
	visible := false
	for _, example := range frozen.Examples {
		binding, ok := frozen.Checks[example.ID]
		if !ok {
			continue
		}
		family, ok := env.Checks[binding.Family]
		if !ok {
			return evidence.OrderV2Scope{}, fmt.Errorf("example %q binds unknown check family %q", example.ID, binding.Family)
		}
		kind := v2ScopeCheckFamilyKind(profile, family, binding)
		check := evidence.OrderV2Check{
			Family: kind, Expected: binding.Expected, Unit: binding.Unit,
			Mandatory: binding.Mandatory,
		}
		if kind == evidence.OrderV2FamilyManual {
			check.ManualRole, check.Rubric = binding.ManualRole, binding.Rubric
		} else {
			if !evidenceDigestShapePattern.MatchString(binding.FixtureDigest) ||
				binding.ToolDigest != profile.Programs.Verifier.Digest {
				return evidence.OrderV2Scope{}, fmt.Errorf("example %q has no pinned fixture and verifier", example.ID)
			}
			check.FixtureDigest, check.ToolDigest = binding.FixtureDigest, binding.ToolDigest
			if kind == evidence.OrderV2FamilyVisible {
				visible = true
			}
		}
		scope.Checks[example.ID] = check
		if len(example.Tasks) == 0 {
			return evidence.OrderV2Scope{}, fmt.Errorf("example %q names no producing task", example.ID)
		}
		multi := len(example.Tasks) > 1
		for _, taskID := range example.Tasks {
			if _, ok := tasks[taskID]; !ok {
				return evidence.OrderV2Scope{}, fmt.Errorf("example %q names unknown task %q", example.ID, taskID)
			}
			scope.Obligations = append(scope.Obligations, evidence.OrderV2Obligation{
				ID: v2ScopeObligationID(example.ID, taskID, multi), Check: example.ID, Task: taskID,
				Manual: kind == evidence.OrderV2FamilyManual,
			})
		}
	}
	if len(scope.Checks) == 0 || len(scope.Obligations) == 0 {
		return evidence.OrderV2Scope{}, errors.New("frozen proposal has no bound checks or obligations")
	}
	scope.Programs = evidence.OrderV2Programs{
		Builder: profile.Programs.Builder.Digest, Installer: profile.Programs.Installer.Digest,
		Verifier: profile.Programs.Verifier.Digest, Observer: profile.Programs.Observer.Digest,
		Sanitizer: profile.Programs.Sanitizer.Digest,
	}
	scope.Limits = evidence.OrderV2Limits{
		AttachmentBytes: profile.Limits.AttachmentBytes, AttachmentFiles: profile.Limits.AttachmentFiles,
		SpendMicros: env.Budget.TotalMicros, RepairAttempts: env.Limits.Repairs,
		TrialMinutes: profile.Trial.MaxMinutes,
	}
	scope.Phases = []string{evidence.OrderV2PhaseBuilder, evidence.OrderV2PhaseTarget, evidence.OrderV2PhaseVerifier}
	if visible {
		scope.Phases = append(scope.Phases, evidence.OrderV2PhaseCapture)
	}
	scope.Files = []string{"package.bin"}
	scope.Files = append(scope.Files, v2OrderScopeBuilderFiles...)
	scope.Files = append(scope.Files, evidence.OrderV2TrialInstructionsFile)
	for _, name := range slices.Sorted(slices.Values(profile.RequiredFiles)) {
		if !slices.Contains(scope.Files, name) {
			scope.Files = append(scope.Files, name)
		}
	}
	return scope, nil
}

// verifyScopeRecord checks one stored record against its signed seal and
// immutable blob without consulting mutable proposal state.
func (d *V2Desk) verifyScopeRecord(record V2OrderV2ScopeRecord) (evidence.OrderV2Scope, error) {
	if record.Schema != v2OrderScopeStateSchema || record.Order == "" || record.Revision == 0 ||
		record.Seal.IsZero() || record.Blob == "" ||
		!evidenceDigestShapePattern.MatchString(record.TrialInstructionsDigest) ||
		!evidenceDigestShapePattern.MatchString(record.ContextDigest) {
		return evidence.OrderV2Scope{}, errors.New("incomplete V2 scope record")
	}
	var sealed evidence.OrderV2Scope
	if err := evidence.VerifyOrderSeal(record.Seal, evidence.OrderKindScopeV2, []ed25519.PublicKey{d.journal.pub}, &sealed); err != nil {
		return evidence.OrderV2Scope{}, fmt.Errorf("V2 scope seal: %w", err)
	}
	if digestOf(sealed) != digestOf(record.Scope) || sealed.TrialInstructionsDigest != record.TrialInstructionsDigest {
		return evidence.OrderV2Scope{}, errors.New("V2 scope record differs from its signed subject")
	}
	blob, err := d.Blob(record.Blob)
	if err != nil {
		return evidence.OrderV2Scope{}, fmt.Errorf("V2 scope blob: %w", err)
	}
	var stored evidence.OrderV2Scope
	if err = json.Unmarshal(blob, &stored); err != nil || digestOf(stored) != digestOf(sealed) {
		return evidence.OrderV2Scope{}, errors.New("V2 scope blob differs from its signed subject")
	}
	if err = evidence.ValidateOrderV2Scope(sealed); err != nil {
		return evidence.OrderV2Scope{}, fmt.Errorf("V2 scope contract: %w", err)
	}
	return sealed, nil
}

// CurrentOrderV2Scope returns the current sealed scope only if it still binds
// the order's frozen proposal, sealed envelope, discovery evidence, current
// profile digest and exact approved trial.md bytes. Prior history is never
// returned as current authority.
func (d *V2Desk) CurrentOrderV2Scope(id string) (V2OrderV2ScopeRecord, error) {
	state, err := d.V2ScopeState(id)
	if err != nil {
		return V2OrderV2ScopeRecord{}, err
	}
	record := state.Current
	if record.Seal.IsZero() {
		return V2OrderV2ScopeRecord{}, errors.New("V2 order has no sealed evidence scope")
	}
	if _, err = d.verifyScopeRecord(record); err != nil {
		return V2OrderV2ScopeRecord{}, err
	}
	order, _, err := d.Load(id)
	if err != nil {
		return V2OrderV2ScopeRecord{}, err
	}
	proposal, err := d.ProposalStatus(id)
	if err != nil {
		return V2OrderV2ScopeRecord{}, err
	}
	if proposal.Frozen.Digest == "" || !proposal.Frozen.Sealed() || proposal.Envelope.Digest == "" || !proposal.Envelope.Sealed() {
		return V2OrderV2ScopeRecord{}, errors.New("V2 order has no sealed proposal or envelope")
	}
	if proposal.Frozen.Digest != record.FrozenDigest || proposal.Envelope.Digest != record.EnvelopeDigest ||
		proposal.Draft.Digest != record.DraftDigest || proposal.OrderV2ScopeSeal != record.Seal.Digest ||
		proposal.OrderV2ScopeBlob != record.Blob {
		return V2OrderV2ScopeRecord{}, errors.New("V2 sealed scope does not bind the current frozen proposal")
	}
	profile, err := d.V2Profile()
	if err != nil {
		return V2OrderV2ScopeRecord{}, err
	}
	if profile.Digest() != record.ProfileDigest {
		return V2OrderV2ScopeRecord{}, errors.New("V2 profile changed after scope authorization")
	}
	if digestOf(d.policy) != record.PolicyDigest || record.Scope.PolicyDigest != record.PolicyDigest {
		return V2OrderV2ScopeRecord{}, errors.New("V2 policy changed after scope authorization")
	}
	discovery, sealedEvidence, err := d.v2CurrentDiscovery(order)
	if err != nil {
		return V2OrderV2ScopeRecord{}, err
	}
	if discovery.Result.Digest != record.EvidenceDigest {
		return V2OrderV2ScopeRecord{}, ErrV2DiscoverySuperseded
	}
	env, err := d.V2Envelope()
	if err != nil {
		return V2OrderV2ScopeRecord{}, err
	}
	if env.Digest != record.EnvelopeDigest {
		return V2OrderV2ScopeRecord{}, errors.New("V2 envelope differs from the authorized profile envelope")
	}
	if err = d.validateV2Envelope(&env, sealedEvidence); err != nil {
		return V2OrderV2ScopeRecord{}, err
	}
	context := v2ScopeContextDigest(profile.Digest(), digestOf(d.policy), order.ID, record.Scope.Revision, record.Scope.Generation, env, proposal.Frozen, discovery.Result.Digest, proposal.Draft.Digest, record.TrialInstructionsDigest)
	if context != record.ContextDigest || context != record.Scope.ContextDigest {
		return V2OrderV2ScopeRecord{}, errors.New("V2 scope context changed")
	}
	trialBytes, err := profile.TrialInstructions()
	if err != nil {
		return V2OrderV2ScopeRecord{}, err
	}
	if digestOfBytes(trialBytes) != record.TrialInstructionsDigest {
		return V2OrderV2ScopeRecord{}, errors.New("trial instructions changed after scope authorization; fresh scope authorization is required")
	}
	return record, nil
}

// OrderV2ScopeForGrant resolves the exact signed scope for the order's current
// grant. Qualification, trial launch and package acceptance call this so they
// all read the same scope seal the owner authorized. An older grant or scope
// revision never satisfies it.
func (d *V2Desk) OrderV2ScopeForGrant(id string) (evidence.OrderV2Scope, evidence.OrderSeal, V2OrderV2ScopeRecord, error) {
	order, _, err := d.Load(id)
	if err != nil {
		return evidence.OrderV2Scope{}, evidence.OrderSeal{}, V2OrderV2ScopeRecord{}, err
	}
	record, err := d.CurrentOrderV2Scope(id)
	if err != nil {
		return evidence.OrderV2Scope{}, evidence.OrderSeal{}, V2OrderV2ScopeRecord{}, err
	}
	proposal, err := d.ProposalStatus(id)
	if err != nil {
		return evidence.OrderV2Scope{}, evidence.OrderSeal{}, V2OrderV2ScopeRecord{}, err
	}
	// Match the unexpired grant that binds the current sealed scope. A
	// candidate publication advances order.Generation while the signed scope
	// grant keeps the generation at which the owner authorized that scope, so
	// generation equality is not the right identity here; the scope seal,
	// frozen-scope digest, revision and instruction/profile digests are.
	var decision V2DecisionState
	if err = order.Unit(v2DecisionUnit, &decision); err != nil {
		return evidence.OrderV2Scope{}, evidence.OrderSeal{}, V2OrderV2ScopeRecord{}, errors.New("V2 order has no decision state")
	}
	now := d.Now()
	var grants []V2Grant
	for _, grant := range decision.Grants {
		if grant.Order != id || !now.Before(grant.Expires) ||
			grant.ScopeDigest != proposal.Frozen.Digest ||
			grant.OrderV2ScopeSeal != record.Seal.Digest || grant.OrderV2ScopeBlob != record.Blob ||
			grant.TrialInstructionsDigest != record.TrialInstructionsDigest || grant.ProfileDigest != record.ProfileDigest {
			continue
		}
		grants = append(grants, grant)
	}
	if len(grants) != 1 {
		return evidence.OrderV2Scope{}, evidence.OrderSeal{}, V2OrderV2ScopeRecord{}, errors.New("V2 order needs exactly one unexpired grant binding the current sealed scope")
	}
	scope := record.Scope
	return scope, record.Seal, record, nil
}

// v2RequireDecisionScope rechecks, before any decision is counted, that a
// profile-backed decision still names the current sealed evidence scope. A
// legacy library desk without a profile and without scope linkage keeps its
// original behavior.
func (d *V2Desk) v2RequireDecisionScope(order V2Order, proposal V2ProposalState, assignment V2Assignment) error {
	if !d.hasV2Profile() && assignment.OrderV2ScopeSeal == "" {
		return nil
	}
	record, err := d.CurrentOrderV2Scope(order.ID)
	if err != nil {
		return fmt.Errorf("%w: %v", errV2DecisionStale, err)
	}
	if record.FrozenDigest != proposal.Frozen.Digest || record.EnvelopeDigest != proposal.Envelope.Digest ||
		assignment.OrderV2ScopeSeal != record.Seal.Digest ||
		assignment.OrderV2ScopeBlob != record.Blob ||
		assignment.TrialInstructionsDigest != record.TrialInstructionsDigest {
		return errV2DecisionStale
	}
	return nil
}
