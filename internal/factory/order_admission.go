package factory

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mitkox/esf/internal/sandbox"
)

// KTD4 first use. A funded effect has two separate single-use rights: one for
// the trusted creation adapter and one for the observer before metering. Each
// right is claimed against the current lease, generation and order state and
// is recoverable by its original effect ID. The coordinator never holds a
// journal lock while a provider call is in flight.
const (
	V2ClaimCreation = "creation"
	V2ClaimMetering = "metering"

	V2FirstUseClaimed  = "claimed"
	V2FirstUseInFlight = "in_flight"
	V2FirstUseStarted  = "started"
	V2FirstUseClosed   = "closed"

	v2MetadataOrigin  = "origin"
	v2MetadataOrder   = "order_id"
	v2MetadataEffect  = "effect_id"
	v2MetadataPurpose = "purpose"
	v2MetadataClaim   = "esf_claim"
	v2OriginV2        = "v2"
)

// V2FirstUseClaim is the durable single-use authorization.
type V2FirstUseClaim struct {
	EffectID   string    `json:"effect_id"`
	Kind       string    `json:"kind"`
	Phase      string    `json:"phase"`
	Lease      string    `json:"lease"`
	CubeID     string    `json:"cube_id,omitempty"`
	Account    string    `json:"account,omitempty"`
	Generation uint64    `json:"generation"`
	Status     string    `json:"status"`
	GuestID    string    `json:"guest_id,omitempty"`
	ClaimedAt  time.Time `json:"claimed_at"`
	BegunAt    time.Time `json:"begun_at,omitempty"`
	StartedAt  time.Time `json:"started_at,omitempty"`
	ClosedAt   time.Time `json:"closed_at,omitempty"`
}

func (c V2FirstUseClaim) key() string { return c.Kind + "/" + c.EffectID }

func (r V2FirstUseRequest) key() string { return r.Kind + "/" + r.EffectID }

// V2FirstUseRequest names one right. The account and guest are optional only
// where the creation adapter cannot know them yet.
type V2FirstUseRequest struct {
	EffectID   string
	Kind       string
	Phase      string
	Lease      string
	CubeID     string
	Account    string
	GuestID    string
	Generation uint64
	At         time.Time
}

func (r V2FirstUseRequest) validate() error {
	if !v2EffectIDShape.MatchString(r.EffectID) || r.Kind != V2ClaimCreation && r.Kind != V2ClaimMetering ||
		!slices.Contains(v2Phases, r.Phase) || strings.TrimSpace(r.Lease) == "" || strings.TrimSpace(r.Lease) != r.Lease ||
		len(r.Lease) > 256 || strings.TrimSpace(r.CubeID) != r.CubeID || len(r.CubeID) > 256 ||
		strings.TrimSpace(r.GuestID) != r.GuestID || len(r.GuestID) > 256 || r.At.IsZero() ||
		r.Account != "" && !v2ValidAccount(r.Account) {
		return errors.New("invalid V2 first-use request")
	}
	return nil
}

// V2FirstUseAuthority is the coordinator surface used by the trusted adapters.
type V2FirstUseAuthority interface {
	ClaimFirstUse(orderID string, request V2FirstUseRequest) (V2FirstUseClaim, error)
	BeginFirstUse(orderID string, request V2FirstUseRequest) (V2FirstUseClaim, error)
	RecordFirstUse(orderID string, request V2FirstUseRequest) (V2FirstUseClaim, error)
}

// ClaimFirstUse grants a right if the order still permits spend. A repeated
// request returns the recorded status, never a second right.
func (d *V2Desk) ClaimFirstUse(orderID string, request V2FirstUseRequest) (V2FirstUseClaim, error) {
	var claim V2FirstUseClaim
	if len(d.journal.key) == 0 {
		return claim, errors.New("V2 first use requires the coordinator key")
	}
	if err := request.validate(); err != nil {
		return claim, err
	}
	for range 8 {
		order, _, err := d.Load(orderID)
		if err != nil {
			return claim, err
		}
		if err = v2ResolveGeneration(&order, &request); err != nil {
			return claim, err
		}
		budget, err := v2OrderBudget(&order)
		if err != nil {
			return claim, err
		}
		if prior, ok := budget.Claims[request.key()]; ok {
			if err = v2ClaimBinding(prior, request); err != nil {
				return claim, err
			}
			if prior.Status == V2FirstUseClosed {
				// A final settlement closes its claims. Replaying the original
				// claim after the effect settled is idempotent recovery; a right
				// released by no-start evidence stays denied.
				if reservation, ok := budget.Reservations[prior.EffectID]; ok && reservation.Status == V2ReservationSettled {
					return prior, nil
				}
				return claim, errors.New("V2 first-use right is closed")
			}
			return prior, nil
		}
		if err = v2ClaimReservation(budget, request); err != nil {
			return claim, err
		}
		event, err := NewV2Event("claim_"+request.Kind, "coordinator", d.policy.Project, request.At, nil)
		if err != nil {
			return claim, err
		}
		if err = event.WithEventID("claim-" + request.Kind + "-" + request.EffectID); err != nil {
			return claim, err
		}
		_, err = d.Update(orderID, event, func(order *V2Order) (string, error) {
			if err = v2ResolveGeneration(order, &request); err != nil {
				return "", err
			}
			budget, err := v2OrderBudget(order)
			if err != nil {
				return "", err
			}
			if prior, ok := budget.Claims[request.key()]; ok {
				if err = v2ClaimBinding(prior, request); err != nil {
					return "", err
				}
				claim = prior
				return prior.Status, nil
			}
			if err = d.checkFirstUseBoundary(order, budget, request); err != nil {
				return "", err
			}
			claim = V2FirstUseClaim{
				EffectID: request.EffectID, Kind: request.Kind, Phase: request.Phase,
				Lease: request.Lease, CubeID: request.CubeID, Account: request.Account,
				Generation: request.Generation, Status: V2FirstUseClaimed, ClaimedAt: request.At.UTC(),
			}
			if request.GuestID != "" {
				claim.GuestID = request.GuestID
			}
			budget.Claims[request.key()] = claim
			if err = budget.store(order); err != nil {
				return "", err
			}
			return V2FirstUseClaimed, nil
		})
		if err != nil {
			if errors.Is(err, errV2Stale) {
				continue
			}
			return claim, err
		}
		if stored, readErr := d.FirstUseStatus(orderID, request.Kind, request.EffectID); readErr == nil {
			claim = stored
		}
		return claim, nil
	}
	return claim, errV2Stale
}

// BeginFirstUse is the boundary immediately before the provider call. A hold
// that won the race denies the right here, even when cancellation has not yet
// reached the worker.
func (d *V2Desk) BeginFirstUse(orderID string, request V2FirstUseRequest) (V2FirstUseClaim, error) {
	var claim V2FirstUseClaim
	if len(d.journal.key) == 0 {
		return claim, errors.New("V2 first use requires the coordinator key")
	}
	if err := request.validate(); err != nil {
		return claim, err
	}
	for range 8 {
		order, _, err := d.Load(orderID)
		if err != nil {
			return claim, err
		}
		if err = v2ResolveGeneration(&order, &request); err != nil {
			return claim, err
		}
		budget, err := v2OrderBudget(&order)
		if err != nil {
			return claim, err
		}
		prior, ok := budget.Claims[request.key()]
		if !ok {
			return claim, errors.New("V2 first use requires a prior claim")
		}
		if err = v2ClaimBinding(prior, request); err != nil {
			return claim, err
		}
		switch prior.Status {
		case V2FirstUseInFlight, V2FirstUseStarted:
			return prior, nil
		case V2FirstUseClosed:
			return claim, errors.New("V2 first-use right is closed")
		}
		event, err := NewV2Event("begin_"+request.Kind, "coordinator", d.policy.Project, request.At, nil)
		if err != nil {
			return claim, err
		}
		if err = event.WithEventID("begin-" + request.Kind + "-" + request.EffectID); err != nil {
			return claim, err
		}
		_, err = d.Update(orderID, event, func(order *V2Order) (string, error) {
			if err = v2ResolveGeneration(order, &request); err != nil {
				return "", err
			}
			budget, err := v2OrderBudget(order)
			if err != nil {
				return "", err
			}
			current, ok := budget.Claims[request.key()]
			if !ok {
				return "", errors.New("V2 first use requires a prior claim")
			}
			if err = v2ClaimBinding(current, request); err != nil {
				return "", err
			}
			switch current.Status {
			case V2FirstUseInFlight, V2FirstUseStarted:
				claim = current
				return current.Status, nil
			case V2FirstUseClosed:
				return "", errors.New("V2 first-use right is closed")
			}
			if err = d.checkFirstUseBoundary(order, budget, request); err != nil {
				return "", err
			}
			current.Status = V2FirstUseInFlight
			current.BegunAt = request.At.UTC()
			budget.Claims[request.key()] = current
			if err = budget.store(order); err != nil {
				return "", err
			}
			claim = current
			return V2FirstUseInFlight, nil
		})
		if err != nil {
			if errors.Is(err, errV2Stale) {
				continue
			}
			return claim, err
		}
		if stored, readErr := d.FirstUseStatus(orderID, request.Kind, request.EffectID); readErr == nil {
			claim = stored
		}
		return claim, nil
	}
	return claim, errV2Stale
}

// RecordFirstUse binds the guest the creation adapter actually observed. It is
// the first point at which an unknown Cube identity becomes authoritative.
func (d *V2Desk) RecordFirstUse(orderID string, request V2FirstUseRequest) (V2FirstUseClaim, error) {
	var claim V2FirstUseClaim
	if len(d.journal.key) == 0 {
		return claim, errors.New("V2 first use requires the coordinator key")
	}
	if err := request.validate(); err != nil {
		return claim, err
	}
	if request.Kind != V2ClaimCreation {
		return claim, errors.New("only a created guest needs an identity to be recorded")
	}
	for range 8 {
		order, _, err := d.Load(orderID)
		if err != nil {
			return claim, err
		}
		if err = v2ResolveGeneration(&order, &request); err != nil {
			return claim, err
		}
		budget, err := v2OrderBudget(&order)
		if err != nil {
			return claim, err
		}
		prior, ok := budget.Claims[request.key()]
		if !ok {
			return claim, errors.New("V2 first use requires a prior claim")
		}
		if err = v2ClaimBinding(prior, request); err != nil {
			return claim, err
		}
		switch prior.Status {
		case V2FirstUseStarted:
			if prior.GuestID != request.GuestID {
				return claim, errV2Conflict
			}
			return prior, nil
		case V2FirstUseClosed:
			return claim, errors.New("V2 first-use right is closed")
		}
		event, err := NewV2Event("start_"+request.Kind, "coordinator", d.policy.Project, request.At, nil)
		if err != nil {
			return claim, err
		}
		if err = event.WithEventID("start-" + request.Kind + "-" + request.EffectID); err != nil {
			return claim, err
		}
		_, err = d.Update(orderID, event, func(order *V2Order) (string, error) {
			if err = v2ResolveGeneration(order, &request); err != nil {
				return "", err
			}
			budget, err := v2OrderBudget(order)
			if err != nil {
				return "", err
			}
			current, ok := budget.Claims[request.key()]
			if !ok {
				return "", errors.New("V2 first use requires a prior claim")
			}
			if err = v2ClaimBinding(current, request); err != nil {
				return "", err
			}
			switch current.Status {
			case V2FirstUseStarted:
				if current.GuestID != request.GuestID {
					return "", errV2Conflict
				}
				claim = current
				return current.Status, nil
			case V2FirstUseClosed:
				return "", errors.New("V2 first-use right is closed")
			}
			reservation, ok := budget.Reservations[request.EffectID]
			if !ok || reservation.Status != V2ReservationOpen {
				return "", errors.New("V2 creation has no open reservation")
			}
			if reservation.CubeID != "" && reservation.CubeID != request.GuestID {
				return "", errors.New("V2 created guest does not match the reservation binding")
			}
			if request.GuestID == "" {
				return "", errors.New("V2 recorded guest identity is empty")
			}
			if reservation.CubeID == "" {
				reservation.CubeID = request.GuestID
				budget.Reservations[request.EffectID] = reservation
			}
			current.Status = V2FirstUseStarted
			current.GuestID = request.GuestID
			current.StartedAt = request.At.UTC()
			budget.Claims[request.key()] = current
			if err = budget.store(order); err != nil {
				return "", err
			}
			claim = current
			return V2FirstUseStarted, nil
		})
		if err != nil {
			if errors.Is(err, errV2Stale) {
				continue
			}
			return claim, err
		}
		if stored, readErr := d.FirstUseStatus(orderID, request.Kind, request.EffectID); readErr == nil {
			claim = stored
		}
		return claim, nil
	}
	return claim, errV2Stale
}

// FirstUseStatus reads one right without changing it.
func (d *V2Desk) FirstUseStatus(orderID, kind, effectID string) (V2FirstUseClaim, error) {
	if kind != V2ClaimCreation && kind != V2ClaimMetering {
		return V2FirstUseClaim{}, errors.New("invalid V2 first-use kind")
	}
	budget, err := d.loadBudget(orderID)
	if err != nil {
		return V2FirstUseClaim{}, err
	}
	claim, ok := budget.Claims[kind+"/"+effectID]
	if !ok {
		return V2FirstUseClaim{}, errors.New("unknown V2 first-use right")
	}
	return claim, nil
}

func (d *V2Desk) loadBudget(orderID string) (V2OrderBudget, error) {
	order, _, err := d.Load(orderID)
	if err != nil {
		return V2OrderBudget{}, err
	}
	return v2OrderBudget(&order)
}

// v2ResolveGeneration rejects a lease that names an older order generation.
// An unset generation means the caller is acting on the current grant.
func v2ResolveGeneration(order *V2Order, request *V2FirstUseRequest) error {
	if request.Generation != 0 && request.Generation != order.Generation {
		return errors.New("V2 first use belongs to a stale order generation")
	}
	request.Generation = order.Generation
	return nil
}

// v2ClaimReservation requires a funded effect and checks every binding.
func v2ClaimReservation(budget V2OrderBudget, request V2FirstUseRequest) error {
	reservation, ok := budget.Reservations[request.EffectID]
	if !ok {
		return errors.New("V2 first use requires a funded effect")
	}
	if reservation.Status != V2ReservationOpen {
		return errors.New("V2 effect is already settled or released")
	}
	if request.Phase != reservation.Phase || request.Lease != reservation.Lease || request.Account != reservation.Account {
		return errors.New("V2 first use does not bind the reservation")
	}
	switch request.Kind {
	case V2ClaimMetering:
		if reservation.CubeID == "" || request.CubeID != reservation.CubeID {
			return errors.New("V2 metering requires the created guest")
		}
	case V2ClaimCreation:
		if request.CubeID != "" && reservation.CubeID != "" && request.CubeID != reservation.CubeID {
			return errors.New("V2 creation does not bind the reservation")
		}
	}
	return nil
}

// checkFirstUseBoundary enforces the funded reservation binding together with
// the order-stage window, activation capability and planning cutover. A
// planning right therefore never authorizes a protected attempt or dispatch.
func (d *V2Desk) checkFirstUseBoundary(order *V2Order, budget V2OrderBudget, request V2FirstUseRequest) error {
	reservation, ok := budget.Reservations[request.EffectID]
	if !ok {
		return errors.New("V2 first use requires a funded effect")
	}
	if err := v2ClaimReservation(budget, request); err != nil {
		return err
	}
	return d.checkReservationBoundary(order, reservation.Phase)
}

func v2ClaimBinding(claim V2FirstUseClaim, request V2FirstUseRequest) error {
	if claim.Generation != request.Generation {
		return errors.New("V2 first-use right belongs to a stale order generation")
	}
	if claim.Kind != request.Kind || claim.EffectID != request.EffectID || claim.Phase != request.Phase ||
		claim.Lease != request.Lease || claim.Account != request.Account {
		return errV2Conflict
	}
	if request.Kind == V2ClaimMetering && claim.CubeID != request.CubeID {
		return errV2Conflict
	}
	return nil
}

// OpenPlanningGuest creates one pre-grant planning guest through the guarded
// provider and the admitted creation boundary. The caller reserves the planning
// effect first, meters it through the admitted observer boundary and records
// signed usage with the discovery or proposal result. A provider that does not
// prove provider-side guard wiring is refused before any call.
func (d *V2Desk) OpenPlanningGuest(ctx context.Context, adapter V2CreationAdapter, orderID, effectID, lease string, spec sandbox.Spec) (sandbox.Sandbox, error) {
	if d == nil || ctx == nil || !orderName.MatchString(orderID) || !v2EffectIDShape.MatchString(effectID) ||
		strings.TrimSpace(lease) == "" || strings.TrimSpace(lease) != lease || len(lease) > 256 {
		return nil, errors.New("invalid V2 planning guest request")
	}
	authority, ok := adapter.Authority.(*V2Desk)
	if !ok || authority != d {
		return nil, errors.New("V2 planning guest requires the coordinator desk authority")
	}
	guard, err := v2CreateGuardFor(adapter.Provider)
	if err != nil {
		return nil, err
	}
	if adapter.Guard == nil || adapter.Guard != guard {
		return nil, errors.New("V2 planning guest requires the provider's admission guard")
	}
	order, _, err := d.Load(orderID)
	if err != nil {
		return nil, err
	}
	if err = d.checkReservationBoundary(&order, V2PhasePlanning); err != nil {
		return nil, err
	}
	if spec.Metadata == nil {
		spec.Metadata = map[string]string{}
	}
	if spec.Metadata[v2MetadataPurpose] == "" {
		spec.Metadata[v2MetadataPurpose] = V2PhasePlanning
	}
	return adapter.Create(ctx, orderID, effectID, V2PhasePlanning, lease, spec)
}

// ReconcileCreation resolves a creation whose reply was lost. It uses only a
// scoped inventory: exactly one owned guest binds; ambiguity keeps the hold; no
// guest releases only with a signed no-start.
func (d *V2Desk) ReconcileCreation(orderID, effectID string, inventory []sandbox.Info, evidence *V2AdmissionEvidence) (V2FirstUseClaim, error) {
	var claim V2FirstUseClaim
	if d == nil {
		return claim, errors.New("V2 desk is unavailable")
	}
	caps, err := d.ActivationCapabilities()
	if err != nil {
		return claim, err
	}
	if err = caps.Require(V2CapabilityReconciliation); err != nil {
		return claim, err
	}
	claim, err = d.FirstUseStatus(orderID, V2ClaimCreation, effectID)
	if err != nil {
		return claim, err
	}
	switch claim.Status {
	case V2FirstUseClosed, V2FirstUseStarted:
		return claim, nil
	case V2FirstUseClaimed:
		// Claimed but never begun is the safe crash state: the adapter calls
		// BeginFirstUse before it asks the provider for a guest, so this right
		// provably started nothing. Close it with a signed no-start instead of
		// holding the reservation forever. Without that evidence the ceiling
		// stays held and the caller must keep the visible hold.
		if evidence == nil || evidence.Kind != V2EvidenceNoStart || evidence.ClaimKind != V2ClaimCreation {
			return claim, errors.New("V2 claimed creation needs a signed no-start")
		}
		if _, err = d.Settle(V2Settlement{Order: orderID, EffectID: effectID, NoStart: true, Evidence: evidence}); err != nil {
			return claim, err
		}
		return d.FirstUseStatus(orderID, V2ClaimCreation, effectID)
	}
	var matches []sandbox.Info
	for _, info := range inventory {
		if info.Metadata == nil || info.Metadata[v2MetadataOrigin] != v2OriginV2 ||
			info.Metadata[v2MetadataOrder] != orderID || info.Metadata[v2MetadataEffect] != effectID {
			continue
		}
		if info.ID == "" {
			return claim, errors.New("V2 inventory contains an anonymous guest")
		}
		matches = append(matches, info)
	}
	switch len(matches) {
	case 1:
		return d.RecordFirstUse(orderID, V2FirstUseRequest{
			EffectID: effectID, Kind: V2ClaimCreation, Phase: claim.Phase, Lease: claim.Lease,
			CubeID: claim.CubeID, Account: claim.Account, GuestID: matches[0].ID, At: d.Now(),
		})
	case 0:
		if evidence != nil && evidence.Kind == V2EvidenceNoStart && evidence.ClaimKind == V2ClaimCreation {
			if _, err = d.Settle(V2Settlement{Order: orderID, EffectID: effectID, NoStart: true, Evidence: evidence}); err != nil {
				return claim, err
			}
			return d.FirstUseStatus(orderID, V2ClaimCreation, effectID)
		}
	default:
		return claim, errors.New("V2 creation ownership is ambiguous; retain the hold")
	}
	return claim, errors.New("V2 creation outcome is unresolved; keep the ceiling until it is reconciled")
}

// V2CreateGuard is the process-local admission check installed on the Cube
// provider. Only a token minted by the creation adapter after BeginFirstUse is
// accepted, so a direct Create call cannot start a V2 guest.
type V2CreateGuard struct {
	mu     sync.Mutex
	tokens map[string]V2FirstUseClaim
}

// V2GuardedProvider is a sandbox provider that is wired with the shared
// process-local creation guard and can report it to the V2 creation boundary.
// A provider that does not implement this interface, or reports no guard, is
// refused: the boundary never creates a V2 guest without a provider-side
// single-use claim check. A caller cannot supply a guard on the side.
type V2GuardedProvider interface {
	sandbox.Provider
	CreateGuard() *V2CreateGuard
}

// guardedV2Provider is the factory-owned wrapper that wires one sandbox
// provider to a shared creation guard. The Cube provider cannot reference
// factory types without an import cycle, so callers wrap it here and the
// wrapper itself enforces the single-use claim check before every Create.
type guardedV2Provider struct {
	sandbox.Provider
	guard *V2CreateGuard
}

func (p guardedV2Provider) Create(ctx context.Context, spec sandbox.Spec) (sandbox.Sandbox, error) {
	if err := p.guard.Check(ctx, spec); err != nil {
		return nil, err
	}
	return p.Provider.Create(ctx, spec)
}

func (p guardedV2Provider) CreateGuard() *V2CreateGuard { return p.guard }

// NewV2GuardedProvider wraps provider with guard so a real sandbox provider
// satisfies V2GuardedProvider without an import cycle. Every Create call
// through the wrapper consumes a single-use claim token from guard before the
// provider is called.
func NewV2GuardedProvider(provider sandbox.Provider, guard *V2CreateGuard) (V2GuardedProvider, error) {
	if provider == nil || guard == nil {
		return nil, errors.New("V2 guarded provider requires a provider and admission guard")
	}
	return guardedV2Provider{Provider: provider, guard: guard}, nil
}

// v2CreateGuardFor resolves the guard that authorizes one V2 guest creation.
// It accepts only a provider that proves provider-side wiring through
// V2GuardedProvider and fails closed otherwise.
func v2CreateGuardFor(provider sandbox.Provider) (*V2CreateGuard, error) {
	if provider == nil {
		return nil, errors.New("V2 guest creation requires a guarded provider")
	}
	carrier, ok := provider.(V2GuardedProvider)
	if !ok {
		return nil, errors.New("V2 guest creation requires a guarded provider")
	}
	guard := carrier.CreateGuard()
	if guard == nil {
		return nil, errors.New("V2 guest creation requires a guarded provider")
	}
	return guard, nil
}

// NewV2CreateGuard returns an empty guard.
func NewV2CreateGuard() *V2CreateGuard {
	return &V2CreateGuard{tokens: map[string]V2FirstUseClaim{}}
}

func (g *V2CreateGuard) admit(claim V2FirstUseClaim) string {
	token := digestOf(claim)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.tokens[token] = claim
	return token
}

func (g *V2CreateGuard) consume(token string) (V2FirstUseClaim, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	claim, ok := g.tokens[token]
	delete(g.tokens, token)
	return claim, ok
}

// Check is the provider-facing guard. It consumes the token once.
func (g *V2CreateGuard) Check(_ context.Context, spec sandbox.Spec) error {
	if g == nil {
		return errors.New("V2 guest creation requires an admission guard")
	}
	if spec.Metadata[v2MetadataOrigin] != v2OriginV2 || !orderName.MatchString(spec.Metadata[v2MetadataOrder]) ||
		!v2EffectIDShape.MatchString(spec.Metadata[v2MetadataEffect]) {
		return errors.New("V2 guest creation is missing its admitted order and effect")
	}
	claim, ok := g.consume(spec.Metadata[v2MetadataClaim])
	if !ok {
		return errors.New("V2 guest creation has no unused first-use claim")
	}
	if claim.Kind != V2ClaimCreation || claim.EffectID != spec.Metadata[v2MetadataEffect] {
		return errors.New("V2 first-use claim is bound to another effect")
	}
	return nil
}

// V2CreationAdapter is the only component allowed to ask Cube for a V2 guest.
// It claims, commits the boundary, releases the journal, calls the provider and
// then binds the returned identity.
type V2CreationAdapter struct {
	Provider  sandbox.Provider
	Authority V2FirstUseAuthority
	Guard     *V2CreateGuard
	Account   string
	Now       func() time.Time
}

func (a V2CreationAdapter) now() time.Time {
	if a.Now != nil {
		return a.Now().UTC()
	}
	return time.Now().UTC()
}

// Create runs the KTD4 creation boundary. A provider error leaves the right in
// flight: only a signed no-start may close it.
func (a V2CreationAdapter) Create(ctx context.Context, orderID, effectID, phase, lease string, spec sandbox.Spec) (sandbox.Sandbox, error) {
	if a.Provider == nil || a.Authority == nil || a.Guard == nil {
		return nil, errors.New("V2 creation adapter requires a provider, coordinator authority and admission guard")
	}
	request := V2FirstUseRequest{
		EffectID: effectID, Kind: V2ClaimCreation, Phase: phase, Lease: lease,
		Account: a.Account, At: a.now(),
	}
	if _, err := a.Authority.ClaimFirstUse(orderID, request); err != nil {
		return nil, err
	}
	claim, err := a.Authority.BeginFirstUse(orderID, request)
	if err != nil {
		return nil, err
	}
	if spec.Metadata == nil {
		spec.Metadata = map[string]string{}
	}
	spec.Metadata[v2MetadataOrigin] = v2OriginV2
	spec.Metadata[v2MetadataOrder] = orderID
	spec.Metadata[v2MetadataEffect] = effectID
	if spec.Metadata[v2MetadataPurpose] == "" {
		spec.Metadata[v2MetadataPurpose] = V2ClaimCreation
	}
	spec.Metadata[v2MetadataClaim] = a.Guard.admit(claim)
	guest, err := a.Provider.Create(ctx, spec)
	if err != nil {
		return nil, err
	}
	request.CubeID = guest.ID()
	request.GuestID = guest.ID()
	request.At = a.now()
	if _, err = a.Authority.RecordFirstUse(orderID, request); err != nil {
		return nil, fmt.Errorf("V2 guest %s was created but its identity could not be bound: %w", guest.ID(), err)
	}
	return guest, nil
}

// MeterAdmitted is the observer-side boundary. It claims and commits the
// metering right, then calls the observer without holding a journal lock, and
// books the signed final measurement once.
func (r OrderRuntime) MeterAdmitted(ctx context.Context, desk *V2Desk, orderID, effectID, leaseToken string, run func(context.Context) error) (OrderUsage, error) {
	var usage OrderUsage
	if desk == nil || strings.TrimSpace(leaseToken) == "" {
		return usage, errors.New("V2 metered work requires a coordinator and lease token")
	}
	reservation, err := desk.Reservation(orderID, effectID)
	if err != nil {
		return usage, err
	}
	if reservation.Status != V2ReservationOpen {
		return usage, errors.New("V2 effect is already settled or released")
	}
	// reservation.Lease is the canonical lease binding. Production reserves
	// with the verbatim attempt token; older reservations stored its digest.
	if reservation.Lease == "" ||
		reservation.Lease != leaseToken && digestOfBytes([]byte(leaseToken)) != reservation.Lease {
		return usage, errors.New("V2 metered work lease does not match the reservation")
	}
	// Reconcile the budget, cutover and inventory anchors before claiming the
	// metering right, so a held or mismatched ledger never reaches the observer.
	status, err := desk.Budget()
	if err != nil {
		return usage, err
	}
	if !status.Balanced() || status.AvailableMicros < 0 {
		return usage, errors.New("V2 project budget is unbalanced or exhausted")
	}
	if phase, ok := status.Phases[reservation.Phase]; ok && phase.AvailableMicros < 0 {
		return usage, errors.New("V2 phase ceiling is exhausted")
	}
	if reservation.Phase == V2PhasePlanning {
		if err = desk.requirePlanningCutover(); err != nil {
			return usage, err
		}
	}
	request := V2FirstUseRequest{
		EffectID: effectID, Kind: V2ClaimMetering, Phase: reservation.Phase, Lease: reservation.Lease,
		CubeID: reservation.CubeID, Account: reservation.Account, At: desk.Now(),
	}
	if _, err = desk.ClaimFirstUse(orderID, request); err != nil {
		return usage, err
	}
	if _, err = desk.BeginFirstUse(orderID, request); err != nil {
		return usage, err
	}
	usage, err = r.Meter(ctx, reservation.CubeID, leaseToken, r.Model, reservation.Micros, run)
	if len(usage.Completion.Signature) != 0 {
		// A signed final bill is booked even when the workload failed: the
		// charge is real. Without one the ceiling stays outstanding.
		if _, settleErr := desk.Settle(V2Settlement{
			Order: orderID, EffectID: effectID, Final: true, Usage: &usage, LeaseToken: leaseToken, Model: r.Model,
		}); settleErr != nil {
			return usage, errors.Join(err, settleErr)
		}
		return usage, err
	}
	if err == nil {
		err = errors.New("V2 meter returned no signed final measurement")
	}
	return usage, err
}
