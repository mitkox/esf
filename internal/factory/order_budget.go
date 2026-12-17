package factory

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/mitkox/esf/internal/secretfile"
)

// KTD4: one billable ledger for the life of the project.
//
// The authoritative balance is not a second writable file. Admission holds the
// project lock, sums the latest signed order balances, enforces every limit and
// appends the reservation to the owning order in one transition. A single
// writer for the project therefore cannot overbook the approved ceiling, and a
// reader that cannot verify one order balance refuses admission instead of
// treating the missing amount as zero.
const (
	v2BudgetUnitKey      = "budget"
	v2BudgetSchema       = "esf/order/budget/v2"
	v2BudgetPolicySchema = "esf/order/budget/policy/v2"
	v2CutoverSchema      = "esf/order/budget/cutover/v2"
	v2BudgetPolicyOption = "v2_budget"

	// Signature domains keep coordinator evidence separate from the meter
	// protocol and from V1 order signatures.
	v2CutoverDomain    = "esf/order/budget/cutover/v2\x00"
	v2AdmissionDomain  = "esf/order/budget/admission/v2\x00"
	v2AdmissionVersion = "esf.order-admission.v2"

	// Project phase ceilings. Each phase is a named share of the project
	// ceiling; attempts, repairs and plans are also counted.
	V2PhasePlanning     = "planning"
	V2PhaseAttempt      = "attempt"
	V2PhaseVerification = "verification"
	V2PhaseRepair       = "repair"
	V2PhaseTrial        = "trial"

	V2ReservationOpen    = "open"
	V2ReservationSettled = "settled"

	// Settlement outcome statuses. Only a signed final measurement or signed
	// no-start evidence closes a reservation. A confirmed teardown leaves the
	// reservation open and reports "held" until a signed measurement arrives.
	V2SettlementSettled    = "settled"
	V2SettlementReleased   = "released"
	V2SettlementUnresolved = "unresolved"
	V2SettlementHeld       = "held"

	V2EvidenceFinal   = "final"
	V2EvidenceNoStart = "no_start"

	v2MicrosMax = int64(1) << 62
)

var (
	v2Phases        = []string{V2PhasePlanning, V2PhaseAttempt, V2PhaseVerification, V2PhaseRepair, V2PhaseTrial}
	v2EffectIDShape = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
)

var (
	errV2Budget  = errors.New("V2 project budget unavailable")
	errV2Cutover = errors.New("V2 project opening balance is not reconciled")
	errV2Account = errors.New("V2 billable account does not match the project policy")
	// errV2UnknownEffect reports a reservation lookup for an effect the order
	// never reserved. Teardown settlement for a legacy or synthetic lease may
	// treat it as nothing to settle instead of inventing a charge.
	errV2UnknownEffect = errors.New("unknown V2 effect")
)

// Exported aliases let operator tooling classify a refusal without exposing
// the internal error names.
var (
	// ErrV2CutoverStale reports evidence that is missing, older than the V1
	// ledger or incomplete for the current project journals.
	ErrV2CutoverStale = errV2Cutover
	// ErrV2CutoverAccount reports evidence bound to a different account.
	ErrV2CutoverAccount = errV2Account
	// ErrV2CutoverConflict reports different bytes under an existing binding.
	ErrV2CutoverConflict = errV2Conflict
)

// V2BudgetPolicy is the operator-approved spending envelope for one project,
// read from OrderPolicy.Options["v2_budget"]. Absent fields inherit the V1
// policy values so an enrolled project cannot start from an unbounded default.
type V2BudgetPolicy struct {
	Schema             string           `json:"schema,omitempty"`
	CeilingMicros      int64            `json:"ceiling_micros"`
	OrderCeilingMicros int64            `json:"order_ceiling_micros,omitempty"`
	Phases             map[string]int64 `json:"phases,omitempty"`
	Account            string           `json:"account,omitempty"`
	MaxPlans           int              `json:"max_plans,omitempty"`
	MaxAttempts        int              `json:"max_attempts,omitempty"`
	MaxRepairs         int              `json:"max_repairs,omitempty"`
	MaxTrials          int              `json:"max_trials,omitempty"`
	V1AllowanceMicros  int64            `json:"v1_allowance_micros,omitempty"`
}

// V2Cutover is the reconciled account statement taken before either V2 mode
// spends on an existing billable account. It is signed by the observer service
// key, bound to the project and account, persisted once and never reapplied.
type V2Cutover struct {
	Schema        string                 `json:"schema"`
	Project       string                 `json:"project"`
	Account       string                 `json:"account"`
	At            time.Time              `json:"at"`
	OpeningMicros int64                  `json:"opening_micros"`
	V1Orders      map[string]int64       `json:"v1_orders,omitempty"`
	Prior         []V2CutoverPriorCharge `json:"prior,omitempty"`
	Signature     []byte                 `json:"signature,omitempty"`
}

// V2CutoverPriorCharge retains a charge the V1 ledger did not book, such as a
// failed planning call or an effect from an older grant.
type V2CutoverPriorCharge struct {
	EffectID string `json:"effect_id"`
	Phase    string `json:"phase"`
	Micros   int64  `json:"micros"`
}

// V2OrderBudget is the per-order half of the ledger, stored under the V2 unit
// state key. It survives revisions and grants; counts are never reset by a new
// lease.
type V2OrderBudget struct {
	Schema        string                     `json:"schema"`
	GrantDigest   string                     `json:"grant_digest,omitempty"`
	CeilingMicros int64                      `json:"ceiling_micros,omitempty"`
	SettledMicros int64                      `json:"settled_micros"`
	PhaseSettled  map[string]int64           `json:"phase_settled,omitempty"`
	Reservations  map[string]V2Reservation   `json:"reservations,omitempty"`
	Claims        map[string]V2FirstUseClaim `json:"claims,omitempty"`
	Counts        map[string]int             `json:"counts,omitempty"`
}

// V2Reservation is one funded effect. An open reservation keeps its ceiling
// until a signed final measurement settles it; silence and ambiguous replies
// never release funds.
type V2Reservation struct {
	EffectID      string    `json:"effect_id"`
	Phase         string    `json:"phase"`
	Lease         string    `json:"lease"`
	CubeID        string    `json:"cube_id,omitempty"`
	Account       string    `json:"account,omitempty"`
	Micros        int64     `json:"micros"`
	Status        string    `json:"status"`
	SettledMicros int64     `json:"settled_micros,omitempty"`
	At            time.Time `json:"at"`
	SettledAt     time.Time `json:"settled_at,omitempty"`
}

// V2PhaseStatus reports one enforced phase share.
type V2PhaseStatus struct {
	Phase           string `json:"phase"`
	CeilingMicros   int64  `json:"ceiling_micros"`
	SettledMicros   int64  `json:"settled_micros"`
	OpenMicros      int64  `json:"open_micros"`
	AvailableMicros int64  `json:"available_micros"`
}

// V2BudgetStatus is the verified project balance. AvailableMicros is exactly
// the approved ceiling less every settled charge and every open ceiling.
type V2BudgetStatus struct {
	Project             string                   `json:"project"`
	Account             string                   `json:"account,omitempty"`
	CeilingMicros       int64                    `json:"ceiling_micros"`
	OpeningMicros       int64                    `json:"opening_micros"`
	SettledMicros       int64                    `json:"settled_micros"`
	OpenMicros          int64                    `json:"open_micros"`
	V1SettledMicros     int64                    `json:"v1_settled_micros"`
	V1ReservedMicros    int64                    `json:"v1_reserved_micros"`
	V1AllowanceMicros   int64                    `json:"v1_allowance_micros"`
	V1FutureSpentMicros int64                    `json:"v1_future_spent_micros"`
	AvailableMicros     int64                    `json:"available_micros"`
	Phases              map[string]V2PhaseStatus `json:"phases"`
	Orders              int                      `json:"orders"`
}

// AccountedMicros is the ceiling the project has already promised or spent.
func (s V2BudgetStatus) AccountedMicros() int64 {
	return s.OpeningMicros + s.SettledMicros + s.OpenMicros + s.V1SettledMicros + s.V1ReservedMicros + s.V1AllowanceMicros
}

// Balanced reports whether the reported parts add back to the approved ceiling.
func (s V2BudgetStatus) Balanced() bool {
	return s.AvailableMicros == s.CeilingMicros-s.AccountedMicros()
}

// V2ReserveRequest funds one effect for one phase.
type V2ReserveRequest struct {
	Order     string    `json:"order"`
	EffectID  string    `json:"effect_id"`
	Phase     string    `json:"phase"`
	Lease     string    `json:"lease"`
	CubeID    string    `json:"cube_id,omitempty"`
	Account   string    `json:"account,omitempty"`
	Principal string    `json:"principal"`
	Micros    int64     `json:"micros"`
	At        time.Time `json:"at"`
}

// V2Admission is the durable result of a reservation attempt.
type V2Admission struct {
	Reservation V2Reservation  `json:"reservation"`
	Status      V2BudgetStatus `json:"status"`
	Replayed    bool           `json:"replayed,omitempty"`
}

// V2AdmissionEvidence is signed coordinator-bound evidence for an admission
// boundary. A signed no-start irrevocably closes an unused first-use right; a
// signed final measurement is the only way to release the remaining ceiling.
type V2AdmissionEvidence struct {
	Version        string    `json:"version"`
	Kind           string    `json:"kind"`
	Project        string    `json:"project"`
	Order          string    `json:"order"`
	EffectID       string    `json:"effect_id"`
	Phase          string    `json:"phase"`
	Lease          string    `json:"lease"`
	CubeID         string    `json:"cube_id,omitempty"`
	Account        string    `json:"account,omitempty"`
	ClaimKind      string    `json:"claim_kind,omitempty"`
	ReservedMicros int64     `json:"reserved_micros,omitempty"`
	SpentMicros    int64     `json:"spent_micros,omitempty"`
	GuestID        string    `json:"guest_id,omitempty"`
	At             time.Time `json:"at"`
	Signature      []byte    `json:"signature,omitempty"`
}

// V2ConfirmedTeardown attests that the disposable guest of a trial or
// qualification effect was destroyed and is absent from the inventory. It is
// cleanup evidence, not a measurement: a confirmed teardown alone never books
// spend or releases the reservation. The ceiling stays held until a signed
// final measurement settles the actual amount (or signed no-start evidence
// proves nothing ran).
type V2ConfirmedTeardown struct {
	Session   string    `json:"session,omitempty"`
	GuestID   string    `json:"guest_id"`
	Confirmed bool      `json:"confirmed"`
	At        time.Time `json:"at"`
}

// V2Settlement closes one reserved effect. A signed final measurement
// (Evidence or Usage) settles actual spend; signed no-start evidence releases
// the unused ceiling with no spend. A confirmed teardown only verifies the
// cleanup binding and reports the reservation as held. A call with none of
// them is reported as unresolved and changes nothing.
type V2Settlement struct {
	Order      string               `json:"order"`
	EffectID   string               `json:"effect_id"`
	Final      bool                 `json:"final"`
	NoStart    bool                 `json:"no_start"`
	Evidence   *V2AdmissionEvidence `json:"evidence,omitempty"`
	Usage      *OrderUsage          `json:"usage,omitempty"`
	Teardown   *V2ConfirmedTeardown `json:"teardown,omitempty"`
	LeaseToken string               `json:"-"`
	Model      string               `json:"-"`
}

// V2SettlementResult reports whether an effect was booked, released or is
// still unresolved.
type V2SettlementResult struct {
	Status      string        `json:"status"`
	Reservation V2Reservation `json:"reservation"`
	Replayed    bool          `json:"replayed,omitempty"`
	// Held reports that the ceiling and first-use claims remain open pending
	// signed measurement or reconciliation.
	Held bool `json:"held,omitempty"`
}

type v2BudgetOrderRow struct {
	Order  V2Order
	Budget V2OrderBudget
}

type v2V1OrderSnapshot struct {
	ID      string
	Updated time.Time
	Spent   int64
	Ceiling int64
	Closed  bool
}

// v2DefaultBudgetPolicy derives the envelope from the operator's V1 policy so
// an activated project never falls back to an unbounded budget.
func v2DefaultBudgetPolicy(policy OrderPolicy) V2BudgetPolicy {
	l := policy.Limits
	return V2BudgetPolicy{
		Schema:             v2BudgetPolicySchema,
		CeilingMicros:      l.MaxCostMicros,
		OrderCeilingMicros: l.MaxCostMicros,
		Phases: map[string]int64{
			V2PhasePlanning:     max(policy.PlanningMicros, 1),
			V2PhaseAttempt:      max(l.AttemptMicros, 1),
			V2PhaseVerification: max(l.VerificationMicros, 1),
			V2PhaseRepair:       max(l.AttemptMicros, 1),
			V2PhaseTrial:        max(l.VerificationMicros/3, 1),
		},
		MaxPlans:    policy.MaxPlans,
		MaxAttempts: l.MaxAttempts,
		MaxRepairs:  l.Repairs,
	}
}

// BudgetPolicy returns the validated operator envelope for this project.
func (d *V2Desk) BudgetPolicy() (V2BudgetPolicy, error) {
	policy := v2DefaultBudgetPolicy(d.policy)
	if raw, ok := d.policy.Options[v2BudgetPolicyOption]; ok && strings.TrimSpace(raw) != "" {
		if len(raw) > 1<<20 {
			return V2BudgetPolicy{}, errors.New("V2 budget policy exceeds the journal limit")
		}
		if err := decodeOrder([]byte(raw), &policy); err != nil {
			return V2BudgetPolicy{}, fmt.Errorf("V2 budget policy: %w", err)
		}
	}
	if policy.Schema == "" {
		policy.Schema = v2BudgetPolicySchema
	}
	if policy.OrderCeilingMicros <= 0 {
		policy.OrderCeilingMicros = policy.CeilingMicros
	}
	if err := policy.validate(); err != nil {
		return V2BudgetPolicy{}, err
	}
	return policy, nil
}

func (p V2BudgetPolicy) validate() error {
	if p.Schema != v2BudgetPolicySchema {
		return errors.New("unknown V2 budget policy schema")
	}
	if p.CeilingMicros <= 0 || p.CeilingMicros > v2MicrosMax {
		return errors.New("V2 budget policy requires a positive bounded project ceiling")
	}
	if p.OrderCeilingMicros <= 0 || p.OrderCeilingMicros > v2MicrosMax {
		return errors.New("V2 budget policy order ceiling exceeds the integer range")
	}
	if p.V1AllowanceMicros < 0 || p.V1AllowanceMicros > v2MicrosMax {
		return errors.New("V2 budget policy V1 allowance is invalid")
	}
	if p.MaxPlans < 0 || p.MaxAttempts < 0 || p.MaxRepairs < 0 || p.MaxTrials < 0 {
		return errors.New("V2 budget policy counts cannot be negative")
	}
	if !v2ValidAccount(p.Account) {
		return errV2Account
	}
	if len(p.Phases) != len(v2Phases) {
		return errors.New("V2 budget policy requires every phase ceiling")
	}
	for name, ceiling := range p.Phases {
		if !slices.Contains(v2Phases, name) {
			return errors.New("V2 budget policy has an unknown phase")
		}
		if ceiling <= 0 || ceiling > v2MicrosMax {
			return errors.New("V2 budget policy phase ceiling is invalid")
		}
	}
	return nil
}

func v2ValidAccount(account string) bool {
	if account == "" {
		return true
	}
	if strings.TrimSpace(account) != account || len(account) > 200 || strings.ContainsAny(account, " \t\r\n\"'\\") {
		return false
	}
	for _, r := range account {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

func (p V2BudgetPolicy) orderCeiling() int64 {
	if p.OrderCeilingMicros <= 0 {
		return p.CeilingMicros
	}
	return p.OrderCeilingMicros
}

// v2OrderBudget decodes the unit state. A missing unit is an initialized zero
// balance; an unreadable unit blocks admission instead of reading as zero.
func v2OrderBudget(order *V2Order) (V2OrderBudget, error) {
	budget := V2OrderBudget{
		Schema:       v2BudgetSchema,
		PhaseSettled: map[string]int64{},
		Reservations: map[string]V2Reservation{},
		Claims:       map[string]V2FirstUseClaim{},
		Counts:       map[string]int{},
	}
	err := order.Unit(v2BudgetUnitKey, &budget)
	if errors.Is(err, os.ErrNotExist) {
		return budget, nil
	}
	if err != nil {
		return V2OrderBudget{}, fmt.Errorf("%w: %v", errV2Budget, err)
	}
	if budget.Schema != "" && budget.Schema != v2BudgetSchema {
		return V2OrderBudget{}, errors.New("unknown V2 order budget schema")
	}
	budget.Schema = v2BudgetSchema
	if budget.PhaseSettled == nil {
		budget.PhaseSettled = map[string]int64{}
	}
	if budget.Reservations == nil {
		budget.Reservations = map[string]V2Reservation{}
	}
	if budget.Claims == nil {
		budget.Claims = map[string]V2FirstUseClaim{}
	}
	if budget.Counts == nil {
		budget.Counts = map[string]int{}
	}
	return budget, nil
}

func (b V2OrderBudget) store(order *V2Order) error {
	return order.PutUnit(v2BudgetUnitKey, b)
}

// openMicros sums the reservations that still keep their ceiling.
func (b V2OrderBudget) openMicros() (int64, map[string]int64, error) {
	total := int64(0)
	phases := map[string]int64{}
	for _, r := range b.Reservations {
		if r.Status != V2ReservationOpen {
			continue
		}
		if r.Micros <= 0 || r.Micros > v2MicrosMax {
			return 0, nil, errors.New("invalid open V2 reservation")
		}
		var err error
		if total, err = v2AddMicros(total, r.Micros); err != nil {
			return 0, nil, err
		}
		if phases[r.Phase], err = v2AddMicros(phases[r.Phase], r.Micros); err != nil {
			return 0, nil, err
		}
	}
	return total, phases, nil
}

func v2AddMicros(a, b int64) (int64, error) {
	if a < 0 || b < 0 {
		return 0, errors.New("negative V2 budget amount")
	}
	if a > v2MicrosMax-b {
		return 0, errors.New("V2 budget amount overflows")
	}
	return a + b, nil
}

// budgetLock serializes V2 admission for one project across goroutines and
// processes. It is always taken before an order transition, never inside one.
func (d *V2Desk) budgetLock() (func(), error) {
	if !orderName.MatchString(d.policy.Project) || d.journal.audit == "" {
		return nil, errors.New("invalid V2 budget lock")
	}
	if err := os.MkdirAll(d.journal.audit, 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(d.journal.audit, "budget.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

// Budget returns the verified project balance. It refuses to report a number it
// cannot derive from the signed journals and the inventory anchor.
func (d *V2Desk) Budget() (V2BudgetStatus, error) {
	policy, err := d.BudgetPolicy()
	if err != nil {
		return V2BudgetStatus{}, err
	}
	unlock, err := d.budgetLock()
	if err != nil {
		return V2BudgetStatus{}, err
	}
	defer unlock()
	status, _, err := d.budgetSnapshotLocked(policy)
	return status, err
}

// verifyV2Anchors checks the directory set against the independently retained
// inventory. A restored journal that hides an order must block admission.
func (d *V2Desk) verifyV2Anchors() error {
	var names []string
	entries, err := os.ReadDir(d.journal.root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.Join(errV2Reconcile, err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	slices.Sort(names)
	raw, err := secretfile.Read(d.inventoryPath(), 8<<20)
	if errors.Is(err, os.ErrNotExist) {
		if len(names) == 0 {
			return nil
		}
		return errV2Reconcile
	}
	if err != nil {
		return errors.Join(errV2Reconcile, err)
	}
	var inventory v2InventoryFile
	if err = decodeOrder(raw, &inventory); err != nil || inventory.Schema != V2Inventory || inventory.Project != d.policy.Project || inventory.Orders == nil {
		return errV2Reconcile
	}
	known := make([]string, 0, len(inventory.Orders))
	for id := range inventory.Orders {
		known = append(known, id)
	}
	slices.Sort(known)
	if !slices.Equal(names, known) {
		return errV2Reconcile
	}
	for _, id := range names {
		var order V2Order
		sequence, err := d.journal.load(id, &order)
		if err != nil {
			return errors.Join(errV2Reconcile, err)
		}
		_, digest, err := d.journal.head(id)
		if err != nil {
			return errors.Join(errV2Reconcile, err)
		}
		entry := inventory.Orders[id]
		if sequence != entry.Sequence || digest != entry.Digest || order.Stage != entry.Stage {
			return errV2Reconcile
		}
	}
	return nil
}

// v1Snapshots reads the V1 project journal so V2 also reserves the legacy
// share. It verifies the same signatures with the same trusted key; an
// unreadable V1 balance blocks admission.
func (d *V2Desk) v1Snapshots() ([]v2V1OrderSnapshot, error) {
	root := filepath.Join(d.cfg.Orders.Root, d.policy.Project, "journal")
	audit := filepath.Join(d.cfg.Orders.AuditRoot, d.policy.Project)
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	journal := orderJournal{root: root, audit: audit, pub: d.journal.pub}
	var snapshots []v2V1OrderSnapshot
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		var state WorkOrder
		if _, err = journal.load(entry.Name(), &state); err != nil {
			return nil, fmt.Errorf("%w: V1 order %s: %v", errV2Budget, entry.Name(), err)
		}
		if state.ID != entry.Name() || state.Project != d.policy.Project {
			return nil, fmt.Errorf("%w: mismatched V1 order %s", errV2Budget, entry.Name())
		}
		ceiling := d.policy.Limits.MaxCostMicros
		if ceiling < 0 {
			return nil, errors.New("V1 order limit is negative")
		}
		snapshots = append(snapshots, v2V1OrderSnapshot{
			ID: state.ID, Updated: state.Updated,
			Spent: state.Spent, Ceiling: ceiling,
			Closed: oneOf(state.Stage, "Attested", "Rejected", "Cancelled"),
		})
	}
	slices.SortFunc(snapshots, func(a, b v2V1OrderSnapshot) int { return strings.Compare(a.ID, b.ID) })
	return snapshots, nil
}

func (d *V2Desk) cutoverPath() string { return filepath.Join(d.journal.audit, "cutover.json") }

// BindCutover persists the one reconciled opening balance for this project.
// Identical evidence is recovered; different bytes under the same binding are
// refused rather than reapplied.
func (d *V2Desk) BindCutover(cutover V2Cutover) (V2Cutover, error) {
	if len(d.journal.key) == 0 {
		return V2Cutover{}, errors.New("V2 cutover binding requires the coordinator key")
	}
	if cutover.Schema == "" {
		cutover.Schema = v2CutoverSchema
	}
	if err := d.verifyCutover(cutover); err != nil {
		return V2Cutover{}, err
	}
	policy, err := d.BudgetPolicy()
	if err != nil {
		return V2Cutover{}, err
	}
	if cutover.Account != policy.Account {
		return V2Cutover{}, errV2Account
	}
	raw, err := json.Marshal(cutover)
	if err != nil {
		return V2Cutover{}, err
	}
	unlock, err := d.budgetLock()
	if err != nil {
		return V2Cutover{}, err
	}
	defer unlock()
	if err = orderPublish(d.journal.audit, "cutover.json", raw); err != nil {
		existingRaw, readErr := secretfile.Read(d.cutoverPath(), 1<<20)
		if readErr != nil {
			return V2Cutover{}, err
		}
		var existing V2Cutover
		if readErr = decodeOrder(existingRaw, &existing); readErr != nil {
			return V2Cutover{}, err
		}
		if err = d.verifyCutover(existing); err != nil {
			return V2Cutover{}, err
		}
		if !bytes.Equal(existingRaw, raw) {
			return V2Cutover{}, errV2Conflict
		}
		return existing, nil
	}
	return cutover, nil
}

func (d *V2Desk) readCutover() (*V2Cutover, error) {
	raw, err := secretfile.Read(d.cutoverPath(), 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var cutover V2Cutover
	if err = decodeOrder(raw, &cutover); err != nil {
		return nil, fmt.Errorf("%w: %v", errV2Cutover, err)
	}
	return &cutover, nil
}

func (d *V2Desk) verifyCutover(cutover V2Cutover) error {
	key := ed25519.PublicKey(d.policy.Runtime.ObserverKey)
	if len(key) != ed25519.PublicKeySize {
		return errors.New("V2 cutover evidence needs the observer key")
	}
	if cutover.Schema != v2CutoverSchema || cutover.Project != d.policy.Project || !v2ValidAccount(cutover.Account) || cutover.At.IsZero() ||
		cutover.OpeningMicros < 0 || cutover.OpeningMicros > v2MicrosMax {
		return fmt.Errorf("%w: invalid cutover evidence", errV2Cutover)
	}
	for id, spent := range cutover.V1Orders {
		if !orderName.MatchString(id) || spent < 0 || spent > v2MicrosMax {
			return fmt.Errorf("%w: invalid V1 snapshot", errV2Cutover)
		}
	}
	for _, charge := range cutover.Prior {
		if !v2EffectIDShape.MatchString(charge.EffectID) || !slices.Contains(v2Phases, charge.Phase) ||
			charge.Micros <= 0 || charge.Micros > v2MicrosMax {
			return fmt.Errorf("%w: invalid prior charge", errV2Cutover)
		}
	}
	if err := cutover.verifySignature(key); err != nil {
		return fmt.Errorf("%w: %v", errV2Cutover, err)
	}
	return nil
}

// V2CutoverState values classify the read-only opening-balance view.
const (
	V2CutoverStateBound      = "bound"
	V2CutoverStateValid      = "valid"
	V2CutoverStateMissing    = "missing"
	V2CutoverStateInvalid    = "invalid"
	V2CutoverStateStale      = "stale"
	V2CutoverStateMismatched = "mismatched"
)

// V2CutoverStatus is the read-only operator view of one opening balance. Bound
// reports that the evidence is persisted; Valid reports that admission would
// currently accept it. State uses the V2CutoverState values.
type V2CutoverStatus struct {
	Bound               bool                   `json:"bound"`
	Valid               bool                   `json:"valid"`
	State               string                 `json:"state"`
	Reason              string                 `json:"reason,omitempty"`
	Project             string                 `json:"project"`
	PolicyAccount       string                 `json:"policy_account,omitempty"`
	Account             string                 `json:"account,omitempty"`
	At                  time.Time              `json:"at,omitempty"`
	OpeningMicros       int64                  `json:"opening_micros"`
	V1Orders            map[string]int64       `json:"v1_orders,omitempty"`
	Prior               []V2CutoverPriorCharge `json:"prior,omitempty"`
	V1AllowanceMicros   int64                  `json:"v1_allowance_micros"`
	V1ReservedMicros    int64                  `json:"v1_reserved_micros"`
	V1SettledMicros     int64                  `json:"v1_settled_micros"`
	V1FutureSpentMicros int64                  `json:"v1_future_spent_micros"`
}

// CutoverStatus reports the bound opening balance without writing anything.
// A missing balance is reported as state "missing"; an unreadable balance or
// policy invalidates this installation and is returned as an error.
func (d *V2Desk) CutoverStatus() (V2CutoverStatus, error) {
	policy, err := d.BudgetPolicy()
	status := V2CutoverStatus{Project: d.policy.Project}
	if err != nil {
		status.State, status.Reason = V2CutoverStateInvalid, "invalid V2 budget policy"
		return status, err
	}
	status.PolicyAccount = policy.Account
	status.V1AllowanceMicros = policy.V1AllowanceMicros
	cutover, err := d.readCutover()
	if err != nil {
		status.State, status.Reason = V2CutoverStateInvalid, "unreadable bound cutover evidence"
		return status, err
	}
	if cutover == nil {
		status.State, status.Reason = V2CutoverStateMissing, "no opening balance is bound"
		return status, nil
	}
	status.Bound = true
	return d.cutoverStatusFor(policy, *cutover, status)
}

// VerifyCutover checks one candidate opening balance against the committed
// budget path without writing it. Admission applies the same checks under its
// project lock.
func (d *V2Desk) VerifyCutover(candidate V2Cutover) (V2CutoverStatus, error) {
	policy, err := d.BudgetPolicy()
	status := V2CutoverStatus{Project: d.policy.Project}
	if err != nil {
		status.State, status.Reason = V2CutoverStateInvalid, "invalid V2 budget policy"
		return status, err
	}
	status.PolicyAccount = policy.Account
	status.V1AllowanceMicros = policy.V1AllowanceMicros
	return d.cutoverStatusFor(policy, candidate, status)
}

func (d *V2Desk) cutoverStatusFor(policy V2BudgetPolicy, cutover V2Cutover, status V2CutoverStatus) (V2CutoverStatus, error) {
	status.Account = cutover.Account
	status.At = cutover.At
	status.OpeningMicros = cutover.OpeningMicros
	status.V1Orders = cutover.V1Orders
	status.Prior = cutover.Prior
	if err := d.verifyCutover(cutover); err != nil {
		status.State, status.Reason = V2CutoverStateInvalid, "cutover evidence is not valid observer-signed evidence"
		return status, err
	}
	if cutover.Account != policy.Account {
		status.State, status.Reason = V2CutoverStateMismatched, "cutover evidence names a different billable account"
		return status, errV2Account
	}
	v1, err := d.v1Snapshots()
	if err != nil {
		status.State, status.Reason = V2CutoverStateInvalid, "V1 balances are unreadable"
		return status, err
	}
	opening, settled, reserved, future, err := d.cutoverLedgerFrom(policy, &cutover, v1)
	if err != nil {
		switch {
		case errors.Is(err, errV2Cutover):
			status.State, status.Reason = V2CutoverStateStale, "cutover evidence is missing, older than the V1 ledger or incomplete"
		case errors.Is(err, errV2Account):
			status.State, status.Reason = V2CutoverStateMismatched, "cutover evidence names a different billable account"
		default:
			status.State, status.Reason = V2CutoverStateInvalid, "cutover evidence could not be reconciled"
		}
		return status, err
	}
	status.OpeningMicros = opening
	status.V1SettledMicros = settled
	status.V1ReservedMicros = reserved
	status.V1FutureSpentMicros = future
	status.Valid = true
	status.Reason = ""
	if status.Bound {
		status.State = V2CutoverStateBound
	} else {
		status.State = V2CutoverStateValid
	}
	return status, nil
}

func (c V2Cutover) payload() ([]byte, error) {
	copy := c
	copy.Signature = nil
	return json.Marshal(copy)
}

// Sign binds the evidence to the observer key.
func (c *V2Cutover) Sign(key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return errors.New("invalid V2 cutover signing key")
	}
	if c.Schema == "" {
		c.Schema = v2CutoverSchema
	}
	raw, err := c.payload()
	if err != nil {
		return err
	}
	c.Signature = ed25519.Sign(key, append([]byte(v2CutoverDomain), raw...))
	return nil
}

func (c V2Cutover) verifySignature(key ed25519.PublicKey) error {
	raw, err := c.payload()
	if err != nil {
		return err
	}
	if len(c.Signature) != ed25519.SignatureSize || !ed25519.Verify(key, append([]byte(v2CutoverDomain), raw...), c.Signature) {
		return errors.New("unauthenticated V2 cutover evidence")
	}
	return nil
}

// UnmarshalJSON rejects a noncanonical statement so two encodings cannot claim
// the same opening balance.
func (c *V2Cutover) UnmarshalJSON(raw []byte) error {
	type frame V2Cutover
	var decoded frame
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return err
	}
	canonical, err := json.Marshal(decoded)
	if err != nil || !bytes.Equal(raw, canonical) {
		return errors.New("noncanonical V2 cutover evidence")
	}
	*c = V2Cutover(decoded)
	return nil
}

// payload is the signed representation: the signature itself is excluded.
func (e V2AdmissionEvidence) payload() ([]byte, error) {
	copy := e
	copy.Signature = nil
	return json.Marshal(copy)
}

// Sign binds admission-boundary evidence to the observer key.
func (e *V2AdmissionEvidence) Sign(key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return errors.New("invalid V2 admission signing key")
	}
	if e.Version == "" {
		e.Version = v2AdmissionVersion
	}
	raw, err := e.payload()
	if err != nil {
		return err
	}
	e.Signature = ed25519.Sign(key, append([]byte(v2AdmissionDomain+e.Kind+"\x00"), raw...))
	return nil
}

func (e V2AdmissionEvidence) verifySignature(key ed25519.PublicKey) error {
	raw, err := e.payload()
	if err != nil {
		return err
	}
	if len(e.Signature) != ed25519.SignatureSize || !ed25519.Verify(key, append([]byte(v2AdmissionDomain+e.Kind+"\x00"), raw...), e.Signature) {
		return errors.New("unauthenticated V2 admission evidence")
	}
	return nil
}

// UnmarshalJSON keeps the signed bytes unambiguous.
func (e *V2AdmissionEvidence) UnmarshalJSON(raw []byte) error {
	type frame V2AdmissionEvidence
	var decoded frame
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return err
	}
	canonical, err := json.Marshal(decoded)
	if err != nil || !bytes.Equal(raw, canonical) {
		return errors.New("noncanonical V2 admission evidence")
	}
	*e = V2AdmissionEvidence(decoded)
	return nil
}

func (d *V2Desk) verifyAdmissionEvidence(evidence V2AdmissionEvidence) error {
	key := ed25519.PublicKey(d.policy.Runtime.ObserverKey)
	if len(key) != ed25519.PublicKeySize {
		return errors.New("V2 admission evidence needs the observer key")
	}
	if evidence.Version != v2AdmissionVersion || evidence.At.IsZero() ||
		evidence.Kind != V2EvidenceFinal && evidence.Kind != V2EvidenceNoStart {
		return errors.New("invalid V2 admission evidence")
	}
	if evidence.Kind == V2EvidenceNoStart && evidence.ClaimKind != V2ClaimCreation && evidence.ClaimKind != V2ClaimMetering {
		return errors.New("V2 no-start evidence does not name a first-use right")
	}
	return evidence.verifySignature(key)
}

// budgetSnapshotLocked builds the verified ledger. Callers must hold the
// project lock.
func (d *V2Desk) budgetSnapshotLocked(policy V2BudgetPolicy) (V2BudgetStatus, map[string]v2BudgetOrderRow, error) {
	status := V2BudgetStatus{Project: d.policy.Project, Account: policy.Account, CeilingMicros: policy.CeilingMicros, Phases: map[string]V2PhaseStatus{}}
	for _, phase := range v2Phases {
		status.Phases[phase] = V2PhaseStatus{Phase: phase, CeilingMicros: policy.Phases[phase], AvailableMicros: policy.Phases[phase]}
	}
	rows := map[string]v2BudgetOrderRow{}
	if err := d.verifyV2Anchors(); err != nil {
		return status, nil, err
	}
	entries, err := os.ReadDir(d.journal.root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return status, nil, err
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		var order V2Order
		if _, err = d.journal.load(entry.Name(), &order); err != nil {
			return status, nil, errors.Join(errV2Budget, err)
		}
		if err = order.valid(); err != nil || order.ID != entry.Name() || order.Project != d.policy.Project {
			return status, nil, errors.New("invalid or mismatched V2 order in the project ledger")
		}
		budget, err := v2OrderBudget(&order)
		if err != nil {
			return status, nil, err
		}
		open, _, err := budget.openMicros()
		if err != nil {
			return status, nil, err
		}
		if budget.SettledMicros < 0 || budget.SettledMicros > v2MicrosMax {
			return status, nil, errors.New("invalid settled V2 amount")
		}
		settled, err := v2AddMicros(status.SettledMicros, budget.SettledMicros)
		if err != nil {
			return status, nil, err
		}
		status.SettledMicros = settled
		if status.OpenMicros, err = v2AddMicros(status.OpenMicros, open); err != nil {
			return status, nil, err
		}
		for phase, amount := range budget.PhaseSettled {
			if !slices.Contains(v2Phases, phase) || amount < 0 {
				return status, nil, errors.New("invalid V2 phase settlement")
			}
			current := status.Phases[phase]
			if current.SettledMicros, err = v2AddMicros(current.SettledMicros, amount); err != nil {
				return status, nil, err
			}
			status.Phases[phase] = current
		}
		for effect, reservation := range budget.Reservations {
			if reservation.EffectID != effect || !slices.Contains(v2Phases, reservation.Phase) ||
				reservation.Micros <= 0 || reservation.Micros > v2MicrosMax ||
				reservation.Status != V2ReservationOpen && reservation.Status != V2ReservationSettled {
				return status, nil, errors.New("invalid V2 reservation in the project ledger")
			}
			if reservation.Status != V2ReservationOpen {
				continue
			}
			current := status.Phases[reservation.Phase]
			if current.OpenMicros, err = v2AddMicros(current.OpenMicros, reservation.Micros); err != nil {
				return status, nil, err
			}
			status.Phases[reservation.Phase] = current
		}
		rows[order.ID] = v2BudgetOrderRow{Order: order, Budget: budget}
		status.Orders++
	}
	v1, err := d.v1Snapshots()
	if err != nil {
		return status, nil, err
	}
	opening, v1Settled, v1Reserved, futureSpent, err := d.cutoverLedger(policy, v1)
	if err != nil {
		return status, nil, err
	}
	status.OpeningMicros = opening
	status.V1SettledMicros = v1Settled
	status.V1ReservedMicros = v1Reserved
	status.V1AllowanceMicros = policy.V1AllowanceMicros
	status.V1FutureSpentMicros = futureSpent
	accounted := int64(0)
	for _, amount := range []int64{status.OpeningMicros, status.SettledMicros, status.OpenMicros, status.V1SettledMicros, status.V1ReservedMicros, status.V1AllowanceMicros} {
		if accounted, err = v2AddMicros(accounted, amount); err != nil {
			return status, nil, err
		}
	}
	if accounted > status.CeilingMicros {
		status.AvailableMicros = -1
	} else {
		status.AvailableMicros = status.CeilingMicros - accounted
	}
	for phase, current := range status.Phases {
		if current.SettledMicros > current.CeilingMicros {
			current.AvailableMicros = -1
		} else if current.OpenMicros > current.CeilingMicros-current.SettledMicros {
			current.AvailableMicros = -1
		} else {
			current.AvailableMicros = current.CeilingMicros - current.SettledMicros - current.OpenMicros
		}
		status.Phases[phase] = current
	}
	return status, rows, nil
}

// cutoverLedger applies the opening balance and the disjoint V1 shares. V1
// settlements after the cutover convert uncertain ceilings into settled spend
// at the same accounted total, so a settlement is never credited twice.
func (d *V2Desk) cutoverLedger(policy V2BudgetPolicy, v1 []v2V1OrderSnapshot) (opening, v1Settled, v1Reserved, futureSpent int64, err error) {
	cutover, err := d.readCutover()
	if err != nil {
		return 0, 0, 0, 0, err
	}
	return d.cutoverLedgerFrom(policy, cutover, v1)
}

// cutoverLedgerFrom reconciles one candidate without reading or writing the
// bound file. A nil candidate applies the no-cutover rules.
func (d *V2Desk) cutoverLedgerFrom(policy V2BudgetPolicy, cutover *V2Cutover, v1 []v2V1OrderSnapshot) (opening, v1Settled, v1Reserved, futureSpent int64, err error) {
	if cutover == nil {
		if len(v1) > 0 || policy.Account != "" {
			return 0, 0, 0, 0, errV2Cutover
		}
		return 0, 0, 0, 0, nil
	}
	if err = d.verifyCutover(*cutover); err != nil {
		return 0, 0, 0, 0, err
	}
	if cutover.Account != policy.Account {
		return 0, 0, 0, 0, errV2Account
	}
	prior := int64(0)
	for _, charge := range cutover.Prior {
		if prior, err = v2AddMicros(prior, charge.Micros); err != nil {
			return 0, 0, 0, 0, err
		}
	}
	booked := int64(0)
	for _, spent := range cutover.V1Orders {
		if booked, err = v2AddMicros(booked, spent); err != nil {
			return 0, 0, 0, 0, err
		}
	}
	minimum := prior
	if minimum, err = v2AddMicros(minimum, booked); err != nil {
		return 0, 0, 0, 0, err
	}
	if cutover.OpeningMicros < minimum {
		return 0, 0, 0, 0, fmt.Errorf("%w: opening balance is below the booked prior charges", errV2Cutover)
	}
	opening = cutover.OpeningMicros
	seen := map[string]bool{}
	for _, order := range v1 {
		snapshot, ok := cutover.V1Orders[order.ID]
		if ok {
			seen[order.ID] = true
			if order.Spent < snapshot {
				return 0, 0, 0, 0, fmt.Errorf("%w: V1 ledger is older than the cutover evidence", errV2Cutover)
			}
			if v1Settled, err = v2AddMicros(v1Settled, order.Spent-snapshot); err != nil {
				return 0, 0, 0, 0, err
			}
			if !order.Closed && order.Ceiling > 0 {
				remaining := order.Ceiling - order.Spent
				if remaining > 0 {
					if v1Reserved, err = v2AddMicros(v1Reserved, remaining); err != nil {
						return 0, 0, 0, 0, err
					}
				}
			}
			continue
		}
		// An order last written before the cutover point must appear in the
		// reconciled evidence; otherwise the opening balance is incomplete.
		// A later write may be a settlement that started after the cutover, so
		// it is accounted against the disjoint future allowance instead.
		if !order.Updated.After(cutover.At) {
			return 0, 0, 0, 0, fmt.Errorf("%w: cutover omits existing V1 order %s", errV2Cutover, order.ID)
		}
		if futureSpent, err = v2AddMicros(futureSpent, order.Spent); err != nil {
			return 0, 0, 0, 0, err
		}
	}
	for id := range cutover.V1Orders {
		if !seen[id] {
			return 0, 0, 0, 0, fmt.Errorf("%w: cutover names missing V1 order %s", errV2Cutover, id)
		}
	}
	if futureSpent > policy.V1AllowanceMicros {
		return 0, 0, 0, 0, fmt.Errorf("%w: future V1 charges exceed the disjoint allowance", errV2Budget)
	}
	return opening, v1Settled, v1Reserved, futureSpent, nil
}

func (r V2ReserveRequest) validate(project string) error {
	if !orderName.MatchString(r.Order) || !v2EffectIDShape.MatchString(r.EffectID) || !slices.Contains(v2Phases, r.Phase) ||
		strings.TrimSpace(r.Lease) == "" || len(r.Lease) > 256 || strings.TrimSpace(r.Lease) != r.Lease ||
		r.Micros <= 0 || r.Micros > v2MicrosMax || r.At.IsZero() || strings.TrimSpace(r.Principal) == "" ||
		strings.TrimSpace(r.CubeID) != r.CubeID || len(r.CubeID) > 256 {
		return errors.New("invalid V2 reservation")
	}
	if r.Account != "" && !v2ValidAccount(r.Account) {
		return errV2Account
	}
	return nil
}

func (r V2ReserveRequest) matches(reservation V2Reservation) bool {
	return reservation.EffectID == r.EffectID && reservation.Phase == r.Phase && reservation.Lease == r.Lease &&
		reservation.CubeID == r.CubeID && reservation.Micros == r.Micros
}

// Reserve funds one effect under the project lock and appends the reservation
// to the owning order in one transition.
func (d *V2Desk) Reserve(request V2ReserveRequest) (V2Admission, error) {
	var admission V2Admission
	if len(d.journal.key) == 0 {
		return admission, errors.New("V2 budget admission requires the coordinator key")
	}
	if err := request.validate(d.policy.Project); err != nil {
		return admission, err
	}
	policy, err := d.BudgetPolicy()
	if err != nil {
		return admission, err
	}
	if request.Account != policy.Account {
		return admission, errV2Account
	}
	unlock, err := d.budgetLock()
	if err != nil {
		return admission, err
	}
	defer unlock()
	for range 8 {
		status, rows, err := d.budgetSnapshotLocked(policy)
		if err != nil {
			return admission, err
		}
		row, ok := rows[request.Order]
		if !ok {
			return admission, errors.New("unknown V2 order")
		}
		if prior, ok := row.Budget.Reservations[request.EffectID]; ok {
			if !request.matches(prior) {
				return admission, errV2Conflict
			}
			return V2Admission{Reservation: prior, Status: status, Replayed: true}, nil
		}
		if err = d.v2CheckReserve(policy, status, row, request); err != nil {
			return admission, err
		}
		event, err := NewV2Event("reserve", request.Principal, d.policy.Project, request.At, request)
		if err != nil {
			return admission, err
		}
		if err = event.WithEventID("reserve-" + request.EffectID); err != nil {
			return admission, err
		}
		var reservation V2Reservation
		_, err = d.Update(request.Order, event, func(order *V2Order) (string, error) {
			if err = d.checkReservationBoundary(order, request.Phase); err != nil {
				return "", err
			}
			budget, err := v2OrderBudget(order)
			if err != nil {
				return "", err
			}
			if prior, ok := budget.Reservations[request.EffectID]; ok {
				if !request.matches(prior) {
					return "", errV2Conflict
				}
				reservation = prior
				return "reserved", nil
			}
			if err = v2ApplyReserve(policy, budget, order, request); err != nil {
				return "", err
			}
			reservation = budget.Reservations[request.EffectID]
			return v2ReservationOutcome(reservation), nil
		})
		if err != nil {
			if errors.Is(err, errV2Stale) {
				continue
			}
			return admission, err
		}
		if stored, readErr := d.Reservation(request.Order, request.EffectID); readErr == nil {
			reservation = stored
		}
		status.OpenMicros += reservation.Micros
		status.AvailableMicros -= reservation.Micros
		phase := status.Phases[reservation.Phase]
		phase.OpenMicros += reservation.Micros
		phase.AvailableMicros -= reservation.Micros
		status.Phases[reservation.Phase] = phase
		return V2Admission{Reservation: reservation, Status: status}, nil
	}
	return admission, errV2Stale
}

// v2PhaseCapability maps a budget phase to the activation capability that must
// permit new spend in that phase. Planning is permitted in shadow and
// protected; protected work only in protected; drain permits none of them.
func v2PhaseCapability(phase string) V2ActivationCapability {
	switch phase {
	case V2PhasePlanning:
		return V2CapabilityPlanning
	case V2PhaseAttempt, V2PhaseRepair:
		return V2CapabilityProtectedAttempt
	case V2PhaseVerification:
		return V2CapabilityQualification
	case V2PhaseTrial:
		return V2CapabilityTrial
	default:
		return ""
	}
}

// v2BudgetSpendableStage reports whether a phase may reserve or claim work in
// this order stage. Pre-grant planning is legal only in the planning window;
// every protected phase requires a granted stage. A planning reservation
// therefore never authorizes protected dispatch or attempts.
func v2BudgetSpendableStage(stage, phase string) bool {
	if phase == V2PhasePlanning {
		return oneOf(stage, V2StageIntake, V2StageDraft, V2StageScopeReview)
	}
	return oneOf(stage, V2StageApproved, V2StageRunning, V2StageVerified, V2StageTrial)
}

// requirePlanningCutover verifies that planning spend is gated by one
// reconciled opening balance. Every planning reservation and first-use
// boundary consults it, including shadow planning.
func (d *V2Desk) requirePlanningCutover() error {
	policy, err := d.BudgetPolicy()
	if err != nil {
		return err
	}
	cutover, err := d.readCutover()
	if err != nil {
		return err
	}
	if cutover == nil {
		return fmt.Errorf("%w: planning requires a reconciled opening balance", errV2Cutover)
	}
	status, err := d.cutoverStatusFor(policy, *cutover, V2CutoverStatus{Project: d.policy.Project})
	if err != nil {
		return err
	}
	if !status.Valid {
		return fmt.Errorf("%w: planning opening balance is not reconciled", errV2Cutover)
	}
	return nil
}

// checkReservationBoundary is the mode-, stage- and cutover-aware check shared
// by reservation and first-use boundaries. It never authorizes protected work
// from a planning reservation: the stage/phase matrix and the activation
// capability both have to agree.
func (d *V2Desk) checkReservationBoundary(order *V2Order, phase string) error {
	if order.Hold != "" || !v2BudgetSpendableStage(order.Stage, phase) {
		return errors.New("V2 order is held or not authorized for spend")
	}
	caps, err := d.ActivationCapabilities()
	if err != nil {
		return err
	}
	if err = caps.Require(v2PhaseCapability(phase)); err != nil {
		return err
	}
	if phase == V2PhasePlanning {
		return d.requirePlanningCutover()
	}
	return nil
}

func (d *V2Desk) v2CheckReserve(policy V2BudgetPolicy, status V2BudgetStatus, row v2BudgetOrderRow, request V2ReserveRequest) error {
	if err := d.checkReservationBoundary(&row.Order, request.Phase); err != nil {
		return err
	}
	if status.AvailableMicros < request.Micros {
		return errors.New("V2 project available funds are insufficient")
	}
	phase, ok := status.Phases[request.Phase]
	if !ok || phase.AvailableMicros < request.Micros {
		return errors.New("V2 phase ceiling is exhausted")
	}
	open, _, err := row.Budget.openMicros()
	if err != nil {
		return err
	}
	ceiling := row.Budget.CeilingMicros
	if ceiling <= 0 {
		ceiling = policy.orderCeiling()
	}
	if policy.orderCeiling() < ceiling {
		ceiling = policy.orderCeiling()
	}
	settled, err := v2AddMicros(row.Budget.SettledMicros, open)
	if err != nil {
		return err
	}
	if settled > ceiling-request.Micros {
		return errors.New("V2 order or grant ceiling is exhausted")
	}
	if limit, count := v2CountLimit(policy, request.Phase); limit > 0 && row.Budget.Counts[request.Phase] >= limit {
		return fmt.Errorf("V2 %s limit is exhausted", count)
	}
	return nil
}

func v2CountLimit(policy V2BudgetPolicy, phase string) (int, string) {
	switch phase {
	case V2PhasePlanning:
		return policy.MaxPlans, "planning"
	case V2PhaseAttempt:
		return policy.MaxAttempts, "attempt"
	case V2PhaseRepair:
		return policy.MaxRepairs, "repair"
	case V2PhaseTrial:
		return policy.MaxTrials, "trial"
	default:
		return 0, ""
	}
}

func v2ApplyReserve(policy V2BudgetPolicy, budget V2OrderBudget, order *V2Order, request V2ReserveRequest) error {
	if budget.CeilingMicros <= 0 {
		budget.CeilingMicros = policy.orderCeiling()
	}
	if policy.orderCeiling() < budget.CeilingMicros {
		budget.CeilingMicros = policy.orderCeiling()
	}
	budget.GrantDigest = order.PolicyDigest
	budget.Counts[request.Phase]++
	budget.Reservations[request.EffectID] = V2Reservation{
		EffectID: request.EffectID, Phase: request.Phase, Lease: request.Lease,
		CubeID: request.CubeID, Account: request.Account, Micros: request.Micros,
		Status: V2ReservationOpen, At: request.At.UTC(),
	}
	return budget.store(order)
}

func v2ReservationOutcome(reservation V2Reservation) string {
	return "reserved:" + digestOf(reservation)
}

// Reservation returns one funding record without changing it.
func (d *V2Desk) Reservation(orderID, effectID string) (V2Reservation, error) {
	order, _, err := d.Load(orderID)
	if err != nil {
		return V2Reservation{}, err
	}
	budget, err := v2OrderBudget(&order)
	if err != nil {
		return V2Reservation{}, err
	}
	reservation, ok := budget.Reservations[effectID]
	if !ok {
		return V2Reservation{}, errV2UnknownEffect
	}
	return reservation, nil
}

// ReservePlanning funds one pre-grant planning effect in the planning window.
// The effect/lease binds the discovery or proposal attempt; it never authorizes
// protected dispatch or an attempt without a current grant.
func (d *V2Desk) ReservePlanning(request V2ReserveRequest) (V2Admission, error) {
	if request.Phase != V2PhasePlanning {
		return V2Admission{}, errors.New("V2 planning reservation requires the planning phase")
	}
	return d.Reserve(request)
}

// SettlePlanningUsage records a signed final planning measurement against a
// planning reservation. The settled usage receipt is part of the signed settle
// transition the discovery or proposal caller records with its result.
func (d *V2Desk) SettlePlanningUsage(orderID, effectID, leaseToken, model string, usage OrderUsage) (V2SettlementResult, error) {
	reservation, err := d.Reservation(orderID, effectID)
	if err != nil {
		return V2SettlementResult{}, err
	}
	if reservation.Phase != V2PhasePlanning {
		return V2SettlementResult{}, errors.New("V2 planning usage names a non-planning effect")
	}
	return d.Settle(V2Settlement{
		Order: orderID, EffectID: effectID, Final: true,
		Usage: &usage, LeaseToken: leaseToken, Model: model,
	})
}

// SettlePlanningNoStart closes a planning reservation with signed no-start
// evidence and books no spend.
func (d *V2Desk) SettlePlanningNoStart(orderID, effectID string, evidence *V2AdmissionEvidence) (V2SettlementResult, error) {
	reservation, err := d.Reservation(orderID, effectID)
	if err != nil {
		return V2SettlementResult{}, err
	}
	if reservation.Phase != V2PhasePlanning {
		return V2SettlementResult{}, errors.New("V2 planning no-start names a non-planning effect")
	}
	return d.Settle(V2Settlement{Order: orderID, EffectID: effectID, NoStart: true, Evidence: evidence})
}

// Settle records signed-measurement settlement. A signed final measurement
// books the actual amount once; signed no-start evidence releases an unused
// right with no spend; a confirmed teardown only verifies the guest binding and
// reports the reservation as held. Teardown confirmation alone, missing usage
// or unconfirmed cleanup never releases the ceiling.
func (d *V2Desk) Settle(settlement V2Settlement) (V2SettlementResult, error) {
	var result V2SettlementResult
	if len(d.journal.key) == 0 {
		return result, errors.New("V2 budget settlement requires the coordinator key")
	}
	if !orderName.MatchString(settlement.Order) || !v2EffectIDShape.MatchString(settlement.EffectID) || settlement.Final && settlement.NoStart ||
		settlement.Teardown != nil && (settlement.Final || settlement.NoStart || settlement.Evidence != nil || settlement.Usage != nil) {
		return result, errors.New("invalid V2 settlement")
	}
	if settlement.Teardown != nil &&
		(!settlement.Teardown.Confirmed || settlement.Teardown.GuestID == "" || settlement.Teardown.At.IsZero()) {
		return result, errors.New("invalid V2 teardown settlement")
	}
	if !settlement.Final && !settlement.NoStart && settlement.Teardown == nil {
		reservation, err := d.Reservation(settlement.Order, settlement.EffectID)
		if err != nil {
			return result, err
		}
		if reservation.Status != V2ReservationOpen {
			return result, errors.New("V2 effect is not open")
		}
		return V2SettlementResult{Status: V2SettlementUnresolved, Reservation: reservation}, nil
	}
	unlock, err := d.budgetLock()
	if err != nil {
		return result, err
	}
	defer unlock()
	for range 8 {
		order, _, err := d.Load(settlement.Order)
		if err != nil {
			return result, err
		}
		budget, err := v2OrderBudget(&order)
		if err != nil {
			return result, err
		}
		reservation, ok := budget.Reservations[settlement.EffectID]
		if !ok {
			return result, errV2UnknownEffect
		}
		if settlement.Teardown != nil {
			if err = d.verifyTeardownSettlement(order, reservation, *settlement.Teardown); err != nil {
				return result, err
			}
			switch reservation.Status {
			case V2ReservationSettled:
				// The effect already settled by signed measurement; replay the
				// recorded outcome without booking the teardown a second time.
				return V2SettlementResult{Status: V2SettlementSettled, Reservation: reservation, Replayed: true}, nil
			case V2ReservationOpen:
				// Confirmed teardown alone is not a measurement. Keep the
				// ceiling and every first-use claim held until a signed final
				// measurement or signed no-start evidence settles it.
				return V2SettlementResult{Status: V2SettlementHeld, Reservation: reservation, Held: true}, nil
			default:
				return result, errors.New("V2 effect is not open")
			}
		}
		actual, at, err := d.settlementAmount(settlement, reservation)
		if err != nil {
			return result, err
		}
		if reservation.Status == V2ReservationSettled {
			if reservation.SettledMicros != actual {
				return result, errors.New("V2 effect already settled with a different amount")
			}
			return V2SettlementResult{Status: v2SettledStatus(settlement), Reservation: reservation, Replayed: true}, nil
		}
		if reservation.Status != V2ReservationOpen {
			return result, errors.New("V2 effect is not open")
		}
		eventID := "settle-" + settlement.EffectID
		action := "settle"
		if settlement.NoStart {
			eventID = "nostart-" + settlement.EffectID
			action = "nostart"
		}
		event, err := NewV2Event(action, "coordinator", d.policy.Project, at, settlement)
		if err != nil {
			return result, err
		}
		if err = event.WithEventID(eventID); err != nil {
			return result, err
		}
		var booked V2Reservation
		_, err = d.Update(settlement.Order, event, func(current *V2Order) (string, error) {
			budget, err := v2OrderBudget(current)
			if err != nil {
				return "", err
			}
			reservation, ok := budget.Reservations[settlement.EffectID]
			if !ok {
				return "", errV2UnknownEffect
			}
			if reservation.Status == V2ReservationSettled {
				if reservation.SettledMicros != actual {
					return "", errors.New("V2 effect already settled with a different amount")
				}
				booked = reservation
				return v2SettledStatus(settlement), nil
			}
			if reservation.Status != V2ReservationOpen {
				return "", errors.New("V2 effect is not open")
			}
			if actual > reservation.Micros {
				return "", errors.New("V2 settlement exceeds the reservation")
			}
			if settlement.NoStart {
				if err = v2CloseFirstUse(budget, *settlement.Evidence, at); err != nil {
					return "", err
				}
			}
			settled, err := v2AddMicros(budget.SettledMicros, actual)
			if err != nil {
				return "", err
			}
			phaseSettled, err := v2AddMicros(budget.PhaseSettled[reservation.Phase], actual)
			if err != nil {
				return "", err
			}
			reservation.Status = V2ReservationSettled
			reservation.SettledMicros = actual
			reservation.SettledAt = at
			budget.Reservations[settlement.EffectID] = reservation
			budget.SettledMicros = settled
			budget.PhaseSettled[reservation.Phase] = phaseSettled
			if !settlement.NoStart {
				if err = v2CloseFirstUseClaims(budget, reservation, at); err != nil {
					return "", err
				}
			}
			if err = budget.store(current); err != nil {
				return "", err
			}
			booked = reservation
			return v2SettledStatus(settlement), nil
		})
		if err != nil {
			if errors.Is(err, errV2Stale) {
				continue
			}
			return result, err
		}
		if stored, readErr := d.Reservation(settlement.Order, settlement.EffectID); readErr == nil {
			booked = stored
		}
		return V2SettlementResult{Status: v2SettledStatus(settlement), Reservation: booked}, nil
	}
	return result, errV2Stale
}

func v2SettledStatus(settlement V2Settlement) string {
	if settlement.NoStart {
		return V2SettlementReleased
	}
	return V2SettlementSettled
}

// verifyTeardownSettlement binds a confirmed teardown to the reserved guest
// and, for a trial, to its recorded lease effect.
func (d *V2Desk) verifyTeardownSettlement(order V2Order, reservation V2Reservation, teardown V2ConfirmedTeardown) error {
	if reservation.Phase != V2PhaseTrial && reservation.Phase != V2PhaseVerification {
		return errors.New("V2 teardown settlement is only valid for trial or qualification effects")
	}
	if reservation.CubeID == "" || reservation.CubeID != teardown.GuestID {
		return errors.New("V2 teardown does not bind the reserved guest")
	}
	if reservation.Phase == V2PhaseVerification {
		if teardown.Session != "" {
			return errors.New("V2 qualification teardown does not name a trial session")
		}
		return nil
	}
	if teardown.Session == "" {
		return errors.New("V2 trial teardown names no trial session")
	}
	state, err := order.trialState()
	if err != nil {
		return err
	}
	lease, ok := state.Sessions[teardown.Session]
	if !ok || lease.Effect != reservation.EffectID {
		return errors.New("V2 trial teardown names no matching trial lease")
	}
	if lease.Guest != "" && lease.Guest != teardown.GuestID {
		return errors.New("V2 trial teardown contradicts the recorded guest")
	}
	return nil
}

// settlementAmount verifies signed measurement evidence and returns the booked
// amount and the signed timestamp. Teardown confirmation is explicitly not a
// measurement, and stale or tampered evidence is refused before booking.
func (d *V2Desk) settlementAmount(settlement V2Settlement, reservation V2Reservation) (int64, time.Time, error) {
	if settlement.Teardown != nil {
		return 0, time.Time{}, errors.New("V2 teardown confirmation does not settle spend")
	}
	if settlement.NoStart {
		if settlement.Evidence == nil {
			return 0, time.Time{}, errors.New("V2 no-start settlement requires signed evidence")
		}
		if err := d.verifyAdmissionEvidence(*settlement.Evidence); err != nil {
			return 0, time.Time{}, err
		}
		if settlement.Evidence.Kind != V2EvidenceNoStart {
			return 0, time.Time{}, errors.New("V2 no-start settlement requires no-start evidence")
		}
		if err := v2EvidenceBindsReservation(*settlement.Evidence, settlement.Order, reservation); err != nil {
			return 0, time.Time{}, err
		}
		at := settlement.Evidence.At.UTC()
		if at.Before(reservation.At.UTC()) {
			return 0, time.Time{}, errors.New("V2 no-start evidence predates the reservation")
		}
		return 0, at, nil
	}
	if settlement.Evidence != nil {
		if err := d.verifyAdmissionEvidence(*settlement.Evidence); err != nil {
			return 0, time.Time{}, err
		}
		if settlement.Evidence.Kind != V2EvidenceFinal {
			return 0, time.Time{}, errors.New("V2 final settlement requires a final measurement")
		}
		if err := v2EvidenceBindsReservation(*settlement.Evidence, settlement.Order, reservation); err != nil {
			return 0, time.Time{}, err
		}
		if settlement.Evidence.ReservedMicros != reservation.Micros {
			return 0, time.Time{}, errors.New("V2 final measurement does not match the reservation")
		}
		if settlement.Evidence.SpentMicros < 0 || settlement.Evidence.SpentMicros > reservation.Micros {
			return 0, time.Time{}, errors.New("V2 final measurement is outside the reservation")
		}
		at := settlement.Evidence.At.UTC()
		if at.Before(reservation.At.UTC()) {
			return 0, time.Time{}, errors.New("V2 final measurement predates the reservation")
		}
		return settlement.Evidence.SpentMicros, at, nil
	}
	if settlement.Usage != nil {
		// reservation.Lease is the canonical lease binding. Production stores
		// the attempt lease token verbatim; older reservations stored its digest.
		// Accept the stored token itself and the digest form, never a third value.
		if settlement.LeaseToken == "" ||
			settlement.LeaseToken != reservation.Lease && digestOfBytes([]byte(settlement.LeaseToken)) != reservation.Lease {
			return 0, time.Time{}, errors.New("V2 meter usage does not match the reservation lease")
		}
		if settlement.Model == "" {
			return 0, time.Time{}, errors.New("V2 meter usage is missing the model binding")
		}
		if err := d.policy.Runtime.VerifyUsage(*settlement.Usage, reservation.CubeID, settlement.LeaseToken, settlement.Model, reservation.Micros); err != nil {
			return 0, time.Time{}, err
		}
		actual := settlement.Usage.Completion.Report.SpentMicros
		if actual < 0 || actual > reservation.Micros {
			return 0, time.Time{}, errors.New("V2 meter spend is outside the reservation")
		}
		at := settlement.Usage.Completion.Report.At.UTC()
		if at.Before(reservation.At.UTC()) {
			return 0, time.Time{}, errors.New("V2 meter measurement predates the reservation")
		}
		return actual, at, nil
	}
	return 0, time.Time{}, errors.New("V2 settlement requires a signed final measurement")
}

// v2CloseFirstUseClaims closes every open first-use claim bound to a settled
// reservation. A final measurement proves the effect ran, so leaving its
// creation or metering right open would raise a permanent orphan_lease alert
// and keep health from ever reporting the order clean.
func v2CloseFirstUseClaims(budget V2OrderBudget, reservation V2Reservation, at time.Time) error {
	for key, claim := range budget.Claims {
		if claim.EffectID != reservation.EffectID || claim.Lease != reservation.Lease {
			continue
		}
		if claim.Status == V2FirstUseClosed {
			continue
		}
		if claim.GuestID != "" && reservation.CubeID != "" && claim.GuestID != reservation.CubeID {
			return errors.New("V2 final settlement contradicts the recorded guest start")
		}
		claim.Status = V2FirstUseClosed
		claim.ClosedAt = at
		budget.Claims[key] = claim
	}
	return nil
}

func v2EvidenceBindsReservation(evidence V2AdmissionEvidence, orderID string, reservation V2Reservation) error {
	if evidence.Order != orderID || evidence.EffectID != reservation.EffectID || evidence.Phase != reservation.Phase ||
		evidence.Lease != reservation.Lease || evidence.CubeID != reservation.CubeID || evidence.Account != reservation.Account {
		return errors.New("V2 admission evidence does not bind this reservation")
	}
	return nil
}

func v2CloseFirstUse(budget V2OrderBudget, evidence V2AdmissionEvidence, at time.Time) error {
	key := evidence.ClaimKind + "/" + evidence.EffectID
	claim, ok := budget.Claims[key]
	if !ok {
		return nil
	}
	if claim.Status == V2FirstUseClosed {
		return nil
	}
	if claim.GuestID != "" {
		return errors.New("V2 no-start contradicts a recorded guest start")
	}
	claim.Status = V2FirstUseClosed
	claim.ClosedAt = at
	budget.Claims[key] = claim
	return nil
}
