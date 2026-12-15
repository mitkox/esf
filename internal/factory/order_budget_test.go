package factory

import (
	"crypto/ed25519"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Budget tests use a real V2 desk, real signed journal transitions and signed
// fixtures. No Cube or network call is involved.

var v2TestClock = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

type v2BudgetFixture struct {
	cfg    Config
	key    ed25519.PrivateKey
	pub    ed25519.PublicKey
	budget *V2BudgetPolicy
}

func v2StandardPolicy() V2BudgetPolicy {
	return V2BudgetPolicy{
		CeilingMicros:      1000,
		OrderCeilingMicros: 500,
		Phases: map[string]int64{
			V2PhasePlanning: 200, V2PhaseAttempt: 500, V2PhaseVerification: 300,
			V2PhaseRepair: 200, V2PhaseTrial: 100,
		},
		MaxPlans: 3, MaxAttempts: 10, MaxRepairs: 2,
	}
}

func v2Policy(adjust func(*V2BudgetPolicy)) V2BudgetPolicy {
	policy := v2StandardPolicy()
	if adjust != nil {
		adjust(&policy)
	}
	return policy
}

func (f *v2BudgetFixture) apply(t *testing.T, desk *V2Desk) {
	t.Helper()
	desk.policy.Limits = OrderLimits{
		LifetimeSeconds: 3600, Parallel: 2, Repairs: 2, MaxAttempts: 10,
		MaxCostMicros: 100, AttemptMicros: 10, VerificationMicros: 30,
	}
	desk.policy.PlanningMicros = 20
	desk.policy.MaxPlans = 3
	desk.policy.Runtime.Model = "test-model"
	desk.policy.Runtime.ObserverKey = f.pub
	policy := f.policy(t)
	desk.policy.Options = map[string]string{v2BudgetPolicyOption: string(orderJSON(policy))}
}

func (f *v2BudgetFixture) policy(t *testing.T) V2BudgetPolicy {
	t.Helper()
	if f.budget != nil {
		return *f.budget
	}
	return v2Policy(nil)
}

// v2BudgetDesk returns an activated V2 desk with an operator budget copied into
// the policy options and an observer key for signed fixtures.
func v2BudgetDesk(t *testing.T, policy V2BudgetPolicy) (*V2Desk, *v2BudgetFixture) {
	t.Helper()
	desk, cfg := v2TestDesk(t)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &v2BudgetFixture{cfg: cfg, key: key, pub: pub, budget: &policy}
	f.apply(t, desk)
	return desk, f
}

func (f *v2BudgetFixture) reopen(t *testing.T) *V2Desk {
	t.Helper()
	desk, err := OpenV2OrderDesk(f.cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	f.apply(t, desk)
	return desk
}

func v2ApprovedOrder(t *testing.T, desk *V2Desk, name string) V2Order {
	t.Helper()
	created, _, err := desk.Create(v2CreateEvent(t, "create", "alice", "proj", "req-"+name))
	if err != nil {
		t.Fatal(err)
	}
	event := mustV2Event(t, "approve", "owner", "proj", "approve-"+name)
	if _, err = desk.Update(created.ID, event, func(order *V2Order) (string, error) {
		order.Stage = V2StageApproved
		order.PolicyDigest = digestOfBytes([]byte("grant-" + name))
		return "approved", nil
	}); err != nil {
		t.Fatal(err)
	}
	order, _, err := desk.Load(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	return order
}

func v2ReserveRequest(t *testing.T, desk *V2Desk, orderID, effect, phase string, micros int64) V2ReserveRequest {
	t.Helper()
	policy, err := desk.BudgetPolicy()
	if err != nil {
		t.Fatal(err)
	}
	return V2ReserveRequest{
		Order: orderID, EffectID: effect, Phase: phase, Lease: "lease-" + effect,
		CubeID: "cube-" + effect, Account: policy.Account, Principal: "coordinator",
		Micros: micros, At: desk.Now(),
	}
}

func v2MustReserve(t *testing.T, desk *V2Desk, orderID, effect, phase string, micros int64) V2Admission {
	t.Helper()
	admission, err := desk.Reserve(v2ReserveRequest(t, desk, orderID, effect, phase, micros))
	if err != nil {
		t.Fatalf("reserve %s: %v", effect, err)
	}
	return admission
}

func v2MustBudget(t *testing.T, desk *V2Desk) V2BudgetStatus {
	t.Helper()
	status, err := desk.Budget()
	if err != nil {
		t.Fatalf("budget: %v", err)
	}
	if !status.Balanced() {
		t.Fatalf("ledger does not balance: %+v", status)
	}
	return status
}

func v2FinalEvidence(t *testing.T, fixture *v2BudgetFixture, orderID string, reservation V2Reservation, spent int64) *V2AdmissionEvidence {
	t.Helper()
	evidence := V2AdmissionEvidence{
		Kind: V2EvidenceFinal, Project: "proj", Order: orderID, EffectID: reservation.EffectID,
		Phase: reservation.Phase, Lease: reservation.Lease, CubeID: reservation.CubeID,
		Account: reservation.Account, ReservedMicros: reservation.Micros, SpentMicros: spent,
		At: v2TestClock.Add(90 * time.Minute),
	}
	if err := evidence.Sign(fixture.key); err != nil {
		t.Fatal(err)
	}
	return &evidence
}

func v2NoStartEvidence(t *testing.T, fixture *v2BudgetFixture, orderID string, reservation V2Reservation, claimKind string) *V2AdmissionEvidence {
	t.Helper()
	evidence := V2AdmissionEvidence{
		Kind: V2EvidenceNoStart, ClaimKind: claimKind, Project: "proj", Order: orderID,
		EffectID: reservation.EffectID, Phase: reservation.Phase, Lease: reservation.Lease,
		CubeID: reservation.CubeID, Account: reservation.Account,
		At: v2TestClock.Add(90 * time.Minute),
	}
	if err := evidence.Sign(fixture.key); err != nil {
		t.Fatal(err)
	}
	return &evidence
}

func v2CutoverEvidence(t *testing.T, fixture *v2BudgetFixture, account string, at time.Time, opening int64, v1 map[string]int64, prior []V2CutoverPriorCharge) V2Cutover {
	t.Helper()
	cutover := V2Cutover{Project: "proj", Account: account, At: at, OpeningMicros: opening, V1Orders: v1, Prior: prior}
	if err := cutover.Sign(fixture.key); err != nil {
		t.Fatal(err)
	}
	return cutover
}

func v2V1Journal(t *testing.T, desk *V2Desk) orderJournal {
	t.Helper()
	root := filepath.Join(desk.cfg.Orders.Root, desk.policy.Project, "journal")
	audit := filepath.Join(desk.cfg.Orders.AuditRoot, desk.policy.Project)
	for _, dir := range []string{root, audit} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	return orderJournal{root: root, audit: audit, key: desk.journal.key, pub: desk.journal.pub}
}

func v2V1Write(t *testing.T, journal orderJournal, id string, sequence uint64, spent int64, stage string, updated time.Time, action string) {
	t.Helper()
	state := WorkOrder{ID: id, Project: "proj", Stage: stage, Spent: spent, Updated: updated}
	if err := journal.append(id, sequence, action, state); err != nil {
		t.Fatal(err)
	}
}

func v2InjectSettled(t *testing.T, desk *V2Desk, orderID string, settled int64, name string) {
	t.Helper()
	event := mustV2Event(t, "inject", "test", "proj", "inject-"+name)
	if _, err := desk.Update(orderID, event, func(order *V2Order) (string, error) {
		budget, err := v2OrderBudget(order)
		if err != nil {
			return "", err
		}
		budget.SettledMicros = settled
		return "injected", budget.store(order)
	}); err != nil {
		t.Fatal(err)
	}
}

func TestV2BudgetCompetingReservations(t *testing.T) {
	policy := v2Policy(func(p *V2BudgetPolicy) {
		p.CeilingMicros, p.OrderCeilingMicros = 100, 100
		p.Phases[V2PhaseAttempt] = 100
	})
	desk, fixture := v2BudgetDesk(t, policy)
	first := v2ApprovedOrder(t, desk, "first")
	second := v2ApprovedOrder(t, desk, "second")

	admitted := v2MustReserve(t, desk, first.ID, "effect-a", V2PhaseAttempt, 60)
	if admitted.Status.AvailableMicros != 40 || admitted.Status.OpenMicros != 60 {
		t.Fatalf("unexpected first admission: %+v", admitted.Status)
	}
	if _, err := desk.Reserve(v2ReserveRequest(t, desk, second.ID, "effect-b", V2PhaseAttempt, 40)); err != nil {
		t.Fatalf("second order lost the last funded phase: %v", err)
	}

	status := v2MustBudget(t, desk)
	if status.OpenMicros != 100 || status.SettledMicros != 0 || status.AvailableMicros != 0 || status.Phases[V2PhaseAttempt].AvailableMicros != 0 {
		t.Fatalf("the last funds were overbooked: %+v", status)
	}

	settlement := V2Settlement{Order: first.ID, EffectID: "effect-a", Final: true, Evidence: v2FinalEvidence(t, fixture, first.ID, admitted.Reservation, 55)}
	result, err := desk.Settle(settlement)
	if err != nil || result.Status != "settled" || result.Reservation.SettledMicros != 55 {
		t.Fatalf("final settlement: %v %+v", err, result)
	}
	status = v2MustBudget(t, desk)
	if status.SettledMicros != 55 || status.OpenMicros != 40 || status.AvailableMicros != 5 {
		t.Fatalf("settlement did not release the difference: %+v", status)
	}
}

func TestV2BudgetReservesV1Allocation(t *testing.T) {
	policy := v2Policy(func(p *V2BudgetPolicy) {
		p.CeilingMicros, p.OrderCeilingMicros = 300, 100
		p.Phases[V2PhaseAttempt] = 300
		p.V1AllowanceMicros = 50
	})
	desk, fixture := v2BudgetDesk(t, policy)
	desk.policy.Limits.MaxCostMicros = 100
	journal := v2V1Journal(t, desk)
	v2V1Write(t, journal, "v1-a", 0, 30, "Running", v2TestClock.Add(20*time.Minute), "grant:v1-a")
	v2V1Write(t, journal, "v1-b", 0, 10, "Running", v2TestClock.Add(25*time.Minute), "grant:v1-b")

	if _, err := desk.Budget(); !errors.Is(err, errV2Cutover) {
		t.Fatalf("V1 charges without a reconciled cutover were admitted: %v", err)
	}
	// Two V1 grants, one failed plan the V1 ledger never booked, and both
	// grants still open with an uncertain remaining ceiling.
	cutover := v2CutoverEvidence(t, fixture, "", v2TestClock.Add(time.Hour), 45,
		map[string]int64{"v1-a": 30, "v1-b": 10},
		[]V2CutoverPriorCharge{{EffectID: "failed-plan", Phase: V2PhasePlanning, Micros: 5}})
	if _, err := desk.BindCutover(cutover); err != nil {
		t.Fatal(err)
	}
	status := v2MustBudget(t, desk)
	if status.OpeningMicros != 45 || status.V1ReservedMicros != 160 || status.V1AllowanceMicros != 50 || status.AvailableMicros != 45 {
		t.Fatalf("V1 allocation was not reserved: %+v", status)
	}

	order := v2ApprovedOrder(t, desk, "v1-share")
	admitted := v2MustReserve(t, desk, order.ID, "effect-v2", V2PhaseAttempt, 45)
	if _, err := desk.Reserve(v2ReserveRequest(t, desk, order.ID, "effect-extra", V2PhaseAttempt, 1)); err == nil {
		t.Fatal("V2 spent the reserved V1 share")
	}
	status = v2MustBudget(t, desk)
	if status.AvailableMicros != 0 {
		t.Fatalf("available funds changed unexpectedly: %+v", status)
	}

	// The V1 grants settle after the cutover: the uncertain ceiling converts to
	// settled spend at the same accounted total, so it is never credited twice.
	v2V1Write(t, journal, "v1-a", 1, 40, "Running", v2TestClock.Add(2*time.Hour), "settle:v1-a")
	status = v2MustBudget(t, desk)
	if status.V1SettledMicros != 10 || status.V1ReservedMicros != 150 || status.AvailableMicros != 0 {
		t.Fatalf("V1 settlement was double booked: %+v", status)
	}
	v2V1Write(t, journal, "v1-a", 2, 40, "Running", v2TestClock.Add(3*time.Hour), "settle-again:v1-a")
	status = v2MustBudget(t, desk)
	if status.V1SettledMicros != 10 || status.V1ReservedMicros != 150 {
		t.Fatalf("repeated V1 settlement was counted again: %+v", status)
	}
	if _, err := desk.Settle(V2Settlement{Order: order.ID, EffectID: admitted.Reservation.EffectID, Final: true,
		Evidence: v2FinalEvidence(t, fixture, order.ID, admitted.Reservation, 20)}); err != nil {
		t.Fatal(err)
	}
	status = v2MustBudget(t, desk)
	if status.AvailableMicros != 25 {
		t.Fatalf("released V2 difference unavailable: %+v", status)
	}

	// Work created after the cutover draws on the disjoint V1 allowance.
	v2V1Write(t, journal, "v1-c", 0, 60, "Running", v2TestClock.Add(4*time.Hour), "grant:v1-c")
	if _, err := desk.Budget(); err == nil {
		t.Fatal("future V1 work exceeded the disjoint allowance unnoticed")
	}
}

func TestV2BudgetPhaseCeilings(t *testing.T) {
	policy := v2Policy(func(p *V2BudgetPolicy) {
		p.CeilingMicros, p.OrderCeilingMicros = 500, 500
		p.Phases[V2PhaseAttempt] = 100
		p.Phases[V2PhasePlanning] = 30
	})
	desk, _ := v2BudgetDesk(t, policy)
	order := v2ApprovedOrder(t, desk, "phases")

	v2MustReserve(t, desk, order.ID, "attempt-1", V2PhaseAttempt, 80)
	if _, err := desk.Reserve(v2ReserveRequest(t, desk, order.ID, "attempt-2", V2PhaseAttempt, 30)); err == nil {
		t.Fatal("attempt phase ceiling was exceeded")
	}
	v2MustReserve(t, desk, order.ID, "attempt-2", V2PhaseAttempt, 20)
	v2MustReserve(t, desk, order.ID, "plan-1", V2PhasePlanning, 30)
	if _, err := desk.Reserve(v2ReserveRequest(t, desk, order.ID, "plan-2", V2PhasePlanning, 1)); err == nil {
		t.Fatal("planning phase ceiling was exceeded")
	}
	status := v2MustBudget(t, desk)
	if status.Phases[V2PhaseAttempt].OpenMicros != 100 || status.Phases[V2PhaseAttempt].AvailableMicros != 0 {
		t.Fatalf("phase totals are wrong: %+v", status.Phases[V2PhaseAttempt])
	}
}

func TestV2BudgetOrderAndGrantCeilings(t *testing.T) {
	policy := v2Policy(func(p *V2BudgetPolicy) {
		p.CeilingMicros = 1000
		p.OrderCeilingMicros = 120
		p.Phases[V2PhaseAttempt] = 1000
	})
	desk, _ := v2BudgetDesk(t, policy)
	first := v2ApprovedOrder(t, desk, "grant-first")
	second := v2ApprovedOrder(t, desk, "grant-second")

	v2MustReserve(t, desk, first.ID, "grant-1", V2PhaseAttempt, 100)
	if _, err := desk.Reserve(v2ReserveRequest(t, desk, first.ID, "grant-2", V2PhaseAttempt, 30)); err == nil {
		t.Fatal("order or grant ceiling was exceeded")
	}
	v2MustReserve(t, desk, first.ID, "grant-2", V2PhaseAttempt, 20)
	if _, err := desk.Reserve(v2ReserveRequest(t, desk, first.ID, "grant-3", V2PhaseAttempt, 1)); err == nil {
		t.Fatal("order ceiling was exceeded after exact funding")
	}
	if _, err := desk.Reserve(v2ReserveRequest(t, desk, second.ID, "other-grant", V2PhaseAttempt, 100)); err != nil {
		t.Fatalf("a separate grant could not use its own ceiling: %v", err)
	}
}

func TestV2BudgetCountsAcrossRevisionsAndGrants(t *testing.T) {
	policy := v2Policy(func(p *V2BudgetPolicy) {
		p.MaxPlans, p.MaxAttempts, p.MaxRepairs = 1, 1, 1
	})
	desk, _ := v2BudgetDesk(t, policy)
	order := v2ApprovedOrder(t, desk, "counts")
	v2MustReserve(t, desk, order.ID, "plan-1", V2PhasePlanning, 10)
	if _, err := desk.Reserve(v2ReserveRequest(t, desk, order.ID, "plan-2", V2PhasePlanning, 10)); err == nil {
		t.Fatal("planning count was not enforced")
	}
	v2MustReserve(t, desk, order.ID, "attempt-1", V2PhaseAttempt, 10)

	// A new revision and a new grant digest must not reset the counters.
	event := mustV2Event(t, "revise", "owner", "proj", "revise-counts")
	if _, err := desk.Update(order.ID, event, func(current *V2Order) (string, error) {
		current.Generation++
		current.PolicyDigest = digestOfBytes([]byte("grant-renewed"))
		return "revised", nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := desk.Reserve(v2ReserveRequest(t, desk, order.ID, "attempt-2", V2PhaseAttempt, 10)); err == nil {
		t.Fatal("attempt count reset across a revision or grant")
	}
	v2MustReserve(t, desk, order.ID, "repair-1", V2PhaseRepair, 10)
	if _, err := desk.Reserve(v2ReserveRequest(t, desk, order.ID, "repair-2", V2PhaseRepair, 10)); err == nil {
		t.Fatal("repair count was not enforced")
	}
}

func TestV2BudgetRejectsInvalidLimitsAndAccounts(t *testing.T) {
	negative := v2Policy(func(p *V2BudgetPolicy) { p.CeilingMicros = -1 })
	desk, _ := v2BudgetDesk(t, negative)
	if _, err := desk.Budget(); err == nil {
		t.Fatal("negative project ceiling was accepted")
	}
	overflow := v2Policy(func(p *V2BudgetPolicy) { p.CeilingMicros = math.MaxInt64 })
	desk, _ = v2BudgetDesk(t, overflow)
	if _, err := desk.Budget(); err == nil {
		t.Fatal("overflowing project ceiling was accepted")
	}

	policy := v2Policy(func(p *V2BudgetPolicy) { p.Account = "acct-1" })
	desk, fixture := v2BudgetDesk(t, policy)
	if _, err := desk.Budget(); !errors.Is(err, errV2Cutover) {
		t.Fatalf("missing account evidence did not block admission: %v", err)
	}
	cutover := v2CutoverEvidence(t, fixture, "acct-1", v2TestClock, 0, nil, nil)
	if _, err := desk.BindCutover(cutover); err != nil {
		t.Fatal(err)
	}
	order := v2ApprovedOrder(t, desk, "accounts")
	for _, account := range []string{"", "acct-2"} {
		request := v2ReserveRequest(t, desk, order.ID, "account-"+account, V2PhaseAttempt, 10)
		request.Account = account
		if _, err := desk.Reserve(request); !errors.Is(err, errV2Account) {
			t.Fatalf("account %q was not refused: %v", account, err)
		}
	}
	request := v2ReserveRequest(t, desk, order.ID, "account-overflow", V2PhaseAttempt, math.MaxInt64)
	if _, err := desk.Reserve(request); err == nil {
		t.Fatal("overflowing reservation was accepted")
	}
	admitted := v2MustReserve(t, desk, order.ID, "account-ok", V2PhaseAttempt, 40)
	for _, spent := range []int64{-1, 41} {
		evidence := v2FinalEvidence(t, fixture, order.ID, admitted.Reservation, spent)
		if _, err := desk.Settle(V2Settlement{Order: order.ID, EffectID: admitted.Reservation.EffectID, Final: true, Evidence: evidence}); err == nil {
			t.Fatalf("settlement of %d was accepted", spent)
		}
	}
	if status := v2MustBudget(t, desk); status.OpenMicros != 40 {
		t.Fatalf("invalid settlement changed the ledger: %+v", status)
	}
}

func TestV2BudgetOverflowingSettledTotalsBlock(t *testing.T) {
	desk, _ := v2BudgetDesk(t, v2Policy(nil))
	first := v2ApprovedOrder(t, desk, "overflow-a")
	second := v2ApprovedOrder(t, desk, "overflow-b")
	v2InjectSettled(t, desk, first.ID, v2MicrosMax, "a")
	v2InjectSettled(t, desk, second.ID, v2MicrosMax, "b")
	if _, err := desk.Budget(); err == nil {
		t.Fatal("overflowing project total was accepted")
	}
}

func TestV2BudgetCutoverBoundOnce(t *testing.T) {
	policy := v2Policy(func(p *V2BudgetPolicy) {
		p.Account = "acct-1"
		p.CeilingMicros, p.OrderCeilingMicros = 200, 100
		p.Phases[V2PhaseAttempt] = 200
	})
	desk, fixture := v2BudgetDesk(t, policy)
	desk.policy.Limits.MaxCostMicros = 100
	journal := v2V1Journal(t, desk)
	v2V1Write(t, journal, "v1-a", 0, 40, "Running", v2TestClock.Add(20*time.Minute), "grant:v1-a")

	if _, err := desk.Budget(); !errors.Is(err, errV2Cutover) {
		t.Fatalf("admission without a cutover was allowed: %v", err)
	}
	cutover := v2CutoverEvidence(t, fixture, "acct-1", v2TestClock.Add(time.Hour), 55,
		map[string]int64{"v1-a": 40}, []V2CutoverPriorCharge{{EffectID: "failed-plan", Phase: V2PhasePlanning, Micros: 5}})
	if _, err := desk.BindCutover(cutover); err != nil {
		t.Fatal(err)
	}
	if _, err := desk.BindCutover(cutover); err != nil {
		t.Fatalf("identical cutover was not replayed: %v", err)
	}
	changed := cutover
	changed.OpeningMicros = 56
	if err := changed.Sign(fixture.key); err != nil {
		t.Fatal(err)
	}
	if _, err := desk.BindCutover(changed); !errors.Is(err, errV2Conflict) {
		t.Fatalf("a second opening balance was applied: %v", err)
	}
	status := v2MustBudget(t, desk)
	if status.OpeningMicros != 55 || status.V1ReservedMicros != 60 || status.AvailableMicros != 85 {
		t.Fatalf("opening balance was reapplied or omitted: %+v", status)
	}
	order := v2ApprovedOrder(t, desk, "cutover")
	v2MustReserve(t, desk, order.ID, "opening-1", V2PhaseAttempt, 85)
	if _, err := desk.Reserve(v2ReserveRequest(t, desk, order.ID, "opening-2", V2PhaseAttempt, 1)); err == nil {
		t.Fatal("the opening balance was counted more than once")
	}
}

func TestV2BudgetOlderOrIncompleteCutoverBlocks(t *testing.T) {
	policy := v2Policy(func(p *V2BudgetPolicy) {
		p.Account = "acct-1"
		p.CeilingMicros = 300
	})
	desk, fixture := v2BudgetDesk(t, policy)
	desk.policy.Limits.MaxCostMicros = 100
	journal := v2V1Journal(t, desk)
	v2V1Write(t, journal, "v1-a", 0, 40, "Running", v2TestClock.Add(20*time.Minute), "grant:v1-a")

	// Evidence taken before the V1 write cannot reconcile it.
	incomplete := v2CutoverEvidence(t, fixture, "acct-1", v2TestClock, 40, nil, nil)
	if _, err := desk.BindCutover(incomplete); err != nil {
		t.Fatal(err)
	}
	if _, err := desk.Budget(); err == nil {
		t.Fatal("older cutover evidence was accepted")
	}

	// The same opening balance as the fixture checks.
	second, secondFixture := v2BudgetDesk(t, policy)
	second.policy.Limits.MaxCostMicros = 100
	secondJournal := v2V1Journal(t, second)
	v2V1Write(t, secondJournal, "v1-a", 0, 40, "Running", v2TestClock.Add(20*time.Minute), "grant:v1-a")
	understated := v2CutoverEvidence(t, secondFixture, "acct-1", v2TestClock.Add(30*time.Minute), 10, nil, nil)
	if _, err := second.BindCutover(understated); err != nil {
		t.Fatal(err)
	}
	if _, err := second.Budget(); err == nil {
		t.Fatal("understated opening balance was accepted")
	}

	// A snapshot ahead of the V1 journal is stale evidence.
	third, thirdFixture := v2BudgetDesk(t, policy)
	third.policy.Limits.MaxCostMicros = 100
	thirdJournal := v2V1Journal(t, third)
	v2V1Write(t, thirdJournal, "v1-a", 0, 40, "Running", v2TestClock.Add(20*time.Minute), "grant:v1-a")
	ahead := v2CutoverEvidence(t, thirdFixture, "acct-1", v2TestClock.Add(time.Hour), 60, map[string]int64{"v1-a": 50}, nil)
	if _, err := third.BindCutover(ahead); err != nil {
		t.Fatal(err)
	}
	if _, err := third.Budget(); err == nil {
		t.Fatal("cutover snapshot ahead of the V1 ledger was accepted")
	}
}

func TestV2BudgetUnreadableBalanceBlocksAdmission(t *testing.T) {
	desk, _ := v2BudgetDesk(t, v2Policy(nil))
	first := v2ApprovedOrder(t, desk, "readable")
	second := v2ApprovedOrder(t, desk, "corrupt")
	event := mustV2Event(t, "corrupt", "test", "proj", "corrupt-budget")
	if _, err := desk.Update(second.ID, event, func(order *V2Order) (string, error) {
		return "corrupted", order.PutUnit(v2BudgetUnitKey, "not-an-object")
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := desk.Reserve(v2ReserveRequest(t, desk, first.ID, "blocked", V2PhaseAttempt, 10)); err == nil {
		t.Fatal("admission ignored an unreadable balance")
	}

	anchorDesk, _ := v2BudgetDesk(t, v2Policy(nil))
	order := v2ApprovedOrder(t, anchorDesk, "anchor")
	v2MustReserve(t, anchorDesk, order.ID, "anchor-1", V2PhaseAttempt, 10)
	raw, err := os.ReadFile(anchorDesk.inventoryPath())
	if err != nil {
		t.Fatal(err)
	}
	var inventory v2InventoryFile
	if err = decodeOrder(raw, &inventory); err != nil {
		t.Fatal(err)
	}
	entry := inventory.Orders[order.ID]
	entry.Digest = "sha256:0000"
	inventory.Orders[order.ID] = entry
	if err = writeV2File(anchorDesk.journal.audit, "inventory.json", orderJSON(inventory)); err != nil {
		t.Fatal(err)
	}
	if _, err := anchorDesk.Reserve(v2ReserveRequest(t, anchorDesk, order.ID, "anchor-2", V2PhaseAttempt, 10)); err == nil {
		t.Fatal("admission ignored a broken inventory anchor")
	}
}

func TestV2BudgetLostMeterReplyHoldsCeilingAcrossRestart(t *testing.T) {
	desk, fixture := v2BudgetDesk(t, v2Policy(nil))
	order := v2ApprovedOrder(t, desk, "restart")
	admitted := v2MustReserve(t, desk, order.ID, "effect-lost", V2PhaseVerification, 50)

	result, err := desk.Settle(V2Settlement{Order: order.ID, EffectID: "effect-lost"})
	if err != nil || result.Status != "unresolved" {
		t.Fatalf("unresolved use: %v %+v", err, result)
	}
	if status := v2MustBudget(t, desk); status.OpenMicros != 50 || status.SettledMicros != 0 {
		t.Fatalf("unresolved use released the ceiling: %+v", status)
	}

	restarted := fixture.reopen(t)
	reservation, err := restarted.Reservation(order.ID, "effect-lost")
	if err != nil || reservation.Status != V2ReservationOpen {
		t.Fatalf("restart did not preserve the hold: %v %+v", err, reservation)
	}
	if status := v2MustBudget(t, restarted); status.OpenMicros != 50 {
		t.Fatalf("restart changed the outstanding amount: %+v", status)
	}

	settlement := V2Settlement{Order: order.ID, EffectID: "effect-lost", Final: true,
		Evidence: v2FinalEvidence(t, fixture, order.ID, admitted.Reservation, 30)}
	if _, err = restarted.Settle(settlement); err != nil {
		t.Fatal(err)
	}
	replayed, err := restarted.Settle(settlement)
	if err != nil || !replayed.Replayed || replayed.Reservation.SettledMicros != 30 {
		t.Fatalf("duplicate final bill: %v %+v", err, replayed)
	}
	status := v2MustBudget(t, restarted)
	if status.SettledMicros != 30 || status.OpenMicros != 0 || status.AvailableMicros != 970 {
		t.Fatalf("final bill was booked more than once: %+v", status)
	}
}

func TestV2CutoverStatusAndVerify(t *testing.T) {
	policy := v2Policy(func(p *V2BudgetPolicy) {
		p.Account = "acct-1"
		p.CeilingMicros, p.OrderCeilingMicros = 300, 100
	})
	desk, fixture := v2BudgetDesk(t, policy)
	desk.policy.Limits.MaxCostMicros = 100

	status, err := desk.CutoverStatus()
	if err != nil || status.State != V2CutoverStateMissing || status.Bound || status.Valid || status.PolicyAccount != "acct-1" {
		t.Fatalf("missing opening balance: %v %+v", err, status)
	}

	valid := v2CutoverEvidence(t, fixture, "acct-1", v2TestClock.Add(time.Hour), 25, nil, nil)
	status, err = desk.VerifyCutover(valid)
	if err != nil || status.State != V2CutoverStateValid || !status.Valid || status.Bound || status.OpeningMicros != 25 {
		t.Fatalf("candidate verification: %v %+v", err, status)
	}
	if _, err = desk.BindCutover(valid); err != nil {
		t.Fatal(err)
	}
	status, err = desk.CutoverStatus()
	if err != nil || status.State != V2CutoverStateBound || !status.Bound || !status.Valid || status.OpeningMicros != 25 {
		t.Fatalf("bound status: %v %+v", err, status)
	}

	changed := valid
	changed.OpeningMicros = 26
	if err = changed.Sign(fixture.key); err != nil {
		t.Fatal(err)
	}
	if _, err = desk.BindCutover(changed); !errors.Is(err, ErrV2CutoverConflict) {
		t.Fatalf("changed opening bytes were accepted: %v", err)
	}

	mismatched := v2CutoverEvidence(t, fixture, "acct-2", v2TestClock.Add(time.Hour), 1, nil, nil)
	status, err = desk.VerifyCutover(mismatched)
	if !errors.Is(err, ErrV2CutoverAccount) || status.State != V2CutoverStateMismatched || status.Valid {
		t.Fatalf("mismatched account: %v %+v", err, status)
	}

	stale := v2CutoverEvidence(t, fixture, "acct-1", v2TestClock.Add(time.Hour), 0, nil,
		[]V2CutoverPriorCharge{{EffectID: "failed-plan", Phase: V2PhasePlanning, Micros: 5}})
	status, err = desk.VerifyCutover(stale)
	if !errors.Is(err, ErrV2CutoverStale) || status.State != V2CutoverStateStale {
		t.Fatalf("understated opening balance: %v %+v", err, status)
	}

	orphan := v2CutoverEvidence(t, fixture, "acct-1", v2TestClock.Add(time.Hour), 1, map[string]int64{"v1-missing": 1}, nil)
	status, err = desk.VerifyCutover(orphan)
	if !errors.Is(err, ErrV2CutoverStale) || status.State != V2CutoverStateStale {
		t.Fatalf("cutover naming a missing V1 order: %v %+v", err, status)
	}

	unsigned := valid
	unsigned.OpeningMicros = 27
	status, err = desk.VerifyCutover(unsigned)
	if err == nil || status.State != V2CutoverStateInvalid || status.Valid {
		t.Fatalf("unsigned candidate was accepted: %v %+v", err, status)
	}
}

func TestV2BudgetConfirmedTeardownSettlement(t *testing.T) {
	desk, _ := v2BudgetDesk(t, v2Policy(nil))
	order := v2ApprovedOrder(t, desk, "teardown")
	admitted := v2MustReserve(t, desk, order.ID, "qualify-1", V2PhaseVerification, 40)

	wrong := V2ConfirmedTeardown{GuestID: "other-guest", Confirmed: true, At: v2TestClock.Add(time.Minute)}
	if _, err := desk.Settle(V2Settlement{Order: order.ID, EffectID: "qualify-1", Teardown: &wrong}); err == nil {
		t.Fatal("teardown for another guest was accepted")
	}
	if status := v2MustBudget(t, desk); status.OpenMicros != 40 || status.SettledMicros != 0 {
		t.Fatalf("refused teardown changed the ledger: %+v", status)
	}
	confirmed := V2ConfirmedTeardown{GuestID: admitted.Reservation.CubeID, Confirmed: true, At: v2TestClock.Add(time.Minute)}
	result, err := desk.Settle(V2Settlement{Order: order.ID, EffectID: "qualify-1", Teardown: &confirmed})
	if err != nil || result.Status != "settled" || result.Reservation.SettledMicros != 40 {
		t.Fatalf("confirmed teardown did not settle the reservation: %v %+v", err, result)
	}
	replayed, err := desk.Settle(V2Settlement{Order: order.ID, EffectID: "qualify-1", Teardown: &confirmed})
	if err != nil || !replayed.Replayed {
		t.Fatalf("repeated teardown settlement was not idempotent: %v %+v", err, replayed)
	}
	status := v2MustBudget(t, desk)
	if status.OpenMicros != 0 || status.SettledMicros != 40 || status.Phases[V2PhaseVerification].SettledMicros != 40 {
		t.Fatalf("teardown settlement did not book the bounded ceiling once: %+v", status)
	}
}
