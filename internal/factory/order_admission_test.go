package factory

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/sandbox/cube"
)

type v2FakeProvider struct {
	guard   func(context.Context, sandbox.Spec) error
	created []sandbox.Spec
}

func (p *v2FakeProvider) Name() string                       { return "fake" }
func (p *v2FakeProvider) Capabilities() sandbox.Capabilities { return sandbox.Capabilities{} }

func (p *v2FakeProvider) Create(ctx context.Context, spec sandbox.Spec) (sandbox.Sandbox, error) {
	if p.guard != nil {
		if err := p.guard(ctx, spec); err != nil {
			return nil, err
		}
	}
	p.created = append(p.created, spec)
	return v2FakeSandbox{id: fmt.Sprintf("cube-%d", len(p.created))}, nil
}

func (p *v2FakeProvider) Reattach(context.Context, string) (sandbox.Sandbox, error) {
	return nil, errors.New("unsupported")
}
func (p *v2FakeProvider) Destroy(context.Context, string) error        { return nil }
func (p *v2FakeProvider) List(context.Context) ([]sandbox.Info, error) { return nil, nil }
func (p *v2FakeProvider) Ping(context.Context) error                   { return nil }

type v2FakeSandbox struct{ id string }

func (s v2FakeSandbox) ID() string       { return s.id }
func (s v2FakeSandbox) Template() string { return "test" }
func (s v2FakeSandbox) Execute(context.Context, sandbox.Command) (sandbox.Execution, error) {
	return sandbox.Execution{}, errors.New("unsupported")
}
func (s v2FakeSandbox) WriteFile(context.Context, string, []byte) error {
	return errors.New("unsupported")
}
func (s v2FakeSandbox) ReadFile(context.Context, string) ([]byte, error) {
	return nil, errors.New("unsupported")
}
func (s v2FakeSandbox) Destroy(context.Context) error { return nil }

func v2CreationReservation(t *testing.T, desk *V2Desk, orderID, effect string, micros int64) V2Admission {
	t.Helper()
	request := V2ReserveRequest{
		Order: orderID, EffectID: effect, Phase: V2PhaseAttempt, Lease: "lease-" + effect,
		Account: "", Principal: "coordinator", Micros: micros, At: v2TestClock,
	}
	admission, err := desk.Reserve(request)
	if err != nil {
		t.Fatalf("creation reservation: %v", err)
	}
	return admission
}

func v2CreationRequest(effect string) V2FirstUseRequest {
	return V2FirstUseRequest{
		EffectID: effect, Kind: V2ClaimCreation, Phase: V2PhaseAttempt,
		Lease: "lease-" + effect, At: v2TestClock,
	}
}

func v2HoldOrder(t *testing.T, desk *V2Desk, orderID, eventID, reason string) {
	t.Helper()
	event := mustV2Event(t, "hold", "owner", "proj", eventID)
	if _, err := desk.Update(orderID, event, func(order *V2Order) (string, error) {
		order.Hold = reason
		return "held", nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestV2FirstUseClaimLifecycle(t *testing.T) {
	desk, fixture := v2BudgetDesk(t, v2Policy(nil))
	order := v2ApprovedOrder(t, desk, "first-use")
	admitted := v2CreationReservation(t, desk, order.ID, "effect-create", 40)

	claim, err := desk.ClaimFirstUse(order.ID, v2CreationRequest("effect-create"))
	if err != nil || claim.Status != V2FirstUseClaimed || claim.EffectID != "effect-create" {
		t.Fatalf("claim: %v %+v", err, claim)
	}
	again, err := desk.ClaimFirstUse(order.ID, v2CreationRequest("effect-create"))
	if err != nil || again.Status != V2FirstUseClaimed {
		t.Fatalf("retried claim did not recover its status: %v %+v", err, again)
	}
	changed := v2CreationRequest("effect-create")
	changed.Lease = "lease-other"
	if _, err = desk.ClaimFirstUse(order.ID, changed); !errors.Is(err, errV2Conflict) {
		t.Fatalf("different binding under one effect id was accepted: %v", err)
	}

	begun, err := desk.BeginFirstUse(order.ID, v2CreationRequest("effect-create"))
	if err != nil || begun.Status != V2FirstUseInFlight {
		t.Fatalf("begin: %v %+v", err, begun)
	}
	if begun, err = desk.BeginFirstUse(order.ID, v2CreationRequest("effect-create")); err != nil || begun.Status != V2FirstUseInFlight {
		t.Fatalf("retried begin changed the right: %v %+v", err, begun)
	}

	start := v2CreationRequest("effect-create")
	start.GuestID = "cube-created"
	start.At = v2TestClock.Add(time.Minute)
	started, err := desk.RecordFirstUse(order.ID, start)
	if err != nil || started.Status != V2FirstUseStarted || started.GuestID != "cube-created" {
		t.Fatalf("record start: %v %+v", err, started)
	}
	reservation, err := desk.Reservation(order.ID, "effect-create")
	if err != nil || reservation.CubeID != "cube-created" {
		t.Fatalf("created guest was not bound to the reservation: %v %+v", err, reservation)
	}
	if replay, err := desk.ClaimFirstUse(order.ID, v2CreationRequest("effect-create")); err != nil || replay.Status != V2FirstUseStarted {
		t.Fatalf("repeated claim granted a second right: %v %+v", err, replay)
	}

	metering := V2FirstUseRequest{
		EffectID: "effect-create", Kind: V2ClaimMetering, Phase: V2PhaseAttempt,
		Lease: "lease-effect-create", CubeID: "cube-created", At: v2TestClock.Add(2 * time.Minute),
	}
	if _, err = desk.ClaimFirstUse(order.ID, metering); err != nil {
		t.Fatalf("metering claim: %v", err)
	}
	wrong := metering
	wrong.CubeID = "cube-other"
	if _, err = desk.ClaimFirstUse(order.ID, wrong); err == nil {
		t.Fatal("metering right was bound to the wrong Cube")
	}
	if _, err = desk.BeginFirstUse(order.ID, metering); err != nil {
		t.Fatalf("metering boundary: %v", err)
	}

	settledReservation, err := desk.Reservation(order.ID, "effect-create")
	if err != nil {
		t.Fatal(err)
	}
	final := V2Settlement{Order: order.ID, EffectID: "effect-create", Final: true,
		Evidence: v2FinalEvidence(t, fixture, order.ID, settledReservation, 17)}
	if _, err = desk.Settle(final); err != nil {
		t.Fatalf("final measurement after first use: %v", err)
	}
	if _, err = desk.ClaimFirstUse(order.ID, v2CreationRequest("effect-create")); err != nil {
		t.Fatalf("claim replay after settlement: %v", err)
	}
	if _, err = desk.ClaimFirstUse(order.ID, V2FirstUseRequest{EffectID: "unknown", Kind: V2ClaimCreation, Phase: V2PhaseAttempt, Lease: "lease-unknown", At: v2TestClock}); err == nil {
		t.Fatal("claim without a funded effect was granted")
	}
	_ = admitted
}

func TestV2FirstUseDirectCreationDenied(t *testing.T) {
	desk, _ := v2BudgetDesk(t, v2Policy(nil))
	order := v2ApprovedOrder(t, desk, "direct-create")
	v2CreationReservation(t, desk, order.ID, "effect-create", 40)

	guard := NewV2CreateGuard()
	provider := &v2FakeProvider{guard: guard.Check}
	direct := sandbox.Spec{Template: "test", Metadata: map[string]string{
		v2MetadataOrigin: v2OriginV2, v2MetadataOrder: order.ID, v2MetadataEffect: "effect-create",
	}}
	if _, err := provider.Create(t.Context(), direct); err == nil {
		t.Fatal("direct Cube creation without a first-use claim was admitted")
	}
	if len(provider.created) != 0 {
		t.Fatal("a refused direct create reached the provider")
	}
	direct.Metadata[v2MetadataClaim] = "guessed-token"
	if _, err := provider.Create(t.Context(), direct); err == nil {
		t.Fatal("a guessed first-use token was accepted")
	}

	adapter := V2CreationAdapter{Provider: provider, Authority: desk, Guard: guard, Now: func() time.Time { return v2TestClock }}
	guest, err := adapter.Create(t.Context(), order.ID, "effect-create", V2PhaseAttempt, "lease-effect-create", sandbox.Spec{Template: "test"})
	if err != nil {
		t.Fatalf("trusted creation adapter: %v", err)
	}
	if guest.ID() != "cube-1" || len(provider.created) != 1 {
		t.Fatalf("provider did not create exactly one guest: %s %d", guest.ID(), len(provider.created))
	}
	captured := provider.created[0]
	if captured.Metadata[v2MetadataOrigin] != v2OriginV2 || captured.Metadata[v2MetadataOrder] != order.ID ||
		captured.Metadata[v2MetadataEffect] != "effect-create" || captured.Metadata[v2MetadataClaim] == "" {
		t.Fatal("adapter did not bind the provisioned guest to its admitted effect")
	}
	if _, err = provider.Create(t.Context(), captured); err == nil {
		t.Fatal("a used first-use token created a second guest")
	}
	claim, err := desk.FirstUseStatus(order.ID, V2ClaimCreation, "effect-create")
	if err != nil || claim.Status != V2FirstUseStarted || claim.GuestID != "cube-1" {
		t.Fatalf("adapter did not record the created guest: %v %+v", err, claim)
	}
}

func TestV2CreateGuardWithCubeProvider(t *testing.T) {
	desk, _ := v2BudgetDesk(t, v2Policy(nil))
	order := v2ApprovedOrder(t, desk, "cube-guard")
	v2CreationReservation(t, desk, order.ID, "effect-cube", 40)

	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"sandboxID":"test-sandbox","templateID":"test-template"}`))
	}))
	defer server.Close()
	guard := NewV2CreateGuard()
	provider, err := cube.New(cube.Config{
		APIURL: server.URL, TemplateID: "test-template", ProxyNodeIP: "127.0.0.1", ProxyPortHTTP: 80,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()

	direct := sandbox.Spec{
		Template: "test-template",
		Metadata: map[string]string{
			v2MetadataOrigin: v2OriginV2, v2MetadataOrder: order.ID, v2MetadataEffect: "effect-cube",
		},
	}
	if _, err := v2CreateGuardFor(provider); err == nil {
		t.Fatal("unguarded cube provider satisfied the guard proof even with a known guard value")
	}
	wrapped, err := NewV2GuardedProvider(provider, guard)
	if err != nil {
		t.Fatalf("wrap cube provider with factory guard: %v", err)
	}
	if _, err := NewV2GuardedProvider(nil, guard); err == nil {
		t.Fatal("guarded provider wrapper accepted a missing provider")
	}
	if _, err := NewV2GuardedProvider(provider, nil); err == nil {
		t.Fatal("guarded provider wrapper accepted a missing guard")
	}
	if _, err := wrapped.Create(t.Context(), direct); err == nil {
		t.Fatal("wrapped cube provider admitted an unclaimed V2 create")
	}
	if requests.Load() != 0 {
		t.Fatalf("unclaimed create reached the Cube API %d times", requests.Load())
	}

	adapter := V2CreationAdapter{
		Provider: wrapped, Authority: desk, Guard: guard, Now: func() time.Time { return v2TestClock },
	}
	guest, err := adapter.Create(t.Context(), order.ID, "effect-cube", V2PhaseAttempt, "lease-effect-cube",
		sandbox.Spec{Template: "test-template"})
	if err != nil {
		t.Fatalf("claimed creation through the cube guard failed: %v", err)
	}
	if guest.ID() != "test-sandbox" || requests.Load() != 1 {
		t.Fatalf("claimed creation did not reach the Cube API exactly once: guest=%s requests=%d", guest.ID(), requests.Load())
	}
	if _, err := wrapped.Create(t.Context(), direct); err == nil {
		t.Fatal("used first-use claim accepted a second direct create")
	}
	if requests.Load() != 1 {
		t.Fatalf("refused second create reached the Cube API: %d", requests.Load())
	}
}

func TestV2FirstUseBoundaryDeniesAfterHold(t *testing.T) {
	desk, fixture := v2BudgetDesk(t, v2Policy(nil))
	first := v2ApprovedOrder(t, desk, "hold-first")
	second := v2ApprovedOrder(t, desk, "hold-second")
	firstAdmission := v2CreationReservation(t, desk, first.ID, "effect-first", 40)
	secondAdmission := v2CreationReservation(t, desk, second.ID, "effect-second", 40)

	v2HoldOrder(t, desk, first.ID, "hold-first-event", "operator paused")
	if _, err := desk.ClaimFirstUse(first.ID, v2CreationRequest("effect-first")); err == nil {
		t.Fatal("a committed hold did not deny first use")
	}

	if _, err := desk.ClaimFirstUse(second.ID, v2CreationRequest("effect-second")); err != nil {
		t.Fatalf("claim before the hold: %v", err)
	}
	if claim, err := desk.ClaimFirstUse(second.ID, v2CreationRequest("effect-second")); err != nil || claim.Status != V2FirstUseClaimed {
		t.Fatalf("lost reply did not recover the original claim: %v %+v", err, claim)
	}
	v2HoldOrder(t, desk, second.ID, "hold-second-event", "operator paused")
	if _, err := desk.BeginFirstUse(second.ID, v2CreationRequest("effect-second")); err == nil {
		t.Fatal("the hold did not deny first use at the boundary")
	}
	status := v2MustBudget(t, desk)
	if status.OpenMicros != 80 {
		t.Fatalf("denied rights released their ceilings: %+v", status)
	}
	// An admitted effect remains accounted and can still be reconciled while held.
	if _, err := desk.Settle(V2Settlement{Order: second.ID, EffectID: "effect-second", Final: true,
		Evidence: v2FinalEvidence(t, fixture, second.ID, secondAdmission.Reservation, 25)}); err != nil {
		t.Fatalf("reconcile a held effect: %v", err)
	}
	status = v2MustBudget(t, desk)
	if status.SettledMicros != 25 || status.OpenMicros != 40 {
		t.Fatalf("held reconciliation booked the wrong amount: %+v", status)
	}
	_ = firstAdmission
}

func TestV2FirstUseClaimVersusHoldRace(t *testing.T) {
	desk, fixture := v2BudgetDesk(t, v2Policy(nil))
	first := v2ApprovedOrder(t, desk, "race-first")
	second := v2ApprovedOrder(t, desk, "race-second")
	firstAdmission := v2CreationReservation(t, desk, first.ID, "effect-race-first", 40)
	secondAdmission := v2CreationReservation(t, desk, second.ID, "effect-race-second", 40)

	orders := []V2Order{first, second}
	requests := []V2FirstUseRequest{v2CreationRequest("effect-race-first"), v2CreationRequest("effect-race-second")}
	holdEvents := []V2Event{
		mustV2Event(t, "hold", "owner", "proj", "race-hold-0"),
		mustV2Event(t, "hold", "owner", "proj", "race-hold-1"),
	}
	claimErrors := make([]error, 2)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range orders {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			<-start
			_, claimErrors[i] = desk.ClaimFirstUse(orders[i].ID, requests[i])
		}(i)
		go func(i int) {
			defer wg.Done()
			<-start
			_, _ = desk.Update(orders[i].ID, holdEvents[i], func(order *V2Order) (string, error) {
				order.Hold = "race hold"
				return "held", nil
			})
		}(i)
	}
	close(start)
	wg.Wait()

	for i, order := range orders {
		current, _, err := desk.Load(order.ID)
		if err != nil || current.Hold == "" {
			t.Fatalf("order %d was not held: %v", i, err)
		}
		if claimErrors[i] != nil {
			if _, err = desk.FirstUseStatus(order.ID, V2ClaimCreation, requests[i].EffectID); err == nil {
				t.Fatalf("order %d created a right while reporting denial", i)
			}
			continue
		}
		// The claim won the race; the hold now denies the boundary, and the
		// in-flight accounting keeps the ceiling until it is reconciled.
		if _, err = desk.BeginFirstUse(order.ID, requests[i]); err == nil {
			t.Fatalf("order %d began first use after a committed hold", i)
		}
		if claim, err := desk.ClaimFirstUse(order.ID, requests[i]); err != nil || claim.Status != V2FirstUseClaimed {
			t.Fatalf("order %d lost its recoverable claim: %v %+v", i, err, claim)
		}
	}
	if status := v2MustBudget(t, desk); status.OpenMicros != 80 {
		t.Fatalf("raced effects were not each counted once: %+v", status)
	}

	for i, admission := range []V2Admission{firstAdmission, secondAdmission} {
		if _, err := desk.Settle(V2Settlement{Order: orders[i].ID, EffectID: requests[i].EffectID, Final: true,
			Evidence: v2FinalEvidence(t, fixture, orders[i].ID, admission.Reservation, 10)}); err != nil {
			t.Fatalf("reconcile raced effect %d: %v", i, err)
		}
	}
	status := v2MustBudget(t, desk)
	if status.OpenMicros != 0 || status.SettledMicros != 20 {
		t.Fatalf("raced effects settled incorrectly: %+v", status)
	}
}

func TestV2FirstUseGuestCreatedBeforeID(t *testing.T) {
	desk, _ := v2BudgetDesk(t, v2Policy(nil))
	order := v2ApprovedOrder(t, desk, "lost-id")
	v2CreationReservation(t, desk, order.ID, "effect-lost", 40)
	if _, err := desk.ClaimFirstUse(order.ID, v2CreationRequest("effect-lost")); err != nil {
		t.Fatal(err)
	}
	if _, err := desk.BeginFirstUse(order.ID, v2CreationRequest("effect-lost")); err != nil {
		t.Fatal(err)
	}

	// Two owned guests with the effect identity cannot prove which request won.
	ambiguous := []sandbox.Info{
		{ID: "cube-a", Metadata: map[string]string{v2MetadataOrigin: v2OriginV2, v2MetadataOrder: order.ID, v2MetadataEffect: "effect-lost"}},
		{ID: "cube-b", Metadata: map[string]string{v2MetadataOrigin: v2OriginV2, v2MetadataOrder: order.ID, v2MetadataEffect: "effect-lost"}},
	}
	if _, err := desk.ReconcileCreation(order.ID, "effect-lost", ambiguous, nil); err == nil {
		t.Fatal("ambiguous ownership resolved to one guest")
	}
	if claim, err := desk.FirstUseStatus(order.ID, V2ClaimCreation, "effect-lost"); err != nil || claim.Status != V2FirstUseInFlight {
		t.Fatalf("ambiguity changed the right: %v %+v", err, claim)
	}
	if _, err := desk.ReconcileCreation(order.ID, "effect-lost", nil, nil); err == nil {
		t.Fatal("an empty inventory proved no start")
	}
	if status := v2MustBudget(t, desk); status.OpenMicros != 40 {
		t.Fatalf("unresolved creation released its ceiling: %+v", status)
	}

	single := []sandbox.Info{{ID: "cube-owned", Metadata: map[string]string{v2MetadataOrigin: v2OriginV2, v2MetadataOrder: order.ID, v2MetadataEffect: "effect-lost"}}}
	claim, err := desk.ReconcileCreation(order.ID, "effect-lost", single, nil)
	if err != nil || claim.Status != V2FirstUseStarted || claim.GuestID != "cube-owned" {
		t.Fatalf("scoped inventory did not bind the created guest: %v %+v", err, claim)
	}
	reservation, err := desk.Reservation(order.ID, "effect-lost")
	if err != nil || reservation.CubeID != "cube-owned" {
		t.Fatalf("reconciled guest was not bound to the reservation: %v %+v", err, reservation)
	}
	if status := v2MustBudget(t, desk); status.OpenMicros != 40 {
		t.Fatalf("reconciled use released the ceiling before the final bill: %+v", status)
	}
}

func TestV2FirstUseNoStartClosesRight(t *testing.T) {
	desk, fixture := v2BudgetDesk(t, v2Policy(nil))
	order := v2ApprovedOrder(t, desk, "no-start")
	admission := v2CreationReservation(t, desk, order.ID, "effect-nostart", 40)
	if _, err := desk.ClaimFirstUse(order.ID, v2CreationRequest("effect-nostart")); err != nil {
		t.Fatal(err)
	}
	if _, err := desk.BeginFirstUse(order.ID, v2CreationRequest("effect-nostart")); err != nil {
		t.Fatal(err)
	}
	evidence := v2NoStartEvidence(t, fixture, order.ID, admission.Reservation, V2ClaimCreation)
	claim, err := desk.ReconcileCreation(order.ID, "effect-nostart", nil, evidence)
	if err != nil || claim.Status != V2FirstUseClosed {
		t.Fatalf("signed no-start did not close the right: %v %+v", err, claim)
	}
	late := v2CreationRequest("effect-nostart")
	late.GuestID = "cube-late"
	late.At = v2TestClock.Add(time.Hour)
	if _, err = desk.RecordFirstUse(order.ID, late); err == nil {
		t.Fatal("a closed right admitted a delayed start")
	}
	status := v2MustBudget(t, desk)
	if status.OpenMicros != 0 || status.SettledMicros != 0 || status.AvailableMicros != 1000 {
		t.Fatalf("no-start did not release the unused ceiling: %+v", status)
	}
}

func TestV2MeterAdmittedBooksOnce(t *testing.T) {
	desk, _ := v2BudgetDesk(t, v2Policy(nil))
	order := v2ApprovedOrder(t, desk, "metered")
	observer := meterObserver(t, "none", func() {})
	observer.Model = meterModel
	// The coordinator must share the observer identity and policy digest it
	// uses to authenticate the returned measurement.
	desk.policy.Runtime.ObserverKey = observer.ObserverKey
	desk.policy.Runtime.PolicyDigest = observer.PolicyDigest
	desk.policy.Runtime.TimeoutSeconds = observer.TimeoutSeconds
	request := V2ReserveRequest{
		Order: order.ID, EffectID: "effect-metered", Phase: V2PhaseVerification,
		Lease: digestOfBytes([]byte(meterToken)), CubeID: "trusted-cube",
		Principal: "coordinator", Micros: 50, At: v2TestClock,
	}
	admission, err := desk.Reserve(request)
	if err != nil {
		t.Fatalf("reserve metered effect: %v", err)
	}
	usage, err := observer.MeterAdmitted(t.Context(), desk, order.ID, "effect-metered", meterToken, func(context.Context) error { return nil })
	if err != nil {
		t.Fatalf("metered admission: %v", err)
	}
	if usage.Completion.Report.SpentMicros != 17 {
		t.Fatalf("wrong booked spend: %+v", usage.Completion.Report)
	}
	reservation, err := desk.Reservation(order.ID, "effect-metered")
	if err != nil || reservation.Status != V2ReservationSettled || reservation.SettledMicros != 17 {
		t.Fatalf("metered effect was not settled once: %v %+v", err, reservation)
	}
	if status := v2MustBudget(t, desk); status.SettledMicros != 17 || status.OpenMicros != 0 {
		t.Fatalf("metered settlement is wrong: %+v", status)
	}
	if _, err = observer.MeterAdmitted(t.Context(), desk, order.ID, "effect-metered", meterToken, func(context.Context) error {
		t.Fatal("a settled effect started metered work again")
		return nil
	}); err == nil {
		t.Fatal("settled effect was admitted for a second metered invocation")
	}
	_ = admission
}

func TestV2MeterAdmittedRetainsCeilingWhenReplyDropped(t *testing.T) {
	desk, fixture := v2BudgetDesk(t, v2Policy(nil))
	order := v2ApprovedOrder(t, desk, "meter-lost")
	observer := meterObserver(t, "missing report", func() {})
	observer.Model = meterModel
	request := V2ReserveRequest{
		Order: order.ID, EffectID: "effect-meter-lost", Phase: V2PhaseVerification,
		Lease: digestOfBytes([]byte(meterToken)), CubeID: "trusted-cube",
		Principal: "coordinator", Micros: 50, At: v2TestClock,
	}
	admission, err := desk.Reserve(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = observer.MeterAdmitted(t.Context(), desk, order.ID, "effect-meter-lost", meterToken, func(context.Context) error { return nil }); err == nil {
		t.Fatal("a dropped final report admitted the work as settled")
	}
	reservation, err := desk.Reservation(order.ID, "effect-meter-lost")
	if err != nil || reservation.Status != V2ReservationOpen {
		t.Fatalf("dropped reply did not retain the ceiling: %v %+v", err, reservation)
	}
	if status := v2MustBudget(t, desk); status.OpenMicros != 50 {
		t.Fatalf("dropped reply changed the outstanding amount: %+v", status)
	}
	if _, err = desk.Settle(V2Settlement{Order: order.ID, EffectID: "effect-meter-lost", Final: true,
		Evidence: v2FinalEvidence(t, fixture, order.ID, admission.Reservation, 20)}); err != nil {
		t.Fatalf("signed reconciliation after the dropped reply: %v", err)
	}
	if status := v2MustBudget(t, desk); status.SettledMicros != 20 || status.OpenMicros != 0 {
		t.Fatalf("reconciled charge is wrong: %+v", status)
	}
}

func TestV2FirstUseStaleGenerationDenied(t *testing.T) {
	desk, _ := v2BudgetDesk(t, v2Policy(nil))
	order := v2ApprovedOrder(t, desk, "stale-generation")
	v2CreationReservation(t, desk, order.ID, "effect-generation", 40)

	stale := v2CreationRequest("effect-generation")
	stale.Generation = order.Generation + 1
	if _, err := desk.ClaimFirstUse(order.ID, stale); err == nil {
		t.Fatal("a claim for a future generation was admitted")
	}
	if _, err := desk.ClaimFirstUse(order.ID, v2CreationRequest("effect-generation")); err != nil {
		t.Fatal(err)
	}
	event := mustV2Event(t, "revise", "owner", "proj", "revise-generation")
	if _, err := desk.Update(order.ID, event, func(current *V2Order) (string, error) {
		current.Generation++
		return "revised", nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := desk.BeginFirstUse(order.ID, v2CreationRequest("effect-generation")); err == nil {
		t.Fatal("an admitted claim from an older generation crossed the boundary")
	}
}

func TestV2NoStartRequiresNoStartEvidence(t *testing.T) {
	desk, fixture := v2BudgetDesk(t, v2Policy(nil))
	order := v2ApprovedOrder(t, desk, "kind-check")
	admission := v2CreationReservation(t, desk, order.ID, "effect-kind", 40)
	if _, err := desk.ClaimFirstUse(order.ID, v2CreationRequest("effect-kind")); err != nil {
		t.Fatal(err)
	}
	if _, err := desk.BeginFirstUse(order.ID, v2CreationRequest("effect-kind")); err != nil {
		t.Fatal(err)
	}
	final := v2FinalEvidence(t, fixture, order.ID, admission.Reservation, 10)
	if _, err := desk.Settle(V2Settlement{Order: order.ID, EffectID: "effect-kind", NoStart: true, Evidence: final}); err == nil {
		t.Fatal("a final measurement released the ceiling as a no-start")
	}
	if status := v2MustBudget(t, desk); status.OpenMicros != 40 {
		t.Fatalf("wrong-kind evidence changed the ledger: %+v", status)
	}
}
