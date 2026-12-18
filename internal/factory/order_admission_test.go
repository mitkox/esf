package factory

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	nextID  string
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
	id := p.nextID
	if id == "" {
		id = fmt.Sprintf("cube-%d", len(p.created))
	}
	return v2FakeSandbox{id: id}, nil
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

// ── U9 planning admission, admitted meter boundary and admission RPC ───────

func TestV2PlanningGuestClaimsAndSignedUsage(t *testing.T) {
	desk, fixture := v2BudgetDesk(t, v2Policy(nil))
	v2BindTestCutover(t, desk, fixture)
	order := v2PlanningOrder(t, desk, "planning-guest", V2StageDraft)
	observerPath := filepath.Join(v2ShortSocketDir(t), "planning-observer.sock")
	startV2WorkerObserver(t, observerPath, fixture.key, 40, 17)
	desk.policy.Runtime.SocketPath = observerPath
	desk.policy.Runtime.Model = meterModel
	desk.policy.Runtime.PolicyDigest = digestOfBytes([]byte("planning-observer-policy"))
	desk.policy.Runtime.TimeoutSeconds = 60
	observer := desk.Policy().Runtime
	observer.Model = meterModel

	request := v2PlanningReserveRequest(t, desk, order.ID, "plan-usage", 50)
	request.Lease = meterToken
	if _, err := desk.ReservePlanning(request); err != nil {
		t.Fatalf("reserve planning guest: %v", err)
	}
	guard := NewV2CreateGuard()
	fake := &v2FakeProvider{nextID: "trusted-cube"}
	unguarded := V2CreationAdapter{Provider: &v2FakeProvider{guard: guard.Check}, Authority: desk, Guard: guard, Now: func() time.Time { return v2TestClock }}
	if _, err := desk.OpenPlanningGuest(t.Context(), unguarded, order.ID, "plan-usage", meterToken, sandbox.Spec{Template: "test"}); err == nil {
		t.Fatal("planning guest accepted an unguarded provider")
	}
	wrapped, err := NewV2GuardedProvider(fake, guard)
	if err != nil {
		t.Fatal(err)
	}
	adapter := V2CreationAdapter{Provider: wrapped, Authority: desk, Guard: guard, Now: func() time.Time { return v2TestClock }}
	guest, err := desk.OpenPlanningGuest(t.Context(), adapter, order.ID, "plan-usage", meterToken, sandbox.Spec{Template: "test"})
	if err != nil {
		t.Fatalf("open planning guest: %v", err)
	}
	if guest.ID() != "trusted-cube" || len(fake.created) != 1 {
		t.Fatalf("planning guest creation = %s created=%d", guest.ID(), len(fake.created))
	}
	if fake.created[0].Metadata[v2MetadataOrigin] != v2OriginV2 || fake.created[0].Metadata[v2MetadataOrder] != order.ID ||
		fake.created[0].Metadata[v2MetadataEffect] != "plan-usage" || fake.created[0].Metadata[v2MetadataPurpose] != V2PhasePlanning ||
		fake.created[0].Metadata[v2MetadataClaim] == "" {
		t.Fatalf("planning guest lost its ownership marker: %+v", fake.created[0].Metadata)
	}
	creation, err := desk.FirstUseStatus(order.ID, V2ClaimCreation, "plan-usage")
	if err != nil || creation.Status != V2FirstUseStarted || creation.GuestID != "trusted-cube" {
		t.Fatalf("planning creation claim = %v %+v", err, creation)
	}
	reservation, err := desk.Reservation(order.ID, "plan-usage")
	if err != nil || reservation.CubeID != "trusted-cube" || reservation.Phase != V2PhasePlanning {
		t.Fatalf("planning reservation = %v %+v", err, reservation)
	}
	usage, err := observer.MeterAdmitted(t.Context(), desk, order.ID, "plan-usage", meterToken, func(context.Context) error { return nil })
	if err != nil {
		t.Fatalf("planning admitted metering: %v", err)
	}
	if usage.Completion.Report.SpentMicros != 17 {
		t.Fatalf("planning metering receipt = %+v", usage.Completion.Report)
	}
	// The signed usage is recorded with the planning result and settles once.
	replayed, err := desk.SettlePlanningUsage(order.ID, "plan-usage", meterToken, meterModel, usage)
	if err != nil || !replayed.Replayed || replayed.Reservation.SettledMicros != 17 {
		t.Fatalf("planning usage replay = %v %+v", err, replayed)
	}
	for _, kind := range []string{V2ClaimCreation, V2ClaimMetering} {
		claim, claimErr := desk.FirstUseStatus(order.ID, kind, "plan-usage")
		if claimErr != nil || claim.Status != V2FirstUseClosed || claim.ClosedAt.IsZero() {
			t.Fatalf("planning %s claim stayed open: %v %+v", kind, claimErr, claim)
		}
	}
	status := v2MustBudget(t, desk)
	if status.SettledMicros != 17 || status.OpenMicros != 0 || status.Phases[V2PhasePlanning].SettledMicros != 17 {
		t.Fatalf("planning settlement was booked wrongly: %+v", status)
	}

	// A planning reservation cannot be claimed as a protected-phase right.
	if _, err = desk.ClaimFirstUse(order.ID, V2FirstUseRequest{
		EffectID: "plan-usage", Kind: V2ClaimMetering, Phase: V2PhaseAttempt, Lease: meterToken,
		CubeID: "trusted-cube", At: v2TestClock,
	}); err == nil {
		t.Fatal("planning reservation authorized a protected-phase first use")
	}

	// Shadow permits a planning guest; drain refuses new guest creation.
	desk.cfg.Orders.V2Mode = V2Shadow
	shadowOrder := v2PlanningOrder(t, desk, "planning-shadow", V2StageDraft)
	if _, err = desk.ReservePlanning(v2PlanningReserveRequest(t, desk, shadowOrder.ID, "plan-shadow-guest", 50)); err != nil {
		t.Fatalf("shadow planning reservation: %v", err)
	}
	shadowGuard := NewV2CreateGuard()
	shadowFake := &v2FakeProvider{nextID: "shadow-cube"}
	shadowWrapped, err := NewV2GuardedProvider(shadowFake, shadowGuard)
	if err != nil {
		t.Fatal(err)
	}
	shadowAdapter := V2CreationAdapter{Provider: shadowWrapped, Authority: desk, Guard: shadowGuard, Now: func() time.Time { return v2TestClock }}
	if guest, err = desk.OpenPlanningGuest(t.Context(), shadowAdapter, shadowOrder.ID, "plan-shadow-guest", "lease-plan-shadow-guest", sandbox.Spec{Template: "test"}); err != nil || guest.ID() != "shadow-cube" {
		t.Fatalf("shadow planning guest = %v %v", guest, err)
	}
	drainOrder := v2PlanningOrder(t, desk, "planning-drain", V2StageDraft)
	if _, err = desk.ReservePlanning(v2PlanningReserveRequest(t, desk, drainOrder.ID, "plan-drain-guest", 50)); err != nil {
		t.Fatalf("pre-drain planning reservation: %v", err)
	}
	desk.cfg.Orders.V2Mode = V2Drain
	drainGuard := NewV2CreateGuard()
	drainFake := &v2FakeProvider{nextID: "drain-cube"}
	drainWrapped, err := NewV2GuardedProvider(drainFake, drainGuard)
	if err != nil {
		t.Fatal(err)
	}
	drainAdapter := V2CreationAdapter{Provider: drainWrapped, Authority: desk, Guard: drainGuard, Now: func() time.Time { return v2TestClock }}
	if _, err = desk.OpenPlanningGuest(t.Context(), drainAdapter, drainOrder.ID, "plan-drain-guest", "lease-plan-drain-guest", sandbox.Spec{Template: "test"}); !errors.Is(err, ErrV2ActivationRefused) {
		t.Fatalf("drain planning guest = %v, want activation refusal", err)
	}
	if len(drainFake.created) != 0 {
		t.Fatalf("drain planning guest created %d guests", len(drainFake.created))
	}
	desk.cfg.Orders.V2Mode = V2Protected
}

func TestV2MeterAdmittedBoundaryDenials(t *testing.T) {
	t.Run("hold at first-use boundary", func(t *testing.T) {
		desk, _ := v2BudgetDesk(t, v2Policy(nil))
		order := v2ApprovedOrder(t, desk, "meter-hold")
		observer := meterObserver(t, "none", func() {})
		observer.Model = meterModel
		desk.policy.Runtime.ObserverKey = observer.ObserverKey
		desk.policy.Runtime.PolicyDigest = observer.PolicyDigest
		desk.policy.Runtime.TimeoutSeconds = observer.TimeoutSeconds
		if _, err := desk.Reserve(V2ReserveRequest{
			Order: order.ID, EffectID: "effect-hold", Phase: V2PhaseAttempt, Lease: "lease-hold",
			CubeID: "trusted-cube", Principal: "coordinator", Micros: 50, At: v2TestClock,
		}); err != nil {
			t.Fatal(err)
		}
		metering := V2FirstUseRequest{
			EffectID: "effect-hold", Kind: V2ClaimMetering, Phase: V2PhaseAttempt,
			Lease: "lease-hold", CubeID: "trusted-cube", At: v2TestClock,
		}
		if _, err := desk.ClaimFirstUse(order.ID, metering); err != nil {
			t.Fatalf("metering claim before hold: %v", err)
		}
		v2HoldOrder(t, desk, order.ID, "hold-meter-event", "operator paused")
		if _, err := observer.MeterAdmitted(t.Context(), desk, order.ID, "effect-hold", "lease-hold", func(context.Context) error {
			t.Fatal("metered workload ran after a committed hold")
			return nil
		}); err == nil {
			t.Fatal("hold did not deny the metered boundary")
		}
		if status := v2MustBudget(t, desk); status.OpenMicros != 50 || status.SettledMicros != 0 {
			t.Fatalf("held metered work changed the ledger: %+v", status)
		}
		claim, err := desk.FirstUseStatus(order.ID, V2ClaimMetering, "effect-hold")
		if err != nil || claim.Status != V2FirstUseClaimed {
			t.Fatalf("held metering right was not preserved: %v %+v", err, claim)
		}
	})

	t.Run("hold before claim", func(t *testing.T) {
		desk, _ := v2BudgetDesk(t, v2Policy(nil))
		order := v2ApprovedOrder(t, desk, "meter-hold-before")
		observer := OrderRuntime{Model: meterModel, SocketPath: filepath.Join(v2ShortSocketDir(t), "absent-observer.sock")}
		if _, err := desk.Reserve(V2ReserveRequest{
			Order: order.ID, EffectID: "effect-hold-before", Phase: V2PhaseAttempt, Lease: "lease-hold-before",
			CubeID: "trusted-cube", Principal: "coordinator", Micros: 50, At: v2TestClock,
		}); err != nil {
			t.Fatal(err)
		}
		v2HoldOrder(t, desk, order.ID, "hold-before-event", "operator paused")
		if _, err := observer.MeterAdmitted(t.Context(), desk, order.ID, "effect-hold-before", "lease-hold-before", func(context.Context) error {
			t.Fatal("metered workload ran for a held order")
			return nil
		}); err == nil {
			t.Fatal("hold did not deny metered admission before the claim")
		}
		if status := v2MustBudget(t, desk); status.OpenMicros != 50 {
			t.Fatalf("held order changed the ledger: %+v", status)
		}
		if _, err := desk.FirstUseStatus(order.ID, V2ClaimMetering, "effect-hold-before"); err == nil {
			t.Fatal("held metered admission recorded a metering claim")
		}
	})

	t.Run("cutover mismatch and absence", func(t *testing.T) {
		desk, fixture := v2BudgetDesk(t, v2Policy(nil))
		v2BindTestCutover(t, desk, fixture)
		order := v2PlanningOrder(t, desk, "meter-cutover", V2StageDraft)
		request := v2PlanningReserveRequest(t, desk, order.ID, "plan-cutover", 50)
		request.Lease = meterToken
		if _, err := desk.ReservePlanning(request); err != nil {
			t.Fatal(err)
		}
		observer := OrderRuntime{Model: meterModel, SocketPath: filepath.Join(v2ShortSocketDir(t), "absent-observer.sock")}
		changed := v2CutoverEvidence(t, fixture, "acct-other", v2TestClock.Add(time.Hour), 0, nil, nil)
		if err := writeV2File(desk.journal.audit, "cutover.json", orderJSON(changed)); err != nil {
			t.Fatal(err)
		}
		if _, err := observer.MeterAdmitted(t.Context(), desk, order.ID, "plan-cutover", meterToken, func(context.Context) error {
			t.Fatal("metered workload ran with a mismatched cutover")
			return nil
		}); !errors.Is(err, errV2Account) {
			t.Fatalf("mismatched cutover = %v, want account refusal", err)
		}
		if err := os.Remove(desk.cutoverPath()); err != nil {
			t.Fatal(err)
		}
		if _, err := observer.MeterAdmitted(t.Context(), desk, order.ID, "plan-cutover", meterToken, func(context.Context) error {
			t.Fatal("metered workload ran without a cutover")
			return nil
		}); !errors.Is(err, errV2Cutover) {
			t.Fatalf("missing cutover = %v, want cutover refusal", err)
		}
		if _, err := desk.FirstUseStatus(order.ID, V2ClaimMetering, "plan-cutover"); err == nil {
			t.Fatal("denied metered admission recorded a metering claim")
		}
		reservation, err := desk.Reservation(order.ID, "plan-cutover")
		if err != nil || reservation.Status != V2ReservationOpen || reservation.Micros != 50 {
			t.Fatalf("denied metered work released the ceiling: %v %+v", err, reservation)
		}
	})

	t.Run("unknown effect", func(t *testing.T) {
		desk, _ := v2BudgetDesk(t, v2Policy(nil))
		observer := OrderRuntime{Model: meterModel, SocketPath: filepath.Join(v2ShortSocketDir(t), "absent-observer.sock")}
		if _, err := observer.MeterAdmitted(t.Context(), desk, "v2-absent", "effect-absent", "lease-absent", func(context.Context) error {
			t.Fatal("metered workload ran without a funded effect")
			return nil
		}); err == nil {
			t.Fatal("metered admission without a reservation was accepted")
		}
	})

	t.Run("budget over ceiling after reservation", func(t *testing.T) {
		desk, _ := v2BudgetDesk(t, v2Policy(nil))
		order := v2ApprovedOrder(t, desk, "meter-over")
		observer := OrderRuntime{Model: meterModel, SocketPath: filepath.Join(v2ShortSocketDir(t), "absent-observer.sock")}
		if _, err := desk.Reserve(V2ReserveRequest{
			Order: order.ID, EffectID: "effect-over", Phase: V2PhaseAttempt, Lease: "lease-over",
			CubeID: "trusted-cube", Principal: "coordinator", Micros: 50, At: v2TestClock,
		}); err != nil {
			t.Fatal(err)
		}
		lower := v2Policy(func(p *V2BudgetPolicy) {
			p.CeilingMicros, p.OrderCeilingMicros = 10, 10
		})
		desk.policy.Options[v2BudgetPolicyOption] = string(orderJSON(lower))
		if _, err := observer.MeterAdmitted(t.Context(), desk, order.ID, "effect-over", "lease-over", func(context.Context) error {
			t.Fatal("metered workload ran after the project ceiling was lowered below open reservations")
			return nil
		}); err == nil {
			t.Fatal("budget denial did not stop the metered call")
		}
		reservation, err := desk.Reservation(order.ID, "effect-over")
		if err != nil || reservation.Status != V2ReservationOpen {
			t.Fatalf("budget denial changed the reservation: %v %+v", err, reservation)
		}
		if _, err = desk.FirstUseStatus(order.ID, V2ClaimMetering, "effect-over"); err == nil {
			t.Fatal("budget denial recorded a metering claim")
		}
	})

	t.Run("cancellation before reservation", func(t *testing.T) {
		desk, _ := v2BudgetDesk(t, v2Policy(nil))
		order := v2ApprovedOrder(t, desk, "meter-cancel")
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		observer := meterObserver(t, "cancel before reservation", cancel)
		observer.Model = meterModel
		desk.policy.Runtime.ObserverKey = observer.ObserverKey
		desk.policy.Runtime.PolicyDigest = observer.PolicyDigest
		desk.policy.Runtime.TimeoutSeconds = observer.TimeoutSeconds
		if _, err := desk.Reserve(V2ReserveRequest{
			Order: order.ID, EffectID: "effect-cancel", Phase: V2PhaseAttempt, Lease: meterToken,
			CubeID: "trusted-cube", Principal: "coordinator", Micros: 50, At: v2TestClock,
		}); err != nil {
			t.Fatal(err)
		}
		started := false
		if _, err := observer.MeterAdmitted(ctx, desk, order.ID, "effect-cancel", meterToken, func(context.Context) error {
			started = true
			return nil
		}); err == nil {
			t.Fatal("cancelled metered admission was accepted")
		}
		if started {
			t.Fatal("cancelled metered workload ran")
		}
		reservation, err := desk.Reservation(order.ID, "effect-cancel")
		if err != nil || reservation.Status != V2ReservationOpen {
			t.Fatalf("cancelled metered work released the ceiling: %v %+v", err, reservation)
		}
		if status := v2MustBudget(t, desk); status.OpenMicros != 50 || status.SettledMicros != 0 {
			t.Fatalf("cancelled metered work changed the ledger: %+v", status)
		}
	})
}

func TestV2MeterAdmittedDoubleDeliverySettlesOnce(t *testing.T) {
	desk, fixture := v2BudgetDesk(t, v2Policy(nil))
	order := v2ApprovedOrder(t, desk, "meter-once")
	observer := meterObserver(t, "none", func() {})
	observer.Model = meterModel
	desk.policy.Runtime.ObserverKey = observer.ObserverKey
	desk.policy.Runtime.PolicyDigest = observer.PolicyDigest
	desk.policy.Runtime.TimeoutSeconds = observer.TimeoutSeconds
	if _, err := desk.Reserve(V2ReserveRequest{
		Order: order.ID, EffectID: "effect-once", Phase: V2PhaseVerification, Lease: meterToken,
		CubeID: "trusted-cube", Principal: "coordinator", Micros: 50, At: v2TestClock,
	}); err != nil {
		t.Fatal(err)
	}
	usage, err := observer.MeterAdmitted(t.Context(), desk, order.ID, "effect-once", meterToken, func(context.Context) error { return nil })
	if err != nil {
		t.Fatalf("metered admission: %v", err)
	}
	replayed, err := desk.Settle(V2Settlement{
		Order: order.ID, EffectID: "effect-once", Final: true, Usage: &usage, LeaseToken: meterToken, Model: meterModel,
	})
	if err != nil || !replayed.Replayed || replayed.Reservation.SettledMicros != 17 {
		t.Fatalf("duplicate signed delivery was not idempotent: %v %+v", err, replayed)
	}
	status := v2MustBudget(t, desk)
	if status.SettledMicros != 17 || status.OpenMicros != 0 {
		t.Fatalf("double delivery booked twice: %+v", status)
	}
	other := v2FinalEvidence(t, fixture, order.ID, replayed.Reservation, 20)
	if _, err = desk.Settle(V2Settlement{Order: order.ID, EffectID: "effect-once", Final: true, Evidence: other}); err == nil {
		t.Fatal("a second delivery with a different amount was accepted")
	}
	if status = v2MustBudget(t, desk); status.SettledMicros != 17 {
		t.Fatalf("refused duplicate changed the booked amount: %+v", status)
	}
}

// startV2LostFinalObserver signs the reservation report, reads the completion
// request and drops the connection without a final bill.
func startV2LostFinalObserver(t *testing.T, path string, key ed25519.PrivateKey) {
	t.Helper()
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = listener.Close()
		_ = os.Remove(path)
	})
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		line, err := reader.ReadBytes('\n')
		if err != nil {
			return
		}
		var first meterRequest
		if json.Unmarshal(line, &first) != nil {
			return
		}
		_ = writeV2WorkerMeterProof(conn, key, meterReport{
			Request: first, At: time.Now().UTC(), ReservedMicros: 40,
			Cost: "reserved", Integrity: "armed", Behavior: "armed",
		})
		_, _ = reader.ReadBytes('\n')
	}()
}

func TestV2PlanningLostReplyAndUnconfirmedCleanupAcrossRestart(t *testing.T) {
	desk, fixture := v2BudgetDesk(t, v2Policy(nil))
	v2BindTestCutover(t, desk, fixture)
	order := v2PlanningOrder(t, desk, "plan-lost", V2StageDraft)
	lostPath := filepath.Join(v2ShortSocketDir(t), "planning-lost-observer.sock")
	startV2LostFinalObserver(t, lostPath, fixture.key)
	desk.policy.Runtime.SocketPath = lostPath
	desk.policy.Runtime.Model = meterModel
	desk.policy.Runtime.ObserverKey = fixture.pub
	desk.policy.Runtime.PolicyDigest = digestOfBytes([]byte("planning-lost-policy"))
	desk.policy.Runtime.TimeoutSeconds = 60
	observer := desk.Policy().Runtime
	observer.Model = meterModel
	request := v2PlanningReserveRequest(t, desk, order.ID, "plan-lost-reply", 50)
	request.Lease = meterToken
	request.CubeID = "trusted-cube"
	if _, err := desk.ReservePlanning(request); err != nil {
		t.Fatal(err)
	}
	admitted, err := desk.Reservation(order.ID, "plan-lost-reply")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = observer.MeterAdmitted(t.Context(), desk, order.ID, "plan-lost-reply", meterToken, func(context.Context) error { return nil }); err == nil {
		t.Fatal("a dropped final meter report settled metered work")
	}
	restarted := fixture.reopen(t)
	if status := v2MustBudget(t, restarted); status.OpenMicros != 50 || status.SettledMicros != 0 {
		t.Fatalf("restart released a lost metered reply: %+v", status)
	}
	claim, err := restarted.FirstUseStatus(order.ID, V2ClaimMetering, "plan-lost-reply")
	if err != nil || claim.Status == V2FirstUseClosed {
		t.Fatalf("lost reply closed its metering claim: %v %+v", err, claim)
	}
	final := V2Settlement{Order: order.ID, EffectID: "plan-lost-reply", Final: true,
		Evidence: v2FinalEvidence(t, fixture, order.ID, admitted, 20)}
	if _, err = restarted.Settle(final); err != nil {
		t.Fatalf("signed reconciliation after restart: %v", err)
	}
	replayed, err := restarted.Settle(final)
	if err != nil || !replayed.Replayed || replayed.Reservation.SettledMicros != 20 {
		t.Fatalf("replayed reconciliation after restart: %v %+v", err, replayed)
	}
	if status := v2MustBudget(t, restarted); status.SettledMicros != 20 || status.OpenMicros != 0 {
		t.Fatalf("restart double-charged the planning effect: %+v", status)
	}
}

func TestV2AdmissionRPCRoundTripAndRefusals(t *testing.T) {
	desk, fixture := v2BudgetDesk(t, v2Policy(nil))
	order := v2ApprovedOrder(t, desk, "rpc")
	socket := filepath.Join(v2ShortSocketDir(t), "admission.sock")
	cfg := desk.cfg
	cfg.Orders.V2AdmissionSocket = socket
	if err := cfg.ValidateV2Activation(); err != nil {
		t.Fatalf("admission socket validation: %v", err)
	}
	stop, err := startV2AdmissionSocket(t.Context(), cfg, desk)
	if err != nil {
		t.Fatalf("start admission socket: %v", err)
	}
	defer stop()
	if info, statErr := os.Lstat(socket); statErr != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm()&0077 != 0 {
		t.Fatalf("admission socket is not a private local socket: %v %v", info, statErr)
	}
	client, err := NewV2AdmissionClient(socket)
	if err != nil {
		t.Fatal(err)
	}
	if client, err = OpenV2AdmissionClient(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenV2AdmissionClient(Config{}); err == nil {
		t.Fatal("admission client opened without a configured socket")
	}
	if _, err = NewV2AdmissionClient("relative.sock"); err == nil {
		t.Fatal("admission client accepted a relative socket")
	}

	if _, err = desk.Reserve(V2ReserveRequest{
		Order: order.ID, EffectID: "effect-rpc", Phase: V2PhaseAttempt, Lease: "lease-rpc",
		CubeID: "cube-rpc", Principal: "coordinator", Micros: 40, At: v2TestClock,
	}); err != nil {
		t.Fatal(err)
	}
	claimRequest := V2FirstUseRequest{
		EffectID: "effect-rpc", Kind: V2ClaimCreation, Phase: V2PhaseAttempt,
		Lease: "lease-rpc", CubeID: "cube-rpc", At: v2TestClock,
	}
	claim, err := client.ClaimFirstUse(t.Context(), order.ID, claimRequest)
	if err != nil || claim.Status != V2FirstUseClaimed {
		t.Fatalf("RPC claim: %v %+v", err, claim)
	}
	again, err := client.ClaimFirstUse(t.Context(), order.ID, claimRequest)
	if err != nil || again.Status != V2FirstUseClaimed || again.ClaimedAt != claim.ClaimedAt {
		t.Fatalf("RPC claim replay: %v %+v", err, again)
	}
	if claim, err = client.BeginFirstUse(t.Context(), order.ID, claimRequest); err != nil || claim.Status != V2FirstUseInFlight {
		t.Fatalf("RPC begin: %v %+v", err, claim)
	}
	record := claimRequest
	record.GuestID, record.At = "cube-rpc", v2TestClock.Add(time.Minute)
	if claim, err = client.RecordFirstUse(t.Context(), order.ID, record); err != nil || claim.Status != V2FirstUseStarted || claim.GuestID != "cube-rpc" {
		t.Fatalf("RPC record: %v %+v", err, claim)
	}
	metering := V2FirstUseRequest{
		EffectID: "effect-rpc", Phase: V2PhaseAttempt, Lease: "lease-rpc",
		CubeID: "cube-rpc", At: v2TestClock.Add(2 * time.Minute),
	}
	if claim, err = client.ClaimMetering(t.Context(), order.ID, metering); err != nil || claim.Kind != V2ClaimMetering || claim.Status != V2FirstUseClaimed {
		t.Fatalf("RPC metering claim: %v %+v", err, claim)
	}
	if claim, err = client.BeginMetering(t.Context(), order.ID, metering); err != nil || claim.Status != V2FirstUseInFlight {
		t.Fatalf("RPC metering begin: %v %+v", err, claim)
	}
	reservation, err := desk.Reservation(order.ID, "effect-rpc")
	if err != nil || reservation.CubeID != "cube-rpc" {
		t.Fatalf("RPC record did not bind the guest: %v %+v", err, reservation)
	}
	settlement := V2Settlement{Order: order.ID, EffectID: "effect-rpc", Final: true,
		Evidence: v2FinalEvidence(t, fixture, order.ID, reservation, 25)}
	settled, err := client.Settle(t.Context(), settlement)
	if err != nil || settled.Status != V2SettlementSettled || settled.Reservation.SettledMicros != 25 {
		t.Fatalf("RPC settle: %v %+v", err, settled)
	}
	if replayed, err := client.Settle(t.Context(), settlement); err != nil || !replayed.Replayed {
		t.Fatalf("RPC settle replay: %v %+v", err, replayed)
	}
	if status := v2MustBudget(t, desk); status.SettledMicros != 25 || status.OpenMicros != 0 {
		t.Fatalf("RPC settlement booked wrongly: %+v", status)
	}
	var callErr *V2AdmissionCallError
	if _, err = client.ClaimFirstUse(t.Context(), "v2-000000000000000000000000", claimRequest); !errors.As(err, &callErr) || callErr.Class == "" {
		t.Fatalf("unknown order RPC refusal = %v", err)
	}
	if _, err = client.call(t.Context(), V2AdmissionRPCRequest{Operation: "bogus", Order: order.ID}); !errors.As(err, &callErr) || callErr.Class != "unknown-operation" {
		t.Fatalf("unknown operation RPC refusal = %v", err)
	}
	if _, err = client.call(t.Context(), V2AdmissionRPCRequest{Operation: V2AdmissionOpClaim, Order: "../escape"}); !errors.As(err, &callErr) || callErr.Class != "malformed" {
		t.Fatalf("malformed order RPC refusal = %v", err)
	}
	// Malformed and oversized frames are refused before dispatch.
	bad := []byte(`{"version":"esf/order/admission/v2","bogus":true}`)
	frame := make([]byte, 4+len(bad))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(bad)))
	copy(frame[4:], bad)
	var decoded V2AdmissionRPCRequest
	if err = readV2AdmissionFrame(bytes.NewReader(frame), &decoded); err == nil {
		t.Fatal("admission frame with unknown fields was accepted")
	}
	oversized := make([]byte, 4)
	binary.BigEndian.PutUint32(oversized, v2AdmissionFrameMax+1)
	if err = readV2AdmissionFrame(bytes.NewReader(oversized), &decoded); err == nil {
		t.Fatal("oversized admission frame was accepted")
	}
	// The socket is absent by default and fails closed.
	absent, err := NewV2AdmissionClient(filepath.Join(v2ShortSocketDir(t), "absent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = absent.ClaimFirstUse(t.Context(), order.ID, claimRequest); err == nil {
		t.Fatal("absent admission socket did not fail closed")
	}
	// The service peer restriction refuses before any request is dispatched.
	if _, err = desk.Reserve(V2ReserveRequest{
		Order: order.ID, EffectID: "effect-peer", Phase: V2PhaseAttempt, Lease: "lease-peer",
		CubeID: "cube-peer", Principal: "coordinator", Micros: 10, At: v2TestClock,
	}); err != nil {
		t.Fatal(err)
	}
	restore := setOrderGatewayPeerCheck(func(net.Conn) error { return errV2GatewayPeer })
	peerRequest := V2FirstUseRequest{
		EffectID: "effect-peer", Kind: V2ClaimCreation, Phase: V2PhaseAttempt,
		Lease: "lease-peer", CubeID: "cube-peer", At: v2TestClock,
	}
	_, peerErr := client.ClaimFirstUse(t.Context(), order.ID, peerRequest)
	restore()
	if peerErr == nil {
		t.Fatal("admission socket accepted a disallowed peer")
	}
	if _, statusErr := desk.FirstUseStatus(order.ID, V2ClaimCreation, "effect-peer"); statusErr == nil {
		t.Fatal("peer-refused request still created a first-use claim")
	}
	// A read-only desk cannot serve admission authority.
	readDesk, err := OpenV2OrderDesk(desk.cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	readCfg := desk.cfg
	readCfg.Orders.V2AdmissionSocket = filepath.Join(v2ShortSocketDir(t), "readonly.sock")
	if _, err = startV2AdmissionSocket(t.Context(), readCfg, readDesk); err == nil {
		t.Fatal("admission socket started on a read-only desk")
	}
	// Configuration validation refuses an existing or relative socket path.
	if err = validateV2AdmissionSocket("relative.sock"); err == nil {
		t.Fatal("relative admission socket was accepted")
	}
	if err = validateV2AdmissionSocket(socket); err == nil {
		t.Fatal("existing admission socket path was accepted")
	}
	invalidCfg := desk.cfg
	invalidCfg.Orders.V2AdmissionSocket = "relative.sock"
	if err = invalidCfg.ValidateV2Activation(); err == nil {
		t.Fatal("configuration accepted a relative admission socket")
	}
}

func TestV2WorkerStartsAdmissionSocket(t *testing.T) {
	cfg, _ := v2WorkerStartupFixture(t)
	socket := filepath.Join(v2ShortSocketDir(t), "admission.sock")
	cfg.Orders.V2AdmissionSocket = socket
	service := &workerService{}
	cfg.Temporal.HostPort = service.listen(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- RunV2OrderWorker(ctx, cfg, V2RoleCoordinator) }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if info, err := os.Lstat(socket); err == nil && info.Mode()&os.ModeSocket != 0 {
			break
		}
		select {
		case err := <-done:
			cancel()
			t.Fatalf("coordinator worker stopped before serving admission: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("coordinator worker did not start the configured admission socket")
		}
		time.Sleep(10 * time.Millisecond)
	}
	client, err := OpenV2AdmissionClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.ClaimFirstUse(t.Context(), "v2-000000000000000000000000", V2FirstUseRequest{
		EffectID: "effect-missing", Kind: V2ClaimCreation, Phase: V2PhaseAttempt,
		Lease: "lease-missing", At: v2TestClock,
	}); err == nil {
		t.Fatal("worker admission socket accepted an unknown order")
	} else {
		var callErr *V2AdmissionCallError
		if !errors.As(err, &callErr) {
			t.Fatalf("worker admission socket did not answer with a classified refusal: %v", err)
		}
	}
	service.checkStopped(t, cancel, done)
	if _, err = os.Lstat(socket); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("worker shutdown left the admission socket behind: %v", err)
	}
}
