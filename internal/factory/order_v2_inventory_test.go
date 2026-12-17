package factory

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/sandbox/cube"
)

type v2InventoryFakeProvider struct {
	mu          sync.Mutex
	live        map[string]sandbox.Info
	destroyed   []string
	failList    error
	failDestroy map[string]bool
	creates     int
}

func newV2InventoryFakeProvider(infos ...sandbox.Info) *v2InventoryFakeProvider {
	provider := &v2InventoryFakeProvider{live: map[string]sandbox.Info{}, failDestroy: map[string]bool{}}
	for _, info := range infos {
		provider.live[info.ID] = info
	}
	return provider
}

func (p *v2InventoryFakeProvider) Name() string                       { return "inventory-fake" }
func (p *v2InventoryFakeProvider) Capabilities() sandbox.Capabilities { return sandbox.Capabilities{} }
func (p *v2InventoryFakeProvider) Ping(context.Context) error         { return nil }
func (p *v2InventoryFakeProvider) Reattach(context.Context, string) (sandbox.Sandbox, error) {
	return nil, errors.New("unsupported")
}

func (p *v2InventoryFakeProvider) Create(context.Context, sandbox.Spec) (sandbox.Sandbox, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.creates++
	return nil, errors.New("inventory provider must not create")
}

func (p *v2InventoryFakeProvider) Destroy(_ context.Context, id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failDestroy[id] {
		return errors.New("destroy refused")
	}
	if _, ok := p.live[id]; ok {
		delete(p.live, id)
		p.destroyed = append(p.destroyed, id)
	}
	return nil
}

func (p *v2InventoryFakeProvider) List(context.Context) ([]sandbox.Info, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failList != nil {
		return nil, p.failList
	}
	out := make([]sandbox.Info, 0, len(p.live))
	for _, info := range p.live {
		out = append(out, info)
	}
	slices.SortFunc(out, func(a, b sandbox.Info) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

func (p *v2InventoryFakeProvider) liveIDs() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.live))
	for id := range p.live {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

func (p *v2InventoryFakeProvider) destroyedIDs() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := slices.Clone(p.destroyed)
	slices.Sort(out)
	return out
}

func v2InventoryGuest(id, orderID, effectID, purpose string) sandbox.Info {
	return sandbox.Info{
		ID: id,
		Metadata: map[string]string{
			v2MetadataOrigin:  v2OriginV2,
			v2MetadataOrder:   orderID,
			v2MetadataEffect:  effectID,
			v2MetadataPurpose: purpose,
		},
	}
}

func TestV2GuestInventoryCodecAndOwnerOnlyWriter(t *testing.T) {
	records := []V2GuestRecord{
		{ID: "guest-b", Metadata: map[string]string{"origin": "v2"}},
		{ID: "guest-a", Metadata: map[string]string{"origin": "v2", "order_id": "v2-abc"}},
	}
	raw, err := EncodeV2GuestInventory(records)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeV2GuestInventory(raw)
	if err != nil || len(decoded) != 2 || decoded[0].ID != "guest-a" || decoded[1].ID != "guest-b" {
		t.Fatalf("inventory roundtrip = %v %+v", err, decoded)
	}
	for name, bad := range map[string][]V2GuestRecord{
		"empty id":     {{ID: "", Metadata: map[string]string{}}},
		"spaced id":    {{ID: " guest", Metadata: map[string]string{}}},
		"oversized id": {{ID: strings.Repeat("g", v2GuestIdentityMax+1), Metadata: map[string]string{}}},
		"duplicate":    {{ID: "same", Metadata: map[string]string{}}, {ID: "same", Metadata: map[string]string{}}},
		"too much meta": {{ID: "guest", Metadata: func() map[string]string {
			m := map[string]string{}
			for i := 0; i <= v2GuestMetadataMax; i++ {
				m["k"+string(rune('a'+i%26))+strings.Repeat("x", i)] = "v"
			}
			return m
		}()}},
		"large value": {{ID: "guest", Metadata: map[string]string{"origin": strings.Repeat("v", v2GuestMetadataValueMax+1)}}},
	} {
		if _, err = EncodeV2GuestInventory(bad); err == nil {
			t.Fatalf("%s: unsafe inventory was encoded", name)
		}
	}
	many := make([]V2GuestRecord, v2GuestInventoryMax+1)
	for i := range many {
		many[i] = V2GuestRecord{ID: "guest-" + string(rune('a'+i%26)) + "-" + string(rune('a'+(i/26)%26)), Metadata: map[string]string{}}
	}
	if _, err = EncodeV2GuestInventory(many); err == nil {
		t.Fatal("oversized V2 guest inventory was encoded")
	}
	for name, body := range map[string]string{
		"unknown field": `[{"id":"guest","metadata":{},"owner":"alice"}]`,
		"trailing":      `[] []`,
		"not json":      `{`,
		"empty id":      `[{"id":"","metadata":{}}]`,
		"duplicate":     `[{"id":"g","metadata":{}},{"id":"g","metadata":{}}]`,
	} {
		if _, err = DecodeV2GuestInventory([]byte(body)); err == nil {
			t.Fatalf("%s: unsafe V2 guest inventory was decoded", name)
		}
	}
	if _, err = DecodeV2GuestInventory(make([]byte, v2GuestInventoryBytesMax+1)); err == nil {
		t.Fatal("oversized inventory bytes were accepted")
	}

	dir := v2TestDir(t)
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "guests.json")
	if err = WriteV2GuestInventory(target, records); err != nil {
		t.Fatalf("write owner-only inventory: %v", err)
	}
	info, err := os.Lstat(target)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatalf("inventory file mode = %v %v", info, err)
	}
	written, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if decoded, err = DecodeV2GuestInventory(written); err != nil || len(decoded) != 2 {
		t.Fatalf("written inventory did not decode: %v %+v", err, decoded)
	}
	// Replacing an owner-only regular file keeps private permissions.
	if err = WriteV2GuestInventory(target, nil); err != nil {
		t.Fatalf("replace owner-only inventory: %v", err)
	}
	if raw, err = os.ReadFile(target); err != nil || string(raw) != "[]" {
		t.Fatalf("empty inventory = %q %v", raw, err)
	}
	// Unsafe targets stay refused.
	publicDir := v2TestDir(t)
	if err = os.Chmod(publicDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err = WriteV2GuestInventory(filepath.Join(publicDir, "guests.json"), nil); err == nil {
		t.Fatal("inventory was written into a public directory")
	}
	publicFile := filepath.Join(dir, "public.json")
	if err = os.WriteFile(publicFile, []byte("[]"), 0644); err != nil {
		t.Fatal(err)
	}
	if err = WriteV2GuestInventory(publicFile, nil); err == nil {
		t.Fatal("inventory was written over a public file")
	}
	link := filepath.Join(dir, "guests-link.json")
	if err = os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err = WriteV2GuestInventory(link, nil); err == nil {
		t.Fatal("inventory was written through a symlink")
	}
	if err = WriteV2GuestInventory("relative.json", nil); err == nil {
		t.Fatal("inventory accepted a relative path")
	}
	if _, err = os.Lstat(publicFile); err != nil {
		t.Fatal(err)
	}
}

func TestV2CleanupOwnedGuestsOnly(t *testing.T) {
	desk, _ := v2BudgetDesk(t, v2Policy(nil))
	order := v2ApprovedOrder(t, desk, "ownership")
	if _, err := desk.Reserve(V2ReserveRequest{
		Order: order.ID, EffectID: "attempt-owned", Phase: V2PhaseAttempt, Lease: "lease-attempt",
		Principal: "coordinator", Micros: 40, At: v2TestClock,
	}); err != nil {
		t.Fatal(err)
	}
	creation := V2FirstUseRequest{
		EffectID: "attempt-owned", Kind: V2ClaimCreation, Phase: V2PhaseAttempt,
		Lease: "lease-attempt", At: v2TestClock,
	}
	if _, err := desk.ClaimFirstUse(order.ID, creation); err != nil {
		t.Fatal(err)
	}
	if _, err := desk.BeginFirstUse(order.ID, creation); err != nil {
		t.Fatal(err)
	}
	creation.GuestID, creation.At = "guest-attempt", v2TestClock.Add(time.Minute)
	if _, err := desk.RecordFirstUse(order.ID, creation); err != nil {
		t.Fatal(err)
	}
	if _, err := desk.Reserve(V2ReserveRequest{
		Order: order.ID, EffectID: "qual-owned", Phase: V2PhaseVerification, Lease: "lease-qual",
		CubeID: "guest-qual", Principal: "coordinator", Micros: 40, At: v2TestClock,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := desk.Reserve(V2ReserveRequest{
		Order: order.ID, EffectID: "trial-owned", Phase: V2PhaseTrial, Lease: "lease-trial",
		CubeID: "guest-trial", Principal: "coordinator", Micros: 40, At: v2TestClock,
	}); err != nil {
		t.Fatal(err)
	}
	v1Guest := v2InventoryGuest("guest-v1", order.ID, "attempt-owned", "attempt")
	v1Guest.Metadata[v2MetadataOrigin] = "v1"
	planningGuest := v2InventoryGuest("guest-plan", order.ID, "attempt-owned", V2PhasePlanning)
	noReservation := v2InventoryGuest("guest-nores", order.ID, "effect-missing", "attempt")
	otherOrder := v2InventoryGuest("guest-other", "v2-other-order", "attempt-owned", "attempt")
	mismatchedAttempt := v2InventoryGuest("guest-mismatch", order.ID, "attempt-owned", "attempt")
	mismatchedQual := v2InventoryGuest("guest-qual-mismatch", order.ID, "qual-owned", "qualification-builder")
	bare := sandbox.Info{ID: "guest-bare"}
	owned := []string{"guest-attempt", "guest-qual", "guest-trial"}
	provider := newV2InventoryFakeProvider(
		v2InventoryGuest("guest-attempt", order.ID, "attempt-owned", "attempt"),
		v2InventoryGuest("guest-qual", order.ID, "qual-owned", "qualification-builder"),
		v2InventoryGuest("guest-trial", order.ID, "trial-owned", V2PhaseTrial),
		v1Guest, planningGuest, noReservation, otherOrder, mismatchedAttempt, mismatchedQual, bare,
	)
	report, err := desk.CleanupOwnedGuests(t.Context(), provider, order.ID)
	if err != nil {
		t.Fatalf("cleanup owned guests: %v", err)
	}
	if report.Scanned != 10 || report.Owned != 3 || report.Removed != 3 || report.Retained != 7 || report.Uncertain != 0 {
		t.Fatalf("cleanup report = %+v", report)
	}
	if destroyed := provider.destroyedIDs(); !slices.Equal(destroyed, owned) {
		t.Fatalf("cleanup destroyed %v, want %v", destroyed, owned)
	}
	if remaining := provider.liveIDs(); slices.ContainsFunc(remaining, func(id string) bool { return slices.Contains(owned, id) }) || len(remaining) != 7 {
		t.Fatalf("cleanup removed non-owned guests: %v", remaining)
	}
	provider.mu.Lock()
	creates := provider.creates
	provider.mu.Unlock()
	if creates != 0 {
		t.Fatalf("cleanup created %d guests", creates)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range owned {
		if strings.Contains(string(encoded), id) {
			t.Fatalf("cleanup report exposed guest ID %q: %s", id, encoded)
		}
	}

	// Unavailable inventory fails closed without destroying anything.
	unavailable := newV2InventoryFakeProvider(v2InventoryGuest("guest-attempt", order.ID, "attempt-owned", "attempt"))
	unavailable.failList = errors.New("inventory unavailable")
	if _, err = desk.CleanupOwnedGuests(t.Context(), unavailable, order.ID); err == nil || len(unavailable.destroyedIDs()) != 0 {
		t.Fatalf("unavailable inventory cleanup = %v destroyed=%v", err, unavailable.destroyedIDs())
	}
	// Unconfirmed removal keeps cleanup unproven and reports uncertainty.
	unconfirmed := newV2InventoryFakeProvider(v2InventoryGuest("guest-attempt", order.ID, "attempt-owned", "attempt"))
	unconfirmed.failDestroy["guest-attempt"] = true
	report, err = desk.CleanupOwnedGuests(t.Context(), unconfirmed, order.ID)
	if err == nil || report.Owned != 1 || report.Removed != 0 || report.Uncertain != 1 {
		t.Fatalf("unconfirmed cleanup = %v %+v", err, report)
	}
	// A mode without cleanup authority refuses before touching the provider.
	desk.cfg.Orders.V2Mode = ""
	disabledProvider := newV2InventoryFakeProvider(v2InventoryGuest("guest-attempt", order.ID, "attempt-owned", "attempt"))
	if _, err = desk.CleanupOwnedGuests(t.Context(), disabledProvider, order.ID); !errors.Is(err, ErrV2ActivationRefused) || len(disabledProvider.destroyedIDs()) != 0 {
		t.Fatalf("disabled cleanup = %v destroyed=%v", err, disabledProvider.destroyedIDs())
	}
}

func TestV2CreationReconciliationFromProvider(t *testing.T) {
	desk, fixture := v2BudgetDesk(t, v2Policy(nil))
	order := v2ApprovedOrder(t, desk, "reconcile")
	reserve := func(effect string) V2Reservation {
		t.Helper()
		admission, err := desk.Reserve(V2ReserveRequest{
			Order: order.ID, EffectID: effect, Phase: V2PhaseAttempt, Lease: "lease-" + effect,
			Principal: "coordinator", Micros: 40, At: v2TestClock,
		})
		if err != nil {
			t.Fatal(err)
		}
		return admission.Reservation
	}
	begin := func(effect string) {
		t.Helper()
		request := V2FirstUseRequest{
			EffectID: effect, Kind: V2ClaimCreation, Phase: V2PhaseAttempt,
			Lease: "lease-" + effect, At: v2TestClock,
		}
		if _, err := desk.ClaimFirstUse(order.ID, request); err != nil {
			t.Fatal(err)
		}
		if _, err := desk.BeginFirstUse(order.ID, request); err != nil {
			t.Fatal(err)
		}
	}

	reserve("effect-reco")
	begin("effect-reco")
	empty := newV2InventoryFakeProvider()
	if _, err := desk.ReconcileCreationWithProvider(t.Context(), empty, order.ID, "effect-reco", nil); err == nil {
		t.Fatal("empty inventory proved a start without signed evidence")
	}
	if claim, err := desk.FirstUseStatus(order.ID, V2ClaimCreation, "effect-reco"); err != nil || claim.Status != V2FirstUseInFlight {
		t.Fatalf("empty inventory changed the claim: %v %+v", err, claim)
	}
	single := newV2InventoryFakeProvider(v2InventoryGuest("guest-reco", order.ID, "effect-reco", "attempt"))
	claim, err := desk.ReconcileCreationWithProvider(t.Context(), single, order.ID, "effect-reco", nil)
	if err != nil || claim.Status != V2FirstUseStarted || claim.GuestID != "guest-reco" {
		t.Fatalf("single owned guest did not bind: %v %+v", err, claim)
	}
	bound, err := desk.Reservation(order.ID, "effect-reco")
	if err != nil || bound.CubeID != "guest-reco" {
		t.Fatalf("reconciled guest not bound to reservation: %v %+v", err, bound)
	}
	if status := v2MustBudget(t, desk); status.OpenMicros != 40 || status.SettledMicros != 0 {
		t.Fatalf("reconciled creation released the ceiling before measurement: %+v", status)
	}

	// Ambiguous ownership keeps the in-flight claim held.
	reserve("effect-ambig")
	begin("effect-ambig")
	ambiguous := newV2InventoryFakeProvider(
		v2InventoryGuest("guest-a", order.ID, "effect-ambig", "attempt"),
		v2InventoryGuest("guest-b", order.ID, "effect-ambig", "attempt"),
	)
	if _, err = desk.ReconcileCreationWithProvider(t.Context(), ambiguous, order.ID, "effect-ambig", nil); err == nil {
		t.Fatal("ambiguous ownership resolved to one guest")
	}
	if claim, err = desk.FirstUseStatus(order.ID, V2ClaimCreation, "effect-ambig"); err != nil || claim.Status != V2FirstUseInFlight {
		t.Fatalf("ambiguity changed the claim: %v %+v", err, claim)
	}
	// Unavailable inventory never resolves a claim.
	failing := newV2InventoryFakeProvider()
	failing.failList = errors.New("provider unavailable")
	if _, err = desk.ReconcileCreationWithProvider(t.Context(), failing, order.ID, "effect-ambig", nil); err == nil {
		t.Fatal("unavailable inventory resolved a claim")
	}

	// Signed no-start evidence closes an in-flight claim with no spend.
	noStartReservation := reserve("effect-nostart")
	begin("effect-nostart")
	noStart := v2NoStartEvidence(t, fixture, order.ID, noStartReservation, V2ClaimCreation)
	claim, err = desk.ReconcileCreationWithProvider(t.Context(), newV2InventoryFakeProvider(), order.ID, "effect-nostart", noStart)
	if err != nil || claim.Status != V2FirstUseClosed {
		t.Fatalf("signed no-start did not close the claim: %v %+v", err, claim)
	}
	closed, err := desk.Reservation(order.ID, "effect-nostart")
	if err != nil || closed.Status != V2ReservationSettled || closed.SettledMicros != 0 {
		t.Fatalf("signed no-start did not release the ceiling: %v %+v", err, closed)
	}
	// Claimed but never begun still requires signed no-start evidence.
	claimedReservation := reserve("effect-claimed")
	if _, err = desk.ClaimFirstUse(order.ID, V2FirstUseRequest{
		EffectID: "effect-claimed", Kind: V2ClaimCreation, Phase: V2PhaseAttempt,
		Lease: "lease-effect-claimed", At: v2TestClock,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err = desk.ReconcileCreationWithProvider(t.Context(), newV2InventoryFakeProvider(), order.ID, "effect-claimed", nil); err == nil {
		t.Fatal("claimed creation resolved without signed no-start")
	}
	claimedNoStart := v2NoStartEvidence(t, fixture, order.ID, claimedReservation, V2ClaimCreation)
	if claim, err = desk.ReconcileCreationWithProvider(t.Context(), newV2InventoryFakeProvider(), order.ID, "effect-claimed", claimedNoStart); err != nil || claim.Status != V2FirstUseClosed {
		t.Fatalf("claimed creation no-start = %v %+v", err, claim)
	}
	if _, err = ReconcileV2Creation(t.Context(), Config{}, "../escape", "effect", nil); err == nil {
		t.Fatal("creation reconciliation accepted an invalid order identity")
	}
}

func TestV2ProviderInventoryUsesCubeListAndDeniesCreate(t *testing.T) {
	var mu sync.Mutex
	requests := 0
	fail := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		shouldFail := fail
		mu.Unlock()
		if r.Method != http.MethodGet {
			http.Error(w, "inventory provider must not mutate", http.StatusMethodNotAllowed)
			return
		}
		if shouldFail {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`[{"sandboxID":"guest-cube","templateID":"tpl","state":"running","metadata":{"origin":"v2","order_id":"v2-abc","effect_id":"effect-abc","purpose":"attempt"}}]`))
	}))
	defer server.Close()
	cfg := Config{Cube: cube.Config{APIURL: server.URL, TemplateID: "tpl", ProxyNodeIP: "127.0.0.1", ProxyPortHTTP: 80}}
	records, err := V2ProviderInventory(t.Context(), cfg)
	if err != nil {
		t.Fatalf("provider inventory: %v", err)
	}
	if len(records) != 1 || records[0].ID != "guest-cube" || records[0].Metadata[v2MetadataOrder] != "v2-abc" {
		t.Fatalf("provider inventory = %+v", records)
	}
	raw, err := EncodeV2GuestInventory(records)
	if err != nil {
		t.Fatal(err)
	}
	if decoded, err := DecodeV2GuestInventory(raw); err != nil || len(decoded) != 1 || decoded[0].ID != "guest-cube" {
		t.Fatalf("provider inventory encoding = %v %+v", err, decoded)
	}
	provider, err := NewV2InventoryProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	mu.Lock()
	before := requests
	mu.Unlock()
	if _, err = provider.Create(t.Context(), sandbox.Spec{Template: "tpl"}); err == nil {
		t.Fatal("inventory provider admitted guest creation")
	}
	mu.Lock()
	after := requests
	mu.Unlock()
	if after != before {
		t.Fatalf("denied inventory provider creation reached Cube: %d -> %d", before, after)
	}
	mu.Lock()
	fail = true
	mu.Unlock()
	if _, err = V2ProviderInventory(t.Context(), cfg); err == nil {
		t.Fatal("unavailable provider inventory was reported as clean")
	}
}
