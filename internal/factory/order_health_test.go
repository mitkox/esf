package factory

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/sandbox"
)

func TestOrderHealth(t *testing.T) {
	d, key, a := grantFixture(t)
	authorizeFixture(t, d, key, a)
	state, seq := orderReviewState(t, d)
	alerts := func() []string {
		h, err := d.Health(state.ID, time.Hour)
		if err != nil || strings.Contains(string(orderJSON(h)), "private") {
			t.Fatal("invalid health record", err)
		}
		return h.Alerts
	}
	if got := alerts(); len(got) != 0 {
		t.Fatal(got)
	}
	state.Expires = time.Now().Add(-time.Hour)
	if err := d.journal.append(state.ID, seq, "expiry", state); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(alerts(), "grant_invalid") {
		t.Fatal("expired grant ignored")
	}
	state.Stage = "Held"
	state.Hold = "private"
	if err := d.journal.append(state.ID, seq+1, "halt", state); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(alerts(), "held") {
		t.Fatal("missing hold")
	}
	if _, err := d.Health("absent", time.Minute); err == nil {
		t.Fatal("unknown order reported healthy")
	}
}

func TestOrderHealthReplayWindow(t *testing.T) {
	for _, stage := range []string{"Draft", "SpecReview", "ArtifactReady"} {
		d, _, _ := grantFixture(t)
		s, seq := orderReviewState(t, d)
		s.Stage = stage
		s.Review.Pending = map[string]chat.OrderChallenge{"pending": {IssuedAt: time.Now().Add(-chat.DefaultReplayWindow - time.Second), ExpiresAt: time.Now().Add(time.Hour)}}
		if err := d.journal.append(s.ID, seq, "fixture", s); err != nil {
			t.Fatal(err)
		}
		h, err := d.Health(s.ID, time.Hour)
		if err != nil || !slices.Contains(h.Alerts, "review_expired") {
			t.Fatal(stage, h, err)
		}
	}
}

// ── V2 health fixtures ──────────────────────────────────────────────────────

var v2HealthClock = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

func v2HealthDesk(t *testing.T) *V2Desk {
	t.Helper()
	desk, _ := v2TestDesk(t)
	desk.policy.Limits = OrderLimits{
		LifetimeSeconds: 3600, Parallel: 2, Repairs: 2, MaxAttempts: 3,
		MaxCostMicros: 1_000_000, AttemptMicros: 100_000, VerificationMicros: 100_000,
	}
	desk.policy.MaxPlans = 4
	return desk
}

func v2HealthEvent(t *testing.T, desk *V2Desk, action, id string) V2Event {
	t.Helper()
	ev, err := NewV2Event(action, "owner", "proj", desk.Now(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = ev.WithEventID(id); err != nil {
		t.Fatal(err)
	}
	return ev
}

func v2HealthOrder(t *testing.T, desk *V2Desk, id string) V2Order {
	t.Helper()
	order, _, err := desk.Create(v2CreateEvent(t, "create", "alice", "proj", id))
	if err != nil {
		t.Fatal(err)
	}
	return order
}

func v2HealthUpdate(t *testing.T, desk *V2Desk, orderID, eventID string, fn func(*V2Order) (string, error)) V2Order {
	t.Helper()
	if _, err := desk.Update(orderID, v2HealthEvent(t, desk, "fixture", eventID), fn); err != nil {
		t.Fatal(err)
	}
	order, _, err := desk.Load(orderID)
	if err != nil {
		t.Fatal(err)
	}
	return order
}

func v2HealthDecisionState(t *testing.T, desk *V2Desk, orderID, eventID string, state V2DecisionState) V2Order {
	t.Helper()
	return v2HealthUpdate(t, desk, orderID, eventID, func(order *V2Order) (string, error) {
		if state.Schema == "" {
			state.Schema = v2DecisionSchema
		}
		state.init()
		return "decision-fixture", order.PutUnit(v2DecisionUnit, state)
	})
}

func v2HealthBudget(t *testing.T, desk *V2Desk, orderID, eventID string, fn func(*V2OrderBudget)) V2Order {
	t.Helper()
	return v2HealthUpdate(t, desk, orderID, eventID, func(order *V2Order) (string, error) {
		budget, err := v2OrderBudget(order)
		if err != nil {
			return "", err
		}
		fn(&budget)
		return "budget-fixture", budget.store(order)
	})
}

// v2HealthAuthorized makes an order look like a granted, protected order with
// a start request that advanced, so a test can isolate one failure.
func v2HealthAuthorized(t *testing.T, desk *V2Desk, order V2Order, subject string, expires time.Time) V2Order {
	t.Helper()
	now := desk.Now()
	return v2HealthDecisionState(t, desk, order.ID, "grant-"+order.ID, func() V2DecisionState {
		return V2DecisionState{
			Grants:   map[string]V2Grant{subject: {Schema: "esf/order/decision/grant/v2", ID: "g-" + subject, Order: order.ID, SubjectDigest: subject, Generation: order.Generation, ScopeRevision: 1, Expires: expires}},
			Dispatch: map[string]V2Dispatch{"start-" + subject: {EventID: "start-" + subject, Grant: "g-" + subject, Start: "s-" + subject, Status: "started", At: now}},
		}
	}())
}

func v2HealthView(t *testing.T, desk *V2Desk, id string, query V2HealthQuery) V2Health {
	t.Helper()
	health, err := desk.HealthV2(id, query)
	if err != nil {
		t.Fatal(err)
	}
	return health
}

func v2HealthAlertsContain(t *testing.T, health V2Health, want ...string) {
	t.Helper()
	for _, code := range want {
		if !slices.Contains(health.Alerts, code) {
			t.Fatalf("missing health alert %q in %v", code, health.Alerts)
		}
	}
}

// ── V2 health tests ─────────────────────────────────────────────────────────

func TestV2HealthCleanOrder(t *testing.T) {
	desk := v2HealthDesk(t)
	order := v2HealthOrder(t, desk, "req-clean")
	health := v2HealthView(t, desk, order.ID, V2HealthQuery{StaleAfter: time.Hour})
	if !health.Healthy() || !health.Anchored || health.Mode != V2Protected || health.Stage != V2StageIntake {
		t.Fatalf("unexpected clean health: %+v", health)
	}
	if health.AvailableMicros != 1_000_000 || health.OpenReservations != 0 || health.OpenClaims != 0 || health.OwnedGuests != 0 {
		t.Fatalf("unexpected clean counts: %+v", health)
	}
	for _, bad := range []V2HealthQuery{{StaleAfter: 0}, {StaleAfter: -time.Second}} {
		if _, err := desk.HealthV2(order.ID, bad); err == nil {
			t.Fatal("accepted a nonpositive staleness window")
		}
	}
	if _, err := desk.HealthV2("absent", V2HealthQuery{StaleAfter: time.Hour}); err == nil {
		t.Fatal("unknown order reported healthy")
	}
}

func TestV2HealthStaleAndHeld(t *testing.T) {
	desk := v2HealthDesk(t)
	order := v2HealthOrder(t, desk, "req-stale")
	v2HealthUpdate(t, desk, order.ID, "hold", func(current *V2Order) (string, error) {
		current.Hold = "private-hold-reason"
		return "held", nil
	})
	desk.now = func() time.Time { return v2HealthClock.Add(2 * time.Hour) }
	health := v2HealthView(t, desk, order.ID, V2HealthQuery{StaleAfter: time.Hour})
	if !slices.Contains(health.Alerts, V2AlertHeld) || !slices.Contains(health.Alerts, V2AlertStale) {
		t.Fatalf("missing held or stale alert: %v", health.Alerts)
	}
}

func TestV2HealthStaleDispatch(t *testing.T) {
	desk := v2HealthDesk(t)
	order := v2HealthOrder(t, desk, "req-dispatch")
	now := desk.Now()
	order = v2HealthDecisionState(t, desk, order.ID, "dispatch", V2DecisionState{
		Grants:   map[string]V2Grant{"sha256:" + strings.Repeat("a", 64): {Schema: "esf/order/decision/grant/v2", ID: "g-1", Order: order.ID, Generation: order.Generation, ScopeRevision: 1, Expires: now.Add(24 * time.Hour)}},
		Dispatch: map[string]V2Dispatch{"start-1": {EventID: "start-1", Grant: "g-1", Start: "s-1", Status: "pending", At: now.Add(-2 * time.Hour)}},
	})
	v2HealthUpdate(t, desk, order.ID, "approve", func(current *V2Order) (string, error) {
		current.Stage = V2StageApproved
		current.Expires = now.Add(24 * time.Hour)
		return "approved", nil
	})
	health := v2HealthView(t, desk, order.ID, V2HealthQuery{StaleAfter: time.Hour})
	v2HealthAlertsContain(t, health, V2AlertStaleDispatch)
	if slices.Contains(health.Alerts, V2AlertDispatchMissing) {
		t.Fatalf("recorded dispatch reported missing: %v", health.Alerts)
	}
}

func TestV2HealthDroppedNotificationAndObserverStalled(t *testing.T) {
	desk := v2HealthDesk(t)
	now := desk.Now()
	subject := "sha256:" + strings.Repeat("b", 64)
	order := v2HealthOrder(t, desk, "req-notify")
	v2HealthDecisionState(t, desk, order.ID, "pending-decision", V2DecisionState{
		Opens: map[string]V2OpenDecision{subject: {SubjectDigest: subject, Purpose: chat.V2DecisionScope, Roles: []string{"owner"}, Opened: now.Add(-2 * time.Hour)}},
		Assignments: map[string]V2Assignment{"a-1": {
			ID: "a-1", Purpose: chat.V2DecisionScope, Role: "owner", SubjectDigest: subject,
			Owner: "reviewer-private", Created: now.Add(-2 * time.Hour), Updated: now.Add(-2 * time.Hour),
		}},
		Deliveries: map[string]V2Delivery{"d-1": {
			ID: "d-1", Assignment: "a-1", Purpose: chat.V2DecisionScope, Role: "owner",
			Recipient: "reviewer-private", SubjectDigest: subject,
			IssuedAt: now.Add(-10 * time.Minute), Deadline: now.Add(time.Hour),
		}},
	})
	notification := v2HealthView(t, desk, order.ID, V2HealthQuery{StaleAfter: time.Hour})
	v2HealthAlertsContain(t, notification, V2AlertDecisionUnfilled, V2AlertNotificationDropped)
	if notification.PendingDeliveries != 1 || notification.OpenDecisions != 1 {
		t.Fatalf("unexpected decision counts: %+v", notification)
	}
	if strings.Contains(string(orderJSON(notification)), "reviewer-private") {
		t.Fatal("health record exposed a person")
	}

	observer := v2HealthOrder(t, desk, "req-observer")
	observer = v2HealthAuthorized(t, desk, observer, "sha256:"+strings.Repeat("c", 64), now.Add(24*time.Hour))
	v2HealthBudget(t, desk, observer.ID, "funded", func(budget *V2OrderBudget) {
		budget.Reservations = map[string]V2Reservation{"e1": {
			EffectID: "e1", Phase: V2PhaseAttempt, Lease: "lease-hash", CubeID: "cube-private",
			Micros: 1000, Status: V2ReservationOpen, At: now.Add(-2 * time.Hour),
		}}
		budget.Claims = map[string]V2FirstUseClaim{"metering/e1": {
			EffectID: "e1", Kind: V2ClaimMetering, Phase: V2PhaseAttempt, Lease: "lease-hash",
			CubeID: "cube-private", Status: V2FirstUseClaimed, ClaimedAt: now.Add(-2 * time.Hour),
		}}
	})
	stalled := v2HealthView(t, desk, observer.ID, V2HealthQuery{StaleAfter: time.Hour})
	v2HealthAlertsContain(t, stalled, V2AlertObserverStalled)
	if slices.Contains(stalled.Alerts, V2AlertNotificationDropped) {
		t.Fatalf("stalled observer reported as a dropped notification: %v", stalled.Alerts)
	}
}

func TestV2HealthUnknownChargesAndOrphanLeases(t *testing.T) {
	desk := v2HealthDesk(t)
	now := desk.Now()
	order := v2HealthOrder(t, desk, "req-charges")
	v2HealthBudget(t, desk, order.ID, "charges", func(budget *V2OrderBudget) {
		budget.Reservations = map[string]V2Reservation{
			"e1": {EffectID: "e1", Phase: V2PhaseAttempt, Lease: "lease-1", Micros: 1000, Status: V2ReservationOpen, At: now.Add(-2 * time.Hour)},
			"e3": {EffectID: "e3", Phase: V2PhaseAttempt, Lease: "lease-3", Micros: 1000, Status: V2ReservationOpen, At: now.Add(-2 * time.Hour)},
			"e4": {EffectID: "e4", Phase: V2PhaseAttempt, Lease: "lease-4", Micros: 1000, Status: V2ReservationOpen, At: now.Add(-2 * time.Hour)},
		}
		budget.Claims = map[string]V2FirstUseClaim{
			"creation/e2": {EffectID: "e2", Kind: V2ClaimCreation, Phase: V2PhaseAttempt, Lease: "lease-2", Status: V2FirstUseClaimed, ClaimedAt: now.Add(-2 * time.Hour)},
			"creation/e3": {EffectID: "e3", Kind: V2ClaimCreation, Phase: V2PhaseAttempt, Lease: "lease-3", Status: V2FirstUseClosed, ClaimedAt: now.Add(-2 * time.Hour)},
			"creation/e4": {EffectID: "e4", Kind: V2ClaimCreation, Phase: V2PhaseAttempt, Lease: "lease-4", Status: V2FirstUseClaimed, ClaimedAt: now.Add(-2 * time.Hour)},
		}
	})
	health := v2HealthView(t, desk, order.ID, V2HealthQuery{StaleAfter: time.Hour})
	v2HealthAlertsContain(t, health, V2AlertChargesUnknown, V2AlertOrphanLease, V2AlertCreationStalled)
	if health.OpenReservations != 3 || health.OpenClaims != 1 {
		t.Fatalf("unexpected charge counts: %+v", health)
	}
}

func TestV2HealthAuthorityAndInventory(t *testing.T) {
	desk := v2HealthDesk(t)
	now := desk.Now()
	subject := "sha256:" + strings.Repeat("d", 64)
	order := v2HealthOrder(t, desk, "req-authority")
	v2HealthDecisionState(t, desk, order.ID, "expired", V2DecisionState{
		Grants: map[string]V2Grant{subject: {
			Schema: "esf/order/decision/grant/v2", ID: "g-expired", Order: order.ID,
			SubjectDigest: subject, Generation: order.Generation, ScopeRevision: 1, Expires: now.Add(-time.Hour),
		}},
	})
	v2HealthUpdate(t, desk, order.ID, "approved", func(current *V2Order) (string, error) {
		current.Stage = V2StageApproved
		current.Expires = now.Add(-time.Hour)
		return "approved", nil
	})
	health := v2HealthView(t, desk, order.ID, V2HealthQuery{StaleAfter: time.Hour})
	v2HealthAlertsContain(t, health, V2AlertAuthorityExpired)
	if slices.Contains(health.Alerts, V2AlertAuthorityExpiring) {
		t.Fatalf("expired authority also reported expiring: %v", health.Alerts)
	}

	raw, err := os.ReadFile(desk.inventoryPath())
	if err != nil {
		t.Fatal(err)
	}
	var inventory v2InventoryFile
	if err = decodeOrder(raw, &inventory); err != nil {
		t.Fatal(err)
	}
	entry := inventory.Orders[order.ID]
	entry.Digest = "sha256:" + strings.Repeat("0", 64)
	inventory.Orders[order.ID] = entry
	if err = writeV2File(desk.journal.audit, "inventory.json", orderJSON(inventory)); err != nil {
		t.Fatal(err)
	}
	unverified := v2HealthView(t, desk, order.ID, V2HealthQuery{StaleAfter: time.Hour})
	if unverified.Anchored {
		t.Fatal("tampered inventory still reported anchored")
	}
	v2HealthAlertsContain(t, unverified, V2AlertInventoryMismatch)
}

func TestV2HealthAuthorityExpiring(t *testing.T) {
	desk := v2HealthDesk(t)
	now := desk.Now()
	subject := "sha256:" + strings.Repeat("e", 64)
	order := v2HealthOrder(t, desk, "req-expiring")
	v2HealthDecisionState(t, desk, order.ID, "expiring", V2DecisionState{
		Grants: map[string]V2Grant{subject: {
			Schema: "esf/order/decision/grant/v2", ID: "g-expiring", Order: order.ID,
			SubjectDigest: subject, Generation: order.Generation, ScopeRevision: 1, Expires: now.Add(30 * time.Minute),
		}},
	})
	health := v2HealthView(t, desk, order.ID, V2HealthQuery{StaleAfter: time.Hour})
	v2HealthAlertsContain(t, health, V2AlertAuthorityExpiring)
}

func TestV2HealthGuests(t *testing.T) {
	desk := v2HealthDesk(t)
	now := desk.Now()
	order := v2HealthOrder(t, desk, "req-guests")
	v2HealthBudget(t, desk, order.ID, "guest-claims", func(budget *V2OrderBudget) {
		budget.Claims = map[string]V2FirstUseClaim{
			"creation/e1": {EffectID: "e1", Kind: V2ClaimCreation, Phase: V2PhaseAttempt, Lease: "lease-1", GuestID: "guest-1", Status: V2FirstUseStarted, ClaimedAt: now, StartedAt: now},
			"creation/e3": {EffectID: "e3", Kind: V2ClaimCreation, Phase: V2PhaseAttempt, Lease: "lease-3", GuestID: "guest-3", Status: V2FirstUseStarted, ClaimedAt: now, StartedAt: now},
		}
	})
	guests := func() ([]sandbox.Info, error) {
		return []sandbox.Info{
			{ID: "guest-1", Metadata: map[string]string{v2MetadataOrigin: v2OriginV2, v2MetadataOrder: order.ID, v2MetadataEffect: "e1"}},
			{ID: "guest-2", Metadata: map[string]string{v2MetadataOrigin: v2OriginV2, v2MetadataOrder: order.ID, v2MetadataEffect: "e2"}},
		}, nil
	}
	health := v2HealthView(t, desk, order.ID, V2HealthQuery{StaleAfter: time.Hour, Guests: guests})
	v2HealthAlertsContain(t, health, V2AlertOrphanGuest, V2AlertGuestMissing)
	if health.OwnedGuests != 2 {
		t.Fatalf("unexpected owned guest count: %+v", health)
	}
	unavailable := v2HealthView(t, desk, order.ID, V2HealthQuery{StaleAfter: time.Hour})
	v2HealthAlertsContain(t, unavailable, V2AlertGuestUnknown)
}

func TestV2HealthPrivacy(t *testing.T) {
	desk := v2HealthDesk(t)
	order := v2HealthOrder(t, desk, "req-privacy")
	v2HealthUpdate(t, desk, order.ID, "private", func(current *V2Order) (string, error) {
		if err := current.AddContribution(V2Contribution{
			ID: "input-1", Author: "alice-private", Text: "TOP-SECRET-PROMPT", At: desk.Now(),
		}); err != nil {
			return "", err
		}
		return "contribution", nil
	})
	v2HealthBudget(t, desk, order.ID, "private-budget", func(budget *V2OrderBudget) {
		budget.Reservations = map[string]V2Reservation{"e1": {
			EffectID: "e1", Phase: V2PhaseAttempt, Lease: "lease-secret", CubeID: "cube-secret",
			Account: "acct-private-42", Micros: 1000, Status: V2ReservationOpen, At: desk.Now(),
		}}
	})
	health := v2HealthView(t, desk, order.ID, V2HealthQuery{StaleAfter: time.Hour})
	raw := string(orderJSON(health))
	for _, secret := range []string{"TOP-SECRET-PROMPT", "alice-private", "lease-secret", "cube-secret", "acct-private-42", "Add CSV export"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("health record leaked %q: %s", secret, raw)
		}
	}
}

// ── V2 restore fixtures and tests ───────────────────────────────────────────

func v2CopyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if entry.IsDir() {
			return os.MkdirAll(target, 0700)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, raw, info.Mode().Perm())
	})
	if err != nil {
		t.Fatal(err)
	}
}

func v2RestoreSnapshot(t *testing.T, desk *V2Desk) (root, audit string) {
	t.Helper()
	backup := t.TempDir()
	root, audit = filepath.Join(backup, "root"), filepath.Join(backup, "audit")
	v2CopyTree(t, desk.cfg.Orders.Root, root)
	v2CopyTree(t, desk.cfg.Orders.AuditRoot, audit)
	return root, audit
}

func v2RestoreApply(t *testing.T, desk *V2Desk, root, audit string) {
	t.Helper()
	for _, dir := range []string{desk.cfg.Orders.Root, desk.cfg.Orders.AuditRoot} {
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
	}
	v2CopyTree(t, root, desk.cfg.Orders.Root)
	v2CopyTree(t, audit, desk.cfg.Orders.AuditRoot)
}

func TestV2HealthRestoreDetectsMissingOrderAndOlderDecision(t *testing.T) {
	desk := v2HealthDesk(t)
	now := desk.Now()
	first := v2HealthOrder(t, desk, "req-first")
	subject := "sha256:" + strings.Repeat("f", 64)
	first = v2HealthDecisionState(t, desk, first.ID, "first-grant", V2DecisionState{
		Grants: map[string]V2Grant{subject: {
			Schema: "esf/order/decision/grant/v2", ID: "g-1", Order: first.ID,
			SubjectDigest: subject, Generation: first.Generation, ScopeRevision: 1, Expires: now.Add(24 * time.Hour),
		}},
	})
	v2HealthBudget(t, desk, first.ID, "first-funding", func(budget *V2OrderBudget) {
		budget.SettledMicros = 700
	})
	root, audit := v2RestoreSnapshot(t, desk)

	v2HealthOrder(t, desk, "req-second")
	subject2 := "sha256:" + strings.Repeat("a", 64)
	v2HealthDecisionState(t, desk, first.ID, "second-grant", V2DecisionState{
		Grants: map[string]V2Grant{subject: {
			Schema: "esf/order/decision/grant/v2", ID: "g-1", Order: first.ID,
			SubjectDigest: subject, Generation: first.Generation, ScopeRevision: 1, Expires: now.Add(24 * time.Hour),
		}, subject2: {
			Schema: "esf/order/decision/grant/v2", ID: "g-2", Order: first.ID,
			SubjectDigest: subject2, Generation: first.Generation, ScopeRevision: 2, Expires: now.Add(24 * time.Hour),
		}},
	})
	v2HealthBudget(t, desk, first.ID, "second-funding", func(budget *V2OrderBudget) {
		budget.SettledMicros = 900
	})
	baseline, err := desk.RestoreBaseline()
	if err != nil || len(baseline.Orders) != 2 {
		t.Fatalf("baseline capture: %v %+v", err, baseline)
	}

	v2RestoreApply(t, desk, root, audit)
	report, err := desk.CheckRestore(baseline, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.MissingOrders != 1 || report.OlderDecisions != 1 || !report.BalanceMismatch || report.Safe() {
		t.Fatalf("restore was not refused: %+v", report)
	}
	for _, code := range []string{V2AlertMissingOrder, V2AlertOlderDecision, V2AlertOlderGrant, V2AlertBalanceMismatch, V2AlertGuestUnknown} {
		if !slices.Contains(report.Alerts, code) {
			t.Fatalf("missing restore alert %q in %v", code, report.Alerts)
		}
	}
	if !slices.Contains(report.Alerts, V2AlertMissingOrder) || !slices.Contains(report.Alerts, V2AlertOlderDecision) {
		t.Fatalf("missing order and older decision were not reported independently: %v", report.Alerts)
	}

	current, err := desk.RestoreBaseline()
	if err != nil {
		t.Fatal(err)
	}
	clean, err := desk.CheckRestore(current, func() ([]sandbox.Info, error) { return nil, nil })
	if err != nil || !clean.Safe() || clean.MissingOrders != 0 || clean.OlderDecisions != 0 {
		t.Fatalf("matching baseline did not resume admission: %v %+v", err, clean)
	}
}

func TestV2HealthRestoreDetectsGuestMismatch(t *testing.T) {
	desk := v2HealthDesk(t)
	now := desk.Now()
	first := v2HealthOrder(t, desk, "req-guests-a")
	v2HealthBudget(t, desk, first.ID, "claims-a", func(budget *V2OrderBudget) {
		budget.Claims = map[string]V2FirstUseClaim{"creation/e1": {
			EffectID: "e1", Kind: V2ClaimCreation, Phase: V2PhaseAttempt,
			Lease: "lease-1", GuestID: "guest-1", Status: V2FirstUseStarted, ClaimedAt: now, StartedAt: now,
		}}
	})
	second := v2HealthOrder(t, desk, "req-guests-b")
	v2HealthBudget(t, desk, second.ID, "claims-b", func(budget *V2OrderBudget) {
		budget.Claims = map[string]V2FirstUseClaim{"creation/e2": {
			EffectID: "e2", Kind: V2ClaimCreation, Phase: V2PhaseAttempt,
			Lease: "lease-2", GuestID: "guest-2", Status: V2FirstUseStarted, ClaimedAt: now, StartedAt: now,
		}}
	})
	baseline, err := desk.RestoreBaseline()
	if err != nil {
		t.Fatal(err)
	}
	report, err := desk.CheckRestore(baseline, func() ([]sandbox.Info, error) {
		return []sandbox.Info{
			{ID: "guest-1", Metadata: map[string]string{v2MetadataOrigin: v2OriginV2, v2MetadataOrder: first.ID, v2MetadataEffect: "e1"}},
			{ID: "guest-3", Metadata: map[string]string{v2MetadataOrigin: v2OriginV2, v2MetadataOrder: second.ID, v2MetadataEffect: "e9"}},
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.OwnedGuests != 2 || report.UnattributedGuests != 1 || report.Safe() {
		t.Fatalf("guest mismatch was not refused: %+v", report)
	}
	for _, code := range []string{V2AlertGuestMissing, V2AlertOrphanGuest} {
		if !slices.Contains(report.Alerts, code) {
			t.Fatalf("missing guest alert %q in %v", code, report.Alerts)
		}
	}
}

func TestV2HealthRestoreRejectsInvalidBaseline(t *testing.T) {
	desk := v2HealthDesk(t)
	v2HealthOrder(t, desk, "req-baseline")
	baseline, err := desk.RestoreBaseline()
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*V2RestoreBaseline){
		"schema":  func(b *V2RestoreBaseline) { b.Schema = "esf/order/restore/baseline/v1" },
		"project": func(b *V2RestoreBaseline) { b.Project = "other" },
		"order":   func(b *V2RestoreBaseline) { b.Orders[0].ID = "../escape" },
	} {
		bad := baseline
		bad.Orders = slices.Clone(baseline.Orders)
		mutate(&bad)
		if _, err = desk.CheckRestore(bad, nil); err == nil {
			t.Fatalf("%s: accepted an invalid restore baseline", name)
		}
	}
	if _, err = desk.CheckRestore(baseline, func() ([]sandbox.Info, error) { return nil, os.ErrPermission }); err != nil {
		t.Fatal(err)
	}
}

func TestV2RecoveryProbeBlocksUnprovenCleanup(t *testing.T) {
	desk := v2HealthDesk(t)
	clean := v2HealthOrder(t, desk, "recover-clean")
	probe := V2InventoryRecoveryProbe{
		Desk: desk, StaleAfter: time.Hour,
		Guests: func() ([]sandbox.Info, error) { return []sandbox.Info{}, nil },
	}
	recovery, err := probe.V2ProbeFlow(t.Context(), clean.ID)
	if err != nil || !recovery.Configured || !recovery.Healthy || len(recovery.Alerts) != 0 {
		t.Fatalf("clean recovery probe = %v %+v", err, recovery)
	}
	// Provider inventory that cannot be read is recovery-blocking.
	failing := probe
	failing.Guests = func() ([]sandbox.Info, error) { return nil, errors.New("provider unavailable") }
	recovery, err = failing.V2ProbeFlow(t.Context(), clean.ID)
	if err != nil || recovery.Healthy || !slices.Contains(recovery.Alerts, V2AlertGuestUnknown) {
		t.Fatalf("unavailable inventory did not block recovery: %v %+v", err, recovery)
	}
	// The workflow probe uses the same inventory source and alert fence.
	acts := &V2FlowActivities{
		Desk: desk,
		Guests: func(context.Context) ([]sandbox.Info, error) {
			return nil, errors.New("inventory refused")
		},
	}
	activityRecovery, err := acts.V2FlowRecover(t.Context(), V2FlowRef{Order: clean.ID})
	if err != nil || activityRecovery.Healthy || !activityRecovery.Configured ||
		!slices.Contains(activityRecovery.Alerts, V2AlertGuestUnknown) {
		t.Fatalf("recovery activity did not fence unavailable inventory: %v %+v", err, activityRecovery)
	}

	// Observer and creation stalls are critical recovery-blocking alerts even
	// when provider inventory is available and empty.
	now := desk.Now()
	stalled := v2HealthOrder(t, desk, "recover-stalls")
	v2HealthBudget(t, desk, stalled.ID, "stalls", func(budget *V2OrderBudget) {
		budget.Reservations = map[string]V2Reservation{
			"e-observer": {EffectID: "e-observer", Phase: V2PhaseAttempt, Lease: "lease-o", CubeID: "cube-o", Micros: 100, Status: V2ReservationOpen, At: now.Add(-2 * time.Hour)},
			"e-creation": {EffectID: "e-creation", Phase: V2PhaseAttempt, Lease: "lease-c", Micros: 100, Status: V2ReservationOpen, At: now.Add(-2 * time.Hour)},
		}
		budget.Claims = map[string]V2FirstUseClaim{
			"metering/e-observer": {EffectID: "e-observer", Kind: V2ClaimMetering, Phase: V2PhaseAttempt, Lease: "lease-o", CubeID: "cube-o", Status: V2FirstUseClaimed, ClaimedAt: now.Add(-2 * time.Hour)},
			"creation/e-creation": {EffectID: "e-creation", Kind: V2ClaimCreation, Phase: V2PhaseAttempt, Lease: "lease-c", Status: V2FirstUseClaimed, ClaimedAt: now.Add(-2 * time.Hour)},
		}
	})
	recovery, err = probe.V2ProbeFlow(t.Context(), stalled.ID)
	if err != nil || recovery.Healthy ||
		!slices.Contains(recovery.Alerts, V2AlertObserverStalled) ||
		!slices.Contains(recovery.Alerts, V2AlertCreationStalled) {
		t.Fatalf("observer/creation stalls did not block recovery: %v %+v", err, recovery)
	}
	acts.Guests = func(context.Context) ([]sandbox.Info, error) { return nil, nil }
	activityRecovery, err = acts.V2FlowRecover(t.Context(), V2FlowRef{Order: stalled.ID})
	if err != nil || activityRecovery.Healthy ||
		!slices.Contains(activityRecovery.Alerts, V2AlertObserverStalled) ||
		!slices.Contains(activityRecovery.Alerts, V2AlertCreationStalled) {
		t.Fatalf("recovery activity reported stalled claims healthy: %v %+v", err, activityRecovery)
	}
	// Owned orphan and missing guests also fence recovery.
	orphan := v2HealthOrder(t, desk, "recover-guests")
	v2HealthBudget(t, desk, orphan.ID, "guest-claim", func(budget *V2OrderBudget) {
		budget.Claims = map[string]V2FirstUseClaim{
			"creation/e-guest": {EffectID: "e-guest", Kind: V2ClaimCreation, Phase: V2PhaseAttempt, Lease: "lease-g", GuestID: "guest-owned", Status: V2FirstUseStarted, ClaimedAt: now, StartedAt: now},
		}
	})
	orphanProbe := probe
	orphanProbe.Guests = func() ([]sandbox.Info, error) {
		return []sandbox.Info{
			{ID: "guest-owned", Metadata: map[string]string{v2MetadataOrigin: v2OriginV2, v2MetadataOrder: orphan.ID, v2MetadataEffect: "e-guest"}},
			{ID: "guest-orphan", Metadata: map[string]string{v2MetadataOrigin: v2OriginV2, v2MetadataOrder: orphan.ID, v2MetadataEffect: "e-unknown"}},
		}, nil
	}
	recovery, err = orphanProbe.V2ProbeFlow(t.Context(), orphan.ID)
	if err != nil || recovery.Healthy || !slices.Contains(recovery.Alerts, V2AlertOrphanGuest) {
		t.Fatalf("owned orphan guest did not block recovery: %v %+v", err, recovery)
	}
}
