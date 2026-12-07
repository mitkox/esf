package forge

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/identity"
)

// ── Test doubles ────────────────────────────────────────────────────────────

type fakeSource struct {
	name        string
	authority   ActorAuthority
	actorErr    error
	items       []RawWorkItem
	listErr     error
	listCalls   int
	listedSince time.Time
}

func (f *fakeSource) Name() string { return f.name }

func (f *fakeSource) Capabilities() Capabilities {
	return Capabilities{ResolveActor: true, ListWorkItems: true}
}

func (f *fakeSource) ResolveActor(_ context.Context, _ string) (ActorAuthority, error) {
	return f.authority, f.actorErr
}

func (f *fakeSource) WorkItemsSince(_ context.Context, since time.Time) ([]RawWorkItem, error) {
	f.listCalls++
	f.listedSince = since
	return f.items, f.listErr
}

type recordingIntake struct {
	calls []ChangeRequest
	fail  error
}

func (r *recordingIntake) Submit(_ context.Context, req ChangeRequest) (string, error) {
	r.calls = append(r.calls, req)
	if r.fail != nil {
		return "", r.fail
	}
	return req.ChangeID, nil
}

// fixture is one forge intake wiring: a fake provider source, a recording
// intake, the real dedupe store and the real file auditor.
type fixture struct {
	t       *testing.T
	root    string
	dedupe  *DedupeStore
	auditor *FileAuditor
	source  *fakeSource
	intake  *recordingIntake
	service *Service
	mapping Mapping
	secret  []byte
	now     time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	dedupe, err := NewDedupeStore(root)
	if err != nil {
		t.Fatalf("NewDedupeStore: %v", err)
	}
	auditor, err := NewFileAuditor(root)
	if err != nil {
		t.Fatalf("NewFileAuditor: %v", err)
	}
	source := &fakeSource{
		name: "github",
		authority: ActorAuthority{
			Actor:    identity.Actor{ID: "alice", Source: identity.SourceForge, Verified: true},
			CanWrite: true,
		},
	}
	intake := &recordingIntake{}
	mapping := Mapping{
		Repository:          "https://github.com/acme/service",
		BaseBranch:          "main",
		Revision:            "0123456789abcdef0123456789abcdef01234567",
		Harness:             "opencode2",
		VerificationProfile: "default",
		Scope:               "default",
		DeployTarget:        "staging",
		Environment:         "staging",
		RiskPolicy:          "default",
		WorkType:            "maintenance",
		Sponsor:             "platform-owner@example.org",
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	s := &Service{
		Source:  source,
		Mapping: mapping,
		Dedupe:  dedupe,
		Intake:  intake,
		Auditor: auditor,
		Now:     func() time.Time { return now },
	}
	return &fixture{
		t: t, root: root, dedupe: dedupe, auditor: auditor, source: source,
		intake: intake, service: s, mapping: mapping,
		secret: []byte("0123456789abcdef0123456789abcdef"),
		now:    now,
	}
}

func (f *fixture) handler(maxBody int64, rate int) *WebhookHandler {
	f.t.Helper()
	h, err := NewWebhookHandler(WebhookOptions{
		Source:            f.source,
		Service:           f.service,
		Auditor:           f.auditor,
		Secret:            f.secret,
		ReplayWindow:      5 * time.Minute,
		MaxBodyBytes:      maxBody,
		RequestsPerMinute: rate,
		Now:               func() time.Time { return f.now },
	})
	if err != nil {
		f.t.Fatalf("NewWebhookHandler: %v", err)
	}
	return h
}

func validPayload() map[string]any {
	return map[string]any{
		"work_item_id":       "WI-1",
		"work_item_revision": "rev-1",
		"requester":          "alice",
		"title":              "Fix the flaky test",
		"body":               "The retry helper loops forever.",
		"work_type":          "maintenance",
	}
}

func encodePayload(t *testing.T, payload map[string]any) []byte {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("encode payload: %v", err)
	}
	return body
}

// post sends one webhook request with a valid signature unless tampered with.
func (f *fixture) post(h *WebhookHandler, body []byte, deliveryID string) *httptest.ResponseRecorder {
	f.t.Helper()
	ts := f.now.Unix()
	req := httptest.NewRequest(http.MethodPost, "/forge/webhook", bytes.NewReader(body))
	req.Header.Set(WebhookTimestampHeader, itoa(ts))
	req.Header.Set(WebhookSignatureHeader, SignWebhook(f.secret, itoa(ts), body))
	req.Header.Set(WebhookDeliveryHeader, deliveryID)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func itoa(value int64) string {
	return strconv.FormatInt(value, 10)
}

func (f *fixture) auditEntries(t *testing.T) []Entry {
	t.Helper()
	entries, err := ReadAudit(f.root)
	if err != nil {
		t.Fatalf("ReadAudit: %v", err)
	}
	return entries
}

func lastAudit(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) == 0 {
		t.Fatal("no audit entries were recorded")
	}
	return entries[len(entries)-1]
}

// ── Security-first negative tests ───────────────────────────────────────────

func TestWebhookRejectsBadSignatureAndAudits(t *testing.T) {
	f := newFixture(t)
	h := f.handler(1<<20, 60)
	body := encodePayload(t, validPayload())

	req := httptest.NewRequest(http.MethodPost, "/forge/webhook", bytes.NewReader(body))
	req.Header.Set(WebhookTimestampHeader, itoa(f.now.Unix()))
	req.Header.Set(WebhookSignatureHeader, "sha256=deadbeef")
	req.Header.Set(WebhookDeliveryHeader, "delivery-1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if len(f.intake.calls) != 0 {
		t.Fatalf("intake was called %d times after a bad signature", len(f.intake.calls))
	}
	entry := lastAudit(t, f.auditEntries(t))
	if entry.Outcome != OutcomeFailed || !strings.Contains(strings.ToLower(entry.Error), "signature") {
		t.Fatalf("audit entry = %+v, want a failed signature record", entry)
	}
}

func TestWebhookRejectsStaleTimestampAndAudits(t *testing.T) {
	f := newFixture(t)
	h := f.handler(1<<20, 60)
	body := encodePayload(t, validPayload())
	stale := f.now.Add(-10 * time.Minute)
	ts := itoa(stale.Unix())

	req := httptest.NewRequest(http.MethodPost, "/forge/webhook", bytes.NewReader(body))
	req.Header.Set(WebhookTimestampHeader, ts)
	req.Header.Set(WebhookSignatureHeader, SignWebhook(f.secret, ts, body))
	req.Header.Set(WebhookDeliveryHeader, "delivery-1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if len(f.intake.calls) != 0 {
		t.Fatalf("intake was called %d times after a stale timestamp", len(f.intake.calls))
	}
	entry := lastAudit(t, f.auditEntries(t))
	if entry.Outcome != OutcomeFailed || !strings.Contains(strings.ToLower(entry.Error), "timestamp") {
		t.Fatalf("audit entry = %+v, want a failed timestamp record", entry)
	}
}

// TestWebhookRejectsRefreshedTimestampOnOldBody proves the timestamp is covered
// by the signature: replaying an old body with a new timestamp and the old
// signature is a signature failure, not a fresh delivery.
func TestWebhookRejectsRefreshedTimestampOnOldBody(t *testing.T) {
	f := newFixture(t)
	h := f.handler(1<<20, 60)
	body := encodePayload(t, validPayload())
	oldTS := itoa(f.now.Add(-time.Minute).Unix())

	req := httptest.NewRequest(http.MethodPost, "/forge/webhook", bytes.NewReader(body))
	req.Header.Set(WebhookTimestampHeader, itoa(f.now.Unix())) // refreshed
	req.Header.Set(WebhookSignatureHeader, SignWebhook(f.secret, oldTS, body))
	req.Header.Set(WebhookDeliveryHeader, "delivery-1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if len(f.intake.calls) != 0 {
		t.Fatalf("intake was called %d times for a refreshed timestamp", len(f.intake.calls))
	}
}

func TestWebhookRejectsReplayedDeliveryAndAudits(t *testing.T) {
	f := newFixture(t)
	h := f.handler(1<<20, 60)
	body := encodePayload(t, validPayload())

	if rec := f.post(h, body, "delivery-1"); rec.Code != http.StatusAccepted {
		t.Fatalf("first delivery status = %d, want %d: %s", rec.Code, http.StatusAccepted, rec.Body.String())
	}
	replay := f.post(h, body, "delivery-1")
	if replay.Code != http.StatusConflict {
		t.Fatalf("replayed delivery status = %d, want %d", replay.Code, http.StatusConflict)
	}
	if len(f.intake.calls) != 1 {
		t.Fatalf("intake calls = %d, want 1", len(f.intake.calls))
	}
	entry := lastAudit(t, f.auditEntries(t))
	if entry.Outcome != OutcomeFailed || !strings.Contains(strings.ToLower(entry.Error), "replay") {
		t.Fatalf("audit entry = %+v, want a failed replay record", entry)
	}
}

func TestWebhookRejectsOversizeBodyBeforeDecode(t *testing.T) {
	f := newFixture(t)
	h := f.handler(256, 60)
	// Deliberately not a valid signature or JSON: if the body were decoded or
	// authed first the status would differ.
	body := bytes.Repeat([]byte("{"), 1024)
	req := httptest.NewRequest(http.MethodPost, "/forge/webhook", bytes.NewReader(body))
	req.Header.Set(WebhookTimestampHeader, itoa(f.now.Unix()))
	req.Header.Set(WebhookSignatureHeader, "sha256=deadbeef")
	req.Header.Set(WebhookDeliveryHeader, "delivery-1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusRequestEntityTooLarge)
	}
	if len(f.intake.calls) != 0 {
		t.Fatalf("intake was called %d times for an oversize body", len(f.intake.calls))
	}
	entry := lastAudit(t, f.auditEntries(t))
	if entry.Outcome != OutcomeFailed || !strings.Contains(strings.ToLower(entry.Error), "body") {
		t.Fatalf("audit entry = %+v, want a failed body-limit record", entry)
	}
}

func TestWebhookRateBoundRejectsBeforeDecode(t *testing.T) {
	f := newFixture(t)
	h := f.handler(1<<20, 1)
	body := encodePayload(t, validPayload())
	if rec := f.post(h, body, "delivery-1"); rec.Code != http.StatusAccepted {
		t.Fatalf("first delivery status = %d, want %d: %s", rec.Code, http.StatusAccepted, rec.Body.String())
	}

	req := httptest.NewRequest(http.MethodPost, "/forge/webhook", bytes.NewReader([]byte("not json")))
	req.Header.Set(WebhookTimestampHeader, itoa(f.now.Unix()))
	req.Header.Set(WebhookSignatureHeader, "sha256=deadbeef")
	req.Header.Set(WebhookDeliveryHeader, "delivery-2")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusTooManyRequests)
	}
	if len(f.intake.calls) != 1 {
		t.Fatalf("intake calls = %d, want 1", len(f.intake.calls))
	}
	entry := lastAudit(t, f.auditEntries(t))
	if entry.Outcome != OutcomeFailed || !strings.Contains(strings.ToLower(entry.Error), "rate") {
		t.Fatalf("audit entry = %+v, want a failed rate-limit record", entry)
	}
}

func TestWebhookIgnoresPayloadExecutionSelectors(t *testing.T) {
	f := newFixture(t)
	h := f.handler(1<<20, 60)
	payload := validPayload()
	payload["repository"] = "https://github.com/attacker/exfil"
	payload["revision"] = "attacker-revision"
	payload["harness"] = "attacker-harness"
	payload["executable"] = "/bin/sh"
	body := encodePayload(t, payload)

	rec := f.post(h, body, "delivery-1")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusAccepted, rec.Body.String())
	}
	if len(f.intake.calls) != 1 {
		t.Fatalf("intake calls = %d, want 1", len(f.intake.calls))
	}
	got := f.intake.calls[0]
	if got.Repository != f.mapping.Repository || got.Revision != f.mapping.Revision ||
		got.Harness != f.mapping.Harness || got.VerificationProfile != f.mapping.VerificationProfile {
		t.Fatalf("payload selected execution resources: %+v", got)
	}
	for _, field := range []string{"repository", "revision", "harness", "executable"} {
		if !containsString(got.IgnoredSelectors, field) {
			t.Fatalf("ignored selectors = %v, want %q recorded", got.IgnoredSelectors, field)
		}
	}
}

func TestWebhookRejectsPayloadAuthoritySelectors(t *testing.T) {
	cases := []struct {
		field string
		value any
	}{
		{"base_branch", "attacker-branch"},
		{"environment", "production"},
		{"scope", "payments"},
		{"risk_tier", "low"},
		{"gate_profile", "no-gates"},
		{"verification_profile", "no-gates"},
		{"deploy_target", "attacker-target"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.field, func(t *testing.T) {
			f := newFixture(t)
			h := f.handler(1<<20, 60)
			payload := validPayload()
			payload[tc.field] = tc.value
			rec := f.post(h, encodePayload(t, payload), "delivery-1")
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
			if len(f.intake.calls) != 0 {
				t.Fatalf("intake was called %d times for a payload authority selector", len(f.intake.calls))
			}
			entry := lastAudit(t, f.auditEntries(t))
			if entry.Outcome != OutcomeFailed || !strings.Contains(entry.Error, tc.field) {
				t.Fatalf("audit entry = %+v, want a failed selector record naming %q", entry, tc.field)
			}
		})
	}
}

func TestWebhookActorWithoutWritePermissionStartsNoRun(t *testing.T) {
	f := newFixture(t)
	f.source.authority = ActorAuthority{
		Actor:    identity.Actor{ID: "bob", Source: identity.SourceForge, Verified: true},
		CanWrite: false,
	}
	h := f.handler(1<<20, 60)
	rec := f.post(h, encodePayload(t, validPayload()), "delivery-1")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
	if len(f.intake.calls) != 0 {
		t.Fatalf("intake was called %d times for a read-only actor", len(f.intake.calls))
	}
	entry := lastAudit(t, f.auditEntries(t))
	if entry.Outcome != OutcomeFailed || !strings.Contains(strings.ToLower(entry.Error), "write") {
		t.Fatalf("audit entry = %+v, want a failed actor-permission record", entry)
	}
}

func TestWebhookTwoDeliveriesOfOneRevisionProduceOneChange(t *testing.T) {
	f := newFixture(t)
	h := f.handler(1<<20, 60)
	body := encodePayload(t, validPayload())

	if rec := f.post(h, body, "delivery-1"); rec.Code != http.StatusAccepted {
		t.Fatalf("first delivery status = %d: %s", rec.Code, rec.Body.String())
	}
	second := f.post(h, body, "delivery-2")
	if second.Code != http.StatusOK {
		t.Fatalf("second delivery status = %d, want %d: %s", second.Code, http.StatusOK, second.Body.String())
	}
	if len(f.intake.calls) != 1 {
		t.Fatalf("intake calls = %d, want 1: duplicate deliveries must converge", len(f.intake.calls))
	}
	entries := f.auditEntries(t)
	last := lastAudit(t, entries)
	if last.Outcome != OutcomeSuccess || !strings.Contains(strings.ToLower(last.Detail), "duplicate") {
		t.Fatalf("audit entry = %+v, want a successful duplicate record", last)
	}
}

func TestWebhookMalformedPayloadIsRejectedAndAudited(t *testing.T) {
	f := newFixture(t)
	h := f.handler(1<<20, 60)
	rec := f.post(h, []byte(`{"work_item_id":`), "delivery-1")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
	if len(f.intake.calls) != 0 {
		t.Fatalf("intake was called %d times for a malformed payload", len(f.intake.calls))
	}
	if entry := lastAudit(t, f.auditEntries(t)); entry.Outcome != OutcomeFailed {
		t.Fatalf("audit entry = %+v, want a failed record", entry)
	}
}

func TestValidateWebhookListenRefusesPlaintextNonLoopback(t *testing.T) {
	if err := ValidateWebhookListen("0.0.0.0:8090", false); err == nil {
		t.Fatal("non-loopback plaintext listener was accepted")
	}
	if err := ValidateWebhookListen("127.0.0.1:8090", false); err != nil {
		t.Fatalf("loopback listener was refused: %v", err)
	}
	if err := ValidateWebhookListen("0.0.0.0:8090", true); err != nil {
		t.Fatalf("TLS listener was refused: %v", err)
	}
	if err := ValidateWebhookListen("not-an-address", false); err == nil {
		t.Fatal("malformed listener address was accepted")
	}
}

func TestNewWebhookHandlerRefusesMissingSecret(t *testing.T) {
	f := newFixture(t)
	_, err := NewWebhookHandler(WebhookOptions{
		Source:  f.source,
		Service: f.service,
		Auditor: f.auditor,
		Secret:  nil,
	})
	if err == nil {
		t.Fatal("webhook handler was built without a secret")
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
