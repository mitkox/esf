package forge

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/identity"
)

func newServiceFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixture(t)
}

func TestNormalizeRefusesAuthoritySelectorsAndIgnoresExecutionSelectors(t *testing.T) {
	mapping := Mapping{
		Repository: "https://github.com/acme/service", BaseBranch: "main",
		Revision: "abc123", Harness: "opencode2", VerificationProfile: "default",
		Scope: "default", RiskPolicy: "default", Sponsor: "owner@example.org",
	}
	base := RawWorkItem{
		WorkItemID: "WI-1", WorkItemRevision: "rev-1", Requester: "alice",
		Title: "Fix", Body: "Details",
	}

	// Ignored execution selectors never change the resolved values.
	raw := base
	raw.Repository = "https://github.com/attacker/exfil"
	raw.Revision = "attacker-rev"
	raw.Harness = "attacker"
	raw.Executable = "/bin/sh"
	request, err := Normalize(raw, "github", mapping)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if request.Repository != mapping.Repository || request.Revision != mapping.Revision ||
		request.Harness != mapping.Harness {
		t.Fatalf("payload selected execution resources: %+v", request)
	}
	for _, field := range ignoredSelectorFields {
		if !containsString(request.IgnoredSelectors, field) {
			t.Fatalf("ignored selectors = %v, want %q", request.IgnoredSelectors, field)
		}
	}

	// Authority selectors are refused as a whole.
	for _, field := range rejectedSelectorFields {
		raw := base
		switch field {
		case "base_branch":
			raw.BaseBranch = "x"
		case "environment":
			raw.Environment = "prod"
		case "scope":
			raw.Scope = "payments"
		case "risk_tier":
			raw.RiskTier = "low"
		case "gate_profile":
			raw.GateProfile = "none"
		case "verification_profile":
			raw.VerificationProfile = "none"
		case "deploy_target":
			raw.DeployTarget = "prod"
		case "host_path":
			raw.HostPath = "/etc/passwd"
		}
		if _, err := Normalize(raw, "github", mapping); err == nil {
			t.Fatalf("payload selector %q was accepted", field)
		} else {
			var selector *SelectorError
			if !errors.As(err, &selector) || !containsString(selector.Fields, field) {
				t.Fatalf("selector %q error = %v, want SelectorError naming it", field, err)
			}
		}
	}
}

func TestNormalizeIsDeterministicForADuplicateRevision(t *testing.T) {
	mapping := Mapping{
		Repository: "https://github.com/acme/service", BaseBranch: "main",
		Revision: "abc123", Harness: "opencode2", VerificationProfile: "default",
		Scope: "default", RiskPolicy: "default", Sponsor: "owner@example.org",
	}
	raw := RawWorkItem{WorkItemID: "WI-1", WorkItemRevision: "rev-1", Requester: "alice", Title: "Fix"}
	first, err := Normalize(raw, "github", mapping)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Normalize(raw, "github", mapping)
	if err != nil {
		t.Fatal(err)
	}
	if first.ChangeID != second.ChangeID || first.InputDigest != second.InputDigest {
		t.Fatalf("normalization is not deterministic: %+v %+v", first, second)
	}
	raw.WorkItemRevision = "rev-2"
	third, err := Normalize(raw, "github", mapping)
	if err != nil {
		t.Fatal(err)
	}
	if third.ChangeID == first.ChangeID {
		t.Fatal("a new work-item revision reused the same change id")
	}
}

func TestScheduledIntakeRecordsOperatorOwnerAsSponsor(t *testing.T) {
	f := newServiceFixture(t)
	source := OperatorSource("schedule", "schedule", identity.Actor{ID: "system:schedule", Source: identity.SourceSystem, Verified: true})
	service := &Service{
		Source: source, Mapping: f.mapping, Dedupe: f.dedupe, Intake: f.intake, Auditor: f.auditor,
		Now: func() time.Time { return f.now },
	}
	outcome, err := service.SubmitScheduled(context.Background(), RawWorkItem{
		WorkItemID: "WI-1", WorkItemRevision: "rev-1", Requester: "",
		Title: "Nightly dependency refresh", WorkType: "maintenance",
	})
	if err != nil {
		t.Fatalf("SubmitScheduled: %v", err)
	}
	if len(f.intake.calls) != 1 {
		t.Fatalf("intake calls = %d, want 1", len(f.intake.calls))
	}
	if got := f.intake.calls[0].Sponsor; got != f.mapping.Sponsor {
		t.Fatalf("sponsor = %q, want operator-configured %q", got, f.mapping.Sponsor)
	}
	if outcome.Duplicate {
		t.Fatal("first scheduled intake was reported as a duplicate")
	}
}

func TestScheduledIntakeFailsClosedWithoutSponsor(t *testing.T) {
	f := newServiceFixture(t)
	mapping := f.mapping
	mapping.Sponsor = ""
	source := OperatorSource("schedule", "schedule", identity.Actor{ID: "system:schedule", Source: identity.SourceSystem})
	service := &Service{Source: source, Mapping: mapping, Dedupe: f.dedupe, Intake: f.intake, Auditor: f.auditor}
	_, err := service.SubmitScheduled(context.Background(), RawWorkItem{
		WorkItemID: "WI-1", WorkItemRevision: "rev-1", Title: "Scheduled work",
	})
	if !errors.Is(err, ErrSponsorRequired) {
		t.Fatalf("error = %v, want ErrSponsorRequired", err)
	}
	if len(f.intake.calls) != 0 {
		t.Fatalf("intake was called %d times without a sponsor", len(f.intake.calls))
	}
	entry := lastAudit(t, f.auditEntries(t))
	if entry.Outcome != OutcomeFailed || !strings.Contains(entry.Error, "sponsor") {
		t.Fatalf("audit entry = %+v, want a sponsor failure", entry)
	}
}

func TestRepeatedCLISubmissionConverges(t *testing.T) {
	f := newServiceFixture(t)
	source := OperatorSource("cli", "operator", identity.Actor{ID: "operator", Source: identity.SourceCLI})
	service := &Service{Source: source, Mapping: f.mapping, Dedupe: f.dedupe, Intake: f.intake, Auditor: f.auditor,
		Now: func() time.Time { return f.now }}
	raw := RawWorkItem{WorkItemID: "WI-1", WorkItemRevision: "rev-1", Requester: "operator", Title: "Fix"}
	first, err := service.SubmitCLI(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	second, err := service.SubmitCLI(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if first.ChangeID != second.ChangeID || !second.Duplicate {
		t.Fatalf("second submission = %+v, want the same change marked duplicate", second)
	}
	if len(f.intake.calls) != 1 {
		t.Fatalf("intake calls = %d, want 1", len(f.intake.calls))
	}
}

type heldIntake struct {
	called  chan struct{}
	release chan struct{}
}

func (i *heldIntake) Submit(ctx context.Context, req ChangeRequest) (string, error) {
	i.called <- struct{}{}
	select {
	case <-i.release:
		return req.ChangeID, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func TestConcurrentIntakePreservesTheLiveClaim(t *testing.T) {
	for _, delivery := range []string{"same", "other"} {
		t.Run(delivery, func(t *testing.T) {
			f := newServiceFixture(t)
			held := &heldIntake{called: make(chan struct{}, 2), release: make(chan struct{})}
			f.service.Intake = held
			other := *f.service
			var err error
			other.Dedupe, err = NewDedupeStore(f.root)
			if err != nil {
				t.Fatal(err)
			}
			first := RawWorkItem{WorkItemID: "WI-1", WorkItemRevision: "rev-1", DeliveryID: "same", Requester: "alice", Title: "Fix"}
			done := make(chan error, 1)
			go func() {
				_, err := f.service.SubmitWebhook(t.Context(), first)
				done <- err
			}()
			<-held.called
			second := first
			second.DeliveryID = delivery
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			_, waitErr := other.SubmitWebhook(ctx, second)
			cancel()
			seen, lookupErr := f.dedupe.DeliverySeen("github", first.DeliveryID)
			close(held.release)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if !errors.Is(waitErr, context.DeadlineExceeded) || lookupErr != nil || !seen || len(held.called) != 0 {
				t.Fatalf("concurrent delivery bypassed a live claim: wait=%v seen=%v lookup=%v additional calls=%d", waitErr, seen, lookupErr, len(held.called))
			}
			outcome, err := other.SubmitWebhook(t.Context(), second)
			if delivery == "same" {
				if !errors.Is(err, ErrDuplicateDelivery) {
					t.Fatalf("replayed delivery = %v", err)
				}
			} else if err != nil || !outcome.Duplicate {
				t.Fatalf("duplicate revision = %+v, %v", outcome, err)
			}
		})
	}
}

func TestIntakeRefusesDeliveryReusedForAnotherRevision(t *testing.T) {
	f := newServiceFixture(t)
	item := RawWorkItem{WorkItemID: "WI-1", WorkItemRevision: "rev-1", DeliveryID: "d-1", Requester: "alice", Title: "Fix"}
	if _, err := f.service.SubmitWebhook(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	item.WorkItemRevision = "rev-2"
	if _, err := f.service.SubmitWebhook(t.Context(), item); !errors.Is(err, ErrDuplicateDelivery) || len(f.intake.calls) != 1 {
		t.Fatalf("reused delivery = %v, calls=%d", err, len(f.intake.calls))
	}
}

func TestSweepRecoversAMissedWebhook(t *testing.T) {
	f := newServiceFixture(t)
	missed := RawWorkItem{
		WorkItemID: "WI-9", WorkItemRevision: "rev-9", Requester: "alice",
		Title: "Missed delivery", Body: "The webhook never arrived.",
	}
	f.source.items = []RawWorkItem{missed}
	sweeper := &Sweeper{
		Source: f.source, Service: f.service, Dedupe: f.dedupe, Auditor: f.auditor,
		Now: func() time.Time { return f.now },
	}
	result, err := sweeper.Sweep(context.Background())
	if err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if result.Scanned != 1 || result.Submitted != 1 || result.Failed != 0 {
		t.Fatalf("sweep result = %+v", result)
	}
	if len(f.intake.calls) != 1 {
		t.Fatalf("intake calls = %d, want 1", len(f.intake.calls))
	}
	if cursor, ok, err := f.dedupe.SweepCursor("github"); err != nil || !ok || !cursor.Equal(f.now) {
		t.Fatalf("sweep cursor = %v ok=%v err=%v", cursor, ok, err)
	}

	// A second sweep over the same window converges, it does not submit again.
	result, err = sweeper.Sweep(context.Background())
	if err != nil {
		t.Fatalf("second Sweep: %v", err)
	}
	if result.Duplicates != 1 || len(f.intake.calls) != 1 {
		t.Fatalf("second sweep = %+v, intake calls = %d", result, len(f.intake.calls))
	}
	if !f.source.listedSince.Equal(f.now.Add(-DefaultSweepLookback)) {
		t.Fatalf("sweep asked since %s, want the cursor minus lookback", f.source.listedSince)
	}
}

func TestSweepFailsClosedWhenSourceCannotList(t *testing.T) {
	f := newServiceFixture(t)
	sweeper := &Sweeper{Source: OperatorSource("cli", "op", identity.Actor{ID: "op", Source: identity.SourceCLI}),
		Service: f.service, Dedupe: f.dedupe, Auditor: f.auditor}
	if _, err := sweeper.Sweep(context.Background()); err == nil {
		t.Fatal("sweep ran against a source without list capability")
	}
}

func TestSweepKeepsTheWindowOpenOnFailure(t *testing.T) {
	f := newServiceFixture(t)
	f.source.items = []RawWorkItem{{
		WorkItemID: "WI-1", WorkItemRevision: "rev-1", Requester: "alice", Title: "Fix",
	}}
	f.intake.fail = errors.New("temporal unavailable")
	sweeper := &Sweeper{Source: f.source, Service: f.service, Dedupe: f.dedupe, Auditor: f.auditor,
		Now: func() time.Time { return f.now }}
	result, err := sweeper.Sweep(context.Background())
	if err == nil {
		t.Fatal("sweep reported success after a failed item")
	}
	if result.Failed != 1 {
		t.Fatalf("sweep result = %+v, want one failure", result)
	}
	if _, ok, _ := f.dedupe.SweepCursor("github"); ok {
		t.Fatal("sweep advanced its cursor past a failed item")
	}
}

func TestServiceRejectsRequesterWithoutWritePermission(t *testing.T) {
	f := newServiceFixture(t)
	f.source.authority = ActorAuthority{
		Actor:    identity.Actor{ID: "reader", Source: identity.SourceForge, Verified: true},
		CanWrite: false, Detail: "read permission only",
	}
	_, err := f.service.SubmitWebhook(context.Background(), RawWorkItem{
		WorkItemID: "WI-1", WorkItemRevision: "rev-1", DeliveryID: "d-1",
		Requester: "reader", Title: "Fix",
	})
	if !errors.Is(err, ErrActorNotWritable) {
		t.Fatalf("error = %v, want ErrActorNotWritable", err)
	}
	if len(f.intake.calls) != 0 {
		t.Fatalf("intake was called %d times", len(f.intake.calls))
	}
}

func TestCLIRetryAfterACrashRecoversTheDeliveryClaim(t *testing.T) {
	f := newServiceFixture(t)
	now := f.now
	source := OperatorSource("cli", "operator", identity.Actor{ID: "operator", Source: identity.SourceCLI})
	service := &Service{Source: source, Mapping: f.mapping, Dedupe: f.dedupe, Intake: f.intake, Auditor: f.auditor,
		Now: func() time.Time { return now }}
	raw := RawWorkItem{WorkItemID: "WI-1", WorkItemRevision: "rev-1", Requester: "operator", Title: "Fix"}
	deliveryID := DeliveryIDFor("cli", "WI-1", "rev-1")
	if err := f.dedupe.RecordDelivery(Delivery{Source: "cli", DeliveryID: deliveryID, ChangeID: ChangeIDFor("cli", "WI-1", "rev-1"), At: now}); err != nil {
		t.Fatal(err)
	}
	outcome, err := service.SubmitCLI(context.Background(), raw)
	if err != nil {
		t.Fatalf("CLI retry after a crash: %v", err)
	}
	if outcome.ChangeID == "" || outcome.Duplicate {
		t.Fatalf("outcome = %+v", outcome)
	}
	if len(f.intake.calls) != 1 {
		t.Fatalf("intake calls = %d, want 1", len(f.intake.calls))
	}
}

func TestWebhookFailureForgetsTheDeliveryForRetry(t *testing.T) {
	f := newServiceFixture(t)
	f.intake.fail = errors.New("temporal unavailable")
	raw := RawWorkItem{WorkItemID: "WI-1", WorkItemRevision: "rev-1", DeliveryID: "d-1", Requester: "alice", Title: "Fix"}
	if _, err := f.service.SubmitWebhook(context.Background(), raw); err == nil {
		t.Fatal("submission reported success while intake failed")
	}
	seen, err := f.dedupe.DeliverySeen("github", "d-1")
	if err != nil {
		t.Fatal(err)
	}
	if seen {
		t.Fatal("a failed delivery was recorded as accepted")
	}
	f.intake.fail = nil
	if _, err := f.service.SubmitWebhook(context.Background(), raw); err != nil {
		t.Fatalf("retry after failure: %v", err)
	}
}

// TestWebhookRetryAfterACrashRecoversTheDeliveryClaim is the service-level
// crash-window case. A retry of the same revision resumes the existing claim.
func TestWebhookRetryAfterACrashRecoversTheDeliveryClaim(t *testing.T) {
	f := newServiceFixture(t)
	if err := f.dedupe.RecordDelivery(Delivery{
		Source: "github", DeliveryID: "d-1", ChangeID: ChangeIDFor("github", "WI-1", "rev-1"), At: f.now,
	}); err != nil {
		t.Fatalf("RecordDelivery: %v", err)
	}
	raw := RawWorkItem{
		WorkItemID: "WI-1", WorkItemRevision: "rev-1", DeliveryID: "d-1",
		Requester: "alice", Title: "Fix",
	}
	outcome, err := f.service.SubmitWebhook(context.Background(), raw)
	if err != nil {
		t.Fatalf("webhook retry after a crash: %v", err)
	}
	if outcome.Duplicate {
		t.Fatalf("a crash-window retry was reported as a duplicate: %+v", outcome)
	}
	if len(f.intake.calls) != 1 {
		t.Fatalf("intake calls = %d, want 1", len(f.intake.calls))
	}
}

// flakyAuditor fails a configured number of audit writes.
type flakyAuditor struct {
	err      error
	failures int
}

func (a *flakyAuditor) Record(Entry) error {
	if a.failures > 0 {
		a.failures--
		return a.err
	}
	return nil
}

// TestAcceptedIntakeAuditFailureIsSurfacedAndRetried makes the accepted path
// report an ingress audit write failure: the change is durable, so the retry
// converges (and writes the audit) instead of the failure being dropped.
func TestAcceptedIntakeAuditFailureIsSurfacedAndRetried(t *testing.T) {
	f := newServiceFixture(t)
	source := OperatorSource("cli", "operator", identity.Actor{ID: "operator", Source: identity.SourceCLI})
	auditor := &flakyAuditor{err: errors.New("audit disk full"), failures: 1}
	service := &Service{
		Source: source, Mapping: f.mapping, Dedupe: f.dedupe, Intake: f.intake, Auditor: auditor,
		Now: func() time.Time { return f.now },
	}
	raw := RawWorkItem{WorkItemID: "WI-1", WorkItemRevision: "rev-1", Requester: "operator", Title: "Fix"}
	if _, err := service.SubmitCLI(context.Background(), raw); err == nil || !strings.Contains(err.Error(), "audit write failed") {
		t.Fatalf("error = %v, want a surfaced ingress audit failure", err)
	}
	// The accepted intake is durable despite the missing audit line.
	deliveryID := DeliveryIDFor("cli", "WI-1", "rev-1")
	if seen, err := f.dedupe.DeliverySeen("cli", deliveryID); err != nil || !seen {
		t.Fatalf("delivery claim lost: seen=%v err=%v", seen, err)
	}
	if _, ok, err := f.dedupe.LookupIntake("cli", "WI-1", "rev-1"); err != nil || !ok {
		t.Fatalf("intake record lost: ok=%v err=%v", ok, err)
	}
	outcome, err := service.SubmitCLI(context.Background(), raw)
	if err != nil {
		t.Fatalf("retry after the audit failure: %v", err)
	}
	if !outcome.Duplicate {
		t.Fatalf("retry outcome = %+v, want the converged duplicate", outcome)
	}
}

// TestSweepAdvancesPastPermanentRefusals proves one permanent refusal no longer
// stalls reconciliation: it is counted and recorded, and the cursor advances.
func TestSweepAdvancesPastPermanentRefusals(t *testing.T) {
	base := RawWorkItem{WorkItemID: "WI-1", WorkItemRevision: "rev-1", Requester: "alice", Title: "Fix"}
	cases := []struct {
		name    string
		item    RawWorkItem
		prepare func(*fixture)
	}{
		{
			name: "invalid payload",
			item: RawWorkItem{WorkItemID: "WI-1", WorkItemRevision: "rev-1", Requester: "alice"},
		},
		{
			name: "authority selector",
			item: func() RawWorkItem {
				item := base
				item.BaseBranch = "attacker-branch"
				return item
			}(),
		},
		{
			name: "read-only actor",
			item: base,
			prepare: func(f *fixture) {
				f.source.authority = ActorAuthority{
					Actor:    identity.Actor{ID: "reader", Source: identity.SourceForge, Verified: true},
					CanWrite: false, Detail: "read permission only",
				}
			},
		},
		{
			name: "unverified provider actor",
			item: base,
			prepare: func(f *fixture) {
				f.source.authority = ActorAuthority{
					Actor:    identity.Actor{ID: "mallory", Source: identity.SourceForge},
					CanWrite: true,
				}
			},
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			f := newServiceFixture(t)
			if tc.prepare != nil {
				tc.prepare(f)
			}
			f.source.items = []RawWorkItem{tc.item}
			sweeper := &Sweeper{
				Source: f.source, Service: f.service, Dedupe: f.dedupe, Auditor: f.auditor,
				Now: func() time.Time { return f.now },
			}
			result, err := sweeper.Sweep(context.Background())
			if err == nil {
				t.Fatal("sweep reported success after a permanent refusal")
			}
			if result.Refused != 1 || result.Failed != 0 {
				t.Fatalf("sweep result = %+v, want one refusal and no transient failure", result)
			}
			cursor, ok, err := f.dedupe.SweepCursor("github")
			if err != nil {
				t.Fatalf("SweepCursor: %v", err)
			}
			if !ok || !cursor.Equal(f.now) {
				t.Fatalf("sweep cursor = %v ok=%v, want it advanced past the refusal", cursor, ok)
			}
		})
	}
}
