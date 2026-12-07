package forge

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var testOutboxNow = time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

type fakeStatusPublisher struct {
	name string

	mu    sync.Mutex
	calls []StatusPublication
	errs  []error
	fail  error
}

func (p *fakeStatusPublisher) Name() string { return p.name }

func (p *fakeStatusPublisher) PublishStatus(_ context.Context, publication StatusPublication) (StatusReceipt, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, publication)
	if len(p.errs) > 0 {
		err := p.errs[0]
		p.errs = p.errs[1:]
		if err != nil {
			return StatusReceipt{}, err
		}
	}
	if p.fail != nil {
		return StatusReceipt{}, p.fail
	}
	return StatusReceipt{
		Provider:   p.name,
		Repository: publication.Repository,
		CommitSHA:  publication.CommitSHA,
		Context:    publication.Context,
		State:      publication.State,
		ID:         "status-1",
		ObservedAt: testOutboxNow,
	}, nil
}

func (p *fakeStatusPublisher) callCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.calls)
}

func (p *fakeStatusPublisher) states() []StatusState {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]StatusState, 0, len(p.calls))
	for _, call := range p.calls {
		out = append(out, call.State)
	}
	return out
}

func newTestOutbox(t *testing.T) (*Outbox, string) {
	t.Helper()
	root := t.TempDir()
	cfg := OutboxConfig{
		Provider:     "github",
		ArtifactRoot: root,
		Policy: RetryPolicy{
			MaxAttempts: 3,
			BaseBackoff: 10 * time.Millisecond,
			MaxBackoff:  20 * time.Millisecond,
		},
	}
	outbox, err := NewOutbox(cfg)
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}
	outbox.Now = func() time.Time { return testOutboxNow }
	return outbox, root
}

func testStatusPublication() StatusPublication {
	return StatusPublication{
		Repository:  "acme/app",
		CommitSHA:   testHeadA,
		Context:     "esf/change-lifecycle",
		State:       StatusPending,
		Description: "Awaiting approval",
	}
}

func TestOutboxEnqueuesBeforeSendingAndDelivers(t *testing.T) {
	outbox, _ := newTestOutbox(t)
	publisher := &fakeStatusPublisher{name: "github"}
	publication := testStatusPublication()

	entry, created, err := outbox.Enqueue(publication)
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if !created || entry.Delivered {
		t.Fatalf("entry = %+v, want a new undelivered entry", entry)
	}
	if entry.ID == "" || entry.Provider != "github" {
		t.Fatalf("entry identity = %+v", entry)
	}
	if publisher.callCount() != 0 {
		t.Fatalf("publisher was called before delivery")
	}
	pending, err := outbox.Pending()
	if err != nil {
		t.Fatalf("Pending: %v", err)
	}
	if len(pending) != 1 || pending[0].ID != entry.ID {
		t.Fatalf("pending = %+v, want the enqueued entry", pending)
	}

	delivered, err := outbox.Deliver(context.Background(), publisher, entry.ID)
	if err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if !delivered.Delivered || delivered.Receipt == nil {
		t.Fatalf("delivered entry = %+v, want a delivered receipt", delivered)
	}
	if publisher.callCount() != 1 {
		t.Fatalf("publisher calls = %d, want 1", publisher.callCount())
	}
	pending, err = outbox.Pending()
	if err != nil {
		t.Fatalf("Pending: %v", err)
	}
	if len(pending) != 0 {
		t.Fatalf("pending after delivery = %+v, want none", pending)
	}

	again, err := outbox.Deliver(context.Background(), publisher, entry.ID)
	if err != nil {
		t.Fatalf("repeated Deliver: %v", err)
	}
	if !again.Delivered || publisher.callCount() != 1 {
		t.Fatalf("repeat delivery published again: calls = %d", publisher.callCount())
	}
}

func TestOutboxFailedWritebackStaysPendingAndRetries(t *testing.T) {
	outbox, root := newTestOutbox(t)
	publisher := &fakeStatusPublisher{name: "github", errs: []error{errors.New("provider unavailable")}}
	publication := testStatusPublication()

	truthPath := filepath.Join(root, "factory-truth.json")
	if err := os.WriteFile(truthPath, []byte(`{"state":"REVIEW"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	entry, _, err := outbox.Enqueue(publication)
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	_, err = outbox.Deliver(context.Background(), publisher, entry.ID)
	if !errors.Is(err, ErrOutboxDeliverFailed) {
		t.Fatalf("Deliver error = %v, want ErrOutboxDeliverFailed", err)
	}
	stored, err := outbox.Get(entry.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if stored.Delivered || stored.Failed {
		t.Fatalf("failed writeback marked delivered/failed: %+v", stored)
	}
	if stored.Attempts != 1 || stored.LastError == "" {
		t.Fatalf("attempt state = %+v, want one recorded failure", stored)
	}
	if !stored.NextAttemptAt.After(testOutboxNow) {
		t.Fatalf("NextAttemptAt = %v, want a bounded backoff", stored.NextAttemptAt)
	}

	// Factory truth is a separate durable record the outbox cannot reach; a
	// failed writeback must leave it byte-identical.
	body, err := os.ReadFile(truthPath)
	if err != nil {
		t.Fatalf("read factory truth: %v", err)
	}
	if string(body) != `{"state":"REVIEW"}` {
		t.Fatalf("factory truth changed after a failed writeback: %s", body)
	}
	top, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("read artifact root: %v", err)
	}
	for _, entry := range top {
		if entry.Name() != "factory-truth.json" && entry.Name() != ForgeDirName {
			t.Fatalf("unexpected artifact written by the outbox: %q", entry.Name())
		}
	}

	pending, err := outbox.Pending()
	if err != nil {
		t.Fatalf("Pending: %v", err)
	}
	if len(pending) != 1 {
		t.Fatalf("pending = %+v, want the failed entry still queued", pending)
	}
	if _, err := outbox.Deliver(context.Background(), publisher, entry.ID); !errors.Is(err, ErrOutboxNotDue) {
		t.Fatalf("early retry error = %v, want ErrOutboxNotDue", err)
	}
	if publisher.callCount() != 1 {
		t.Fatalf("early retry published: calls = %d", publisher.callCount())
	}

	testOutboxNow = testOutboxNow.Add(20 * time.Millisecond)
	delivered, err := outbox.Deliver(context.Background(), publisher, entry.ID)
	if err != nil {
		t.Fatalf("retried Deliver: %v", err)
	}
	if !delivered.Delivered || publisher.callCount() != 2 {
		t.Fatalf("delivery after backoff = %+v, calls = %d", delivered, publisher.callCount())
	}
}

func TestOutboxBoundsRetriesAndExposesExhaustedEntry(t *testing.T) {
	outbox, _ := newTestOutbox(t)
	publisher := &fakeStatusPublisher{name: "github", fail: errors.New("still failing")}
	entry, _, err := outbox.Enqueue(testStatusPublication())
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	for attempt := 1; attempt <= 3; attempt++ {
		if _, err := outbox.Deliver(context.Background(), publisher, entry.ID); err == nil {
			t.Fatalf("attempt %d succeeded, want a failure", attempt)
		}
		testOutboxNow = testOutboxNow.Add(time.Minute)
	}
	stored, err := outbox.Get(entry.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !stored.Failed || stored.Attempts != 3 {
		t.Fatalf("exhausted entry = %+v, want failed after 3 attempts", stored)
	}
	if publisher.callCount() != 3 {
		t.Fatalf("publisher calls = %d, want the bounded 3", publisher.callCount())
	}
	pending, err := outbox.Pending()
	if err != nil {
		t.Fatalf("Pending: %v", err)
	}
	if len(pending) != 0 {
		t.Fatalf("exhausted entry is still pending: %+v", pending)
	}
	if _, err := outbox.Deliver(context.Background(), publisher, entry.ID); !errors.Is(err, ErrOutboxExhausted) {
		t.Fatalf("deliver exhausted error = %v, want ErrOutboxExhausted", err)
	}
	if publisher.callCount() != 3 {
		t.Fatalf("exhausted delivery retried: calls = %d", publisher.callCount())
	}
}

func TestOutboxEnqueueConvergesOnTheSameWriteback(t *testing.T) {
	outbox, _ := newTestOutbox(t)
	publication := testStatusPublication()
	first, created, err := outbox.Enqueue(publication)
	if err != nil {
		t.Fatalf("first Enqueue: %v", err)
	}
	if !created {
		t.Fatal("first Enqueue created = false")
	}
	second, created, err := outbox.Enqueue(publication)
	if err != nil {
		t.Fatalf("second Enqueue: %v", err)
	}
	if created {
		t.Fatal("second Enqueue created a duplicate entry")
	}
	if second.ID != first.ID {
		t.Fatalf("entry ids differ: %q vs %q", first.ID, second.ID)
	}
	entries, err := outbox.Entries()
	if err != nil {
		t.Fatalf("Entries: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
}

func TestOutboxDeliversQueuedStatesInOrder(t *testing.T) {
	outbox, _ := newTestOutbox(t)
	publisher := &fakeStatusPublisher{name: "github"}
	pending := testStatusPublication()
	success := pending
	success.State = StatusSuccess
	success.Description = "Approved"
	for _, publication := range []StatusPublication{pending, success} {
		if _, _, err := outbox.Enqueue(publication); err != nil {
			t.Fatalf("Enqueue(%s): %v", publication.State, err)
		}
	}
	delivered, err := outbox.DeliverDue(context.Background(), publisher)
	if err != nil {
		t.Fatalf("DeliverDue: %v", err)
	}
	if delivered != 2 {
		t.Fatalf("DeliverDue = %d, want 2", delivered)
	}
	states := publisher.states()
	if len(states) != 2 || states[0] != StatusPending || states[1] != StatusSuccess {
		t.Fatalf("delivery order = %v, want pending then success", states)
	}
	if again, err := outbox.DeliverDue(context.Background(), publisher); err != nil || again != 0 {
		t.Fatalf("second DeliverDue = %d, %v; want 0, nil", again, err)
	}
}

func TestOutboxRedactsTokenShapedErrors(t *testing.T) {
	outbox, _ := newTestOutbox(t)
	tokenShaped := "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	publisher := &fakeStatusPublisher{
		name: "github",
		fail: errors.New("provider rejected " + tokenShaped),
	}
	entry, _, err := outbox.Enqueue(testStatusPublication())
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	_, err = outbox.Deliver(context.Background(), publisher, entry.ID)
	if err == nil {
		t.Fatal("Deliver error = nil, want a failure")
	}
	if strings.Contains(err.Error(), tokenShaped) {
		t.Fatalf("returned error leaked a token: %q", err)
	}
	stored, err := outbox.Get(entry.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if strings.Contains(stored.LastError, tokenShaped) {
		t.Fatalf("stored evidence leaked a token: %q", stored.LastError)
	}
	if stored.LastError == "" {
		t.Fatal("stored evidence lost the failure reason")
	}
}

func TestOutboxSurvivesRestart(t *testing.T) {
	outbox, root := newTestOutbox(t)
	entry, _, err := outbox.Enqueue(testStatusPublication())
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	reopened, err := NewOutbox(OutboxConfig{
		Provider: "github", ArtifactRoot: root,
		Policy: RetryPolicy{MaxAttempts: 3, BaseBackoff: 10 * time.Millisecond, MaxBackoff: 20 * time.Millisecond},
	})
	if err != nil {
		t.Fatalf("NewOutbox(reopen): %v", err)
	}
	reopened.Now = func() time.Time { return testOutboxNow }
	pending, err := reopened.Pending()
	if err != nil {
		t.Fatalf("Pending after reopen: %v", err)
	}
	if len(pending) != 1 || pending[0].ID != entry.ID {
		t.Fatalf("pending after reopen = %+v, want %q", pending, entry.ID)
	}
	publisher := &fakeStatusPublisher{name: "github"}
	if _, err := reopened.Deliver(context.Background(), publisher, entry.ID); err != nil {
		t.Fatalf("Deliver after reopen: %v", err)
	}
}

func TestOutboxValidationAndPublisherMismatch(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*OutboxConfig)
		wantErr bool
	}{
		{name: "valid", mutate: func(c *OutboxConfig) { c.ArtifactRoot = t.TempDir() }},
		{name: "missing provider", mutate: func(c *OutboxConfig) { c.ArtifactRoot = t.TempDir(); c.Provider = "" }, wantErr: true},
		{name: "relative root", mutate: func(c *OutboxConfig) { c.ArtifactRoot = "artifacts" }, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := OutboxConfig{
				Provider: "github",
				Policy:   RetryPolicy{MaxAttempts: 3, BaseBackoff: time.Millisecond, MaxBackoff: 2 * time.Millisecond},
			}
			tc.mutate(&cfg)
			_, err := NewOutbox(cfg)
			if tc.wantErr && err == nil {
				t.Fatal("NewOutbox() = nil, want error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("NewOutbox() = %v, want nil", err)
			}
		})
	}

	outbox, _ := newTestOutbox(t)
	if _, _, err := outbox.Enqueue(StatusPublication{Repository: "acme/app", CommitSHA: testHeadA, Context: "esf/change-lifecycle", State: "unknown"}); err == nil {
		t.Fatal("Enqueue accepted an unknown status state")
	}
	entry, _, err := outbox.Enqueue(testStatusPublication())
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	other := &fakeStatusPublisher{name: "gitlab"}
	if _, err := outbox.Deliver(context.Background(), other, entry.ID); !errors.Is(err, ErrOutboxPublisherMismatch) {
		t.Fatalf("Deliver with mismatched publisher = %v, want ErrOutboxPublisherMismatch", err)
	}
	if other.callCount() != 0 {
		t.Fatal("mismatched publisher was called")
	}
}

func TestOutboxIsolatesConfiguredProviders(t *testing.T) {
	root := t.TempDir()
	policy := RetryPolicy{MaxAttempts: 2, BaseBackoff: time.Millisecond, MaxBackoff: 2 * time.Millisecond}
	github, err := NewOutbox(OutboxConfig{Provider: "github", ArtifactRoot: root, Policy: policy})
	if err != nil {
		t.Fatalf("NewOutbox(github): %v", err)
	}
	gitlab, err := NewOutbox(OutboxConfig{Provider: "gitlab", ArtifactRoot: root, Policy: policy})
	if err != nil {
		t.Fatalf("NewOutbox(gitlab): %v", err)
	}
	github.Now = func() time.Time { return testOutboxNow }
	gitlab.Now = func() time.Time { return testOutboxNow }
	if _, _, err := github.Enqueue(testStatusPublication()); err != nil {
		t.Fatalf("github Enqueue: %v", err)
	}
	other := testStatusPublication()
	other.Repository = "acme/other"
	if _, _, err := gitlab.Enqueue(other); err != nil {
		t.Fatalf("gitlab Enqueue: %v", err)
	}
	githubPending, err := github.Pending()
	if err != nil {
		t.Fatalf("github Pending: %v", err)
	}
	gitlabPending, err := gitlab.Pending()
	if err != nil {
		t.Fatalf("gitlab Pending: %v", err)
	}
	if len(githubPending) != 1 || len(gitlabPending) != 1 {
		t.Fatalf("queues leaked across providers: github=%d gitlab=%d", len(githubPending), len(gitlabPending))
	}
	if githubPending[0].Provider != "github" || gitlabPending[0].Provider != "gitlab" {
		t.Fatalf("pending entries carry the wrong provider: %+v %+v", githubPending, gitlabPending)
	}
}
