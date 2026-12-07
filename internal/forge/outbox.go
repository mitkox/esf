package forge

// The durable status-writeback outbox.
//
// A status write is enqueued durably before it is sent, delivered with bounded
// retry/backoff, and never mutates factory truth: this type reaches only its own
// owner-only files under <artifact-root>/forge/outbox and the configured
// provider. A failed writeback leaves the change exactly as it was and remains
// inspectable as a pending entry until it is delivered or exhausts its retry
// budget.
//
// Delivery is strictly ordered per repository, commit and status context:
// Deliver and DeliverDue never send a later status while an earlier one is
// pending, failed or backing off, because provider commit status is
// last-write-wins and an overtaking success would flip the provider back to a
// stale state. Independent chains do not block one another.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// RetryPolicy bounds outbound status delivery.
type RetryPolicy struct {
	// MaxAttempts bounds the total send attempts for one entry.
	MaxAttempts int
	// BaseBackoff is the delay after the first failed attempt. Each later delay
	// doubles up to MaxBackoff.
	BaseBackoff time.Duration
	// MaxBackoff caps the retry delay.
	MaxBackoff time.Duration
}

// DefaultRetryPolicy returns the operator defaults.
func DefaultRetryPolicy() RetryPolicy {
	return RetryPolicy{
		MaxAttempts: defaultOutboxMaxAttempts,
		BaseBackoff: defaultOutboxBaseBackoff,
		MaxBackoff:  defaultOutboxMaxBackoff,
	}
}

const (
	defaultOutboxMaxAttempts = 5
	defaultOutboxBaseBackoff = time.Second
	defaultOutboxMaxBackoff  = time.Minute
)

// Validate checks the retry policy.
func (p RetryPolicy) Validate() error {
	var problems []string
	if p.MaxAttempts < 1 || p.MaxAttempts > 100 {
		problems = append(problems, "max attempts must be between 1 and 100")
	}
	if p.BaseBackoff < 0 || p.MaxBackoff < 0 {
		problems = append(problems, "backoff must not be negative")
	}
	if p.BaseBackoff > 0 && p.MaxBackoff < p.BaseBackoff {
		problems = append(problems, "max backoff must be at least the base backoff")
	}
	if len(problems) > 0 {
		return errors.New("forge: outbox retry policy: " + strings.Join(problems, "; "))
	}
	return nil
}

// withDefaults fills an unset policy with the operator defaults.
func (p RetryPolicy) withDefaults() RetryPolicy {
	if p.MaxAttempts == 0 {
		p.MaxAttempts = defaultOutboxMaxAttempts
	}
	if p.BaseBackoff == 0 {
		p.BaseBackoff = defaultOutboxBaseBackoff
	}
	if p.MaxBackoff == 0 {
		p.MaxBackoff = defaultOutboxMaxBackoff
	}
	return p
}

// backoff returns the delay before the next attempt after attempt failures.
func (p RetryPolicy) backoff(attempt int) time.Duration {
	delay := p.BaseBackoff
	for i := 1; i < attempt; i++ {
		if delay <= 0 || delay >= p.MaxBackoff/2 {
			break
		}
		delay *= 2
	}
	if p.MaxBackoff > 0 && delay > p.MaxBackoff {
		delay = p.MaxBackoff
	}
	return delay
}

// OutboxConfig wires one durable status-writeback queue to one forge provider.
type OutboxConfig struct {
	// Provider is the StatusPublisher name this queue is bound to. A delivery
	// through another provider is refused.
	Provider string
	// ArtifactRoot is the absolute factory artifact root.
	ArtifactRoot string
	Policy       RetryPolicy
}

// Validate checks the outbox configuration.
func (c OutboxConfig) Validate() error {
	var problems []string
	if _, err := ValidateSelectorValue("provider", c.Provider); err != nil {
		problems = append(problems, err.Error())
	}
	if !filepath.IsAbs(strings.TrimSpace(c.ArtifactRoot)) {
		problems = append(problems, "artifact root must be an absolute path")
	}
	if err := c.Policy.Validate(); err != nil {
		problems = append(problems, err.Error())
	}
	if len(problems) > 0 {
		return errors.New("forge: outbox: " + strings.Join(problems, "; "))
	}
	return nil
}

// OutboxEntry is one durable status writeback.
type OutboxEntry struct {
	ID          string            `json:"id"`
	Provider    string            `json:"provider"`
	Publication StatusPublication `json:"publication"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
	// Seq preserves enqueue order when several entries share a timestamp.
	Seq int64 `json:"seq"`
	// Attempts counts completed delivery attempts.
	Attempts int `json:"attempts"`
	// NextAttemptAt is the earliest retry time after a failure.
	NextAttemptAt time.Time `json:"next_attempt_at,omitempty"`
	DeliveredAt   time.Time `json:"delivered_at,omitempty"`
	Delivered     bool      `json:"delivered"`
	Failed        bool      `json:"failed"`
	// LastError is a bounded, redacted diagnostic. It never carries a
	// credential or a raw provider response.
	LastError string `json:"last_error,omitempty"`
	// Receipt is the provider receipt after a successful delivery.
	Receipt *StatusReceipt `json:"receipt,omitempty"`
}

// Outbox is one durable status-writeback queue.
type Outbox struct {
	dir      string
	provider string
	policy   RetryPolicy
	mu       sync.Mutex
	seq      int64
	inflight map[string]bool
	// Now is the clock. Tests inject it; production leaves it nil.
	Now func() time.Time
}

// NewOutbox creates the queue directory and resumes the durable sequence.
func NewOutbox(cfg OutboxConfig) (*Outbox, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	dir := filepath.Join(strings.TrimSpace(cfg.ArtifactRoot), ForgeDirName, "outbox")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("forge: outbox: create %s: %w", dir, err)
	}
	outbox := &Outbox{
		dir:      dir,
		provider: strings.TrimSpace(cfg.Provider),
		policy:   cfg.Policy.withDefaults(),
		inflight: map[string]bool{},
	}
	// Resume the durable sequence so restart ordering matches enqueue order.
	entries, err := outbox.readAll()
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.Seq > outbox.seq {
			outbox.seq = entry.Seq
		}
	}
	return outbox, nil
}

func (o *Outbox) now() time.Time {
	if o != nil && o.Now != nil {
		return o.Now().UTC()
	}
	return time.Now().UTC()
}

var outboxIDPattern = regexp.MustCompile(`^status-[0-9a-f]{16}$`)

// outboxEntryID derives the deterministic id of one status write. The state is
// part of the identity so a pending write and its terminal clear are separate
// ordered entries, while a repeated identical write converges.
func outboxEntryID(provider string, publication StatusPublication) string {
	sum := sha256.Sum256([]byte("esf-forge-outbox\x00" + provider + "\x00" + publication.Repository + "\x00" +
		publication.CommitSHA + "\x00" + publication.Context + "\x00" + string(publication.State)))
	return "status-" + hex.EncodeToString(sum[:8])
}

// Enqueue records one status write before it is sent. The same write converges
// on the existing entry; a pending entry's display text is refreshed before it
// is sent, while a delivered, exhausted or in-flight entry is returned unchanged
// so a replay cannot cause a second external write and the stored entry keeps
// matching what was sent. Context and TargetURL are redacted before they are
// persisted or sent.
func (o *Outbox) Enqueue(publication StatusPublication) (OutboxEntry, bool, error) {
	if o == nil {
		return OutboxEntry{}, false, errors.New("forge: outbox: queue is required")
	}
	publication = sanitizeStatusPublication(publication)
	if err := o.validatePublication(publication); err != nil {
		return OutboxEntry{}, false, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()

	id := outboxEntryID(o.provider, publication)
	path := filepath.Join(o.dir, id+".json")
	existing, err := o.readEntry(path)
	switch {
	case err == nil:
		if existing.Delivered || existing.Failed {
			return existing, false, nil
		}
		if o.inflight[id] {
			// The entry is being delivered right now: the stored publication is
			// the one frame in flight. Refreshing it would make the stored
			// receipt describe a different body than the provider received.
			return existing, false, nil
		}
		changed := existing.Publication.Description != publication.Description ||
			existing.Publication.TargetURL != publication.TargetURL
		if changed {
			existing.Publication = publication
			existing.UpdatedAt = o.now()
			if saveErr := o.saveEntry(existing); saveErr != nil {
				return OutboxEntry{}, false, saveErr
			}
		}
		return existing, false, nil
	case !errors.Is(err, ErrOutboxNotFound):
		return OutboxEntry{}, false, err
	}

	o.seq++
	now := o.now()
	entry := OutboxEntry{
		ID: id, Provider: o.provider, Publication: publication,
		CreatedAt: now, UpdatedAt: now, Seq: o.seq,
	}
	if err := o.saveEntry(entry); err != nil {
		return OutboxEntry{}, false, err
	}
	return entry, true, nil
}

// sanitizeStatusPublication redacts provider-shaped credentials from the fields
// the outbox persists and sends. Description is refused outright when it
// carries a secret; the URL and context are scrubbed because they are operator
// diagnostics whose exact value is not authority.
func sanitizeStatusPublication(publication StatusPublication) StatusPublication {
	publication.Context = redactText(publication.Context)
	publication.TargetURL = redactText(publication.TargetURL)
	return publication
}

// validatePublication rejects a writeback the outbox cannot bind or store.
func (o *Outbox) validatePublication(publication StatusPublication) error {
	if strings.TrimSpace(publication.Context) == "" {
		return fmt.Errorf("%w: status context is required", ErrInvalidPublication)
	}
	if err := publication.Validate(); err != nil {
		return err
	}
	if patternRedactor.ContainsSecret(publication.Description) {
		return ErrSecretInPayload
	}
	return nil
}

// Deliver sends one enqueued status write. A delivered entry is a no-op, an
// exhausted entry reports ErrOutboxExhausted, and an entry inside its backoff
// window reports ErrOutboxNotDue without contacting the provider.
//
// Delivery is strictly ordered per repository, commit and status context: an
// entry whose earlier same-chain write has not been delivered is refused with
// ErrOutboxOutOfOrder, so a later terminal state can never reach the provider
// before an earlier pending state and flip provider status backwards.
func (o *Outbox) Deliver(ctx context.Context, publisher StatusPublisher, id string) (OutboxEntry, error) {
	if o == nil {
		return OutboxEntry{}, errors.New("forge: outbox: queue is required")
	}
	if publisher == nil {
		return OutboxEntry{}, errors.New("forge: outbox: status publisher is required")
	}
	if publisher.Name() != o.provider {
		return OutboxEntry{}, fmt.Errorf("%w: publisher %q is not %q", ErrOutboxPublisherMismatch, publisher.Name(), o.provider)
	}
	if err := ctx.Err(); err != nil {
		return OutboxEntry{}, err
	}
	o.mu.Lock()
	entry, err := o.getLocked(id)
	if err != nil {
		o.mu.Unlock()
		return OutboxEntry{}, err
	}
	switch {
	case entry.Delivered:
		o.mu.Unlock()
		return entry, nil
	case entry.Failed:
		o.mu.Unlock()
		return entry, ErrOutboxExhausted
	case o.inflight[id]:
		o.mu.Unlock()
		return entry, ErrOutboxInFlight
	case !entry.NextAttemptAt.IsZero() && o.now().Before(entry.NextAttemptAt):
		o.mu.Unlock()
		return entry, ErrOutboxNotDue
	}
	if err := o.requireInOrderLocked(entry); err != nil {
		o.mu.Unlock()
		return entry, err
	}
	o.inflight[id] = true
	o.mu.Unlock()
	defer func() {
		o.mu.Lock()
		delete(o.inflight, id)
		o.mu.Unlock()
	}()

	// The provider call happens without the queue lock; the entry was snapshotted
	// above and is re-read below before the outcome is recorded.
	receipt, sendErr := publisher.PublishStatus(ctx, entry.Publication)

	o.mu.Lock()
	defer o.mu.Unlock()
	current, err := o.getLocked(id)
	if err != nil {
		return OutboxEntry{}, err
	}
	now := o.now()
	// The stored entry must describe exactly the frame that was sent, even if a
	// concurrent caller tried to refresh it while the provider call was running.
	current.Publication = entry.Publication
	if sendErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			// The caller went away; this is not a provider failure and must not
			// consume a retry attempt.
			return current, fmt.Errorf("forge: outbox: deliver %s: %w", id, ctxErr)
		}
		current.Attempts++
		current.LastError = truncateText(redactText(sendErr.Error()), maxErrorTextBytes)
		current.UpdatedAt = now
		if current.Attempts >= o.policy.MaxAttempts {
			current.Failed = true
			current.NextAttemptAt = time.Time{}
		} else {
			current.NextAttemptAt = now.Add(o.policy.backoff(current.Attempts))
		}
		if err := o.saveEntry(current); err != nil {
			return OutboxEntry{}, err
		}
		return current, fmt.Errorf("%w: %s", ErrOutboxDeliverFailed, current.LastError)
	}

	current.Delivered = true
	current.DeliveredAt = now
	current.UpdatedAt = now
	current.LastError = ""
	current.NextAttemptAt = time.Time{}
	receiptCopy := receipt
	current.Receipt = &receiptCopy
	if err := o.saveEntry(current); err != nil {
		return OutboxEntry{}, err
	}
	return current, nil
}

// requireInOrderLocked refuses a delivery that would overtake an earlier
// same-chain entry. The chain is one repository, commit and status context; two
// different chains are independent.
func (o *Outbox) requireInOrderLocked(entry OutboxEntry) error {
	entries, err := o.readAllLocked()
	if err != nil {
		return err
	}
	chain := outboxChainKey(entry.Publication)
	for _, earlier := range entries {
		if earlier.Seq >= entry.Seq {
			continue
		}
		if outboxChainKey(earlier.Publication) != chain {
			continue
		}
		if !earlier.Delivered {
			return fmt.Errorf("%w: earlier entry %s has not been delivered", ErrOutboxOutOfOrder, earlier.ID)
		}
	}
	return nil
}

// outboxChainKey is the provider-status chain a write belongs to. The outbox is
// already bound to one provider; ordering only matters per commit and context.
func outboxChainKey(publication StatusPublication) string {
	return strings.Join([]string{publication.Repository, publication.CommitSHA, publication.Context}, "\x00")
}

// DeliverDue sends every pending entry whose backoff window has passed, in
// enqueue order, and returns how many were delivered. Ordering is strict per
// chain: after an entry is not due, fails or is exhausted, later entries for the
// same repository, commit and context are skipped until it is delivered. Entries
// for another chain are independent, so one stuck chain does not stall another.
func (o *Outbox) DeliverDue(ctx context.Context, publisher StatusPublisher) (int, error) {
	if o == nil {
		return 0, errors.New("forge: outbox: queue is required")
	}
	pending, err := o.Pending()
	if err != nil {
		return 0, err
	}
	delivered := 0
	var errs []error
	for _, entry := range pending {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		_, deliverErr := o.Deliver(ctx, publisher, entry.ID)
		switch {
		case deliverErr == nil:
			delivered++
		case errors.Is(deliverErr, ErrOutboxNotDue):
			// Still inside its backoff window; the same chain's later entries
			// are refused as out of order below and stay queued.
		case errors.Is(deliverErr, ErrOutboxOutOfOrder):
			// An earlier same-chain entry is still pending; this entry must wait
			// rather than overtake it.
		case errors.Is(deliverErr, ErrOutboxInFlight):
			// Another caller is delivering this entry; do not overtake it.
		default:
			errs = append(errs, deliverErr)
		}
	}
	return delivered, errors.Join(errs...)
}

// Pending returns the entries that are neither delivered nor exhausted, in
// enqueue order. It is the operator's inspection surface.
func (o *Outbox) Pending() ([]OutboxEntry, error) {
	if o == nil {
		return nil, errors.New("forge: outbox: queue is required")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	entries, err := o.readAllLocked()
	if err != nil {
		return nil, err
	}
	pending := make([]OutboxEntry, 0, len(entries))
	for _, entry := range entries {
		if !entry.Delivered && !entry.Failed {
			pending = append(pending, entry)
		}
	}
	return pending, nil
}

// Entries returns every entry, delivered, pending or exhausted, in enqueue
// order.
func (o *Outbox) Entries() ([]OutboxEntry, error) {
	if o == nil {
		return nil, errors.New("forge: outbox: queue is required")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.readAllLocked()
}

// Get returns one entry by id.
func (o *Outbox) Get(id string) (OutboxEntry, error) {
	if o == nil {
		return OutboxEntry{}, errors.New("forge: outbox: queue is required")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.getLocked(id)
}

func (o *Outbox) getLocked(id string) (OutboxEntry, error) {
	if !outboxIDPattern.MatchString(id) {
		return OutboxEntry{}, fmt.Errorf("%w: invalid entry id", ErrOutboxNotFound)
	}
	entry, err := o.readEntry(filepath.Join(o.dir, id+".json"))
	if err != nil {
		return OutboxEntry{}, err
	}
	if entry.Provider != o.provider {
		return OutboxEntry{}, fmt.Errorf("%w: entry belongs to %q", ErrOutboxNotFound, entry.Provider)
	}
	return entry, nil
}

// saveEntry writes one entry through the shared atomic owner-only writer.
func (o *Outbox) saveEntry(entry OutboxEntry) error {
	encoded, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("forge: outbox: encode entry: %w", err)
	}
	if err := writeAtomic(filepath.Join(o.dir, entry.ID+".json"), encoded); err != nil {
		return fmt.Errorf("forge: outbox: store entry: %w", err)
	}
	return nil
}

func (o *Outbox) readEntry(path string) (OutboxEntry, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return OutboxEntry{}, ErrOutboxNotFound
		}
		return OutboxEntry{}, fmt.Errorf("forge: outbox: read entry: %w", err)
	}
	if len(body) > maxRecordBytes {
		return OutboxEntry{}, fmt.Errorf("forge: outbox: entry exceeds %d bytes", maxRecordBytes)
	}
	var entry OutboxEntry
	if err := json.Unmarshal(body, &entry); err != nil {
		return OutboxEntry{}, fmt.Errorf("forge: outbox: decode entry: %w", err)
	}
	return entry, nil
}

func (o *Outbox) readAll() ([]OutboxEntry, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.readAllLocked()
}

func (o *Outbox) readAllLocked() ([]OutboxEntry, error) {
	dirEntries, err := os.ReadDir(o.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("forge: outbox: list entries: %w", err)
	}
	entries := make([]OutboxEntry, 0, len(dirEntries))
	for _, dirEntry := range dirEntries {
		if dirEntry.IsDir() {
			continue
		}
		name := strings.TrimSuffix(dirEntry.Name(), ".json")
		if !strings.HasSuffix(dirEntry.Name(), ".json") || !outboxIDPattern.MatchString(name) {
			continue
		}
		entry, err := o.readEntry(filepath.Join(o.dir, dirEntry.Name()))
		if err != nil {
			return nil, err
		}
		if entry.Provider != o.provider {
			// One artifact root may carry a queue per configured provider. A
			// queue only inspects and delivers its own writes.
			continue
		}
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].CreatedAt.Equal(entries[j].CreatedAt) {
			return entries[i].CreatedAt.Before(entries[j].CreatedAt)
		}
		if entries[i].Seq != entries[j].Seq {
			return entries[i].Seq < entries[j].Seq
		}
		return entries[i].ID < entries[j].ID
	})
	return entries, nil
}

// Outbox refusal sentinels.
var (
	ErrOutboxNotFound          = errors.New("forge: outbox entry not found")
	ErrOutboxNotDue            = errors.New("forge: outbox entry is not due")
	ErrOutboxExhausted         = errors.New("forge: outbox entry exhausted its retry budget")
	ErrOutboxDeliverFailed     = errors.New("forge: outbox delivery failed")
	ErrOutboxPublisherMismatch = errors.New("forge: outbox publisher does not match the configured provider")
	ErrOutboxInFlight          = errors.New("forge: outbox entry is already being delivered")
	ErrOutboxOutOfOrder        = errors.New("forge: outbox entry is behind an earlier undelivered entry")
)
