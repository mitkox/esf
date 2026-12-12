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
// pending, failed or backing off. A later withdrawal retires an unsent success
// so cancellation cannot turn green during recovery. Independent chains do
// not block one another.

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
	"strconv"
	"strings"
	"syscall"
	"time"
)

// RetryPolicy bounds outbound status delivery.
type RetryPolicy struct {
	// MaxAttempts bounds send attempts before explicit worker recovery.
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
	// Seq orders entries across workers even when their clocks disagree.
	Seq int64 `json:"seq"`
	// Started freezes the request before the first provider call, including
	// when a crash or cancellation prevents recording its outcome.
	Started bool `json:"started,omitempty"`
	// Attempts counts provider failures in the current retry budget.
	Attempts int `json:"attempts"`
	// NextAttemptAt is the earliest retry time after a failure.
	NextAttemptAt time.Time `json:"next_attempt_at,omitempty"`
	DeliveredAt   time.Time `json:"delivered_at,omitempty"`
	Delivered     bool      `json:"delivered"`
	Failed        bool      `json:"failed"`
	// SupersededBy names a later withdrawal that invalidated this unsent success.
	// A superseded entry has no delivery receipt.
	SupersededBy string          `json:"superseded_by,omitempty"`
	Recovery     *OutboxRecovery `json:"recovery,omitempty"`
	// LastError is a bounded, redacted diagnostic. It never carries a
	// credential or a raw provider response.
	LastError string `json:"last_error,omitempty"`
	// Receipt is the provider receipt after a successful delivery.
	Receipt *StatusReceipt `json:"receipt,omitempty"`
}

// OutboxRecovery keeps the last exhaustion and cumulative counts on the
// original entry, without growing its stored history on each restart.
type OutboxRecovery struct {
	Count       int       `json:"count"`
	Attempts    int       `json:"attempts"`
	LastError   string    `json:"last_error"`
	ExhaustedAt time.Time `json:"exhausted_at"`
	RecoveredAt time.Time `json:"recovered_at"`
}

// Outbox is one durable status-writeback queue.
type Outbox struct {
	dir      string
	provider string
	policy   RetryPolicy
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
	}
	// Older queues stored the sequence only on individual entries. Bootstrap
	// once from that history before allowing a new writer to reserve a number.
	unlock, err := outbox.lock("")
	if err != nil {
		return nil, err
	}
	defer unlock()
	if _, err := outbox.sequence(); errors.Is(err, os.ErrNotExist) {
		entries, err := outbox.Entries()
		if err != nil {
			return nil, err
		}
		var seq int64
		for _, entry := range entries {
			seq = max(seq, entry.Seq)
		}
		if err := outbox.saveSequence(seq); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	return outbox, nil
}

// A short metadata lock serializes changes to queue files. A separate
// nonblocking claim covers only one status chain during provider I/O.
func (o *Outbox) lock(chain string) (func(), error) {
	path := filepath.Join(o.dir, keyHash(o.provider, chain)+".lock")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	mode := syscall.LOCK_EX
	if chain != "" {
		mode |= syscall.LOCK_NB
	}
	if err := syscall.Flock(int(file.Fd()), mode); err != nil {
		_ = file.Close()
		if chain != "" && errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrOutboxInFlight
		}
		return nil, err
	}
	return func() { _ = file.Close() }, nil
}

func (o *Outbox) sequence() (int64, error) {
	data, err := os.ReadFile(filepath.Join(o.dir, keyHash(o.provider)+".seq"))
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(string(data), 10, 64)
}

func (o *Outbox) saveSequence(seq int64) error {
	return writeAtomic(filepath.Join(o.dir, keyHash(o.provider)+".seq"), []byte(strconv.FormatInt(seq, 10)))
}

func (o *Outbox) now() time.Time {
	if o != nil && o.Now != nil {
		return o.Now().UTC()
	}
	return time.Now().UTC()
}

// RecoverExhausted grants a fresh bounded retry budget on worker startup.
// Reopening the queue for CLI access or draining it does not reset a budget.
func (o *Outbox) RecoverExhausted() error {
	entries, err := o.Entries()
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Failed && entry.SupersededBy == "" {
			if err := o.recoverEntry(entry.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

func (o *Outbox) recoverEntry(id string) error {
	unlock, err := o.lock("")
	if err != nil {
		return err
	}
	defer unlock()
	// Another worker may have recovered or superseded this entry since the scan.
	entry, err := o.Get(id)
	if err != nil || !entry.Failed || entry.Delivered || entry.SupersededBy != "" {
		return err
	}
	if entry.Recovery == nil {
		entry.Recovery = &OutboxRecovery{}
	}
	now := o.now()
	entry.Recovery.Count++
	entry.Recovery.Attempts += entry.Attempts
	entry.Recovery.ExhaustedAt = entry.UpdatedAt
	entry.Recovery.LastError = entry.LastError
	entry.Recovery.RecoveredAt = now
	entry.Attempts = 0
	entry.Failed = false
	entry.NextAttemptAt = time.Time{}
	entry.UpdatedAt = now
	return o.saveEntry(entry)
}

var outboxIDPattern = regexp.MustCompile(`^status-[0-9a-f]{16}$`)

// outboxEntryID derives the deterministic id of one status write. The state is
// part of the identity so a pending write and its terminal clear are separate
// ordered entries, while a repeated identical write converges.
func outboxEntryID(provider string, publication StatusPublication, transition string) string {
	key := "esf-forge-outbox\x00" + provider + "\x00" + publication.Repository + "\x00" +
		publication.CommitSHA + "\x00" + publication.Context + "\x00" + string(publication.State)
	if transition != "" {
		key += "\x00" + transition
	}
	sum := sha256.Sum256([]byte(key))
	return "status-" + hex.EncodeToString(sum[:8])
}

// Enqueue records one status write before it is sent. Repeated writes converge
// on the same entry. Only the display text of an unattempted entry may change
// so the provider can reconcile the original frame after a lost response.
// Context and TargetURL are redacted before they are persisted or sent.
func (o *Outbox) Enqueue(publication StatusPublication) (OutboxEntry, bool, error) {
	return o.EnqueueTransition(publication, "")
}

// EnqueueTransition distinguishes a new decision on the same head from
// retries of a previous one. An empty transition retains the original ID.
func (o *Outbox) EnqueueTransition(publication StatusPublication, transition string) (OutboxEntry, bool, error) {
	if o == nil {
		return OutboxEntry{}, false, errors.New("forge: outbox: queue is required")
	}
	publication = sanitizeStatusPublication(publication)
	if err := o.validatePublication(publication); err != nil {
		return OutboxEntry{}, false, err
	}
	unlock, err := o.lock("")
	if err != nil {
		return OutboxEntry{}, false, err
	}
	defer unlock()

	id := outboxEntryID(o.provider, publication, transition)
	path := filepath.Join(o.dir, id+".json")
	existing, err := o.readEntry(path)
	switch {
	case err == nil:
		if existing.Delivered || existing.Failed || existing.SupersededBy != "" {
			return existing, false, nil
		}
		if existing.Started || existing.Attempts != 0 || existing.Recovery != nil {
			// Once attempted, a frame may already exist at the provider.
			// Reconciliation needs the exact original description and URL.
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

	seq, err := o.sequence()
	if err != nil {
		return OutboxEntry{}, false, err
	}
	// Reserve before publishing. A crash can skip a number, never reuse it.
	seq++
	if err := o.saveSequence(seq); err != nil {
		return OutboxEntry{}, false, err
	}
	now := o.now()
	entry := OutboxEntry{
		ID: id, Provider: o.provider, Publication: publication,
		CreatedAt: now, UpdatedAt: now, Seq: seq,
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
	entry, err := o.Get(id)
	if err != nil {
		return OutboxEntry{}, err
	}
	index, err := o.deliveryIndex()
	if err != nil {
		return OutboxEntry{}, err
	}
	return o.deliver(ctx, publisher, entry, index)
}

func (o *Outbox) deliver(ctx context.Context, publisher StatusPublisher, entry OutboxEntry, index *outboxIndex) (OutboxEntry, error) {
	id := entry.ID
	release, err := o.lock(outboxChainKey(entry.Publication))
	if err != nil {
		return entry, err
	}
	defer release()
	entry, err = o.prepareDelivery(ctx, id, index)
	if err != nil || entry.Delivered {
		return entry, err
	}

	// Only the claim for this chain remains held during the provider call.
	receipt, sendErr := publisher.PublishStatus(ctx, entry.Publication)
	current := entry
	now := o.now()
	// Started freezes the request. No other worker can settle it while this
	// chain is claimed, and a response is saved with a single atomic rename.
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
		failure := fmt.Errorf("%w: %s", ErrOutboxDeliverFailed, current.LastError)
		if current.Failed {
			return current, errors.Join(failure, &OutboxExhaustedError{ID: id})
		}
		return current, failure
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

// Index the predecessor of each outstanding write and the last withdrawal
// for each chain once per drain, including exhausted and backed-off entries.
type outboxIndex struct {
	seq        int64
	entries    []OutboxEntry
	previous   map[string]string
	withdrawal map[string]OutboxEntry
}

func (o *Outbox) deliveryIndex() (*outboxIndex, error) {
	unlock, err := o.lock("")
	if err != nil {
		return nil, err
	}
	seq, err := o.sequence()
	unlock()
	if err != nil {
		return nil, err
	}
	entries, err := o.Entries()
	if err != nil {
		return nil, err
	}
	index := &outboxIndex{seq: seq, entries: entries[:0], previous: map[string]string{}, withdrawal: map[string]OutboxEntry{}}
	last := map[string]string{}
	for _, entry := range entries {
		if entry.Seq > seq {
			break // appended after the snapshot
		}
		chain := outboxChainKey(entry.Publication)
		if entry.Publication.State != StatusSuccess {
			index.withdrawal[chain] = entry
		}
		if !entry.Delivered && entry.SupersededBy == "" {
			index.previous[entry.ID] = last[chain]
			last[chain] = entry.ID
			index.entries = append(index.entries, entry)
		}
	}
	return index, nil
}

func (o *Outbox) prepareDelivery(ctx context.Context, id string, index *outboxIndex) (OutboxEntry, error) {
	for {
		if err := ctx.Err(); err != nil {
			return OutboxEntry{}, err
		}
		unlock, err := o.lock("")
		if err != nil {
			return OutboxEntry{}, err
		}
		entry, err := o.Get(id)
		if err != nil || entry.Delivered {
			unlock()
			return entry, err
		}
		// If another worker appended a withdrawal during the drain, do not
		// send a stale success. Refresh outside the metadata lock.
		if entry.Publication.State == StatusSuccess {
			seq, err := o.sequence()
			if err != nil {
				unlock()
				return entry, err
			}
			if seq != index.seq {
				unlock()
				fresh, err := o.deliveryIndex()
				if err != nil {
					return entry, err
				}
				*index = *fresh
				continue
			}
		}
		defer unlock()
		if entry.SupersededBy != "" {
			return entry, ErrOutboxSuperseded
		}
		if previous := index.previous[id]; previous != "" {
			earlier, err := o.Get(previous)
			if err != nil {
				return entry, err
			}
			if !earlier.Delivered && earlier.SupersededBy == "" {
				return entry, fmt.Errorf("%w: earlier entry %s has not been delivered", ErrOutboxOutOfOrder, previous)
			}
		}
		if entry.Publication.State == StatusSuccess {
			later := index.withdrawal[outboxChainKey(entry.Publication)]
			if later.Seq > entry.Seq {
				entry.SupersededBy = later.ID
				entry.UpdatedAt = o.now()
				if err := o.saveEntry(entry); err != nil {
					return entry, err
				}
				return entry, ErrOutboxSuperseded
			}
		}
		if entry.Failed {
			return entry, &OutboxExhaustedError{ID: id}
		}
		if !entry.NextAttemptAt.IsZero() && o.now().Before(entry.NextAttemptAt) {
			return entry, ErrOutboxNotDue
		}
		if !entry.Started {
			entry.Started = true
			entry.UpdatedAt = o.now()
			if err := o.saveEntry(entry); err != nil {
				return OutboxEntry{}, err
			}
		}
		return entry, nil
	}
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
	if publisher == nil {
		return 0, errors.New("forge: outbox: status publisher is required")
	}
	if publisher.Name() != o.provider {
		return 0, fmt.Errorf("%w: publisher %q is not %q", ErrOutboxPublisherMismatch, publisher.Name(), o.provider)
	}
	index, err := o.deliveryIndex()
	if err != nil {
		return 0, err
	}
	delivered := 0
	var errs []error
	for _, entry := range index.entries {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		withdrawn := entry.Publication.State == StatusSuccess && index.withdrawal[outboxChainKey(entry.Publication)].Seq > entry.Seq
		if !withdrawn && entry.Failed {
			errs = append(errs, &OutboxExhaustedError{ID: entry.ID})
			continue
		}
		if !withdrawn && o.now().Before(entry.NextAttemptAt) {
			continue
		}
		_, deliverErr := o.deliver(ctx, publisher, entry, index)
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
		case errors.Is(deliverErr, ErrOutboxSuperseded):
			// A later withdrawal invalidated this success before delivery.
		default:
			errs = append(errs, deliverErr)
		}
	}
	return delivered, errors.Join(errs...)
}

// Pending returns entries awaiting delivery, excluding exhausted and
// superseded entries. Entries includes the complete history.
func (o *Outbox) Pending() ([]OutboxEntry, error) {
	if o == nil {
		return nil, errors.New("forge: outbox: queue is required")
	}
	entries, err := o.Entries()
	if err != nil {
		return nil, err
	}
	pending := make([]OutboxEntry, 0, len(entries))
	for _, entry := range entries {
		if !entry.Delivered && !entry.Failed && entry.SupersededBy == "" {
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
	return o.readAll()
}

// Get returns one entry by id.
func (o *Outbox) Get(id string) (OutboxEntry, error) {
	if o == nil {
		return OutboxEntry{}, errors.New("forge: outbox: queue is required")
	}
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
		if entries[i].Seq != entries[j].Seq {
			return entries[i].Seq < entries[j].Seq
		}
		if !entries[i].CreatedAt.Equal(entries[j].CreatedAt) {
			return entries[i].CreatedAt.Before(entries[j].CreatedAt)
		}
		return entries[i].ID < entries[j].ID
	})
	return entries, nil
}

// OutboxExhaustedError identifies a failed entry without exposing payload or
// provider response content to the worker log.
type OutboxExhaustedError struct {
	ID string
}

func (e *OutboxExhaustedError) Error() string { return ErrOutboxExhausted.Error() + ": " + e.ID }
func (e *OutboxExhaustedError) Unwrap() error { return ErrOutboxExhausted }

// Outbox refusal sentinels.
var (
	ErrOutboxNotFound          = errors.New("forge: outbox entry not found")
	ErrOutboxNotDue            = errors.New("forge: outbox entry is not due")
	ErrOutboxExhausted         = errors.New("forge: outbox entry exhausted its retry budget")
	ErrOutboxSuperseded        = errors.New("forge: outbox success superseded by a later withdrawal")
	ErrOutboxDeliverFailed     = errors.New("forge: outbox delivery failed")
	ErrOutboxPublisherMismatch = errors.New("forge: outbox publisher does not match the configured provider")
	ErrOutboxInFlight          = errors.New("forge: outbox entry is already being delivered")
	ErrOutboxOutOfOrder        = errors.New("forge: outbox entry is behind an earlier undelivered entry")
)
