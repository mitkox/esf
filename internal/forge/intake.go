package forge

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Intake submits one normalized change request and returns its durable change
// id. The lifecycle intake entry in internal/factory implements it; the forge
// package does not import the factory.
type Intake interface {
	Submit(ctx context.Context, req ChangeRequest) (changeID string, err error)
}

// Outcome reports what one intake submission did.
type Outcome struct {
	ChangeID   string `json:"change_id"`
	Source     string `json:"source"`
	WorkItemID string `json:"work_item_id"`
	Revision   string `json:"work_item_revision"`
	DeliveryID string `json:"delivery_id"`
	// Duplicate is true when this work-item revision already had a change.
	Duplicate bool `json:"duplicate,omitempty"`
}

// Service is the shared intake core for the signed webhook, the schedule and
// the CLI.
//
// Every channel runs the same normalization, provider actor resolution,
// sponsor check, deduplication and intake call. A channel differs only in how
// it is reached and in whether a repeated delivery id is a replay or an
// idempotent retry.
type Service struct {
	Source  Source
	Mapping Mapping
	Dedupe  *DedupeStore
	Intake  Intake
	Auditor Auditor
	// Now is the clock. Tests inject it; production leaves it nil.
	Now func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) validate() error {
	if s == nil {
		return errors.New("forge: intake service is required")
	}
	if s.Source == nil {
		return errors.New("forge: intake source is required")
	}
	if s.Dedupe == nil {
		return errors.New("forge: intake dedupe store is required")
	}
	if s.Intake == nil {
		return errors.New("forge: intake submitter is required")
	}
	if !s.Source.Capabilities().ResolveActor {
		return fmt.Errorf("forge: source %q cannot resolve actors through the provider", s.Source.Name())
	}
	return nil
}

// Intake channels. The webhook and the reconciliation sweep are provider
// channels; the CLI and the schedule are the operator channel.
const (
	channelWebhook  = "webhook"
	channelCLI      = "cli"
	channelSchedule = "schedule"
	channelSweep    = "sweep"
)

// requiresProviderVerifiedActor reports whether a channel may only start a
// change for an account the provider verified. The operator channel (CLI and
// schedule) is the explicit exception: the operator already holds the host
// configuration and credential files, so the provider cannot verify them.
func requiresProviderVerifiedActor(channel string) bool {
	return channel != channelCLI && channel != channelSchedule
}

// SubmitWebhook accepts one provider delivery. A delivery id that was already
// accepted is a replay and is refused; a second distinct delivery of the same
// work-item revision converges on the existing change.
func (s *Service) SubmitWebhook(ctx context.Context, raw RawWorkItem) (Outcome, error) {
	if strings.TrimSpace(raw.DeliveryID) == "" {
		return Outcome{}, errors.New("forge: webhook delivery_id is required")
	}
	return s.submit(ctx, raw, channelWebhook, ActionWebhook, true)
}

// SubmitCLI accepts one operator CLI submission. The derived delivery id makes
// a repeated invocation an idempotent retry rather than a replay.
func (s *Service) SubmitCLI(ctx context.Context, raw RawWorkItem) (Outcome, error) {
	return s.submit(ctx, raw, channelCLI, ActionSubmit, false)
}

// SubmitScheduled accepts one scheduled or automation submission. It uses the
// same path as the CLI and requires the operator-configured owner as sponsor.
func (s *Service) SubmitScheduled(ctx context.Context, raw RawWorkItem) (Outcome, error) {
	return s.submit(ctx, raw, channelSchedule, ActionSchedule, false)
}

func (s *Service) submit(ctx context.Context, raw RawWorkItem, channel, action string, replayIsError bool) (Outcome, error) {
	if s == nil {
		return Outcome{}, errors.New("forge: intake service is required")
	}
	early := Entry{At: s.now(), Action: action, Channel: channel, DeliveryID: raw.DeliveryID,
		WorkItemID: raw.WorkItemID, Revision: raw.WorkItemRevision}
	if s.Source != nil {
		early.Source = s.Source.Name()
	}
	if err := s.validate(); err != nil {
		early.Outcome = OutcomeFailed
		early.Error = err.Error()
		_ = audit(s.Auditor, early)
		return Outcome{}, err
	}
	now := s.now()
	if channel != channelWebhook && strings.TrimSpace(raw.DeliveryID) == "" {
		if strings.TrimSpace(raw.WorkItemID) == "" || strings.TrimSpace(raw.WorkItemRevision) == "" {
			return Outcome{}, errors.New("forge: work_item_id and work_item_revision are required")
		}
		raw.DeliveryID = DeliveryIDFor(s.Source.Name(), strings.TrimSpace(raw.WorkItemID), strings.TrimSpace(raw.WorkItemRevision))
	}
	if channel == channelSchedule && strings.TrimSpace(raw.Requester) == "" {
		raw.Requester = "schedule"
	}

	entry := Entry{
		At: now, Action: action, Source: s.Source.Name(), Channel: channel,
		DeliveryID: raw.DeliveryID, WorkItemID: raw.WorkItemID, Revision: raw.WorkItemRevision,
	}
	fail := func(err error) (Outcome, error) {
		entry.Outcome = OutcomeFailed
		entry.Error = err.Error()
		_ = audit(s.Auditor, entry)
		return Outcome{}, err
	}

	request, err := Normalize(raw, s.Source.Name(), s.Mapping)
	if err != nil {
		return fail(err)
	}
	entry.WorkItemID = strings.TrimSpace(raw.WorkItemID)
	entry.Revision = strings.TrimSpace(raw.WorkItemRevision)
	entry.ChangeID = request.ChangeID
	entry.IgnoredSelectors = append([]string(nil), request.IgnoredSelectors...)

	authority, err := s.Source.ResolveActor(ctx, request.Requester)
	if err != nil {
		return fail(fmt.Errorf("forge: resolve requester %q through the provider: %w", request.Requester, err))
	}
	request.Actor = authority.Actor
	entry.ActorID = authority.Actor.ID
	entry.ActorSource = string(authority.Actor.Source)
	entry.Verified = authority.Actor.Verified
	if requiresProviderVerifiedActor(channel) && !authority.Actor.Verified {
		return fail(fmt.Errorf("%w for requester %q", ErrActorUnverified, request.Requester))
	}
	if !authority.CanWrite {
		detail := strings.TrimSpace(authority.Detail)
		if detail == "" {
			detail = "the provider reports no write permission"
		}
		return fail(fmt.Errorf("%w: %s", ErrActorNotWritable, detail))
	}
	if strings.TrimSpace(s.Mapping.Sponsor) == "" {
		return fail(fmt.Errorf("%w for %s intake", ErrSponsorRequired, channel))
	}

	seen, err := s.Dedupe.DeliverySeen(request.Source, request.DeliveryID)
	if err != nil {
		return fail(err)
	}
	if seen {
		record, ok, err := s.Dedupe.LookupIntake(request.Source, entry.WorkItemID, entry.Revision)
		if err != nil {
			return fail(err)
		}
		if ok {
			// The delivery record exists only after the durable intake record
			// exists, so a webhook replay is refused and a CLI or schedule
			// retry converges on the existing change.
			if replayIsError {
				return fail(fmt.Errorf("replayed delivery: %w", ErrDuplicateDelivery))
			}
			return s.duplicate(entry, record, "repeated delivery id converged on the existing change")
		}
		// A delivery claim with no intake record is a crash between the claim
		// and the durable change. Release the stale claim and retry the
		// submission; refusing it would make every provider retry a permanent
		// replay even though no change exists.
		if err := s.Dedupe.ForgetDelivery(request.Source, request.DeliveryID); err != nil {
			return fail(err)
		}
	}

	if record, ok, err := s.Dedupe.LookupIntake(request.Source, entry.WorkItemID, entry.Revision); err != nil {
		return fail(err)
	} else if ok {
		_ = s.Dedupe.RecordDelivery(Delivery{
			Source: request.Source, DeliveryID: request.DeliveryID,
			ChangeID: record.ChangeID, At: now,
		})
		return s.duplicate(entry, record, "duplicate work-item revision converged on the existing change")
	}

	if err := s.Dedupe.RecordDelivery(Delivery{
		Source: request.Source, DeliveryID: request.DeliveryID,
		ChangeID: request.ChangeID, At: now,
	}); err != nil {
		if errors.Is(err, ErrDeliveryReplay) {
			return fail(fmt.Errorf("replayed delivery: %w", ErrDuplicateDelivery))
		}
		return fail(err)
	}

	changeID, err := s.Intake.Submit(ctx, request)
	if err != nil {
		// No durable change was established; allow a provider retry to use the
		// same delivery id instead of refusing it as a replay.
		_ = s.Dedupe.ForgetDelivery(request.Source, request.DeliveryID)
		return fail(err)
	}
	if strings.TrimSpace(changeID) == "" {
		changeID = request.ChangeID
	}
	if err := s.Dedupe.RecordIntake(IntakeRecord{
		Source: request.Source, WorkItemID: entry.WorkItemID, WorkItemRevision: entry.Revision,
		DeliveryID: request.DeliveryID, InputDigest: request.InputDigest,
		ChangeID: changeID, At: now,
	}); err != nil {
		return fail(err)
	}

	entry.ChangeID = changeID
	entry.Outcome = OutcomeSuccess
	entry.Detail = "change submitted"
	outcome := Outcome{
		ChangeID: changeID, Source: request.Source, WorkItemID: entry.WorkItemID,
		Revision: entry.Revision, DeliveryID: request.DeliveryID,
	}
	if err := audit(s.Auditor, entry); err != nil {
		// The change and intake record are durable, so a provider retry
		// converges; report the lost ingress evidence so the delivery is
		// retried instead of silently dropping it.
		return outcome, fmt.Errorf("forge: accepted delivery but the ingress audit write failed: %w", err)
	}
	return outcome, nil
}

// duplicate records and reports a converged duplicate.
func (s *Service) duplicate(entry Entry, record IntakeRecord, detail string) (Outcome, error) {
	entry.ChangeID = record.ChangeID
	entry.Outcome = OutcomeSuccess
	entry.Detail = "duplicate: " + detail
	outcome := Outcome{
		ChangeID: record.ChangeID, Source: record.Source, WorkItemID: record.WorkItemID,
		Revision: record.WorkItemRevision, DeliveryID: record.DeliveryID, Duplicate: true,
	}
	if err := audit(s.Auditor, entry); err != nil {
		return outcome, fmt.Errorf("forge: duplicate delivery but the ingress audit write failed: %w", err)
	}
	return outcome, nil
}

// DefaultSweepLookback is how far before the stored cursor (or before now, on
// the first sweep) the reconciliation sweep asks the provider for work items.
const DefaultSweepLookback = 24 * time.Hour

// Sweeper reconciles work items the provider has but the webhook missed.
//
// It lists work items modified since the durable cursor minus a lookback, runs
// each through the same normalization, permission and deduplication path, and
// advances the cursor when no item failed transiently. A transient failure (a
// store, dedupe or Temporal error) keeps the window open so the next sweep
// retries it. A permanent refusal (invalid payload, selector attempt,
// unverified or read-only actor, missing sponsor) is recorded in the result and
// the audit trail and does not hold the cursor: one refused work item can never
// stall reconciliation forever. Successful items converge through the dedupe
// index.
type Sweeper struct {
	Source   Source
	Service  *Service
	Dedupe   *DedupeStore
	Auditor  Auditor
	Lookback time.Duration
	Now      func() time.Time
}

// SweepResult reports one reconciliation pass.
type SweepResult struct {
	Source     string    `json:"source"`
	Since      time.Time `json:"since"`
	Scanned    int       `json:"scanned"`
	Submitted  int       `json:"submitted"`
	Duplicates int       `json:"duplicates"`
	// Refused counts permanent, non-retryable refusals.
	Refused int `json:"refused"`
	// Failed counts transient failures that keep the window open.
	Failed   int           `json:"failed"`
	Duration time.Duration `json:"duration"`
}

// IsPermanentIntakeRefusal reports whether an intake error cannot succeed by
// retrying the same work item: the payload violates the contract or the
// provider reports an authority the requester does not have. Store, dedupe and
// Temporal failures are transient and are not classified as permanent.
func IsPermanentIntakeRefusal(err error) bool {
	var selector *SelectorError
	var validation *ValidationError
	return errors.As(err, &selector) || errors.As(err, &validation) ||
		errors.Is(err, ErrInvalidPayload) ||
		errors.Is(err, ErrActorNotWritable) || errors.Is(err, ErrActorUnverified) ||
		errors.Is(err, ErrSponsorRequired)
}

func (s *Sweeper) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Sweep runs one reconciliation pass.
func (s *Sweeper) Sweep(ctx context.Context) (SweepResult, error) {
	if s == nil || s.Source == nil || s.Service == nil || s.Dedupe == nil {
		return SweepResult{}, errors.New("forge sweep: source, service and dedupe store are required")
	}
	if !s.Source.Capabilities().ListWorkItems {
		return SweepResult{}, fmt.Errorf("forge sweep: source %q cannot list work items", s.Source.Name())
	}
	now := s.now()
	result := SweepResult{Source: s.Source.Name()}
	lookback := s.Lookback
	if lookback <= 0 {
		lookback = DefaultSweepLookback
	}
	since := now.Add(-lookback)
	if cursor, ok, err := s.Dedupe.SweepCursor(s.Source.Name()); err != nil {
		return result, err
	} else if ok {
		since = cursor.Add(-lookback)
		// Never ask for a window in the future relative to now.
		if since.After(now) {
			since = now
		}
	}
	result.Since = since

	items, err := s.Source.WorkItemsSince(ctx, since)
	if err != nil {
		_ = audit(s.Auditor, Entry{At: now, Action: ActionSweep, Source: s.Source.Name(), Outcome: OutcomeFailed, Error: err.Error()})
		return result, fmt.Errorf("forge sweep: list work items since %s: %w", since.Format(time.RFC3339), err)
	}

	started := now
	var refusals, failures []string
	for _, raw := range items {
		result.Scanned++
		if strings.TrimSpace(raw.DeliveryID) == "" {
			raw.DeliveryID = DeliveryIDFor(s.Source.Name(), strings.TrimSpace(raw.WorkItemID), strings.TrimSpace(raw.WorkItemRevision))
		}
		outcome, err := s.Service.submit(ctx, raw, channelSweep, ActionSweep, false)
		if err != nil {
			if IsPermanentIntakeRefusal(err) {
				result.Refused++
				refusals = append(refusals, fmt.Sprintf("%s@%s: %v", raw.WorkItemID, raw.WorkItemRevision, err))
			} else {
				result.Failed++
				failures = append(failures, fmt.Sprintf("%s@%s: %v", raw.WorkItemID, raw.WorkItemRevision, err))
			}
			continue
		}
		if outcome.Duplicate {
			result.Duplicates++
		} else {
			result.Submitted++
		}
	}
	result.Duration = s.now().Sub(started)
	errorText := strings.Join(append(append([]string(nil), refusals...), failures...), "; ")
	_ = audit(s.Auditor, Entry{
		At: s.now(), Action: ActionSweep, Source: s.Source.Name(),
		Outcome: map[bool]string{true: OutcomeFailed, false: OutcomeSuccess}[result.Failed > 0 || result.Refused > 0],
		Detail: fmt.Sprintf("scanned=%d submitted=%d duplicates=%d refused=%d failed=%d",
			result.Scanned, result.Submitted, result.Duplicates, result.Refused, result.Failed),
		Error: errorText,
	})
	if result.Failed > 0 {
		// Keep the cursor unchanged: the transiently failed window must be
		// retried.
		return result, fmt.Errorf("forge sweep: %d of %d work items failed transiently: %s",
			result.Failed, result.Scanned, strings.Join(failures, "; "))
	}
	if err := s.Dedupe.SetSweepCursor(s.Source.Name(), now); err != nil {
		return result, err
	}
	if result.Refused > 0 {
		// The cursor advanced past permanently refused items; report them
		// without making the next sweep retry the same refusal.
		return result, fmt.Errorf("forge sweep: %d of %d work items were permanently refused: %s",
			result.Refused, result.Scanned, strings.Join(refusals, "; "))
	}
	return result, nil
}
