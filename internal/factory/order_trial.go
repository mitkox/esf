package factory

// V2 reviewer trials.
//
// A reviewer trial is a separate typed effect from a running job. Launching one
// requires the current sealed candidate, its trial instructions and a live
// reviewer assignment; only then is an ArtifactReady lease recorded and the
// exact candidate bytes installed on a fresh disposable guest. Opening, actual
// access, closure, usage and confirmed teardown are recorded in their own unit
// state under the "trial" key, never in the candidate's machine proof.
//
// The committed V2 trial transport stays unreachable until this checked path
// has verified the authority, the package and the instructions. A retryable
// launch failure is recorded separately from feature evidence so a failed trial
// can never be read as a failed feature.

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/sandbox"
)

const (
	v2TrialUnit        = "trial"
	v2TrialStateSchema = "esf/order/trial/state/v2"

	v2TrialActionLaunch    = "trial_launch"
	v2TrialActionClose     = "trial_close"
	v2TrialActionRevoke    = "trial_revoke"
	v2TrialActionReconcile = "trial_reconcile"

	// V2TrialArtifactReady is the lease state written before any guest exists.
	// A lease in this state proves an authorized trial was requested and is not
	// yet a completed trial receipt.
	V2TrialArtifactReady = "artifact_ready"
	// V2TrialClosed is a session with recorded access and teardown.
	V2TrialClosed = "closed"
	// V2TrialLaunchFailed is a retryable effect failure. It is not evidence
	// about the feature.
	V2TrialLaunchFailed = "launch_failed"
	// V2TrialRevoked, V2TrialExpired and V2TrialReplaced retire attempts whose
	// streams could no longer be proved current.
	V2TrialRevoked  = "revoked"
	V2TrialExpired  = "expired"
	V2TrialReplaced = "replaced"

	// V2TrialWithdrawn and the following reasons are the accepted retirement
	// causes. A reviewer withdrawal or a candidate replacement retires the
	// receipt; it never turns the trial into feature evidence.
	V2TrialWithdrawn  = "withdrawn"
	V2TrialRevokedBy  = "revoked"
	V2TrialExpiredBy  = "expired"
	V2TrialReplacedBy = "replaced"

	v2TrialMaxAttemptsPerOrder = 64
	v2TrialMaxReceiptsPerOrder = 64
	v2TrialMaxInputs           = 32
	v2TrialMaxFixtures         = 32
	v2TrialDefaultIdleSeconds  = 300
	v2TrialMaxIdleSeconds      = 3600
	v2TrialMaxMinutes          = 120
	v2TrialLaunchSwitch        = "ESF_ORDER_V2_TRIAL_LAUNCH"

	v2TrialPackagePath      = "/workspace/package.bin"
	v2TrialInstructionsPath = "/workspace/trial.md"
)

var (
	// ErrOrderV2Trial reports a refused trial request: missing authority, a
	// substituted package or instructions, or a stale/retired session.
	ErrOrderV2Trial = errors.New("V2 trial rejected")
	// ErrOrderV2TrialLaunch reports a retryable transport or provider failure.
	// It is deliberately distinct from feature evidence.
	ErrOrderV2TrialLaunch = errors.New("V2 trial launch failed")
	// ErrOrderV2TrialCleanup reports that trial teardown is unconfirmed.
	// Acceptance stays blocked until an owned guest is reconciled.
	ErrOrderV2TrialCleanup = errors.New("V2 trial cleanup is uncertain")
)

// Trial ticket, grant and settlement helpers are seam variables so failure
// injection can prove every post-creation branch preserves the durable teardown
// record and that settlement recovers after a lost reply.
var (
	v2TrialNewTicket = NewV2TrialTicket
	v2TrialSignGrant = SignV2TrialGrant
	v2TrialSettle    = func(d *V2Desk, settlement V2Settlement) (V2SettlementResult, error) {
		return d.Settle(settlement)
	}
)

// V2TrialUse is what one reviewer session actually did. Inputs are the approved
// input digests the session opened; their content never enters durable state.
type V2TrialUse struct {
	Access V2TrialAccessRecord
	Inputs []string
	// Usage is the observer-signed final measurement for the session. Only a
	// verified signed measurement settles spend; access alone never books.
	Usage *OrderUsage
}

// V2TrialSession is the checked session material handed to a runner after the
// reviewed guest has been created and the exact candidate installed. It carries
// the signed grant and the guest's one-time ticket, never the coordinator key.
type V2TrialSession struct {
	OrderID, Session, Guest, Relay, Origin, Fixture   string
	Reviewer, Assignment                              string
	PackageDigest, InstructionsDigest, EvidenceDigest string
	Instructions                                      []byte
	AllowedInputs                                     []string
	Sandbox                                           sandbox.Sandbox
	Grant                                             V2TrialGrant
	Ticket                                            string
	Limits                                            V2TrialLimits
	ReserveMicros                                     int64
	IssuedAt, ExpiresAt, AbsoluteDeadline             time.Time
	IdleSeconds                                       int
}

// V2TrialRunner drives one reviewer session. The production coordinator
// supplies the relay-backed runner; tests supply an in-memory peer.
type V2TrialRunner func(context.Context, V2TrialSession) (V2TrialUse, error)

// V2TrialLease is one ArtifactReady trial attempt. It is not a job lease and
// carries no work attempt. It binds the session to the candidate generation,
// assignment, allowed inputs and guest ownership marker.
type V2TrialLease struct {
	Schema             string                     `json:"schema"`
	Order              string                     `json:"order,omitempty"`
	Session            string                     `json:"session"`
	EventID            string                     `json:"event_id"`
	Attempt            int                        `json:"attempt"`
	Assignment         string                     `json:"assignment"`
	Reviewer           string                     `json:"reviewer"`
	Role               string                     `json:"role"`
	CandidateDigest    string                     `json:"candidate_digest"`
	Generation         uint64                     `json:"generation"`
	ScopeDigest        string                     `json:"scope_digest"`
	InstructionsDigest string                     `json:"instructions_digest"`
	EvidenceDigest     string                     `json:"evidence_digest"`
	AllowedInputs      []string                   `json:"allowed_inputs"`
	Fixtures           []string                   `json:"fixtures"`
	Relay              string                     `json:"relay"`
	Origin             string                     `json:"origin"`
	Effect             string                     `json:"effect"`
	State              string                     `json:"state"`
	IssuedAt           time.Time                  `json:"issued_at"`
	ExpiresAt          time.Time                  `json:"expires_at"`
	AbsoluteDeadline   time.Time                  `json:"absolute_deadline"`
	Guest              string                     `json:"guest,omitempty"`
	PackageDigest      string                     `json:"package_digest,omitempty"`
	Revision           uint64                     `json:"revision,omitempty"`
	ScopeSeal          evidence.OrderSeal         `json:"scope_seal,omitzero"`
	CandidateSeal      evidence.OrderSeal         `json:"candidate_seal,omitzero"`
	TicketDigest       string                     `json:"ticket_digest,omitempty"`
	IdleSeconds        int                        `json:"idle_seconds,omitempty"`
	JobID              string                     `json:"job_id,omitempty"`
	ManifestDigest     string                     `json:"manifest_digest,omitempty"`
	InputDigest        string                     `json:"input_digest,omitempty"`
	SignedUsage        *OrderUsage                `json:"signed_usage,omitempty"`
	EndRequestedAt     time.Time                  `json:"end_requested_at,omitzero"`
	OpenedAt           time.Time                  `json:"opened_at,omitzero"`
	ClosedAt           time.Time                  `json:"closed_at,omitzero"`
	Usage              evidence.OrderV2TrialUsage `json:"usage,omitzero"`
	CleanupConfirmed   bool                       `json:"cleanup_confirmed"`
	CleanupUncertainty string                     `json:"cleanup_uncertainty,omitempty"`
	LaunchFailure      string                     `json:"launch_failure,omitempty"`
	RevokedAt          time.Time                  `json:"revoked_at,omitzero"`
	RevokeReason       string                     `json:"revoke_reason,omitempty"`
	Retired            bool                       `json:"retired,omitempty"`
	RetireReason       string                     `json:"retire_reason,omitempty"`
	Updated            time.Time                  `json:"updated"`
}

// V2TrialReceiptRecord is one signed receipt together with the access and teardown
// records it joins. Trial inputs and counts stay separate from candidate proof.
type V2TrialReceiptRecord struct {
	Session         string                `json:"session"`
	Assignment      string                `json:"assignment"`
	Reviewer        string                `json:"reviewer"`
	Role            string                `json:"role"`
	CandidateDigest string                `json:"candidate_digest"`
	Generation      uint64                `json:"generation"`
	Trial           evidence.OrderV2Trial `json:"trial"`
	Seal            evidence.OrderSeal    `json:"seal"`
	Access          V2TrialAccessRecord   `json:"access"`
	Teardown        V2TrialTeardownRecord `json:"teardown"`
	Retired         bool                  `json:"retired,omitempty"`
	RetireReason    string                `json:"retire_reason,omitempty"`
	At              time.Time             `json:"at"`
}

// V2TrialState is the durable trial record published under the "trial" unit
// key. U13/U14 read it to require receipts and show what each reviewer did.
type V2TrialState struct {
	Schema   string                  `json:"schema"`
	Sessions map[string]V2TrialLease `json:"sessions,omitempty"`
	Receipts []V2TrialReceiptRecord  `json:"receipts,omitempty"`
}

func (s V2TrialState) validate() error {
	if s.Schema != v2TrialStateSchema {
		return errors.New("unknown V2 trial state schema")
	}
	if len(s.Sessions) > v2TrialMaxAttemptsPerOrder || len(s.Receipts) > v2TrialMaxReceiptsPerOrder {
		return errors.New("V2 trial state exceeds its bound")
	}
	for session, lease := range s.Sessions {
		if lease.Session != session || !orderName.MatchString(session) || !slices.Contains(v2TrialStates, lease.State) ||
			lease.Assignment == "" || lease.Reviewer == "" || lease.CandidateDigest == "" {
			return errors.New("invalid V2 trial lease")
		}
	}
	for _, receipt := range s.Receipts {
		if receipt.Session == "" || receipt.Trial.SessionGrant == "" || receipt.Seal.Kind != evidence.OrderKindTrialV2 ||
			receipt.Trial.CandidateDigest != receipt.CandidateDigest || receipt.Trial.Assignment != receipt.Assignment {
			return errors.New("invalid V2 trial receipt record")
		}
	}
	return nil
}

var v2TrialStates = []string{
	V2TrialArtifactReady, V2TrialClosed, V2TrialLaunchFailed,
	V2TrialRevoked, V2TrialExpired, V2TrialReplaced,
}

var v2TrialRetireReasons = []string{
	V2TrialWithdrawn, V2TrialRevokedBy, V2TrialExpiredBy, V2TrialReplacedBy,
}

// OrderV2TrialLaunchInput is the coordinator's launch request. The scope and
// candidate documents are recovered from their signed seals, so a caller cannot
// substitute either document for the sealed one. The provider must implement
// V2GuardedProvider (for example through NewV2GuardedProvider); an unguarded
// provider is refused before any lease or guest is recorded.
type OrderV2TrialLaunchInput struct {
	OrderID       string
	EventID       string
	Principal     string
	Assignment    string
	ScopeSeal     evidence.OrderSeal
	CandidateSeal evidence.OrderSeal
	Instructions  []byte
	AllowedInputs []string
	Fixtures      []string
	Origin        string
	IdleSeconds   int
	Run           V2TrialRunner
}

// OrderV2TrialLaunchResult is the durable outcome of one launch attempt. A
// failure keeps the access and teardown records so cleanup uncertainty stays
// visible, but records no trial receipt.
type OrderV2TrialLaunchResult struct {
	Lease    V2TrialLease
	Trial    evidence.OrderV2Trial
	Seal     evidence.OrderSeal
	Access   *V2TrialAccessRecord
	Teardown *V2TrialTeardownRecord
}

// OrderV2TrialRevokeInput retires one assignment, or every assignment when
// Assignment is empty. Replacement optionally names the candidate that made the
// reviewed one stale.
type OrderV2TrialRevokeInput struct {
	OrderID     string
	EventID     string
	Principal   string
	Assignment  string
	Reason      string
	Replacement string
}

// V2TrialAcceptance is the trial part of the acceptance gate. Blockers are
// explicit so the coordinator can show why acceptance stays withheld.
type V2TrialAcceptance struct {
	Trials   []evidence.OrderV2Trial `json:"trials,omitempty"`
	Seals    []evidence.OrderSeal    `json:"seals,omitempty"`
	Blockers []string                `json:"blockers,omitempty"`
}

// Err joins the blockers into one refusal. It returns nil only when every
// assignment has one ready receipt for the current candidate.
func (a V2TrialAcceptance) Err() error {
	if len(a.Blockers) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrOrderV2Trial, strings.Join(a.Blockers, "; "))
}

// V2TrialReconcileResult reports what one reconciliation recovered.
type V2TrialReconcileResult struct {
	Recovered []string `json:"recovered,omitempty"`
	Uncertain []string `json:"uncertain,omitempty"`
}

// orderV2TrialPlan is everything one launch may use. It is derived from the
// signed seals before any external effect.
type orderV2TrialPlan struct {
	order          V2Order
	scope          evidence.OrderV2Scope
	candidate      evidence.OrderV2Candidate
	scopeSeal      evidence.OrderSeal
	candidateSeal  evidence.OrderSeal
	assignment     evidence.OrderV2TrialAssignment
	instructions   []byte
	packageBytes   []byte
	allowed        []string
	fixtures       []string
	origin         string
	relay          string
	evidenceDigest string
	idleSeconds    int
	window         time.Duration
	lifetime       time.Duration
	issuedAt       time.Time
	session        string
	effect         string
	principal      string
	event          V2Event
	guestSpec      sandbox.Spec
	run            V2TrialRunner
	guard          *V2CreateGuard
	policy         V2BudgetPolicy
	reserveMicros  int64
	jobID          string
	manifestDigest string
	inputDigest    string
	packageDigest  string
	ticketDigest   string
}

// orderV2TrialRun is the external phase's result.
type orderV2TrialRun struct {
	Guest              string
	State              string
	LaunchFailure      string
	Access             *V2TrialAccessRecord
	Teardown           *V2TrialTeardownRecord
	Inputs             []string
	CleanupConfirmed   bool
	CleanupUncertainty string
	Usage              evidence.OrderV2TrialUsage
	Trial              *evidence.OrderV2Trial
	Seal               *evidence.OrderSeal
	SignedUsage        *OrderUsage
	Err                error
}

// recordTeardown keeps the teardown record and the durable cleanup fields
// derived from it in lockstep on every launch branch.
func (r *orderV2TrialRun) recordTeardown(teardown V2TrialTeardownRecord) {
	r.Teardown = &teardown
	r.CleanupConfirmed = teardown.Confirmed
	r.CleanupUncertainty = teardown.Uncertainty
}

type v2TrialResultPayload struct {
	Session            string                     `json:"session"`
	State              string                     `json:"state"`
	Guest              string                     `json:"guest,omitempty"`
	LaunchFailure      string                     `json:"launch_failure,omitempty"`
	Access             *V2TrialAccessRecord       `json:"access,omitempty"`
	Teardown           *V2TrialTeardownRecord     `json:"teardown,omitempty"`
	CleanupConfirmed   bool                       `json:"cleanup_confirmed"`
	CleanupUncertainty string                     `json:"cleanup_uncertainty,omitempty"`
	Usage              evidence.OrderV2TrialUsage `json:"usage,omitzero"`
	SignedUsage        *OrderUsage                `json:"signed_usage,omitempty"`
	Trial              *evidence.OrderV2Trial     `json:"trial,omitempty"`
	Seal               *evidence.OrderSeal        `json:"seal,omitempty"`
}

type v2TrialRevokePayload struct {
	Assignment  string             `json:"assignment,omitempty"`
	Reason      string             `json:"reason"`
	Replacement string             `json:"replacement,omitempty"`
	Sessions    []v2TrialRevokeRow `json:"sessions"`
}

type v2TrialRevokeRow struct {
	Session            string `json:"session"`
	State              string `json:"state"`
	CleanupConfirmed   bool   `json:"cleanup_confirmed"`
	CleanupUncertainty string `json:"cleanup_uncertainty,omitempty"`
	Guest              string `json:"guest,omitempty"`
}

type v2TrialReconcilePayload struct {
	Sessions []v2TrialRevokeRow `json:"sessions"`
}

// v2TrialLaunchEnabled is the guarded operator off switch. The checked path
// still verifies every authority, package and instruction first; the switch
// only prevents the external effect during a qualification run.
func v2TrialLaunchEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(v2TrialLaunchSwitch))) {
	case "off", "0", "false", "disabled":
		return false
	}
	return true
}

func v2TrialSessionID(orderID, assignment, candidateDigest, eventID string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{"esf/order/trial/session/v2", orderID, assignment, candidateDigest, eventID}, "\x00")))
	return "trial-" + hex.EncodeToString(sum[:16])
}

func v2TrialEffectID(session string) string {
	sum := sha256.Sum256([]byte("esf/order/trial/effect/v2\x00" + session))
	return "trial-" + hex.EncodeToString(sum[:12])
}

func v2TrialDerivedEventID(prefix, session string) string {
	sum := sha256.Sum256([]byte("esf/order/trial/event/v2\x00" + prefix + "\x00" + session))
	return prefix + "-" + hex.EncodeToString(sum[:12])
}

func v2TrialEvidenceDigest(c evidence.OrderV2Candidate) string {
	return digestOf(struct {
		Challenge string            `json:"challenge"`
		Proof     map[string]string `json:"proof"`
	}{c.Challenge, c.ProofManifest})
}

func (o *V2Order) trialState() (V2TrialState, error) {
	state := V2TrialState{Schema: v2TrialStateSchema, Sessions: map[string]V2TrialLease{}}
	if err := o.Unit(v2TrialUnit, &state); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return V2TrialState{Schema: v2TrialStateSchema, Sessions: map[string]V2TrialLease{}}, nil
		}
		return V2TrialState{}, err
	}
	if err := state.validate(); err != nil {
		return V2TrialState{}, err
	}
	return state, nil
}

// OrderTrialRecord returns the durable trial record for one V2 order.
func (d *V2Desk) OrderTrialRecord(orderID string) (V2TrialState, error) {
	order, _, err := d.Load(orderID)
	if err != nil {
		return V2TrialState{}, err
	}
	return order.trialState()
}

func v2TrialClaimDir(cfg Config, project, orderID string) string {
	return filepath.Join(cfg.Orders.Root, "v2", project, "trials", orderID)
}

func v2TrialClaim(cfg Config, project, orderID, session string) (string, error) {
	if !orderName.MatchString(orderID) || !orderName.MatchString(session) {
		return "", errors.New("invalid V2 trial claim")
	}
	dir := v2TrialClaimDir(cfg, project, orderID)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	return filepath.Join(dir, session), nil
}

// LaunchOrderV2Trial runs the checked KTD9 launch path. No guest is created and
// no transport is wired until the current sealed candidate, its instructions
// and a live reviewer assignment have all been verified.
func (d *V2Desk) LaunchOrderV2Trial(ctx context.Context, provider sandbox.Provider, transport *V2TrialTransport, in OrderV2TrialLaunchInput) (out OrderV2TrialLaunchResult, err error) {
	plan, err := d.orderV2TrialPrepare(ctx, provider, transport, in)
	if err != nil {
		return out, err
	}
	if !v2TrialLaunchEnabled() {
		return out, fmt.Errorf("%w: trial launch is disabled by the operator switch %s", ErrOrderV2Trial, v2TrialLaunchSwitch)
	}

	order, _, err := d.Load(plan.order.ID)
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if recorded, ok := order.Actions[plan.event.ID]; ok {
		if recorded.EventDigest != plan.event.Digest {
			return out, fmt.Errorf("%w: a different trial launch already used this event id", ErrOrderV2Trial)
		}
		return d.replayOrderV2Trial(plan)
	}

	// The claim is the single-writer lock for one session identity. A stale
	// claim is never silently reused: reconciliation must account for any guest
	// the interrupted attempt may own.
	claim, err := v2TrialClaim(d.cfg, d.policy.Project, plan.order.ID, plan.session)
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	claimFile, err := os.OpenFile(claim, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return d.replayOrderV2Trial(plan)
		}
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	_, writeErr := fmt.Fprintf(claimFile, "%s %s\n", plan.order.ID, plan.effect)
	if writeErr == nil {
		writeErr = claimFile.Sync()
	}
	closeErr := claimFile.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		_ = os.Remove(claim)
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}

	if _, err := d.recordOrderV2TrialLease(plan); err != nil {
		_ = os.Remove(claim)
		return out, err
	}

	run := d.executeOrderV2Trial(ctx, provider, transport, plan)
	result, recordErr := d.recordOrderV2TrialResult(plan, run)
	if recordErr != nil {
		return result, errors.Join(run.Err, recordErr)
	}
	if run.SignedUsage != nil && run.CleanupConfirmed && run.Guest != "" {
		if settleErr := d.settleSyncTrialSignedUsage(plan.order.ID, plan.effect, plan.session, run.Guest, *run.SignedUsage); settleErr != nil {
			return result, errors.Join(run.Err, settleErr)
		}
	}
	return result, run.Err
}

// settleSyncTrialSignedUsage books actual spend from the verified signed
// final measurement. Confirmed teardown without a measurement never settles.
func (d *V2Desk) settleSyncTrialSignedUsage(orderID, effect, session, guest string, usage OrderUsage) error {
	if guest == "" || len(usage.Reservation.Signature) == 0 || len(usage.Completion.Signature) == 0 {
		return nil
	}
	reservation, err := d.Reservation(orderID, effect)
	if err != nil {
		if errors.Is(err, errV2UnknownEffect) {
			return nil
		}
		return err
	}
	if reservation.Status == V2ReservationSettled {
		return nil
	}
	_, err = d.settleOrderV2TrialSignedUsage(orderID, effect, session, guest, d.policy.Runtime.Model, usage)
	return err
}

// retryOrderV2TrialLeaseSettlement settles an open trial reservation whose
// lease recorded a confirmed teardown and a signed final measurement.
// Settlement is idempotent for an already-settled reservation, so replay,
// reconciliation and retirement can repair a crash or Settle failure between
// recording the receipt and booking the trial phase. A teardown-only record
// with no signed usage stays held for reconciliation.
func (d *V2Desk) retryOrderV2TrialLeaseSettlement(orderID string, lease V2TrialLease, guest string, _ *V2TrialTeardownRecord) error {
	if !lease.CleanupConfirmed || guest == "" || lease.SignedUsage == nil {
		return nil
	}
	return d.settleSyncTrialSignedUsage(orderID, lease.Effect, lease.Session, guest, *lease.SignedUsage)
}

// retryOrderV2TrialTeardownSettlements repairs every confirmed trial teardown
// that also stored a signed measurement whose reservation is still open.
func (d *V2Desk) retryOrderV2TrialTeardownSettlements(orderID string, state V2TrialState, owned map[string]string) error {
	for _, session := range slices.Sorted(maps.Keys(state.Sessions)) {
		lease := state.Sessions[session]
		if !lease.CleanupConfirmed || lease.SignedUsage == nil {
			continue
		}
		guest := lease.Guest
		if guest == "" {
			guest = owned[lease.Effect]
		}
		if guest == "" {
			continue
		}
		var teardown *V2TrialTeardownRecord
		if receipt, ok := v2TrialReceipt(state, session); ok && receipt.Teardown.Confirmed {
			copy := receipt.Teardown
			teardown = &copy
		}
		if err := d.retryOrderV2TrialLeaseSettlement(orderID, lease, guest, teardown); err != nil {
			return err
		}
	}
	return nil
}

// orderV2TrialPrepare validates every authority, package and instruction fact
// before any external effect. The seals are the only source of the scope and
// candidate documents, so a caller cannot rewrite either.
func (d *V2Desk) orderV2TrialPrepare(ctx context.Context, provider sandbox.Provider, transport *V2TrialTransport, in OrderV2TrialLaunchInput) (*orderV2TrialPlan, error) {
	if d == nil || !d.Protected() {
		return nil, fmt.Errorf("%w: protected V2 mode is required", ErrOrderV2Trial)
	}
	if len(d.journal.key) != ed25519.PrivateKeySize || len(d.journal.pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: trial launch requires the coordinator signing key", ErrOrderV2Trial)
	}
	if ctx == nil || ctx.Err() != nil || provider == nil || transport == nil || in.Run == nil {
		return nil, fmt.Errorf("%w: trial launch requires a context, provider, transport and session runner", ErrOrderV2Trial)
	}
	if !orderName.MatchString(in.OrderID) || !orderName.MatchString(in.EventID) || strings.TrimSpace(in.Principal) == "" || len(in.Principal) > 200 {
		return nil, fmt.Errorf("%w: incomplete trial launch identity", ErrOrderV2Trial)
	}
	order, seq, err := d.Load(in.OrderID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if seq == 0 {
		return nil, fmt.Errorf("%w: trial order has no committed history", ErrOrderV2Trial)
	}
	switch order.Stage {
	case V2StageVerified, V2StageTrial:
	default:
		return nil, fmt.Errorf("%w: trial launch requires the verified candidate stage, not %s", ErrOrderV2Trial, order.Stage)
	}

	keys := []ed25519.PublicKey{d.journal.pub}
	var scope evidence.OrderV2Scope
	if err := evidence.VerifyOrderSeal(in.ScopeSeal, evidence.OrderKindScopeV2, keys, &scope); err != nil {
		return nil, fmt.Errorf("%w: authorized trial scope does not verify: %v", ErrOrderV2Trial, err)
	}
	var candidate evidence.OrderV2Candidate
	if err := evidence.VerifyOrderSeal(in.CandidateSeal, evidence.OrderKindCandidateV2, keys, &candidate); err != nil {
		return nil, fmt.Errorf("%w: sealed candidate does not verify: %v", ErrOrderV2Trial, err)
	}

	// Scope.Revision is the authorized review revision, not the journal record
	// counter: a trial launch and every later decision advance the journal
	// revision without rewriting the sealed scope.
	if scope.OrderID != order.ID || scope.Revision == 0 {
		return nil, fmt.Errorf("%w: authorized scope does not identify this order", ErrOrderV2Trial)
	}
	if scope.Limits.TrialMinutes < 1 || scope.Limits.TrialMinutes > v2TrialMaxMinutes {
		return nil, fmt.Errorf("%w: the scope does not authorize a bounded trial window", ErrOrderV2Trial)
	}
	if !slices.Contains(scope.Files, evidence.OrderV2TrialInstructionsFile) || !slices.Contains(scope.Files, "package.bin") {
		return nil, fmt.Errorf("%w: the scope does not require the trial instructions and package", ErrOrderV2Trial)
	}
	assignment, ok := orderV2TrialAssignment(scope, in.Assignment)
	if !ok {
		return nil, fmt.Errorf("%w: reviewer assignment %q is missing or expired", ErrOrderV2Trial, in.Assignment)
	}
	if _, err := d.trialReviewer(assignment); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}

	if candidate.OrderID != order.ID || candidate.Revision != scope.Revision || candidate.ScopeDigest != in.ScopeSeal.Digest {
		return nil, fmt.Errorf("%w: sealed candidate does not bind the authorized scope", ErrOrderV2Trial)
	}
	if candidate.Generation < scope.Generation || candidate.Generation != order.Generation || candidate.Challenge == "" {
		return nil, fmt.Errorf("%w: sealed candidate does not identify the current generation", ErrOrderV2Trial)
	}
	current, ok, err := order.CurrentCandidate()
	if err != nil || !ok || current.Digest != in.CandidateSeal.Digest || current.Generation != candidate.Generation {
		return nil, fmt.Errorf("%w: the reviewed package is not the current candidate", ErrOrderV2Trial)
	}
	if !evidenceDigestShapePattern.MatchString(candidate.TrialInstructions) ||
		candidate.Manifest[evidence.OrderV2TrialInstructionsFile] != candidate.TrialInstructions {
		return nil, fmt.Errorf("%w: the candidate does not bind its trial instructions", ErrOrderV2Trial)
	}
	if len(in.Instructions) == 0 || digestOfBytes(in.Instructions) != candidate.TrialInstructions {
		return nil, fmt.Errorf("%w: trial instructions differ from the sealed candidate", ErrOrderV2Trial)
	}
	if !evidenceDigestShapePattern.MatchString(candidate.PackageDigest) || candidate.Manifest["package.bin"] != candidate.PackageDigest {
		return nil, fmt.Errorf("%w: the candidate does not bind its package bytes", ErrOrderV2Trial)
	}
	packageBytes, err := d.Blob(candidate.PackageDigest)
	if err != nil || digestOfBytes(packageBytes) != candidate.PackageDigest {
		return nil, fmt.Errorf("%w: candidate package bytes are missing or substituted", ErrOrderV2Trial)
	}

	allowed, err := v2TrialInputs(in.AllowedInputs, candidate)
	if err != nil {
		return nil, err
	}
	fixtures, err := v2TrialRefs(in.Fixtures, v2TrialMaxFixtures, "fixture")
	if err != nil {
		return nil, err
	}
	if origin, err := v2TrialOrigin(in.Origin); err != nil || origin != in.Origin {
		return nil, fmt.Errorf("%w: invalid trial viewer origin", ErrOrderV2Trial)
	}
	relay := transport.RelayAddress
	if relay == "" || !slices.Contains(transport.AllowedRelays, relay) {
		return nil, fmt.Errorf("%w: trial relay is not the checked transport's allowlisted relay", ErrOrderV2Trial)
	}
	if _, err := v2TrialRelayAddress(relay); err != nil {
		return nil, fmt.Errorf("%w: invalid trial relay address", ErrOrderV2Trial)
	}
	if _, err := transport.limits(); err != nil {
		return nil, fmt.Errorf("%w: invalid trial transport limits: %v", ErrOrderV2Trial, err)
	}

	window := time.Duration(scope.Limits.TrialMinutes) * time.Minute
	lifetime := min(window, v2TrialMaxLifetime)
	idle := in.IdleSeconds
	if idle == 0 {
		idle = v2TrialDefaultIdleSeconds
	}
	if idle < 1 || idle > v2TrialMaxIdleSeconds || time.Duration(idle)*time.Second > window {
		return nil, fmt.Errorf("%w: invalid trial idle deadline", ErrOrderV2Trial)
	}
	issued := d.Now()
	session := v2TrialSessionID(order.ID, assignment.ID, in.CandidateSeal.Digest, in.EventID)
	effect := v2TrialEffectID(session)
	trialRuntime := d.policy.Runtime
	trialRuntime.AllowOut = nil
	trialRuntime.TrialSplitEgress = false
	if d.profile != nil {
		pins, _, pinErr := d.v2TrialPins()
		if pinErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrOrderV2Trial, pinErr)
		}
		trialRuntime.Template = pins.Template
		trialRuntime.TimeoutSeconds = pins.TimeoutSeconds
		trialRuntime.TrialSplitEgress = pins.SplitEgress
		if pins.SplitEgress {
			trialRuntime.AllowOut = slices.Clone(pins.AllowOut)
		}
	}
	guestSpec, err := trialRuntime.V2TrialGuestSpec(relay, order.ID, effect)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	guard, err := v2CreateGuardFor(provider)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	policy, err := d.BudgetPolicy()
	if err != nil {
		return nil, fmt.Errorf("%w: V2 trial budget is unavailable: %v", ErrOrderV2Trial, err)
	}
	// The launch event time is bound to the sealed candidate, never the wall
	// clock, so a retried request resends identical bytes and KTD2 can recover
	// the recorded outcome. Lease deadlines still use the current clock.
	event, err := NewV2Event(v2TrialActionLaunch, in.Principal, d.policy.Project, in.CandidateSeal.SignedAt.UTC(), struct {
		Session         string   `json:"session"`
		Assignment      string   `json:"assignment"`
		CandidateDigest string   `json:"candidate_digest"`
		Generation      uint64   `json:"generation"`
		Instruction     string   `json:"instructions_digest"`
		Inputs          []string `json:"allowed_inputs"`
	}{session, assignment.ID, in.CandidateSeal.Digest, candidate.Generation, candidate.TrialInstructions, allowed})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if err := event.WithEventID(in.EventID); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	return &orderV2TrialPlan{
		order: order, scope: scope, candidate: candidate, scopeSeal: in.ScopeSeal, candidateSeal: in.CandidateSeal,
		assignment: assignment, instructions: slices.Clone(in.Instructions), packageBytes: packageBytes,
		allowed: allowed, fixtures: fixtures, origin: in.Origin, relay: relay,
		evidenceDigest: v2TrialEvidenceDigest(candidate), idleSeconds: idle, window: window, lifetime: lifetime,
		issuedAt: issued, session: session, effect: effect, principal: in.Principal, event: event,
		guestSpec: guestSpec, run: in.Run, guard: guard, policy: policy,
	}, nil
}

// v2TrialReservationMicros returns the bounded share one trial session
// reserves in the trial phase. The remaining approved allocation is the
// smallest remaining bound: the project trial phase, the order/grant ceiling,
// the sealed scope spend limit when present and the frozen proposal's trial
// budget and per-trial limit. It is divided among the required reviewer trial
// assignments that still lack a completed trial for the current candidate,
// with a floor of one micro. Cumulative trial spend for the candidate is
// checked against the scope spend limit and proposal trial limits, so two
// reviewer assignments can both reserve and settle without exhausting the
// phase or overspending.
func (d *V2Desk) v2TrialReservationMicros(orderID string, scope evidence.OrderV2Scope, candidateDigest string, policy V2BudgetPolicy) (int64, error) {
	order, _, err := d.Load(orderID)
	if err != nil {
		return 0, err
	}
	state, err := order.trialState()
	if err != nil {
		return 0, err
	}
	budget, err := v2OrderBudget(&order)
	if err != nil {
		return 0, err
	}
	status, err := d.Budget()
	if err != nil {
		return 0, err
	}
	if limit, count := v2CountLimit(policy, V2PhaseTrial); limit > 0 && budget.Counts[V2PhaseTrial] >= limit {
		return 0, fmt.Errorf("V2 %s limit is exhausted", count)
	}
	committed, err := v2TrialCandidateCommittedMicros(state, budget, candidateDigest)
	if err != nil {
		return 0, err
	}
	open, _, err := budget.openMicros()
	if err != nil {
		return 0, err
	}
	orderCeiling := budget.CeilingMicros
	if orderCeiling <= 0 {
		orderCeiling = policy.orderCeiling()
	}
	if policy.orderCeiling() < orderCeiling {
		orderCeiling = policy.orderCeiling()
	}
	orderCommitted, err := v2AddMicros(budget.SettledMicros, open)
	if err != nil {
		return 0, err
	}
	if orderCommitted > orderCeiling {
		orderCommitted = orderCeiling
	}
	remainingOrder := orderCeiling - orderCommitted

	phase, ok := status.Phases[V2PhaseTrial]
	if !ok || phase.AvailableMicros <= 0 {
		return 0, errors.New("V2 trial phase ceiling is exhausted")
	}
	if remainingOrder <= 0 {
		return 0, errors.New("V2 order or grant ceiling is exhausted")
	}
	allocation := min(phase.AvailableMicros, remainingOrder)
	if limit := scope.Limits.SpendMicros; limit > 0 {
		remaining := limit - committed
		if remaining <= 0 {
			return 0, errors.New("V2 trial scope spend ceiling is exhausted")
		}
		allocation = min(allocation, remaining)
	}

	var perTrialCap, proposalBudget int64
	if proposal, proposalErr := v2AttemptProposal(order); proposalErr == nil {
		if proposal.Envelope.Limits.TrialMicros > 0 {
			perTrialCap = proposal.Envelope.Limits.TrialMicros
		}
		if proposal.Envelope.Budget.TrialMicros > 0 {
			proposalBudget = proposal.Envelope.Budget.TrialMicros
		}
	}
	if proposalBudget == 0 && perTrialCap > 0 {
		proposalBudget = perTrialCap
	}
	if proposalBudget > 0 {
		remaining := proposalBudget - committed
		if remaining <= 0 {
			return 0, errors.New("V2 proposal trial budget is exhausted")
		}
		allocation = min(allocation, remaining)
	}

	share := allocation / int64(v2TrialOutstandingAssignments(state, scope, candidateDigest))
	if share < 1 {
		share = 1
	}
	if perTrialCap > 0 && share > perTrialCap {
		share = perTrialCap
	}
	return share, nil
}

// v2TrialOutstandingAssignments counts the required trial assignments that do
// not yet have a completed, cleanup-confirmed receipt for the current
// candidate. A fully satisfied set still counts as one so a retry reserves a
// positive share while the approved allocation remains.
func v2TrialOutstandingAssignments(state V2TrialState, scope evidence.OrderV2Scope, candidateDigest string) int {
	outstanding := 0
	for _, assignment := range scope.Trials {
		satisfied := false
		for _, receipt := range state.Receipts {
			if receipt.Assignment == assignment.ID && receipt.CandidateDigest == candidateDigest &&
				!receipt.Retired && receipt.Trial.CleanupConfirmed {
				satisfied = true
				break
			}
		}
		if !satisfied {
			outstanding++
		}
	}
	if outstanding < 1 {
		return 1
	}
	return outstanding
}

// v2TrialCandidateCommittedMicros sums the open and settled trial reservations
// booked for one candidate generation. Reservations without a recorded lease
// are counted conservatively.
func v2TrialCandidateCommittedMicros(state V2TrialState, budget V2OrderBudget, candidateDigest string) (int64, error) {
	effectCandidate := map[string]string{}
	for _, lease := range state.Sessions {
		if lease.Effect != "" {
			effectCandidate[lease.Effect] = lease.CandidateDigest
		}
	}
	total := int64(0)
	for _, reservation := range budget.Reservations {
		if reservation.Phase != V2PhaseTrial {
			continue
		}
		if candidateDigest != "" {
			if leaseCandidate, known := effectCandidate[reservation.EffectID]; known && leaseCandidate != candidateDigest {
				continue
			}
		}
		amount := reservation.Micros
		switch reservation.Status {
		case V2ReservationOpen:
		case V2ReservationSettled:
			amount = reservation.SettledMicros
		default:
			continue
		}
		var err error
		if total, err = v2AddMicros(total, amount); err != nil {
			return 0, err
		}
	}
	return total, nil
}

func orderV2TrialAssignment(scope evidence.OrderV2Scope, id string) (evidence.OrderV2TrialAssignment, bool) {
	for _, assignment := range scope.Trials {
		if assignment.ID == id {
			return assignment, true
		}
	}
	return evidence.OrderV2TrialAssignment{}, false
}

func v2TrialInputs(inputs []string, candidate evidence.OrderV2Candidate) ([]string, error) {
	if len(inputs) == 0 || len(inputs) > v2TrialMaxInputs {
		return nil, fmt.Errorf("%w: a trial needs a bounded approved input set", ErrOrderV2Trial)
	}
	machine := map[string]bool{}
	for _, digest := range candidate.Manifest {
		machine[digest] = true
	}
	for _, digest := range candidate.ProofManifest {
		machine[digest] = true
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(inputs))
	for _, input := range inputs {
		if !evidenceDigestShapePattern.MatchString(input) || seen[input] {
			return nil, fmt.Errorf("%w: invalid or repeated trial input", ErrOrderV2Trial)
		}
		if machine[input] {
			return nil, fmt.Errorf("%w: trial input overlaps candidate machine evidence", ErrOrderV2Trial)
		}
		seen[input] = true
		out = append(out, input)
	}
	return out, nil
}

func v2TrialRefs(values []string, max int, what string) ([]string, error) {
	if len(values) == 0 || len(values) > max {
		return nil, fmt.Errorf("%w: a trial needs one to %d %s references", ErrOrderV2Trial, max, what)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if err := v2TrialRef(value); err != nil || seen[value] {
			return nil, fmt.Errorf("%w: invalid or repeated trial %s", ErrOrderV2Trial, what)
		}
		seen[value] = true
		out = append(out, value)
	}
	return out, nil
}

// recordOrderV2TrialLease writes the ArtifactReady lease. It creates no guest.
func (d *V2Desk) recordOrderV2TrialLease(plan *orderV2TrialPlan) (V2TrialLease, error) {
	ev := plan.event
	if _, err := d.Update(plan.order.ID, ev, func(o *V2Order) (string, error) {
		if o.Stage != V2StageVerified && o.Stage != V2StageTrial {
			return "", errors.New("trial launch requires the verified candidate stage")
		}
		state, err := o.trialState()
		if err != nil {
			return "", err
		}
		if _, exists := state.Sessions[plan.session]; exists {
			return "", errors.New("trial session identity is already recorded")
		}
		if len(state.Sessions) >= v2TrialMaxAttemptsPerOrder {
			return "", errors.New("V2 trial attempts exceed the bound")
		}
		attempt := 0
		for _, lease := range state.Sessions {
			if lease.Assignment == plan.assignment.ID && lease.State == V2TrialArtifactReady {
				return "", errors.New("another trial launch is outstanding for this assignment")
			}
			if lease.Assignment == plan.assignment.ID && lease.Attempt > attempt {
				attempt = lease.Attempt
			}
		}
		lease := V2TrialLease{
			Schema: v2TrialStateSchema, Order: plan.order.ID, Session: plan.session, EventID: ev.ID, Attempt: attempt + 1,
			Assignment: plan.assignment.ID, Reviewer: plan.assignment.Reviewer, Role: plan.assignment.Role,
			CandidateDigest: plan.candidateSeal.Digest, Generation: plan.candidate.Generation,
			ScopeDigest: plan.scopeSeal.Digest, InstructionsDigest: plan.candidate.TrialInstructions,
			EvidenceDigest: plan.evidenceDigest, AllowedInputs: slices.Clone(plan.allowed),
			Fixtures: slices.Clone(plan.fixtures), Relay: plan.relay, Origin: plan.origin, Effect: plan.effect,
			State: V2TrialArtifactReady, IssuedAt: plan.issuedAt,
			ExpiresAt: plan.issuedAt.Add(plan.lifetime), AbsoluteDeadline: plan.issuedAt.Add(plan.window),
			PackageDigest: plan.packageDigest, TicketDigest: plan.ticketDigest, IdleSeconds: plan.idleSeconds,
			JobID: plan.jobID, ManifestDigest: plan.manifestDigest, InputDigest: plan.inputDigest,
			Revision: plan.scope.Revision, ScopeSeal: plan.scopeSeal, CandidateSeal: plan.candidateSeal,
			Updated: plan.issuedAt,
		}
		if state.Sessions == nil {
			state.Sessions = map[string]V2TrialLease{}
		}
		state.Sessions[plan.session] = lease
		if err := o.PutUnit(v2TrialUnit, state); err != nil {
			return "", err
		}
		if o.Stage != V2StageTrial {
			if err := o.Transition(V2StageTrial, "reviewer trial opened", ev); err != nil {
				return "", err
			}
		}
		return "trial-lease", nil
	}); err != nil {
		if errors.Is(err, errV2Conflict) {
			return V2TrialLease{}, fmt.Errorf("%w: a different trial launch already used this event id", ErrOrderV2Trial)
		}
		return V2TrialLease{}, fmt.Errorf("%w: cannot record trial lease: %v", ErrOrderV2Trial, err)
	}
	order, _, err := d.Load(plan.order.ID)
	if err != nil {
		return V2TrialLease{}, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	state, err := order.trialState()
	if err != nil {
		return V2TrialLease{}, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	lease, ok := state.Sessions[plan.session]
	if !ok {
		return V2TrialLease{}, fmt.Errorf("%w: recorded trial lease is missing", ErrOrderV2Trial)
	}
	return lease, nil
}

// executeOrderV2Trial creates the disposable guest, installs the exact candidate
// and wires V2TrialTransport.Launch for this checked session only.
func (d *V2Desk) executeOrderV2Trial(ctx context.Context, provider sandbox.Provider, transport *V2TrialTransport, plan *orderV2TrialPlan) orderV2TrialRun {
	run := orderV2TrialRun{State: V2TrialLaunchFailed}
	reserveMicros, err := d.v2TrialReservationMicros(plan.order.ID, plan.scope, plan.candidateSeal.Digest, plan.policy)
	if err != nil {
		run.LaunchFailure = "trial budget reservation refused"
		run.Err = fmt.Errorf("%w: trial budget reservation refused: %v", ErrOrderV2Trial, err)
		return run
	}
	plan.reserveMicros = reserveMicros
	if _, err := d.Reserve(V2ReserveRequest{
		Order: plan.order.ID, EffectID: plan.effect, Phase: V2PhaseTrial, Lease: plan.session,
		Account: plan.policy.Account, Principal: "coordinator", Micros: plan.reserveMicros, At: d.Now(),
	}); err != nil {
		run.LaunchFailure = "trial budget reservation refused"
		run.Err = fmt.Errorf("%w: trial budget reservation refused: %v", ErrOrderV2Trial, err)
		return run
	}
	adapter := V2CreationAdapter{
		Provider: provider, Authority: d, Guard: plan.guard, Account: plan.policy.Account, Now: d.Now,
	}
	sb, err := adapter.Create(ctx, plan.order.ID, plan.effect, V2PhaseTrial, plan.session, plan.guestSpec)
	if err != nil {
		run.LaunchFailure = "trial guest creation failed"
		run.Err = fmt.Errorf("%w: trial guest creation failed: %v", ErrOrderV2TrialLaunch, err)
		return run
	}
	run.Guest = sb.ID()
	cleanup := *transport
	cleanup.Provider = provider

	if err := d.installOrderV2Trial(ctx, sb, plan); err != nil {
		teardown, teardownErr := d.teardownOrderV2Trial(ctx, cleanup, plan, sb.ID())
		run.recordTeardown(teardown)
		run.LaunchFailure = "candidate transfer failed"
		run.Err = v2TrialRunError("candidate transfer failed", err, teardown, teardownErr)
		return run
	}

	ticket, ticketDigest, err := v2TrialNewTicket()
	if err != nil {
		teardown, teardownErr := d.teardownOrderV2Trial(ctx, cleanup, plan, sb.ID())
		run.recordTeardown(teardown)
		run.LaunchFailure = "trial session ticket failed"
		run.Err = v2TrialRunError("trial session ticket failed", err, teardown, teardownErr)
		return run
	}
	grant := V2TrialGrant{
		Version: V2TrialSchema, Project: d.policy.Project, Order: plan.order.ID, Session: plan.session,
		Principal: plan.assignment.Reviewer, Role: V2TrialRole,
		PackageDigest: plan.candidate.PackageDigest, InstructionsDigest: plan.candidate.TrialInstructions,
		EvidenceDigest: plan.evidenceDigest, Guests: []string{sb.ID()}, Fixtures: []string{plan.fixtures[0]},
		Relay: plan.relay, Origin: plan.origin, IssuedAt: plan.issuedAt,
		ExpiresAt: plan.issuedAt.Add(plan.lifetime), AbsoluteDeadline: plan.issuedAt.Add(plan.window),
		IdleSeconds: plan.idleSeconds, TicketDigest: ticketDigest,
	}
	if err := v2TrialSignGrant(&grant, d.journal.key); err != nil {
		teardown, teardownErr := d.teardownOrderV2Trial(ctx, cleanup, plan, sb.ID())
		run.recordTeardown(teardown)
		run.LaunchFailure = "trial session grant failed"
		run.Err = v2TrialRunError("trial session grant failed", err, teardown, teardownErr)
		return run
	}

	armed := *transport
	armed.Provider = provider
	armed.launchWired = true
	var usedInputs []string
	var usedUsage *OrderUsage
	armed.launch = func(runCtx context.Context, request V2TrialLaunchRequest) (V2TrialReceipt, error) {
		var use V2TrialUse
		var runErr error
		if bindErr := plan.checkLaunchRequest(request, sb.ID()); bindErr != nil {
			runErr = bindErr
		} else {
			use, runErr = plan.run(runCtx, V2TrialSession{
				OrderID: plan.order.ID, Session: plan.session, Guest: sb.ID(), Relay: plan.relay,
				Origin: plan.origin, Fixture: plan.fixtures[0], Reviewer: plan.assignment.Reviewer,
				Assignment: plan.assignment.ID, PackageDigest: plan.candidate.PackageDigest,
				InstructionsDigest: plan.candidate.TrialInstructions, EvidenceDigest: plan.evidenceDigest,
				Instructions: slices.Clone(plan.instructions), AllowedInputs: slices.Clone(plan.allowed),
				Sandbox: sb, Grant: grant, Ticket: ticket, Limits: transportLimits(transport),
				ReserveMicros: plan.reserveMicros,
				IssuedAt:      plan.issuedAt, ExpiresAt: grant.ExpiresAt, AbsoluteDeadline: grant.AbsoluteDeadline,
				IdleSeconds: plan.idleSeconds,
			})
			usedInputs = slices.Clone(use.Inputs)
			usedUsage = use.Usage
		}
		teardownCtx, cancel := context.WithTimeout(context.WithoutCancel(runCtx), time.Minute)
		defer cancel()
		teardown, teardownErr := cleanup.Teardown(teardownCtx, plan.session, []string{sb.ID()})
		receipt := JoinV2TrialReceipt(use.Access, teardown)
		return receipt, errors.Join(runErr, teardownErr)
	}
	request := V2TrialLaunchRequest{
		Session: plan.session, Order: plan.order.ID, Guest: sb.ID(),
		Relay: plan.relay, Origin: plan.origin, Fixture: plan.fixtures[0],
	}
	receipt, launchErr := armed.Launch(ctx, request)
	run.Access = &receipt.Access
	run.recordTeardown(receipt.Teardown)
	run.Inputs = usedInputs
	if launchErr != nil {
		run.LaunchFailure = "trial session did not complete"
		run.Err = v2TrialRunError("trial session did not complete", launchErr, receipt.Teardown, nil)
		return run
	}
	if err := plan.validateAccess(receipt.Access, sb.ID()); err != nil {
		run.LaunchFailure = "trial session access did not match the approved session"
		run.Err = v2TrialRunError("trial access did not match the approved session", err, receipt.Teardown, nil)
		return run
	}
	if usedUsage == nil || len(usedUsage.Reservation.Signature) == 0 || len(usedUsage.Completion.Signature) == 0 {
		run.LaunchFailure = "trial signed usage is missing"
		run.Err = v2TrialRunError("trial signed usage is missing", errors.New("no signed final measurement"), receipt.Teardown, nil)
		return run
	}
	if err := d.policy.Runtime.VerifyUsage(*usedUsage, sb.ID(), plan.session, d.policy.Runtime.Model, plan.reserveMicros); err != nil {
		run.LaunchFailure = "trial signed usage is unusable"
		run.Err = v2TrialRunError("trial signed usage is unusable", err, receipt.Teardown, nil)
		return run
	}
	run.SignedUsage = usedUsage
	usage, err := plan.usage(receipt.Access, run.Inputs)
	if err != nil {
		run.LaunchFailure = "trial session usage is unusable"
		run.Err = v2TrialRunError("trial session usage is unusable", err, receipt.Teardown, nil)
		return run
	}
	trial := evidence.OrderV2Trial{
		OrderID: plan.order.ID, Revision: plan.scope.Revision, Generation: plan.candidate.Generation,
		CandidateDigest: plan.candidateSeal.Digest,
		Assignment:      plan.assignment.ID, Reviewer: plan.assignment.Reviewer, Role: plan.assignment.Role,
		SessionGrant: digestOf(grant), AccessLog: digestOf(receipt.Access), Teardown: digestOf(receipt.Teardown),
		AllowedInputs: slices.Clone(plan.allowed), InstructionsDigest: plan.candidate.TrialInstructions,
		OpenedAt: receipt.Access.OpenedAt, ClosedAt: receipt.Access.ClosedAt,
		Usage: usage, CleanupConfirmed: receipt.Teardown.Confirmed,
	}
	seal, err := evidence.SealOrderV2Trial(trial, plan.scopeSeal, plan.candidateSeal, d.journal.key)
	if err != nil {
		run.LaunchFailure = "trial receipt could not be sealed"
		run.Err = v2TrialRunError("trial receipt could not be sealed", err, receipt.Teardown, nil)
		return run
	}
	run.State, run.Usage, run.Trial, run.Seal = V2TrialClosed, usage, &trial, &seal
	return run
}

func transportLimits(t *V2TrialTransport) V2TrialLimits {
	if t == nil {
		return defaultV2TrialLimits()
	}
	limits, err := t.limits()
	if err != nil {
		return defaultV2TrialLimits()
	}
	return limits
}

// v2TrialRunError classifies one external-phase failure. An unconfirmed
// teardown is joined as a separate cleanup error so callers can tell a
// retryable launch failure from a guest that may still be running.
func v2TrialRunError(what string, cause error, teardown V2TrialTeardownRecord, teardownErr error) error {
	err := fmt.Errorf("%w: %s: %v", ErrOrderV2TrialLaunch, what, cause)
	if !teardown.Confirmed {
		message := strings.TrimSpace(teardown.Uncertainty)
		if message == "" {
			message = "trial teardown could not be confirmed"
		}
		if teardownErr != nil {
			message = message + ": " + teardownErr.Error()
		}
		err = errors.Join(err, fmt.Errorf("%w: %s", ErrOrderV2TrialCleanup, message))
	}
	return err
}

func (p *orderV2TrialPlan) checkLaunchRequest(request V2TrialLaunchRequest, guest string) error {
	if request.Session != p.session || request.Order != p.order.ID || request.Guest != guest ||
		request.Relay != p.relay || request.Origin != p.origin || request.Fixture != p.fixtures[0] {
		return fmt.Errorf("%w: launch request does not match the checked session", ErrOrderV2Trial)
	}
	return nil
}

// installOrderV2Trial writes the exact candidate bytes and trial instructions
// and proves the guest received them unchanged.
func (d *V2Desk) installOrderV2Trial(ctx context.Context, sb sandbox.Sandbox, plan *orderV2TrialPlan) error {
	if sb == nil || plan == nil || plan.guestSpec.Template == "" {
		return errors.New("trial guest plan has no approved template")
	}
	if sb.Template() != plan.guestSpec.Template {
		return errors.New("trial guest template differs from the approved runtime")
	}
	if err := sb.WriteFile(ctx, v2TrialPackagePath, plan.packageBytes); err != nil {
		return fmt.Errorf("write candidate package: %w", err)
	}
	if err := sb.WriteFile(ctx, v2TrialInstructionsPath, plan.instructions); err != nil {
		return fmt.Errorf("write trial instructions: %w", err)
	}
	for path, want := range map[string]string{
		v2TrialPackagePath:      plan.candidate.PackageDigest,
		v2TrialInstructionsPath: plan.candidate.TrialInstructions,
	} {
		got, err := sb.ReadFile(ctx, path)
		if err != nil || digestOfBytes(got) != want {
			return fmt.Errorf("trial guest did not receive the exact %s bytes", filepath.Base(path))
		}
	}
	return nil
}

func (d *V2Desk) teardownOrderV2Trial(ctx context.Context, transport V2TrialTransport, plan *orderV2TrialPlan, guest string) (V2TrialTeardownRecord, error) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	return transport.Teardown(cleanupCtx, plan.session, []string{guest})
}

// validateAccess re-derives the session binding from the relay's access record.
// A trial observer cannot widen its session or claim evidence it did not use.
func (p *orderV2TrialPlan) validateAccess(access V2TrialAccessRecord, guest string) error {
	if access.Session != p.session || access.Principal != p.assignment.Reviewer || access.Guest != guest {
		return errors.New("trial access record does not name the checked reviewer session")
	}
	if access.Relay != p.relay || access.ViewerOrigin != p.origin || access.Fixture != p.fixtures[0] {
		return errors.New("trial access record does not name the approved relay, origin or fixture")
	}
	if access.PackageDigest != p.candidate.PackageDigest || access.InstructionsDigest != p.candidate.TrialInstructions ||
		access.EvidenceDigest != p.evidenceDigest {
		return errors.New("trial access record does not bind the exact candidate package, instructions and evidence")
	}
	if access.OpenedAt.IsZero() || access.ClosedAt.IsZero() || !access.ClosedAt.After(access.OpenedAt) || access.CloseReason == "" {
		return errors.New("trial access record has no complete opening and closure")
	}
	if access.OpenedAt.Before(p.issuedAt) || access.ClosedAt.After(p.issuedAt.Add(p.window)) ||
		p.lifetime > 0 && access.ClosedAt.After(p.issuedAt.Add(p.lifetime)) {
		return errors.New("trial access record falls outside the approved session window")
	}
	return nil
}

func (p *orderV2TrialPlan) usage(access V2TrialAccessRecord, used []string) (evidence.OrderV2TrialUsage, error) {
	seconds := int64(access.ClosedAt.Sub(access.OpenedAt) / time.Second)
	if seconds < 1 {
		return evidence.OrderV2TrialUsage{}, errors.New("trial session recorded no usable access time")
	}
	inputs := map[string]bool{}
	for _, input := range p.allowed {
		inputs[input] = true
	}
	if len(used) == 0 {
		return evidence.OrderV2TrialUsage{}, errors.New("the reviewer opened no approved trial input")
	}
	usage := evidence.OrderV2TrialUsage{Sessions: 1, Seconds: seconds}
	for _, input := range used {
		if !inputs[input] {
			return evidence.OrderV2TrialUsage{}, errors.New("trial used an input outside the approved set")
		}
		usage.Inputs = append(usage.Inputs, input)
	}
	return usage, nil
}

// recordOrderV2TrialResult publishes opening, access, closure, usage and
// teardown into the "trial" unit key. Only a complete session becomes a signed
// receipt; a failure stays a separate retryable record.
func (d *V2Desk) recordOrderV2TrialResult(plan *orderV2TrialPlan, run orderV2TrialRun) (out OrderV2TrialLaunchResult, err error) {
	at := d.Now()
	payload := v2TrialResultPayload{
		Session: plan.session, State: run.State, Guest: run.Guest, LaunchFailure: run.LaunchFailure,
		Access: run.Access, Teardown: run.Teardown, CleanupConfirmed: run.CleanupConfirmed,
		CleanupUncertainty: run.CleanupUncertainty, Usage: run.Usage, Trial: run.Trial, Seal: run.Seal,
	}
	ev, err := NewV2Event(v2TrialActionClose, plan.principal, d.policy.Project, at, payload)
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if err := ev.WithEventID(v2TrialDerivedEventID("tclose", plan.session)); err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if _, err := d.Update(plan.order.ID, ev, func(o *V2Order) (string, error) {
		state, err := o.trialState()
		if err != nil {
			return "", err
		}
		lease, ok := state.Sessions[plan.session]
		if !ok {
			return "", errors.New("trial session has no recorded lease")
		}
		if lease.State != V2TrialArtifactReady {
			return "", errors.New("trial session is no longer open")
		}
		lease.State = run.State
		lease.Guest = run.Guest
		lease.LaunchFailure = run.LaunchFailure
		lease.CleanupConfirmed = run.CleanupConfirmed
		lease.CleanupUncertainty = run.CleanupUncertainty
		if run.Access != nil {
			lease.OpenedAt, lease.ClosedAt = run.Access.OpenedAt, run.Access.ClosedAt
		}
		lease.Usage = run.Usage
		lease.SignedUsage = run.SignedUsage
		lease.Updated = at
		state.Sessions[plan.session] = lease
		if run.Trial != nil && run.Seal != nil {
			if len(state.Receipts) >= v2TrialMaxReceiptsPerOrder {
				return "", errors.New("V2 trial receipts exceed the bound")
			}
			receipt := V2TrialReceiptRecord{
				Session: plan.session, Assignment: plan.assignment.ID, Reviewer: plan.assignment.Reviewer,
				Role: plan.assignment.Role, CandidateDigest: plan.candidateSeal.Digest,
				Generation: plan.candidate.Generation, Trial: *run.Trial, Seal: *run.Seal, At: at,
			}
			if run.Access != nil {
				receipt.Access = *run.Access
			}
			if run.Teardown != nil {
				receipt.Teardown = *run.Teardown
			}
			state.Receipts = append(state.Receipts, receipt)
		}
		if err := o.PutUnit(v2TrialUnit, state); err != nil {
			return "", err
		}
		return "trial-" + run.State, nil
	}); err != nil {
		return out, fmt.Errorf("%w: cannot record trial result: %v", ErrOrderV2Trial, err)
	}
	order, _, err := d.Load(plan.order.ID)
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	state, err := order.trialState()
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	out.Lease = state.Sessions[plan.session]
	out.Access, out.Teardown = run.Access, run.Teardown
	if run.Trial != nil {
		out.Trial = *run.Trial
	}
	if run.Seal != nil {
		out.Seal = *run.Seal
	}
	return out, nil
}

// replayOrderV2Trial answers a repeated launch attempt from durable state. A
// completed session returns its recorded receipt; a failed, revoked or
// in-flight session refuses to create a second guest.
func (d *V2Desk) replayOrderV2Trial(plan *orderV2TrialPlan) (OrderV2TrialLaunchResult, error) {
	order, _, err := d.Load(plan.order.ID)
	if err != nil {
		return OrderV2TrialLaunchResult{}, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if recorded, ok := order.Actions[plan.event.ID]; ok && recorded.EventDigest != plan.event.Digest {
		return OrderV2TrialLaunchResult{}, fmt.Errorf("%w: a different trial launch already used this event id", ErrOrderV2Trial)
	}
	state, err := order.trialState()
	if err != nil {
		return OrderV2TrialLaunchResult{}, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	lease, ok := state.Sessions[plan.session]
	if !ok {
		return OrderV2TrialLaunchResult{}, fmt.Errorf("%w: trial session is claimed but has no recorded lease; reconcile before retrying", ErrOrderV2Trial)
	}
	out := OrderV2TrialLaunchResult{Lease: lease}
	var teardown *V2TrialTeardownRecord
	if receipt, ok := v2TrialReceipt(state, lease.Session); ok && !receipt.Retired && receipt.Teardown.Confirmed {
		copy := receipt.Teardown
		teardown = &copy
	}
	if settleErr := d.retryOrderV2TrialLeaseSettlement(plan.order.ID, lease, lease.Guest, teardown); settleErr != nil {
		return out, fmt.Errorf("%w: cannot settle replayed trial budget: %v", ErrOrderV2Trial, settleErr)
	}
	if lease.Retired {
		return out, fmt.Errorf("%w: trial session was retired (%s) and a stale reconnect is refused", ErrOrderV2Trial, lease.RetireReason)
	}
	switch lease.State {
	case V2TrialClosed:
		for _, receipt := range state.Receipts {
			if receipt.Session == lease.Session {
				if receipt.Retired {
					return out, fmt.Errorf("%w: trial receipt was retired (%s)", ErrOrderV2Trial, receipt.RetireReason)
				}
				out.Trial, out.Seal = receipt.Trial, receipt.Seal
				out.Access, out.Teardown = &receipt.Access, &receipt.Teardown
				return out, nil
			}
		}
		return out, fmt.Errorf("%w: closed trial session has no recorded receipt", ErrOrderV2Trial)
	case V2TrialArtifactReady:
		return out, fmt.Errorf("%w: trial session is already in flight or was interrupted; reconcile before retrying", ErrOrderV2Trial)
	default:
		return out, fmt.Errorf("%w: trial session is %s and cannot be reused", ErrOrderV2Trial, lease.State)
	}
}

// RevokeOrderV2Trial retires trial receipts and owned guests when a reviewer
// withdraws, the authorization expires or the candidate is replaced. The
// session is torn down before the durable retirement so a stale reconnect can
// never observe an authorized stream.
func (d *V2Desk) RevokeOrderV2Trial(ctx context.Context, provider sandbox.Provider, transport *V2TrialTransport, in OrderV2TrialRevokeInput) ([]V2TrialLease, error) {
	if d == nil || len(d.journal.key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: the coordinator signing key is required", ErrOrderV2Trial)
	}
	if caps, err := d.ActivationCapabilities(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	} else if err = caps.Require(V2CapabilityTrialRetirement); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if ctx == nil || ctx.Err() != nil || !orderName.MatchString(in.OrderID) || !orderName.MatchString(in.EventID) ||
		strings.TrimSpace(in.Principal) == "" || !slices.Contains(v2TrialRetireReasons, in.Reason) {
		return nil, fmt.Errorf("%w: incomplete or invalid trial retirement", ErrOrderV2Trial)
	}
	if in.Assignment != "" && !orderName.MatchString(in.Assignment) {
		return nil, fmt.Errorf("%w: invalid trial assignment", ErrOrderV2Trial)
	}
	if in.Reason == V2TrialReplacedBy {
		if !evidenceDigestShapePattern.MatchString(in.Replacement) {
			return nil, fmt.Errorf("%w: a replacement needs the replacement candidate digest", ErrOrderV2Trial)
		}
	}
	order, _, err := d.Load(in.OrderID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	state, err := order.trialState()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	rows := []v2TrialRevokeRow{}
	targets := map[string]V2TrialLease{}
	for session, lease := range state.Sessions {
		if in.Assignment != "" && lease.Assignment != in.Assignment {
			continue
		}
		if in.Reason == V2TrialReplacedBy && (lease.CandidateDigest == in.Replacement || lease.Retired) {
			continue
		}
		if lease.State == V2TrialRevoked || lease.State == V2TrialExpired || lease.State == V2TrialReplaced {
			continue
		}
		targets[session] = lease
	}
	for _, session := range slices.Sorted(maps.Keys(targets)) {
		lease := targets[session]
		row := v2TrialRevokeRow{Session: session, Guest: lease.Guest, CleanupConfirmed: lease.CleanupConfirmed}
		if lease.CleanupConfirmed && lease.Guest != "" {
			var teardown *V2TrialTeardownRecord
			if receipt, ok := v2TrialReceipt(state, session); ok && receipt.Teardown.Confirmed {
				copy := receipt.Teardown
				teardown = &copy
			}
			if settleErr := d.retryOrderV2TrialLeaseSettlement(in.OrderID, lease, lease.Guest, teardown); settleErr != nil {
				return nil, fmt.Errorf("%w: cannot settle retired trial budget: %v", ErrOrderV2Trial, settleErr)
			}
		}
		if lease.State == V2TrialClosed {
			row.State = V2TrialRevoked
			rows = append(rows, row)
			continue
		}
		if lease.CleanupConfirmed && lease.Guest != "" {
			row.State = v2TrialStateForReason(in.Reason)
			rows = append(rows, row)
			continue
		}
		if lease.Guest == "" {
			row.State = v2TrialStateForReason(in.Reason)
			row.CleanupUncertainty = "the interrupted session recorded no guest; reconciliation is required"
			rows = append(rows, row)
			continue
		}
		if provider == nil || transport == nil {
			row.State = v2TrialStateForReason(in.Reason)
			row.CleanupUncertainty = "no Cube provider is wired to retire the trial guest"
			rows = append(rows, row)
			continue
		}
		cleanup := *transport
		cleanup.Provider = provider
		teardown, teardownErr := d.teardownOrderV2Trial(ctx, cleanup, &orderV2TrialPlan{session: session}, lease.Guest)
		row.State = v2TrialStateForReason(in.Reason)
		row.CleanupConfirmed = teardown.Confirmed
		row.CleanupUncertainty = teardown.Uncertainty
		_ = teardownErr
		if teardown.Confirmed && lease.SignedUsage != nil {
			if settleErr := d.settleSyncTrialSignedUsage(in.OrderID, lease.Effect, session, lease.Guest, *lease.SignedUsage); settleErr != nil {
				return nil, fmt.Errorf("%w: cannot settle retired trial budget: %v", ErrOrderV2Trial, settleErr)
			}
		}
		rows = append(rows, row)
	}
	if len(rows) > 0 {
		if err := d.writeOrderV2TrialRetirement(in, rows, "revoke"); err != nil {
			return nil, err
		}
	}
	return d.orderV2TrialLeases(in.OrderID, in.Assignment)
}

func v2TrialStateForReason(reason string) string {
	switch reason {
	case V2TrialExpiredBy:
		return V2TrialExpired
	case V2TrialReplacedBy:
		return V2TrialReplaced
	default:
		return V2TrialRevoked
	}
}

func (d *V2Desk) writeOrderV2TrialRetirement(in OrderV2TrialRevokeInput, rows []v2TrialRevokeRow, prefix string) error {
	at := d.Now()
	payload := v2TrialRevokePayload{Assignment: in.Assignment, Reason: in.Reason, Replacement: in.Replacement, Sessions: rows}
	ev, err := NewV2Event(v2TrialActionRevoke, in.Principal, d.policy.Project, at, payload)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if err := ev.WithEventID(in.EventID); err != nil {
		return fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if _, err := d.Update(in.OrderID, ev, func(o *V2Order) (string, error) {
		state, err := o.trialState()
		if err != nil {
			return "", err
		}
		for _, row := range rows {
			lease, ok := state.Sessions[row.Session]
			if !ok {
				return "", errors.New("trial retirement names an unknown session")
			}
			if lease.State != V2TrialClosed {
				lease.State = row.State
			}
			lease.CleanupConfirmed = row.CleanupConfirmed
			lease.CleanupUncertainty = row.CleanupUncertainty
			lease.Retired = true
			lease.RetireReason = in.Reason
			lease.RevokedAt = at
			lease.RevokeReason = in.Reason
			lease.Updated = at
			state.Sessions[row.Session] = lease
		}
		for index := range state.Receipts {
			receipt := &state.Receipts[index]
			if !receipt.Retired && v2TrialRowContains(rows, receipt.Session) {
				receipt.Retired = true
				receipt.RetireReason = in.Reason
			}
		}
		if err := o.PutUnit(v2TrialUnit, state); err != nil {
			return "", err
		}
		return prefix + "-" + in.Reason, nil
	}); err != nil {
		return fmt.Errorf("%w: cannot record trial retirement: %v", ErrOrderV2Trial, err)
	}
	return nil
}

func v2TrialRowContains(rows []v2TrialRevokeRow, session string) bool {
	for _, row := range rows {
		if row.Session == session {
			return true
		}
	}
	return false
}

func (d *V2Desk) orderV2TrialLeases(orderID, assignment string) ([]V2TrialLease, error) {
	state, err := d.OrderTrialRecord(orderID)
	if err != nil {
		return nil, err
	}
	out := make([]V2TrialLease, 0, len(state.Sessions))
	for _, session := range slices.Sorted(maps.Keys(state.Sessions)) {
		lease := state.Sessions[session]
		if assignment != "" && lease.Assignment != assignment {
			continue
		}
		out = append(out, lease)
	}
	return out, nil
}

// ReconcileOrderV2Trial recovers owned trial guests after an interruption and
// records confirmed cleanup or visible uncertainty. It never invents a trial
// receipt.
func (d *V2Desk) ReconcileOrderV2Trial(ctx context.Context, provider sandbox.Provider, orderID, eventID, principal string) (V2TrialReconcileResult, error) {
	var out V2TrialReconcileResult
	if d == nil || len(d.journal.key) != ed25519.PrivateKeySize {
		return out, fmt.Errorf("%w: the coordinator signing key is required", ErrOrderV2Trial)
	}
	if caps, err := d.ActivationCapabilities(); err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	} else if err = caps.Require(V2CapabilityReconciliation); err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if ctx == nil || ctx.Err() != nil || provider == nil || !orderName.MatchString(orderID) || !orderName.MatchString(eventID) || strings.TrimSpace(principal) == "" {
		return out, fmt.Errorf("%w: incomplete trial reconciliation", ErrOrderV2Trial)
	}
	order, _, err := d.Load(orderID)
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	state, err := order.trialState()
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	// Repair any confirmed teardown whose reservation is still open before the
	// inventory check: a confirmed lease needs no inventory to settle.
	for _, session := range slices.Sorted(maps.Keys(state.Sessions)) {
		lease := state.Sessions[session]
		if !lease.CleanupConfirmed || lease.Guest == "" {
			continue
		}
		var teardown *V2TrialTeardownRecord
		if receipt, ok := v2TrialReceipt(state, session); ok && receipt.Teardown.Confirmed {
			copy := receipt.Teardown
			teardown = &copy
		}
		if settleErr := d.retryOrderV2TrialLeaseSettlement(orderID, lease, lease.Guest, teardown); settleErr != nil {
			return out, fmt.Errorf("%w: cannot settle confirmed trial teardown: %v", ErrOrderV2Trial, settleErr)
		}
	}
	live, listErr := provider.List(ctx)
	if listErr != nil {
		return out, fmt.Errorf("%w: cannot inspect the trial inventory: %v", ErrOrderV2Trial, listErr)
	}
	owned := map[string]string{}
	for _, info := range live {
		if info.Metadata != nil && info.Metadata[v2MetadataOrigin] == v2OriginV2 && info.Metadata[v2MetadataOrder] == orderID {
			owned[info.Metadata[v2MetadataEffect]] = info.ID
		}
	}
	rows := []v2TrialRevokeRow{}
	for _, session := range slices.Sorted(maps.Keys(state.Sessions)) {
		lease := state.Sessions[session]
		if lease.State == V2TrialClosed || lease.Retired || lease.CleanupConfirmed {
			continue
		}
		guests := []string{}
		if lease.Guest != "" {
			guests = append(guests, lease.Guest)
		}
		if guest := owned[lease.Effect]; guest != "" && !slices.Contains(guests, guest) {
			guests = append(guests, guest)
		}
		row := v2TrialRevokeRow{Session: session, State: V2TrialLaunchFailed, Guest: lease.Guest}
		row.CleanupConfirmed, row.CleanupUncertainty = recoverTrialGuests(ctx, provider, guests)
		if row.CleanupConfirmed {
			out.Recovered = append(out.Recovered, session)
		} else {
			out.Uncertain = append(out.Uncertain, session)
		}
		rows = append(rows, row)
	}
	if len(rows) > 0 {
		payload := v2TrialReconcilePayload{Sessions: rows}
		at := d.Now()
		ev, err := NewV2Event(v2TrialActionReconcile, principal, d.policy.Project, at, payload)
		if err != nil {
			return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
		}
		if err := ev.WithEventID(eventID); err != nil {
			return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
		}
		if _, err := d.Update(orderID, ev, func(o *V2Order) (string, error) {
			current, err := o.trialState()
			if err != nil {
				return "", err
			}
			for _, row := range rows {
				lease, ok := current.Sessions[row.Session]
				if !ok {
					return "", errors.New("trial reconciliation names an unknown session")
				}
				if lease.State == V2TrialClosed {
					continue
				}
				lease.State = V2TrialLaunchFailed
				lease.CleanupConfirmed = row.CleanupConfirmed
				lease.CleanupUncertainty = row.CleanupUncertainty
				lease.Updated = at
				current.Sessions[row.Session] = lease
			}
			if err := o.PutUnit(v2TrialUnit, current); err != nil {
				return "", err
			}
			return "trial-reconciled", nil
		}); err != nil {
			return out, fmt.Errorf("%w: cannot record trial reconciliation: %v", ErrOrderV2Trial, err)
		}
		for _, row := range rows {
			if !row.CleanupConfirmed {
				continue
			}
			lease := state.Sessions[row.Session]
			guest := lease.Guest
			if guest == "" {
				guest = owned[lease.Effect]
			}
			if guest == "" {
				continue
			}
			if lease.SignedUsage != nil {
				if settleErr := d.settleSyncTrialSignedUsage(orderID, lease.Effect, row.Session, guest, *lease.SignedUsage); settleErr != nil {
					return out, fmt.Errorf("%w: cannot settle recovered trial budget: %v", ErrOrderV2Trial, settleErr)
				}
			}
		}
	}
	if err := d.retryOrderV2TrialTeardownSettlements(orderID, state, owned); err != nil {
		return out, fmt.Errorf("%w: cannot settle confirmed trial teardown: %v", ErrOrderV2Trial, err)
	}
	// Recover orphan claims: a session claimed before its lease write cannot
	// own a guest on the normal path, but a concurrent or crashed attempt may.
	// Never remove a claim while its ownership marker still owns a guest.
	claimDir := v2TrialClaimDir(d.cfg, d.policy.Project, orderID)
	entries, readErr := os.ReadDir(claimDir)
	if readErr == nil {
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			session := entry.Name()
			if _, leased := state.Sessions[session]; leased {
				continue
			}
			guests := []string{}
			if guest := owned[v2TrialEffectID(session)]; guest != "" {
				guests = append(guests, guest)
			}
			if confirmed, _ := recoverTrialGuests(ctx, provider, guests); !confirmed {
				out.Uncertain = append(out.Uncertain, session)
				continue
			}
			if err := os.Remove(filepath.Join(claimDir, session)); err == nil {
				out.Recovered = append(out.Recovered, session)
			}
		}
	}
	if len(out.Uncertain) > 0 {
		return out, fmt.Errorf("%w: %s", ErrOrderV2TrialCleanup, strings.Join(out.Uncertain, ", "))
	}
	return out, nil
}

// recoverTrialGuests destroys the owned guests and confirms the inventory. Both
// the destroy result and the inventory must agree before cleanup is clean.
func recoverTrialGuests(ctx context.Context, provider sandbox.Provider, guests []string) (bool, string) {
	if len(guests) == 0 {
		return true, ""
	}
	failures := false
	for _, guest := range guests {
		if err := provider.Destroy(ctx, guest); err != nil {
			failures = true
		}
	}
	after, listErr := provider.List(ctx)
	if listErr != nil {
		return false, "the trial inventory could not be inspected"
	}
	for _, info := range after {
		if slices.Contains(guests, info.ID) {
			return false, "trial guests remain in the Cube inventory"
		}
	}
	if failures {
		return false, "the owned trial guest could not be destroyed"
	}
	return true, ""
}

// CheckOrderV2Trial is the trial part of the acceptance gate. Acceptance needs
// one ready, signed receipt for every assigned reviewer on the current
// candidate, with confirmed cleanup; a failure, interruption or retirement
// blocks it. A clean receipt stays usable after teardown while its approved
// conditions hold.
func (d *V2Desk) CheckOrderV2Trial(orderID string, scopeSeal, candidateSeal evidence.OrderSeal) (V2TrialAcceptance, error) {
	var out V2TrialAcceptance
	if d == nil || len(d.journal.pub) != ed25519.PublicKeySize {
		return out, fmt.Errorf("%w: the trusted order key is unavailable", ErrOrderV2Trial)
	}
	keys := []ed25519.PublicKey{d.journal.pub}
	var scope evidence.OrderV2Scope
	if err := evidence.VerifyOrderSeal(scopeSeal, evidence.OrderKindScopeV2, keys, &scope); err != nil {
		return out, fmt.Errorf("%w: authorized trial scope does not verify: %v", ErrOrderV2Trial, err)
	}
	var candidate evidence.OrderV2Candidate
	if err := evidence.VerifyOrderSeal(candidateSeal, evidence.OrderKindCandidateV2, keys, &candidate); err != nil {
		return out, fmt.Errorf("%w: sealed candidate does not verify: %v", ErrOrderV2Trial, err)
	}
	if candidate.ScopeDigest != scopeSeal.Digest {
		return out, fmt.Errorf("%w: candidate does not bind the authorized scope", ErrOrderV2Trial)
	}
	if scope.OrderID != orderID {
		return out, fmt.Errorf("%w: authorized scope does not identify this order", ErrOrderV2Trial)
	}
	order, _, err := d.Load(orderID)
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	state, err := order.trialState()
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if current, ok, err := order.CurrentCandidate(); err != nil || !ok || current.Digest != candidateSeal.Digest ||
		current.Generation != candidate.Generation {
		out.Blockers = append(out.Blockers, "the reviewed package is not the current candidate")
	}
	for _, session := range slices.Sorted(maps.Keys(state.Sessions)) {
		lease := state.Sessions[session]
		if lease.CandidateDigest != candidateSeal.Digest {
			continue
		}
		if lease.State == V2TrialArtifactReady {
			out.Blockers = append(out.Blockers, "trial "+session+" recorded no access or cleanup")
		}
		if lease.CleanupUncertainty != "" {
			out.Blockers = append(out.Blockers, "trial "+session+" cleanup is uncertain")
		}
	}
	if len(scope.Trials) == 0 {
		out.Blockers = append(out.Blockers, "the scope assigns no trial reviewer")
	}
	for _, assignment := range scope.Trials {
		latest, ok := v2TrialLatestLease(state, assignment.ID)
		if !ok {
			out.Blockers = append(out.Blockers, "reviewer "+assignment.Reviewer+" has no trial attempt")
			continue
		}
		if latest.Retired {
			out.Blockers = append(out.Blockers, "the trial for "+assignment.Reviewer+" was retired: "+latest.RetireReason)
			continue
		}
		if latest.State != V2TrialClosed {
			out.Blockers = append(out.Blockers, "the trial for "+assignment.Reviewer+" did not complete: "+latest.State)
			continue
		}
		if !latest.CleanupConfirmed {
			out.Blockers = append(out.Blockers, "the trial for "+assignment.Reviewer+" has unconfirmed cleanup")
			continue
		}
		if latest.CandidateDigest != candidateSeal.Digest {
			out.Blockers = append(out.Blockers, "the trial for "+assignment.Reviewer+" reviewed another candidate")
			continue
		}
		if _, err := d.trialReviewer(assignment); err != nil {
			out.Blockers = append(out.Blockers, err.Error())
			continue
		}
		receipt, ok := v2TrialReceipt(state, latest.Session)
		if !ok || receipt.Retired {
			out.Blockers = append(out.Blockers, "the trial for "+assignment.Reviewer+" has no current receipt")
			continue
		}
		if receipt.Assignment != assignment.ID || receipt.Reviewer != assignment.Reviewer || receipt.Role != assignment.Role {
			out.Blockers = append(out.Blockers, "the trial receipt for "+assignment.Reviewer+" does not match its assignment")
			continue
		}
		trial, err := evidence.VerifyOrderV2Trial(receipt.Seal, keys, scopeSeal, candidateSeal)
		if err != nil {
			out.Blockers = append(out.Blockers, "the trial receipt for "+assignment.Reviewer+" does not verify")
			continue
		}
		if !trial.CleanupConfirmed {
			out.Blockers = append(out.Blockers, "the trial receipt for "+assignment.Reviewer+" has unconfirmed cleanup")
			continue
		}
		// The signed receipt binds the access and teardown records by digest;
		// a rewritten durable record never satisfies acceptance.
		if digestOf(receipt.Access) != trial.AccessLog || digestOf(receipt.Teardown) != trial.Teardown {
			out.Blockers = append(out.Blockers, "the durable trial record for "+assignment.Reviewer+" does not match its signed receipt")
			continue
		}
		out.Trials = append(out.Trials, trial)
		out.Seals = append(out.Seals, receipt.Seal)
	}
	if err := out.Err(); err != nil {
		return out, err
	}
	return out, nil
}

func v2TrialLatestLease(state V2TrialState, assignment string) (V2TrialLease, bool) {
	var latest V2TrialLease
	found := false
	for _, session := range slices.Sorted(maps.Keys(state.Sessions)) {
		lease := state.Sessions[session]
		if lease.Assignment != assignment {
			continue
		}
		if !found || lease.Attempt > latest.Attempt {
			latest, found = lease, true
		}
	}
	return latest, found
}

func v2TrialReceipt(state V2TrialState, session string) (V2TrialReceiptRecord, bool) {
	for _, receipt := range state.Receipts {
		if receipt.Session == session {
			return receipt, true
		}
	}
	return V2TrialReceiptRecord{}, false
}
