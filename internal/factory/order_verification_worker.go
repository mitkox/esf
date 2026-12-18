package factory

// Journal-free V2 verification worker and coordinator prepare/record
// activities (U6). The verification worker holds no journal desk, signing key,
// policy or delivery authority: it reads only its digest-bound input mount,
// executes fresh guarded Cube guests with pinned programs, meters through the
// admitted observer / admission socket boundary and writes digest-addressed
// results into its separate output staging directory. The coordinator keeps
// the journal key and reserves, verifies, seals, records, publishes and
// transitions the candidate.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/sandbox/cube"
	"go.temporal.io/sdk/activity"
)

// V2VerificationAdmission is the narrow coordinator admission RPC surface the
// verification worker may use. It carries no journal key and no write method
// beyond single-use claim transitions.
type V2VerificationAdmission interface {
	ClaimFirstUse(ctx context.Context, order string, request V2FirstUseRequest) (V2FirstUseClaim, error)
	BeginFirstUse(ctx context.Context, order string, request V2FirstUseRequest) (V2FirstUseClaim, error)
	RecordFirstUse(ctx context.Context, order string, request V2FirstUseRequest) (V2FirstUseClaim, error)
	ClaimMetering(ctx context.Context, order string, request V2FirstUseRequest) (V2FirstUseClaim, error)
	BeginMetering(ctx context.Context, order string, request V2FirstUseRequest) (V2FirstUseClaim, error)
}

var _ V2VerificationAdmission = (*V2AdmissionClient)(nil)

// V2VerificationTrialRequest and V2VerificationTrialResult are the U7 trial
// session hook types. U6 registers a fail-closed placeholder on the same
// verification worker; U7 supplies the real trial session service.
type V2VerificationTrialRequest struct {
	Schema         string `json:"schema"`
	Order          string `json:"order"`
	Candidate      string `json:"candidate,omitempty"`
	Reviewer       string `json:"reviewer,omitempty"`
	Assignment     string `json:"assignment,omitempty"`
	Seed           string `json:"seed,omitempty"`
	JobID          string `json:"job_id,omitempty"`
	Session        string `json:"session,omitempty"`
	ManifestDigest string `json:"manifest_digest,omitempty"`
}

type V2VerificationTrialResult struct {
	Schema         string `json:"schema"`
	Order          string `json:"order"`
	JobID          string `json:"job_id,omitempty"`
	Session        string `json:"session,omitempty"`
	ManifestDigest string `json:"manifest_digest,omitempty"`
	Guest          string `json:"guest,omitempty"`
	ResultDigest   string `json:"result_digest,omitempty"`
	Replayed       bool   `json:"replayed,omitempty"`
	Opened         bool   `json:"opened,omitempty"`
	Configured     bool   `json:"configured,omitempty"`
}

// V2VerificationActivities is the verification worker's complete activity
// surface. It deliberately has no V2Desk or journal handle and exposes only
// filesystem reads of its input mount, writes into its output staging and the
// narrow admission client.
type V2VerificationActivities struct {
	configFile    string
	profileFile   string
	configDigest  string
	profileDigest string
	queue         string
	project       string
	mode          string
	cfg           OrderV2VerificationConfig
	profile       OrderV2Profile

	// ProviderFactory and AdmissionFactory allow unit tests to inject fake
	// Cube and admission peers through the same constructor the worker uses.
	ProviderFactory  func(OrderV2VerificationConfig, *V2CreateGuard) (sandbox.Provider, error)
	AdmissionFactory func(context.Context, OrderV2VerificationConfig) (V2VerificationAdmission, error)
	Now              func() time.Time
	// TrialGuestRunner overrides the production pinned guest-side trial
	// session runner on the verification queue. Nil uses the pinned binary in
	// the disposable guest template.
	TrialGuestRunner V2TrialSessionRunner
}

func defaultV2VerificationProvider(cfg OrderV2VerificationConfig, guard *V2CreateGuard) (sandbox.Provider, error) {
	raw, err := cube.New(cfg.CubeConfig())
	if err != nil {
		return nil, errors.New("V2 verification requires a reachable Cube provider")
	}
	return NewV2GuardedProvider(raw, guard)
}

func defaultV2VerificationAdmission(_ context.Context, cfg OrderV2VerificationConfig) (V2VerificationAdmission, error) {
	client, err := NewV2AdmissionClient(cfg.AdmissionSocket)
	if err != nil {
		return nil, err
	}
	return client, nil
}

// NewV2VerificationActivities validates the dedicated configuration, profile,
// pins and queue at startup. It opens no journal desk and holds no writer key.
func NewV2VerificationActivities(cfg Config) (*V2VerificationActivities, error) {
	role, profile, err := cfg.LoadV2VerificationRole()
	if err != nil {
		return nil, err
	}
	profilePath, err := v2VerificationProfilePath(cfg, role)
	if err != nil {
		return nil, err
	}
	queues, err := cfg.V2Queues()
	if err != nil {
		return nil, err
	}
	a := &V2VerificationActivities{
		configFile: cfg.Orders.V2VerificationConfigFile, profileFile: profilePath,
		configDigest: role.digest(), profileDigest: profile.Digest(),
		queue: queues.Verification, project: role.Project, mode: cfg.Orders.V2Mode,
		cfg: role, profile: profile,
		ProviderFactory: defaultV2VerificationProvider, AdmissionFactory: defaultV2VerificationAdmission,
		Now: func() time.Time { return time.Now().UTC() },
	}
	return a, nil
}

func (a *V2VerificationActivities) now() time.Time {
	if a != nil && a.Now != nil {
		return a.Now().UTC()
	}
	return time.Now().UTC()
}

// reload re-reads and compares the dedicated configuration, profile and pins
// before every run. Any change after startup fails closed.
func (a *V2VerificationActivities) reload() (OrderV2VerificationConfig, OrderV2Profile, OrderV2QualifyPins, error) {
	var zeroCfg OrderV2VerificationConfig
	var zeroProfile OrderV2Profile
	var zeroPins OrderV2QualifyPins
	if a == nil || a.configFile == "" || a.profileFile == "" {
		return zeroCfg, zeroProfile, zeroPins, errors.New("V2 verification worker configuration source is not configured")
	}
	role, err := LoadOrderV2VerificationConfig(a.configFile)
	if err != nil {
		return zeroCfg, zeroProfile, zeroPins, err
	}
	if role.digest() != a.configDigest {
		return zeroCfg, zeroProfile, zeroPins, errors.New("V2 verification configuration changed after startup")
	}
	if a.project != "" && role.Project != a.project {
		return zeroCfg, zeroProfile, zeroPins, errors.New("V2 verification project changed after startup")
	}
	if a.queue != "" && role.Queue != a.queue {
		return zeroCfg, zeroProfile, zeroPins, errors.New("V2 verification queue changed after startup")
	}
	profile, err := LoadOrderV2Profile(a.profileFile)
	if err != nil {
		return zeroCfg, zeroProfile, zeroPins, err
	}
	if profile.Digest() != a.profileDigest {
		return zeroCfg, zeroProfile, zeroPins, errors.New("V2 verification profile changed after startup")
	}
	if role.ProfileFile != "" && filepath.Clean(role.ProfileFile) != a.profileFile {
		return zeroCfg, zeroProfile, zeroPins, errors.New("V2 verification profile source differs from the role configuration")
	}
	if err = validateV2VerificationConfigProfile(role, profile, QueueCheck{queue: a.queue, project: a.project}); err != nil {
		return zeroCfg, zeroProfile, zeroPins, err
	}
	pins, err := v2ProfileQualifyPins(profile)
	if err != nil {
		return zeroCfg, zeroProfile, zeroPins, err
	}
	if err = v2VerificationDir("input_dir", role.InputDir, false); err != nil {
		return zeroCfg, zeroProfile, zeroPins, err
	}
	if err = v2VerificationDir("output_dir", role.OutputDir, true); err != nil {
		return zeroCfg, zeroProfile, zeroPins, err
	}
	if writablePathOverlap(role.InputDir, role.OutputDir) {
		return zeroCfg, zeroProfile, zeroPins, errors.New("V2 verification input and output mounts overlap")
	}
	return role, profile, pins, nil
}

// registerWorker installs only verification activities on the verification
// poller. The trial placeholder keeps the same registration surface for U7.
func (a *V2VerificationActivities) registerWorker(w v2FlowRegistrar) {
	w.RegisterActivityWithOptions(a.V2VerificationQualify, activity.RegisterOptions{Name: "V2VerificationQualify"})
	w.RegisterActivityWithOptions(a.V2VerificationTrial, activity.RegisterOptions{Name: "V2VerificationTrial"})
}

// v2RPCFirstUseAuthority adapts the RPC client to V2CreationAdapter's narrow
// context-free authority interface.
type v2RPCFirstUseAuthority struct {
	ctx       context.Context
	admission V2VerificationAdmission
	orderID   string
}

func (a v2RPCFirstUseAuthority) ClaimFirstUse(order string, request V2FirstUseRequest) (V2FirstUseClaim, error) {
	var claim V2FirstUseClaim
	if a.ctx == nil || a.admission == nil || order != a.orderID {
		return claim, errors.New("V2 verification creation authority is unavailable")
	}
	return a.admission.ClaimFirstUse(a.ctx, order, request)
}

func (a v2RPCFirstUseAuthority) BeginFirstUse(order string, request V2FirstUseRequest) (V2FirstUseClaim, error) {
	var claim V2FirstUseClaim
	if a.ctx == nil || a.admission == nil || order != a.orderID {
		return claim, errors.New("V2 verification creation authority is unavailable")
	}
	return a.admission.BeginFirstUse(a.ctx, order, request)
}

func (a v2RPCFirstUseAuthority) RecordFirstUse(order string, request V2FirstUseRequest) (V2FirstUseClaim, error) {
	var claim V2FirstUseClaim
	if a.ctx == nil || a.admission == nil || order != a.orderID {
		return claim, errors.New("V2 verification creation authority is unavailable")
	}
	return a.admission.RecordFirstUse(a.ctx, order, request)
}

// v2WorkerQualifBackend is the journal-free phase backend. Claims and metering
// go through the narrow admission socket; signed usage is returned to the
// coordinator, which settles it only after verifying the complete evidence.
type v2WorkerQualifBackend struct {
	manifest  OrderV2VerificationManifest
	admission V2VerificationAdmission
	meter     OrderRuntime
	now       func() time.Time
}

func (b v2WorkerQualifBackend) Now() time.Time {
	if b.now != nil {
		return b.now().UTC()
	}
	return time.Now().UTC()
}

func (b v2WorkerQualifBackend) ReservePhase(context.Context, *orderV2QualifPlan, string, v2QualifPhaseFunding) error {
	// The coordinator prepare activity reserved every phase before dispatch.
	return nil
}

func (b v2WorkerQualifBackend) CreateGuest(ctx context.Context, provider sandbox.Provider, guard *V2CreateGuard, plan *orderV2QualifPlan, _ string, funding v2QualifPhaseFunding, spec sandbox.Spec) (sandbox.Sandbox, error) {
	providerGuard, err := v2CreateGuardFor(provider)
	if err != nil || guard == nil || providerGuard != guard || plan.guard != guard {
		return nil, errors.New("V2 verification guest creation needs the worker's guarded provider")
	}
	if b.admission == nil {
		return nil, errors.New("V2 verification admission socket is unavailable")
	}
	request := V2FirstUseRequest{
		EffectID: funding.EffectID, Kind: V2ClaimCreation, Phase: V2PhaseVerification,
		Lease: funding.Lease, Account: b.manifest.Account, Generation: b.manifest.OrderGeneration, At: b.Now(),
	}
	claim, err := b.admission.ClaimFirstUse(ctx, b.manifest.Order, request)
	if err != nil {
		return nil, err
	}
	if claim.Generation != b.manifest.OrderGeneration {
		return nil, fmt.Errorf("V2 verification creation claim belongs to generation %d, expected %d", claim.Generation, b.manifest.OrderGeneration)
	}
	if claim.Status != V2FirstUseClaimed {
		return nil, fmt.Errorf("V2 verification creation claim is %s; reconcile instead of creating a second guest", claim.Status)
	}
	adapter := V2CreationAdapter{
		Provider: provider, Authority: v2RPCFirstUseAuthority{ctx: ctx, admission: b.admission, orderID: b.manifest.Order},
		Guard: guard, Account: b.manifest.Account, Now: b.Now,
	}
	return adapter.Create(ctx, b.manifest.Order, funding.EffectID, V2PhaseVerification, funding.Lease, spec)
}

func (b v2WorkerQualifBackend) MeterPhase(ctx context.Context, plan *orderV2QualifPlan, phase string, funding v2QualifPhaseFunding, sb sandbox.Sandbox, run func(context.Context) error) (OrderUsage, error) {
	var usage OrderUsage
	if b.admission == nil || sb == nil {
		return usage, errors.New("V2 verification metering is unavailable")
	}
	request := V2FirstUseRequest{
		EffectID: funding.EffectID, Kind: V2ClaimMetering, Phase: V2PhaseVerification,
		Lease: funding.Lease, CubeID: sb.ID(), Account: b.manifest.Account,
		Generation: b.manifest.OrderGeneration, At: b.Now(),
	}
	claim, err := b.admission.ClaimMetering(ctx, b.manifest.Order, request)
	if err != nil {
		return usage, fmt.Errorf("%w: %s phase could not claim metering: %v", ErrOrderV2Qualification, phase, err)
	}
	if claim.Generation != b.manifest.OrderGeneration {
		return usage, fmt.Errorf("%w: %s phase metering claim belongs to another generation", ErrOrderV2Qualification, phase)
	}
	if claim.Status != V2FirstUseClaimed {
		return usage, fmt.Errorf("%w: %s phase metering claim is %s; reconcile instead of metering twice", ErrOrderV2Qualification, phase, claim.Status)
	}
	if _, err = b.admission.BeginMetering(ctx, b.manifest.Order, request); err != nil {
		return usage, fmt.Errorf("%w: %s phase could not begin metering: %v", ErrOrderV2Qualification, phase, err)
	}
	usage, err = b.meter.Meter(ctx, sb.ID(), funding.Lease, b.manifest.Meter.Model, funding.Micros, run)
	if err != nil {
		return usage, fmt.Errorf("%w: %s phase meter: %v", ErrOrderV2Qualification, phase, err)
	}
	if len(usage.Reservation.Signature) == 0 || len(usage.Completion.Signature) == 0 {
		return usage, fmt.Errorf("%w: %s phase meter returned no signed final measurement", ErrOrderV2Qualification, phase)
	}
	if err = b.meter.VerifyUsage(usage, sb.ID(), funding.Lease, b.manifest.Meter.Model, funding.Micros); err != nil {
		return usage, fmt.Errorf("%w: %s phase signed usage does not verify: %v", ErrOrderV2Qualification, phase, err)
	}
	return usage, nil
}

func (b v2WorkerQualifBackend) SettlePhase(context.Context, *orderV2QualifPlan, string, v2QualifPhaseFunding, string, OrderUsage) error {
	// Only the coordinator books signed measurements, after verifying outputs.
	return nil
}

// V2VerificationQualify runs the complete qualification in fresh guarded Cube
// guests from the read-only digest input mount and writes its digest-bound
// output into the separate output staging directory.
func (a *V2VerificationActivities) V2VerificationQualify(ctx context.Context, req V2VerificationRequest) (result V2VerificationResult, err error) {
	result = V2VerificationResult{Schema: OrderV2VerificationResultSchema, Order: req.Order, JobID: req.JobID, ManifestDigest: req.ManifestDigest}
	if ctx == nil || ctx.Err() != nil {
		return result, errors.New("V2 verification requires an active context")
	}
	caps, err := V2ActivationCapabilitiesFor(a.mode)
	if err != nil {
		return result, err
	}
	if err = caps.Require(V2CapabilityQualification); err != nil {
		return result, err
	}
	cfg, profile, pins, err := a.reload()
	if err != nil {
		return result, err
	}
	if req.Schema != OrderV2VerificationRequestSchema || !orderName.MatchString(req.Order) || !orderName.MatchString(req.JobID) ||
		!orderV2QualifDigest(req.ManifestDigest) || !orderV2QualifSameJSON(req.Pins, pins) || req.Pins.validate() != nil {
		return result, errors.New("V2 verification request is malformed or does not bind the configured pins")
	}
	if profile.Project != cfg.Project || cfg.Template != pins.Template || cfg.TimeoutSeconds != pins.TimeoutSeconds {
		return result, errors.New("V2 verification configuration differs from its approved pin contract")
	}
	manifest, blobs, err := v2LoadVerificationManifest(cfg.InputDir, &req, pins)
	if err != nil {
		return result, err
	}
	if err = v2ValidateVerificationMeter(manifest.Meter); err != nil {
		return result, err
	}
	input, err := v2ReconstructQualifyInput(manifest, blobs, pins)
	if err != nil {
		return result, err
	}
	expectedEnvironment, err := profile.environmentPins()
	if err != nil {
		return result, err
	}
	if err = v2VerifyEnvironmentPins(input.EnvironmentManifests, expectedEnvironment); err != nil {
		return result, err
	}
	if input.ScopeSeal.Digest != manifest.ScopeDigest || input.Generation != manifest.Generation ||
		input.Revision != manifest.Revision || input.OrderID != manifest.Order ||
		manifest.Generation != max(manifest.OrderGeneration, uint64(1)) {
		return result, errors.New("V2 verification manifest identity differs from the reconstructed input")
	}
	if manifest.JobID != v2QualificationJobID(input.OrderID, input.Generation, input.ScopeSeal.Digest) ||
		manifest.Challenge != v2QualificationChallenge(input.OrderID, input.Generation, input.ScopeSeal.Digest) {
		return result, errors.New("V2 verification manifest job identity or challenge is stale")
	}
	if err = v2ValidateVerificationPhasePlan(manifest, input); err != nil {
		return result, err
	}
	plan, err := orderV2QualifPrepareWorker(&input)
	if err != nil {
		return result, err
	}
	plan.funding = map[string]v2QualifPhaseFunding{}
	for _, phase := range manifest.Phases {
		plan.funding[phase.Phase] = v2QualifPhaseFunding{EffectID: phase.EffectID, Lease: phase.Lease, Micros: phase.Micros}
	}
	plan.challenge = manifest.Challenge
	// A recorded result is a completed job. Return it without creating a fresh
	// guest or charging the project a second time.
	if replayDigest, ok, replayErr := v2ReadOutputResultMarker(cfg.OutputDir, req.JobID, req.Order, req.ManifestDigest); replayErr != nil {
		return result, replayErr
	} else if ok {
		result.ResultDigest = replayDigest
		result.Replayed = true
		return result, nil
	}
	guard := NewV2CreateGuard()
	providerFactory := a.ProviderFactory
	if providerFactory == nil {
		providerFactory = defaultV2VerificationProvider
	}
	provider, err := providerFactory(cfg, guard)
	if err != nil {
		return result, err
	}
	providerGuard, err := v2CreateGuardFor(provider)
	if err != nil || providerGuard != guard {
		return result, errors.New("V2 verification provider is not guarded by this worker")
	}
	plan.guard = guard
	admissionFactory := a.AdmissionFactory
	if admissionFactory == nil {
		admissionFactory = defaultV2VerificationAdmission
	}
	admission, err := admissionFactory(ctx, cfg)
	if err != nil || admission == nil {
		return result, errors.New("V2 verification admission boundary is unavailable")
	}
	meterRuntime := OrderRuntime{
		SocketPath: cfg.ObserverSocket, ObserverKey: ed25519.PublicKey(slices.Clone(manifest.Meter.ObserverKey)),
		PolicyDigest: manifest.Meter.PolicyDigest, TimeoutSeconds: manifest.Meter.TimeoutSeconds,
		Model: manifest.Meter.Model,
	}
	if err = v2ValidateVerificationMeter(manifest.Meter); err != nil {
		return result, err
	}
	backend := v2WorkerQualifBackend{manifest: manifest, admission: admission, meter: meterRuntime, now: a.now}
	exec, err := orderV2QualifExecute(ctx, provider, plan, backend, manifest.Challenge)
	if err != nil {
		return result, err
	}
	if _, err = orderV2QualifCloseConfirmedCleanups(manifest, plan, exec); err != nil {
		return result, err
	}
	output := V2VerificationOutput{
		Schema: OrderV2VerificationOutputSchema, Version: OrderV2VerificationOutputConfigVersion,
		JobID: manifest.JobID, Order: manifest.Order, ManifestDigest: req.ManifestDigest,
		InputDigest: manifest.InputDigest, Challenge: manifest.Challenge,
		PackageDigest: exec.Built.PackageDigest, Pins: manifest.Pins,
		Manifest: maps.Clone(exec.Assembled.Manifest), ProofManifest: maps.Clone(exec.Assembled.ProofManifest),
		Results: slices.Clone(exec.Assembled.Results), Media: slices.Clone(exec.Assembled.Media),
		Phases: exec.Phases, ChangedPaths: slices.Clone(plan.changedPaths),
	}
	output.RawMedia = map[string]string{}
	for criterion, raw := range exec.Assembled.RawMedia {
		output.RawMedia[criterion] = digestOfBytes(raw)
	}
	// Every phase must carry its own signed measurement and confirmed cleanup
	// confirmation; the signed usage is returned for coordinator settlement.
	seenCleanup := map[string]bool{}
	for _, phasePlan := range manifest.Phases {
		phase := phasePlan.Phase
		receipt, ok := exec.Phases[phase]
		if !ok || receipt.CubeID == "" || !receipt.Cleanup || !receipt.Fresh || receipt.Challenge != manifest.Challenge {
			return result, fmt.Errorf("V2 verification phase %q has no bound receipt", phase)
		}
		usage, ok := exec.Usages[phase]
		if !ok || len(usage.Reservation.Signature) == 0 || len(usage.Completion.Signature) == 0 {
			return result, fmt.Errorf("V2 verification phase %q returned no signed measurement", phase)
		}
		if err = meterRuntime.VerifyUsage(usage, receipt.CubeID, phasePlan.Lease, manifest.Meter.Model, phasePlan.Micros); err != nil {
			return result, fmt.Errorf("V2 verification phase %q signed measurement refused: %v", phase, err)
		}
		output.Usage = append(output.Usage, V2VerificationPhaseUsage{
			Phase: phase, EffectID: phasePlan.EffectID, Lease: phasePlan.Lease, CubeID: receipt.CubeID, Usage: usage,
		})
		output.Cleanups = append(output.Cleanups, V2ConfirmedTeardown{
			GuestID: receipt.CubeID, Confirmed: true, At: receipt.EndedAt,
		})
		seenCleanup[receipt.CubeID] = true
	}
	if len(output.Cleanups) != len(manifest.Phases) || len(seenCleanup) != len(manifest.Phases) {
		return result, errors.New("V2 verification cleanup confirmations are incomplete")
	}
	// Write every artifact blob and the result into the separate staging dir.
	for _, data := range exec.Assembled.Attachments {
		if len(data) == 0 || int64(len(data)) > manifest.Limits.MaxBlobBytes {
			return result, errors.New("V2 verification artifact exceeds the output blob limit")
		}
		if err = v2WriteOutputBlob(cfg.OutputDir, digestOfBytes(data), data, manifest.Limits.MaxBlobBytes); err != nil {
			return result, err
		}
	}
	for _, raw := range exec.Assembled.RawMedia {
		if len(raw) == 0 || int64(len(raw)) > manifest.Limits.MaxBlobBytes {
			return result, errors.New("V2 verification private proof exceeds the output blob limit")
		}
		if err = v2WriteOutputBlob(cfg.OutputDir, digestOfBytes(raw), raw, manifest.Limits.MaxBlobBytes); err != nil {
			return result, err
		}
	}
	raw, err := json.Marshal(output)
	if err != nil {
		return result, err
	}
	if int64(len(raw)) > manifest.Limits.MaxResultBytes {
		return result, errors.New("V2 verification result exceeds its limit")
	}
	digest, err := v2WriteOutputResult(cfg.OutputDir, req.JobID, req.Order, req.ManifestDigest, raw)
	if err != nil {
		return result, err
	}
	result.ResultDigest = digest
	return result, nil
}

// ── coordinator qualification activities ────────────────────────────────────

const (
	OrderV2VerificationOutputConfigVersion = 1
	orderV2VerificationPreparedSchema      = "esf/order/verification/prepared/v2"
)

type V2FlowQualifPrepared struct {
	Schema         string                `json:"schema"`
	Order          string                `json:"order"`
	JobID          string                `json:"job_id"`
	ManifestDigest string                `json:"manifest_digest"`
	Configured     bool                  `json:"configured,omitempty"`
	Request        V2VerificationRequest `json:"request"`
}

type V2FlowQualifRecordRequest struct {
	Schema         string `json:"schema"`
	Order          string `json:"order"`
	JobID          string `json:"job_id"`
	ManifestDigest string `json:"manifest_digest"`
	ResultDigest   string `json:"result_digest"`
}

// v2RequireVerificationCutover refuses qualification before any reservation,
// materialization or guest creation while the project opening balance is
// missing, invalid or reconciled against a different account.
func v2RequireVerificationCutover(desk *V2Desk) error {
	status, err := desk.CutoverStatus()
	if err != nil {
		return fmt.Errorf("V2 qualification cutover is unavailable: %w", err)
	}
	if !status.Valid || !status.Bound {
		return fmt.Errorf("V2 qualification requires a valid bound cutover (state %s)", status.State)
	}
	return nil
}

// V2FlowQualifPrepare is the coordinator prepare/reserve activity. It derives
// the complete digest-bound input, reserves every phase's verification ceiling
// and first-use right capacity, materializes the read-only input mount, writes
// the sealed job manifest and records the job before dispatch.
func (a *V2FlowActivities) V2FlowQualifPrepare(ctx context.Context, req V2FlowSealRequest) (V2FlowQualifPrepared, error) {
	result := V2FlowQualifPrepared{Schema: orderV2VerificationPreparedSchema, Order: req.Order}
	if a == nil || a.Desk == nil {
		return result, errV2FlowUnavailable
	}
	if !orderName.MatchString(req.Order) || ctx == nil || ctx.Err() != nil {
		return result, errV2FlowUnavailable
	}
	desk := a.Desk
	caps, err := desk.ActivationCapabilities()
	if err != nil {
		return result, err
	}
	if err = caps.Require(V2CapabilityQualification); err != nil {
		return result, err
	}
	if err = v2RequireVerificationCutover(desk); err != nil {
		return result, err
	}
	order, _, err := desk.Load(req.Order)
	if err != nil {
		return result, err
	}
	if order.Stage != V2StageRunning || order.Hold != "" {
		return result, errors.New("V2 qualification prepare requires a running, unheld order")
	}
	input, err := desk.BuildOrderV2QualifyInput(req.Order)
	if err != nil {
		return result, err
	}
	plan, err := desk.orderV2QualifPrepare(&input)
	if err != nil {
		return result, err
	}
	policy, err := desk.BudgetPolicy()
	if err != nil {
		return result, err
	}
	plan.policy = policy
	policy.Account = plan.policy.Account
	inputDir := strings.TrimSpace(desk.cfg.Orders.V2VerificationInputDir)
	outputDir := strings.TrimSpace(desk.cfg.Orders.V2VerificationOutputDir)
	if err = v2VerificationDir("input_dir", inputDir, true); err != nil {
		return result, err
	}
	if err = v2VerificationDir("output_dir", outputDir, false); err != nil {
		return result, err
	}
	if writablePathOverlap(inputDir, outputDir) {
		return result, errors.New("V2 verification input and output directories overlap")
	}
	jobID := v2QualificationJobID(input.OrderID, input.Generation, input.ScopeSeal.Digest)
	if !orderName.MatchString(jobID) {
		return result, errors.New("V2 qualification job id is invalid")
	}
	challenge := v2QualificationChallenge(input.OrderID, input.Generation, input.ScopeSeal.Digest)
	// Reserve every phase before writing or dispatching anything. Replaying
	// the same deterministic job reuses the recorded reservations.
	micros, err := desk.v2QualifReservationMicros(plan, policy)
	if err != nil {
		return result, err
	}
	phases := make([]V2VerificationPhasePlan, 0, len(input.Scope.Phases))
	for _, phase := range input.Scope.Phases {
		if !slices.Contains(v2Phases, V2PhaseVerification) || !v2PhaseKnown(phase) {
			return result, errors.New("V2 qualification scope names an invalid phase")
		}
		funding := V2VerificationPhasePlan{
			Phase: phase, EffectID: v2QualificationPhaseEffect(jobID, phase),
			Lease: v2QualificationPhaseLease(jobID, phase), Micros: micros,
		}
		if _, err = desk.Reserve(V2ReserveRequest{
			Order: req.Order, EffectID: funding.EffectID, Phase: V2PhaseVerification, Lease: funding.Lease,
			Account: policy.Account, Principal: "coordinator", Micros: funding.Micros, At: desk.Now(),
		}); err != nil {
			return result, fmt.Errorf("V2 qualification prepare cannot reserve %s: %w", phase, err)
		}
		phases = append(phases, funding)
	}
	request, manifest, err := desk.v2MaterializeVerificationInput(inputDir, &input, plan, jobID, challenge, policy, order.Generation, order.Created)
	if err != nil {
		return result, err
	}
	record := V2VerificationJobRecord{
		JobID: jobID, Order: req.Order, Revision: input.Revision, Generation: input.Generation,
		ScopeDigest: input.ScopeSeal.Digest, InputDigest: orderV2QualifyInputDigest(input),
		ManifestDigest: request.ManifestDigest, Challenge: challenge, Phases: phases, At: desk.Now(),
	}
	if record.ScopeDigest == "" || manifest.InputDigest != record.InputDigest {
		return result, errors.New("V2 qualification manifest input digest differs")
	}
	if _, err = desk.v2RecordVerificationJob(record, desk.Now()); err != nil {
		return result, err
	}
	result.JobID = jobID
	result.ManifestDigest = request.ManifestDigest
	result.Configured = true
	result.Request = request
	return result, nil
}

func v2PhaseKnown(phase string) bool {
	return phase == evidence.OrderV2PhaseBuilder || phase == evidence.OrderV2PhaseTarget ||
		phase == evidence.OrderV2PhaseVerifier || phase == evidence.OrderV2PhaseCapture
}

// V2FlowQualifRecord is the coordinator verify/import/seal/record/publish
// activity. It verifies the worker's observations, pins, digests, phases,
// cleanup confirmations and signed usage, imports the output into immutable V2
// blobs, seals the candidate with the journal key, records candidate evidence,
// publishes the candidate and commits the Verified stage transition. Any
// missing, failed, tampered, stale, unmeasured or uncleaned result fences
// without booking spend or publishing a candidate.
func (a *V2FlowActivities) V2FlowQualifRecord(ctx context.Context, req V2FlowQualifRecordRequest) (V2FlowSealResult, error) {
	result := V2FlowSealResult{Order: req.Order}
	if a == nil || a.Desk == nil {
		return result, errV2FlowUnavailable
	}
	desk := a.Desk
	if ctx == nil || ctx.Err() != nil || req.Schema != orderV2VerificationPreparedSchema ||
		!orderName.MatchString(req.Order) || !orderName.MatchString(req.JobID) ||
		!orderV2QualifDigest(req.ManifestDigest) || !orderV2QualifDigest(req.ResultDigest) {
		return result, errors.New("V2 qualification record request is invalid")
	}
	caps, err := desk.ActivationCapabilities()
	if err != nil {
		return result, err
	}
	if err = caps.Require(V2CapabilityQualification); err != nil {
		return result, err
	}
	if err = v2RequireVerificationCutover(desk); err != nil {
		return result, err
	}
	order, _, err := desk.Load(req.Order)
	if err != nil {
		return result, err
	}
	if order.Stage == V2StageVerified {
		// A replay after a completed record returns the recorded candidate
		// only for the same recorded job and verified result blob.
		current, ok, currentErr := order.CurrentCandidate()
		if currentErr != nil || !ok || current.Digest == "" || order.Hold != "" {
			return result, errors.New("V2 verified order has no current candidate for replay")
		}
		jobRecord, jobErr := desk.loadVerificationJob(req.Order, req.JobID)
		if jobErr != nil || jobRecord.ManifestDigest != req.ManifestDigest {
			return result, errors.New("V2 qualification record replay does not name the recorded job")
		}
		outputDir := strings.TrimSpace(desk.cfg.Orders.V2VerificationOutputDir)
		raw, readErr := v2ReadOutputBlob(outputDir, req.ResultDigest, 64<<20)
		if readErr != nil {
			return result, errors.New("V2 qualification record replay output is missing or tampered")
		}
		var output V2VerificationOutput
		if err = decodeOrder(raw, &output); err != nil || output.Schema != OrderV2VerificationOutputSchema ||
			output.Order != req.Order || output.JobID != req.JobID || output.ManifestDigest != req.ManifestDigest {
			return result, errors.New("V2 qualification record replay output does not bind the job")
		}
		result.Configured, result.Ready, result.Candidate = true, true, current.Digest
		return result, nil
	}
	if order.Stage != V2StageRunning || order.Hold != "" {
		return result, errors.New("V2 qualification record requires a running, unheld order")
	}
	profile, err := desk.V2Profile()
	if err != nil {
		return result, err
	}
	pins, err := v2ProfileQualifyPins(profile)
	if err != nil {
		return result, err
	}
	input, err := desk.BuildOrderV2QualifyInput(req.Order)
	if err != nil {
		return result, err
	}
	if input.OrderID != req.Order || input.ScopeSeal.Digest == "" {
		return result, errors.New("V2 qualification input no longer matches the order")
	}
	jobID := v2QualificationJobID(input.OrderID, input.Generation, input.ScopeSeal.Digest)
	if jobID != req.JobID {
		return result, errors.New("V2 qualification record job id is stale")
	}
	challenge := v2QualificationChallenge(input.OrderID, input.Generation, input.ScopeSeal.Digest)
	jobRecord, err := desk.loadVerificationJob(req.Order, req.JobID)
	if err != nil {
		return result, err
	}
	if jobRecord.ManifestDigest != req.ManifestDigest || jobRecord.InputDigest != orderV2QualifyInputDigest(input) ||
		jobRecord.ScopeDigest != input.ScopeSeal.Digest || jobRecord.Generation != input.Generation ||
		jobRecord.Revision != input.Revision || jobRecord.Challenge != challenge {
		return result, errors.New("V2 recorded qualification job differs from the current authorization")
	}
	plan, err := desk.orderV2QualifPrepare(&input)
	if err != nil {
		return result, err
	}
	policy, err := desk.BudgetPolicy()
	if err != nil {
		return result, err
	}
	plan.policy = policy
	expectedManifest, expectedBlobs, err := desk.v2BuildVerificationManifest(&input, plan, jobID, challenge, policy, order.Generation, order.Created)
	_ = expectedBlobs
	if err != nil {
		return result, err
	}
	expectedRaw, err := json.Marshal(expectedManifest)
	if err != nil {
		return result, err
	}
	if digestOfBytes(expectedRaw) != req.ManifestDigest {
		return result, errors.New("V2 qualification manifest differs from the current derived input")
	}
	if len(jobRecord.Phases) != len(expectedManifest.Phases) || !orderV2QualifSameJSON(jobRecord.Phases, expectedManifest.Phases) {
		return result, errors.New("V2 recorded job phases differ from the derived manifest")
	}
	if err = v2ValidateVerificationMeter(expectedManifest.Meter); err != nil {
		return result, err
	}
	rt := desk.policy.Runtime
	if expectedManifest.Meter.PolicyDigest != rt.PolicyDigest || !bytes.Equal(expectedManifest.Meter.ObserverKey, rt.ObserverKey) ||
		expectedManifest.Meter.Model != rt.Model || expectedManifest.Meter.TimeoutSeconds != rt.TimeoutSeconds {
		return result, errors.New("V2 qualification meter binding differs from the coordinator policy")
	}
	var inputDir, outputDir string
	inputDir = strings.TrimSpace(desk.cfg.Orders.V2VerificationInputDir)
	outputDir = strings.TrimSpace(desk.cfg.Orders.V2VerificationOutputDir)
	if err = v2VerificationDir("input_dir", inputDir, false); err != nil {
		return result, err
	}
	if err = v2VerificationDir("output_dir", outputDir, false); err != nil {
		return result, err
	}
	// Verify the sealed job manifest written into the input mount.
	jobPath := filepath.Join(inputDir, orderV2VerificationJobDir, req.JobID+".json")
	jobInfo, err := os.Lstat(jobPath)
	if err != nil || !jobInfo.Mode().IsRegular() {
		return result, errors.New("V2 sealed job manifest is missing or not a regular file")
	}
	jobRaw, err := os.ReadFile(jobPath)
	if err != nil {
		return result, errors.New("V2 sealed job manifest is missing")
	}
	var job OrderV2VerificationJob
	if err = decodeOrder(jobRaw, &job); err != nil || job.Schema != OrderV2VerificationJobSchema ||
		job.Version != OrderV2VerificationJobVersion || job.JobID != req.JobID || job.Order != req.Order ||
		job.ManifestDigest != req.ManifestDigest || !ed25519.Verify(desk.journal.pub, []byte(OrderV2VerificationDomain+job.ManifestDigest), job.Signature) {
		return result, errors.New("V2 sealed job manifest does not verify")
	}
	outputRaw, err := v2ReadOutputBlob(outputDir, req.ResultDigest, expectedManifest.Limits.MaxResultBytes)
	if err != nil {
		return result, errors.New("V2 verification output is missing or tampered")
	}
	var output V2VerificationOutput
	if err = decodeOrder(outputRaw, &output); err != nil || output.Schema != OrderV2VerificationOutputSchema ||
		output.Version != OrderV2VerificationOutputConfigVersion || output.JobID != req.JobID ||
		output.Order != req.Order || output.ManifestDigest != req.ManifestDigest ||
		output.InputDigest != expectedManifest.InputDigest || output.Challenge != challenge ||
		!orderV2QualifSameJSON(output.Pins, pins) || !orderV2QualifDigest(output.PackageDigest) {
		return result, errors.New("V2 verification output does not bind the job manifest")
	}
	loadArtifact := func(digest string) ([]byte, error) {
		if !orderV2QualifDigest(digest) {
			return nil, errors.New("V2 verification artifact digest is invalid")
		}
		data, readErr := v2ReadOutputBlob(outputDir, digest, expectedManifest.Limits.MaxBlobBytes)
		if readErr != nil {
			return nil, readErr
		}
		return data, nil
	}
	assembled, err := v2VerifyQualificationOutput(plan, &input, output, loadArtifact, expectedManifest.Limits)
	if err != nil {
		return result, err
	}
	// Verify phase receipts, cleanups and signed usage before settling spend.
	phases := output.Phases
	if len(phases) != len(plan.scope.Phases) {
		return result, errors.New("V2 qualification phases are incomplete")
	}
	runs := map[string]orderV2QualifPhaseRun{}
	for _, phase := range plan.scope.Phases {
		receipt, ok := phases[phase]
		if !ok || receipt.Phase != phase || receipt.CubeID == "" || !receipt.Cleanup || !receipt.Fresh ||
			receipt.Outcome != evidence.OrderV2PhasePass || receipt.Challenge != challenge ||
			receipt.ProgramDigest != plan.programs[phase].Digest {
			return result, errors.New("V2 qualification phase receipt is not verified")
		}
		runs[phase] = orderV2QualifPhaseRun{CubeID: receipt.CubeID, Started: receipt.StartedAt, Ended: receipt.EndedAt}
	}
	builderInputDigest := orderV2QualifBuilderInputDigest(&input)
	expectedPhases, err := orderV2QualifPhases(plan, challenge, runs, output.PackageDigest, builderInputDigest)
	if err != nil {
		return result, err
	}
	if !orderV2QualifSameJSON(expectedPhases, phases) {
		return result, errors.New("V2 qualification phase receipts differ from the authorized plan")
	}
	expectedUsage := map[string]V2VerificationPhaseUsage{}
	for _, usage := range output.Usage {
		if _, exists := expectedUsage[usage.Phase]; exists {
			return result, errors.New("V2 qualification usage repeats a phase")
		}
		phasePlan, ok := findV2VerificationPhasePlan(expectedManifest.Phases, usage.Phase)
		if !ok || usage.EffectID != phasePlan.EffectID || usage.Lease != phasePlan.Lease ||
			usage.CubeID != phases[usage.Phase].CubeID {
			return result, errors.New("V2 qualification signed usage does not bind its phase")
		}
		if len(usage.Usage.Reservation.Signature) == 0 || len(usage.Usage.Completion.Signature) == 0 {
			return result, errors.New("V2 qualification phase has no signed final measurement")
		}
		if err = desk.policy.Runtime.VerifyUsage(usage.Usage, usage.CubeID, phasePlan.Lease, expectedManifest.Meter.Model, phasePlan.Micros); err != nil {
			return result, fmt.Errorf("V2 qualification signed usage does not verify: %v", err)
		}
		expectedUsage[usage.Phase] = usage
	}
	if len(expectedUsage) != len(plan.scope.Phases) {
		return result, errors.New("V2 qualification usage is incomplete")
	}
	cleanups := map[string]V2ConfirmedTeardown{}
	for _, cleanup := range output.Cleanups {
		if !cleanup.Confirmed || cleanup.GuestID == "" || cleanup.Session != "" || cleanup.At.IsZero() || cleanup.At.Before(time.Unix(1, 0)) {
			return result, errors.New("V2 qualification cleanup confirmation is invalid")
		}
		if _, exists := cleanups[cleanup.GuestID]; exists {
			return result, errors.New("V2 qualification cleanup repeats a guest")
		}
		cleanups[cleanup.GuestID] = cleanup
	}
	if len(cleanups) != len(plan.scope.Phases) {
		return result, errors.New("V2 qualification cleanup confirmations are incomplete")
	}
	for _, phase := range plan.scope.Phases {
		receipt := phases[phase]
		cleanup, ok := cleanups[receipt.CubeID]
		if !ok || !cleanup.Confirmed || cleanup.GuestID != receipt.CubeID || !cleanup.At.Equal(receipt.EndedAt) {
			return result, errors.New("V2 qualification cleanup is not confirmed for its guest")
		}
	}
	// Seal the candidate with the coordinator journal key and verify offline.
	candidate := evidence.OrderV2Candidate{
		OrderID: plan.orderID, Revision: plan.scope.Revision, ScopeDigest: plan.scopeSeal.Digest,
		Generation: plan.generation, PreviousReceipt: plan.previous, Challenge: challenge,
		Attempts: plan.attemptList(), Reuse: plan.reuse, Repositories: plan.repositories,
		Phases: phases, PackageDigest: assembledPackageDigest(assembled),
		Manifest: assembled.Manifest, ProofManifest: assembled.ProofManifest,
		Results: assembled.Results, Media: assembled.Media, Corrections: plan.correctionIDs(),
		TrialInstructions: digestOfBytes(plan.trialDocument),
	}
	_ = assembled
	candidate.PackageDigest = output.PackageDigest
	seal, err := evidence.SealOrder(evidence.OrderKindCandidateV2, candidate, desk.journal.key)
	if err != nil {
		return result, fmt.Errorf("%w: cannot seal candidate: %v", ErrOrderV2Qualification, err)
	}
	bundle := evidence.OrderV2Bundle{Scope: plan.scopeSeal, Candidate: seal, History: plan.history, Attachments: assembled.Attachments}
	verdict, err := evidence.VerifyOrderV2(bundle, evidence.OrderV2VerifyOptions{PublicKeys: []ed25519.PublicKey{desk.journal.pub}})
	if err != nil {
		return result, fmt.Errorf("%w: sealed candidate does not verify: %v", ErrOrderV2Qualification, err)
	}
	risk, admitted, riskHold := desk.orderV2QualifRisk(plan)
	decision := orderV2QualifDecision(plan, assembled.Results, verdict, risk, admitted, riskHold)
	if !decision.Ready {
		result.Configured = true
		return result, nil
	}
	// Store every exported attachment and private raw media as immutable blobs.
	for name, data := range assembled.Attachments {
		digest, storeErr := desk.StoreBlob(data)
		if storeErr != nil || digest != assembled.Manifest[name] {
			return result, fmt.Errorf("%w: cannot store %s: %v", ErrOrderV2Qualification, name, storeErr)
		}
	}
	for criterion, raw := range assembled.RawMedia {
		digest, storeErr := desk.StoreBlob(raw)
		if storeErr != nil || digest != assembled.ProofManifest[criterion] {
			return result, fmt.Errorf("%w: cannot store raw media %s: %v", ErrOrderV2Qualification, criterion, storeErr)
		}
	}
	candidateBlob, err := desk.StoreBlob(orderJSON(seal))
	if err != nil {
		return result, fmt.Errorf("%w: cannot store sealed candidate: %v", ErrOrderV2Qualification, err)
	}
	ref := OrderV2CandidateRef{
		OrderID: plan.orderID, Revision: plan.scope.Revision, Generation: plan.generation,
		ScopeDigest: plan.scopeSeal.Digest, CandidateDigest: seal.Digest, PackageDigest: output.PackageDigest,
		Challenge: challenge, Manifest: assembled.Manifest, ProofManifest: assembled.ProofManifest,
		CandidateBlob: candidateBlob,
	}
	rawMedia := map[string]string{}
	for criterion := range assembled.RawMedia {
		rawMedia[criterion] = assembled.ProofManifest[criterion]
	}
	record := orderV2QualifRecord{
		Schema: orderV2QualifSchema, Ref: ref, Decision: decision, Results: assembled.Results,
		Phases: phases, Media: assembled.Media, ChangedPaths: slices.Clone(plan.changedPaths), RawMedia: rawMedia,
	}
	recordDigest, err := desk.StoreBlob(orderJSON(record))
	if err != nil {
		return result, fmt.Errorf("%w: cannot store qualification record: %v", ErrOrderV2Qualification, err)
	}
	ref.Record = recordDigest
	// Only verified signed final measurements book actual spend. A failed
	// verifier, missing/tampered usage, unmeasured phase, teardown-only report
	// or unconfirmed cleanup returns before this point with ceilings held.
	for _, phase := range plan.scope.Phases {
		usage := expectedUsage[phase]
		phasePlan, _ := findV2VerificationPhasePlan(expectedManifest.Phases, phase)
		settlement, settleErr := desk.Settle(V2Settlement{
			Order: plan.orderID, EffectID: phasePlan.EffectID, Final: true,
			Usage: &usage.Usage, LeaseToken: phasePlan.Lease, Model: expectedManifest.Meter.Model,
		})
		if settleErr != nil || settlement.Status != V2SettlementSettled {
			return result, fmt.Errorf("%w: qualification %s signed usage did not settle: %v", ErrOrderV2Qualification, phase, settleErr)
		}
	}
	// Publish the candidate, record the signed candidate evidence and commit
	// the stage transition as durable journal events.
	at := desk.Now()
	publishEvent, err := NewV2Event("candidate_publish", "coordinator", desk.policy.Project, at, map[string]string{
		"candidate": seal.Digest, "generation": fmt.Sprint(plan.generation),
	})
	if err != nil {
		return result, err
	}
	if err = publishEvent.WithEventID(v2VerificationEventID("publish", req.JobID, seal.Digest)); err != nil {
		return result, err
	}
	if _, err = desk.PublishCandidate(plan.orderID, publishEvent, V2CandidateRef{
		Digest: seal.Digest, Generation: plan.generation, At: at,
	}); err != nil {
		return result, err
	}
	if _, err = desk.V2RecordCandidate(plan.orderID, plan.scopeSeal, seal); err != nil {
		return result, err
	}
	transitionEvent, err := NewV2Event("qualify", "coordinator", desk.policy.Project, at, map[string]string{
		"candidate": seal.Digest, "job": req.JobID,
	})
	if err != nil {
		return result, err
	}
	if err = transitionEvent.WithEventID(v2VerificationEventID("verified", req.JobID, seal.Digest)); err != nil {
		return result, err
	}
	if _, err = desk.Update(plan.orderID, transitionEvent, func(o *V2Order) (string, error) {
		if o.Stage == V2StageVerified {
			return "verified", nil
		}
		if o.Stage != V2StageRunning || o.Hold != "" {
			return "", errors.New("V2 qualification cannot transition a held or moved order")
		}
		current, ok, currentErr := o.CurrentCandidate()
		if currentErr != nil || !ok || current.Digest != seal.Digest || current.Generation != plan.generation {
			return "", errors.New("V2 qualification candidate is no longer the published subject")
		}
		return "verified", o.Transition(V2StageVerified, "qualification sealed the candidate", transitionEvent)
	}); err != nil {
		return result, err
	}
	result.Configured, result.Ready, result.Candidate = true, true, seal.Digest
	return result, nil
}

func assembledPackageDigest(assembled orderV2QualifAssembled) string {
	if len(assembled.Manifest) == 0 {
		return ""
	}
	return assembled.Manifest["package.bin"]
}

func v2VerificationEventID(action, jobID, candidate string) string {
	return "flow-" + strings.TrimPrefix(digestOf([]string{action, jobID, candidate}), "sha256:")[:48]
}

func findV2VerificationPhasePlan(phases []V2VerificationPhasePlan, phase string) (V2VerificationPhasePlan, bool) {
	for _, item := range phases {
		if item.Phase == phase {
			return item, true
		}
	}
	return V2VerificationPhasePlan{}, false
}

func v2ValidateVerificationMeter(meter V2VerificationMeter) error {
	if !orderV2QualifDigest(meter.PolicyDigest) || len(meter.ObserverKey) != ed25519.PublicKeySize ||
		strings.TrimSpace(meter.Model) == "" || strings.TrimSpace(meter.Model) != meter.Model ||
		len(meter.Model) > 256 || strings.ContainsAny(meter.Model, "\x00\r\n") ||
		meter.TimeoutSeconds < 1 || meter.TimeoutSeconds > 7200 {
		return errors.New("V2 verification meter binding is invalid")
	}
	return nil
}

func v2ValidateVerificationPhasePlan(manifest OrderV2VerificationManifest, input OrderV2QualifyInput) error {
	if len(manifest.Phases) == 0 || len(manifest.Phases) != len(input.Scope.Phases) || len(manifest.Phases) > manifest.Limits.MaxPhases {
		return errors.New("V2 verification phase plan does not match the authorized phases")
	}
	seen := map[string]bool{}
	for index, phase := range manifest.Phases {
		if !v2PhaseKnown(phase.Phase) || phase.Phase != input.Scope.Phases[index] || seen[phase.Phase] ||
			!v2EffectIDShape.MatchString(phase.EffectID) || strings.TrimSpace(phase.Lease) == "" ||
			strings.TrimSpace(phase.Lease) != phase.Lease || len(phase.Lease) > 256 || phase.Micros <= 0 ||
			phase.EffectID != v2QualificationPhaseEffect(manifest.JobID, phase.Phase) ||
			phase.Lease != v2QualificationPhaseLease(manifest.JobID, phase.Phase) {
			return errors.New("V2 verification phase plan is invalid or misbound")
		}
		seen[phase.Phase] = true
	}
	return nil
}

// orderV2QualifCloseConfirmedCleanups is a defensive check used by the worker
// before writing a result; the full core has already closed every guest.
func orderV2QualifCloseConfirmedCleanups(manifest OrderV2VerificationManifest, plan *orderV2QualifPlan, exec orderV2QualifExecution) (bool, error) {
	if len(exec.Phases) != len(manifest.Phases) || len(exec.Usages) != len(manifest.Phases) {
		return false, errors.New("V2 verification phases are incomplete")
	}
	for _, phase := range manifest.Phases {
		receipt, ok := exec.Phases[phase.Phase]
		if !ok || !receipt.Cleanup || !receipt.Fresh || receipt.CubeID == "" {
			return false, fmt.Errorf("V2 verification phase %q cleanup is unconfirmed", phase.Phase)
		}
	}
	return true, nil
}

// v2VerifyQualificationOutput independently reconstructs the builder output and
// observations from digest-addressed artifacts and re-runs the strict evidence
// assembly on the coordinator side.
func v2VerifyQualificationOutput(plan *orderV2QualifPlan, input *OrderV2QualifyInput, output V2VerificationOutput, load func(string) ([]byte, error), limits OrderV2VerificationLimits) (orderV2QualifAssembled, error) {
	if output.Schema != OrderV2VerificationOutputSchema || output.Version != OrderV2VerificationOutputConfigVersion ||
		len(output.Manifest) == 0 || len(output.Manifest) > limits.MaxBlobs || len(output.Results) != len(plan.scope.Obligations) ||
		!orderV2QualifSameJSON(output.ChangedPaths, plan.changedPaths) || output.PackageDigest == "" ||
		!orderV2QualifDigest(output.PackageDigest) || output.Pins.validate() != nil ||
		!orderV2QualifSameJSON(output.Pins, input.Pins) {
		return orderV2QualifAssembled{}, errors.New("V2 verification output shape is invalid")
	}
	built := orderV2QualifBuilt{PackageDigest: output.PackageDigest, Documents: map[string][]byte{}}
	packageData, err := load(output.PackageDigest)
	if err != nil || digestOfBytes(packageData) != output.PackageDigest || output.Manifest["package.bin"] != output.PackageDigest {
		return orderV2QualifAssembled{}, errors.New("V2 verification package bytes are missing or tampered")
	}
	built.Package = packageData
	for _, name := range orderV2QualifBuilderDocuments {
		digest, ok := output.Manifest[name]
		if !ok {
			return orderV2QualifAssembled{}, fmt.Errorf("V2 verification builder document %q is missing", name)
		}
		data, loadErr := load(digest)
		if loadErr != nil || digestOfBytes(data) != digest {
			return orderV2QualifAssembled{}, fmt.Errorf("V2 verification builder document %q is tampered", name)
		}
		if docErr := orderV2QualifDocument(name, data); docErr != nil {
			return orderV2QualifAssembled{}, docErr
		}
		built.Documents[name] = data
	}
	built.InputDigest = orderV2QualifBuilderInputDigest(input)
	if output.InputDigest != orderV2QualifyInputDigest(*input) {
		return orderV2QualifAssembled{}, errors.New("V2 verification input digest differs from the derived input")
	}
	targetCube := ""
	if receipt, ok := output.Phases[evidence.OrderV2PhaseTarget]; ok {
		targetCube = receipt.CubeID
	}
	if targetCube == "" {
		return orderV2QualifAssembled{}, errors.New("V2 verification output has no target guest")
	}
	results := map[string]evidence.OrderV2Result{}
	for _, result := range output.Results {
		if _, exists := results[result.ID]; exists {
			return orderV2QualifAssembled{}, errors.New("V2 verification results repeat a criterion")
		}
		results[result.ID] = result
	}
	mediaByID := map[string]evidence.OrderV2MediaBinding{}
	for _, media := range output.Media {
		if _, exists := mediaByID[media.ID]; exists {
			return orderV2QualifAssembled{}, errors.New("V2 verification media bindings repeat an identity")
		}
		mediaByID[media.ID] = media
	}
	observed := map[string]orderV2QualifSeen{}
	for _, obligation := range plan.scope.Obligations {
		check := plan.scope.Checks[obligation.Check]
		if check.Family == evidence.OrderV2FamilyManual {
			continue
		}
		result, ok := results[obligation.ID]
		if !ok {
			return orderV2QualifAssembled{}, fmt.Errorf("V2 verification result %q is missing", obligation.ID)
		}
		switch {
		case result.Status == evidence.OrderV2StatusMissing:
			if result.Actual != "" || result.Unit != "" || result.RawProofDigest != "" || result.Proof != "" || result.MediaRef != "" {
				return orderV2QualifAssembled{}, fmt.Errorf("V2 verification missing result %q carries observation data", obligation.ID)
			}
			continue
		case result.Status == evidence.OrderV2StatusInconclusive && result.RawProofDigest == "":
			if result.Actual != "" || result.Unit != "" || result.Proof != "" || result.MediaRef != "" {
				return orderV2QualifAssembled{}, fmt.Errorf("V2 verification inconclusive result %q carries unbound data", obligation.ID)
			}
			observed[obligation.ID] = orderV2QualifSeen{ID: obligation.ID, Check: obligation.Check, Status: evidence.OrderV2StatusInconclusive}
			continue
		}
		if !orderV2QualifDigest(result.RawProofDigest) || result.Check != obligation.Check {
			return orderV2QualifAssembled{}, fmt.Errorf("V2 verification result %q is unbound", obligation.ID)
		}
		rawProof, loadErr := load(result.RawProofDigest)
		if loadErr != nil || digestOfBytes(rawProof) != result.RawProofDigest {
			return orderV2QualifAssembled{}, fmt.Errorf("V2 verification raw proof %q is missing or tampered", obligation.ID)
		}
		fixtureName := evidence.OrderV2FixtureName(obligation.ID)
		fixtureDigest, ok := output.Manifest[fixtureName]
		if !ok || !orderV2QualifDigest(fixtureDigest) {
			return orderV2QualifAssembled{}, fmt.Errorf("V2 verification fixture %q is missing", obligation.ID)
		}
		fixture, loadErr := load(fixtureDigest)
		if loadErr != nil || digestOfBytes(fixture) != fixtureDigest {
			return orderV2QualifAssembled{}, fmt.Errorf("V2 verification fixture %q is tampered", obligation.ID)
		}
		row := orderV2QualifSeen{
			ID: obligation.ID, Check: obligation.Check, Status: result.Status,
			Actual: result.Actual, Unit: result.Unit, Fixture: fixture, RawProof: rawProof,
		}
		switch check.Family {
		case evidence.OrderV2FamilyProgrammatic:
			if result.Proof != evidence.OrderV2ProofName(obligation.ID) || output.Manifest[result.Proof] != result.RawProofDigest {
				return orderV2QualifAssembled{}, fmt.Errorf("V2 verification proof %q is unbound", obligation.ID)
			}
			row.Proof = rawProof
		case evidence.OrderV2FamilyVisible:
			mediaID := "media-" + obligation.ID
			media, ok := mediaByID[mediaID]
			if !ok || result.MediaRef != mediaID || !orderV2QualifDigest(media.SanitizedDigest) ||
				media.Derivative != evidence.OrderV2MediaName(obligation.ID, "png") || media.Redactions < 1 {
				return orderV2QualifAssembled{}, fmt.Errorf("V2 verification media %q is unbound", obligation.ID)
			}
			if output.Manifest[media.Derivative] != media.SanitizedDigest || output.RawMedia[obligation.ID] != result.RawProofDigest {
				return orderV2QualifAssembled{}, fmt.Errorf("V2 verification media %q digests differ", obligation.ID)
			}
			derivative, loadErr := load(media.SanitizedDigest)
			if loadErr != nil || digestOfBytes(derivative) != media.SanitizedDigest {
				return orderV2QualifAssembled{}, fmt.Errorf("V2 verification media derivative %q is missing or tampered", obligation.ID)
			}
			row.Media = &orderV2QualifMedia{ID: mediaID, Derivative: media.Derivative, Sanitized: derivative, Redactions: media.Redactions}
		default:
			return orderV2QualifAssembled{}, fmt.Errorf("V2 verification observation %q has an unsupported family", obligation.ID)
		}
		observed[obligation.ID] = row
	}
	assembled, err := orderV2QualifAssemble(plan, built, output.Challenge, targetCube, observed)
	if err != nil {
		return orderV2QualifAssembled{}, err
	}
	if !orderV2QualifSameJSON(assembled.Manifest, output.Manifest) ||
		!orderV2QualifSameJSON(assembled.ProofManifest, output.ProofManifest) ||
		!orderV2QualifSameJSON(assembled.Results, output.Results) ||
		!orderV2QualifSameJSON(assembled.Media, output.Media) {
		return orderV2QualifAssembled{}, errors.New("V2 verification output differs from the re-assembled evidence")
	}
	expectedRaw := map[string]string{}
	for criterion, raw := range assembled.RawMedia {
		expectedRaw[criterion] = digestOfBytes(raw)
	}
	if len(expectedRaw) != 0 || len(output.RawMedia) != 0 {
		if !orderV2QualifSameJSON(expectedRaw, output.RawMedia) {
			return orderV2QualifAssembled{}, errors.New("V2 verification private media map differs from the assembled evidence")
		}
	}
	// Every re-assembled attachment must be present in output staging with its
	// exact digest; no missing or substituted artifact can be sealed.
	for name, data := range assembled.Attachments {
		digest := assembled.Manifest[name]
		if digestOfBytes(data) != digest {
			return orderV2QualifAssembled{}, fmt.Errorf("V2 verification attachment %q is unbound", name)
		}
		loaded, loadErr := load(digest)
		if loadErr != nil || !bytes.Equal(loaded, data) {
			return orderV2QualifAssembled{}, fmt.Errorf("V2 verification attachment %q is missing or tampered", name)
		}
	}
	for criterion, raw := range assembled.RawMedia {
		digest := assembled.ProofManifest[criterion]
		loaded, loadErr := load(digest)
		if loadErr != nil || !bytes.Equal(loaded, raw) {
			return orderV2QualifAssembled{}, fmt.Errorf("V2 verification raw media %q is missing or tampered", criterion)
		}
	}
	return assembled, nil
}
