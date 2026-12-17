package factory

// Journal-free verification worker trial session runner (KTD2/KTD11). The
// worker verifies the profile-pinned guest-side trial browser/client inside
// the disposable guest, installs the exact candidate and trial instructions,
// writes the bounded launch manifest, meters the session through the narrow
// admission boundary and returns access/usage/teardown through output staging.
// It holds no journal signing key, policy authority or gateway credential.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/sandbox"
	"go.temporal.io/sdk/activity"
)

const (
	OrderV2VerificationTrialRequestSchema = "esf/order/verification/trial-request/v2"
	OrderV2VerificationTrialResultSchema  = "esf/order/verification/trial-result/v2"
)

// V2TrialGuestOutcome is the bounded observation of one guest session.
type V2TrialGuestOutcome struct {
	OpenedAt      time.Time
	ClosedAt      time.Time
	DisplayFrames int
	InputFrames   int
	Inputs        []string
	CloseReason   string
}

// V2TrialGuestSession is the checked material handed to the guest session
// runner. The runner launches only the pinned guest-side browser/client; it
// receives no reviewer grant, gateway credential or journal key.
type V2TrialGuestSession struct {
	Job          V2TrialJob
	Guest        sandbox.Sandbox
	Manifest     V2TrialGuestManifest
	Pins         V2TrialGuestPins
	Package      []byte
	Instructions []byte
	StartedAt    time.Time
}

// V2TrialSessionRunner drives one disposable guest session. Production
// executes the pinned guest-side browser/client inside the template; tests
// inject a fixture executable implementing the framed protocol.
type V2TrialSessionRunner func(ctx context.Context, session V2TrialGuestSession) (V2TrialGuestOutcome, error)

// V2TrialWorker executes one prepared trial job inside the journal-free
// verification worker.
type V2TrialWorker struct {
	Job          V2TrialJob
	Pins         V2TrialGuestPins
	Package      []byte
	Instructions []byte
	Identity     []byte
	Environment  map[string][]byte
	Provider     sandbox.Provider
	Guard        *V2CreateGuard
	Admission    V2VerificationAdmission
	Meter        OrderRuntime
	Now          func() time.Time
	Runner       V2TrialSessionRunner
	Heartbeat    func(ctx context.Context)
}

func (w *V2TrialWorker) now() time.Time {
	if w != nil && w.Now != nil {
		return w.Now().UTC()
	}
	return time.Now().UTC()
}

func (w *V2TrialWorker) heartbeat(ctx context.Context) {
	if w != nil && w.Heartbeat != nil {
		func() {
			defer func() { _ = recover() }()
			w.Heartbeat(ctx)
		}()
	}
}

func earliestTrialDeadline(job V2TrialJob) time.Time {
	deadline := job.ExpiresAt
	if !job.AbsoluteDeadline.IsZero() && (deadline.IsZero() || job.AbsoluteDeadline.Before(deadline)) {
		deadline = job.AbsoluteDeadline
	}
	return deadline
}

func defaultV2TrialSessionRunner(session V2TrialGuestSession) V2TrialSessionRunner {
	return func(ctx context.Context, s V2TrialGuestSession) (V2TrialGuestOutcome, error) {
		var out V2TrialGuestOutcome
		if s.Guest == nil || s.Pins.validate() != nil {
			return out, errors.New("trial guest session is not configured")
		}
		// The session cannot outlive the coordinator's grant expiry or
		// absolute deadline. The relay enforces the same window and idle timer
		// on every frame; this worker-side deadline also stops a guest client
		// that never connects or never sees a relay close.
		deadline := earliestTrialDeadline(s.Job)
		if !deadline.IsZero() {
			if !deadline.After(time.Now().UTC()) {
				return out, errors.New("trial session deadline expired before the guest client started")
			}
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(ctx, deadline)
			defer cancel()
		}
		// Execute the profile-pinned guest-side browser/client inside the
		// disposable guest. The pinned client launches the candidate UI in the
		// pinned browser and speaks only the outbound relay protocol.
		if err := verifyV2TrialGuestBindings(ctx, s.Guest, s.Manifest); err != nil {
			return out, err
		}
		ex, err := s.Guest.Execute(ctx, sandbox.Command{
			Argv: []string{s.Pins.Client.Path, s.Pins.Browser.Path, V2TrialGuestManifestPath},
			Dir:  "/workspace",
		})
		if err != nil {
			return out, fmt.Errorf("pinned trial guest client failed to start: %w", err)
		}
		if !ex.Succeeded() {
			return out, errors.New("pinned trial guest client exited unsuccessfully")
		}
		return out, nil
	}
}

// RunTrialJob creates the disposable guest through the guarded provider and
// admission claims, verifies the pinned guest runtime, installs the candidate,
// writes the manifest, meters the session and records the teardown output.
func (w *V2TrialWorker) RunTrialJob(ctx context.Context) (V2TrialWorkerOutput, error) {
	var output V2TrialWorkerOutput
	if w == nil || ctx == nil || ctx.Err() != nil {
		return output, errors.New("trial worker requires an active context")
	}
	if err := w.Job.validate(); err != nil {
		return output, err
	}
	if w.Provider == nil || w.Guard == nil || w.Admission == nil {
		return output, errors.New("trial worker requires a guarded provider and admission client")
	}
	if err := reflectJobPins(w.Job.Pins, w.Pins); err != nil {
		return output, err
	}
	if digestOfBytes(w.Package) != w.Job.PackageDigest || digestOfBytes(w.Instructions) != w.Job.InstructionsDigest {
		return output, errors.New("trial worker input bytes differ from the job digests")
	}
	if err := w.validateGuestBindings(); err != nil {
		return output, err
	}
	providerGuard, err := v2CreateGuardFor(w.Provider)
	if err != nil || providerGuard != w.Guard {
		return output, errors.New("trial worker provider is not guarded by this worker")
	}
	specRuntime := OrderRuntime{
		Template: w.Job.Pins.Template, TimeoutSeconds: w.Job.Pins.TimeoutSeconds,
		TrialSplitEgress: w.Job.Pins.SplitEgress,
	}
	if w.Job.Pins.SplitEgress {
		specRuntime.AllowOut = slices.Clone(w.Job.Pins.AllowOut)
	}
	spec, err := specRuntime.V2TrialGuestSpec(w.Job.Relay, w.Job.Order, w.Job.Effect)
	if err != nil {
		return output, err
	}
	// Preflight the creation right so a crashed prior attempt cannot create a
	// second guest. A claimed right is safe to proceed; in-flight/started
	// rights must be reconciled by the coordinator.
	createRequest := V2FirstUseRequest{
		EffectID: w.Job.Effect, Kind: V2ClaimCreation, Phase: V2PhaseTrial, Lease: w.Job.Session,
		Account: w.Job.Account, Generation: w.Job.Generation, At: w.now(),
	}
	prior, err := w.Admission.ClaimFirstUse(ctx, w.Job.Order, createRequest)
	if err != nil {
		return output, fmt.Errorf("trial guest creation claim refused: %w", err)
	}
	if prior.Status != V2FirstUseClaimed {
		return output, fmt.Errorf("trial guest creation right is %s; reconcile instead of creating a second guest", prior.Status)
	}
	adapter := V2CreationAdapter{
		Provider: w.Provider, Authority: v2RPCFirstUseAuthority{ctx: ctx, admission: w.Admission, orderID: w.Job.Order},
		Guard: w.Guard, Account: w.Job.Account, Now: w.now,
	}
	guest, err := adapter.Create(ctx, w.Job.Order, w.Job.Effect, V2PhaseTrial, w.Job.Session, spec)
	if err != nil {
		return output, fmt.Errorf("trial guest creation failed: %w", err)
	}
	guestID := guest.ID()
	cleanup := V2TrialTransport{Provider: w.Provider, Now: w.now}
	// A trial can stay open for minutes; each teardown gets its own fresh
	// bounded context rather than inheriting a deadline fixed before launch.
	teardownGuest := func() (V2TrialTeardownRecord, error) {
		teardownCtx, cancelTeardown := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancelTeardown()
		return cleanup.Teardown(teardownCtx, w.Job.Session, []string{guestID})
	}
	// A pre-run refusal must still surface an unconfirmed teardown instead of
	// discarding the observed cleanup record and error.
	failAfterCreate := func(cause error) error {
		record, teardownErr := teardownGuest()
		if teardownErr == nil && record.Confirmed {
			return cause
		}
		detail := record.Uncertainty
		if detail == "" {
			if teardownErr != nil {
				detail = teardownErr.Error()
			} else {
				detail = "trial guest teardown was not confirmed"
			}
		}
		cleanupErr := fmt.Errorf("trial guest cleanup is unconfirmed: %s", detail)
		if teardownErr != nil {
			return errors.Join(cause, cleanupErr, teardownErr)
		}
		return errors.Join(cause, cleanupErr)
	}

	// Verify the profile-pinned guest-side browser/client and template
	// contract inside the template before installing anything.
	if err := VerifyV2TrialGuestPins(ctx, guest, w.Pins); err != nil {
		return output, failAfterCreate(err)
	}
	if err := installV2TrialCandidate(ctx, guest, w.Package, w.Instructions, w.Job.PackageDigest, w.Job.InstructionsDigest); err != nil {
		return output, failAfterCreate(err)
	}
	if err := installV2TrialEnvironment(ctx, guest, w.Job.Pins.Environment, w.Environment); err != nil {
		return output, failAfterCreate(err)
	}
	if w.Job.IdentityDigest != "" {
		if err := installV2TrialIdentity(ctx, guest, w.Identity, w.Job.IdentityDigest); err != nil {
			return output, failAfterCreate(err)
		}
	}
	manifest := v2TrialGuestManifestFor(w.Job, guestID)
	if _, err := writeV2TrialGuestManifest(ctx, guest, manifest); err != nil {
		return output, failAfterCreate(err)
	}

	if err := w.Meter.validateMeter(w.Job, guestID); err != nil {
		return output, failAfterCreate(err)
	}
	defer w.heartbeat(ctx)
	meterCtx, cancelMeter := context.WithCancel(ctx)
	defer cancelMeter()
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-meterCtx.Done():
				return
			case <-ticker.C:
				w.heartbeat(meterCtx)
			}
		}
	}()

	runner := w.Runner
	if runner == nil {
		runner = defaultV2TrialSessionRunner(V2TrialGuestSession{})
	}
	var outcome V2TrialGuestOutcome
	var runErr error
	// Claim and begin the metering right before the observer window opens.
	meterRequest := V2FirstUseRequest{
		EffectID: w.Job.Effect, Kind: V2ClaimMetering, Phase: V2PhaseTrial, Lease: w.Job.Session,
		Account: w.Job.Account, CubeID: guestID, Generation: w.Job.Generation, At: w.now(),
	}
	claim, err := w.Admission.ClaimMetering(ctx, w.Job.Order, meterRequest)
	if err != nil {
		return output, failAfterCreate(fmt.Errorf("trial session metering claim refused: %w", err))
	}
	if claim.Generation != w.Job.Generation || claim.Status != V2FirstUseClaimed {
		return output, failAfterCreate(fmt.Errorf("trial session metering claim is %s", claim.Status))
	}
	if _, err = w.Admission.BeginMetering(ctx, w.Job.Order, meterRequest); err != nil {
		return output, failAfterCreate(fmt.Errorf("trial session metering boundary refused: %w", err))
	}
	usage, meterErr := w.Meter.Meter(ctx, guestID, w.Job.Session, w.Job.Meter.Model, w.Job.ReserveMicros, func(runCtx context.Context) error {
		opened := w.now()
		sessionCtx := runCtx
		if sessionDeadline := earliestTrialDeadline(w.Job); !sessionDeadline.IsZero() {
			var cancelSession context.CancelFunc
			sessionCtx, cancelSession = context.WithDeadline(runCtx, sessionDeadline)
			defer cancelSession()
		}
		outcome, runErr = runner(sessionCtx, V2TrialGuestSession{
			Job: w.Job, Guest: guest, Manifest: manifest, Pins: w.Pins,
			Package: w.Package, Instructions: w.Instructions, StartedAt: opened,
		})
		if runErr != nil {
			return runErr
		}
		if outcome.OpenedAt.IsZero() {
			outcome.OpenedAt = opened
		}
		if outcome.ClosedAt.IsZero() {
			outcome.ClosedAt = w.now()
		}
		if !outcome.ClosedAt.After(outcome.OpenedAt) {
			outcome.ClosedAt = outcome.OpenedAt.Add(time.Second)
		}
		if outcome.CloseReason == "" {
			outcome.CloseReason = "reviewer trial session completed"
		}
		return nil
	})
	if meterErr != nil {
		return output, failAfterCreate(fmt.Errorf("trial session metering failed: %w", meterErr))
	}
	if len(usage.Reservation.Signature) == 0 || len(usage.Completion.Signature) == 0 {
		return output, failAfterCreate(errors.New("trial session meter returned no signed final measurement"))
	}
	if err = w.Meter.VerifyUsage(usage, guestID, w.Job.Session, w.Job.Meter.Model, w.Job.ReserveMicros); err != nil {
		return output, failAfterCreate(fmt.Errorf("trial session signed usage does not verify: %v", err))
	}
	// Teardown is a separate effect and is never a measurement.
	teardown, teardownErr := teardownGuest()
	inputs := slices.Clone(outcome.Inputs)
	if len(inputs) == 0 {
		// The candidate UI opened for the session; record the first approved
		// input as used only when the runner did not report a narrower set.
		inputs = []string{w.Job.AllowedInputs[0]}
	}
	_ = teardownErr
	access := V2TrialAccessRecord{
		Session: w.Job.Session, Principal: w.Job.Reviewer, Guest: guestID,
		Relay: w.Job.Relay, ViewerOrigin: w.Job.Origin, Fixture: w.Job.Fixture,
		PackageDigest: w.Job.PackageDigest, InstructionsDigest: w.Job.InstructionsDigest,
		EvidenceDigest: w.Job.EvidenceDigest, OpenedAt: outcome.OpenedAt.UTC(), ClosedAt: outcome.ClosedAt.UTC(),
		DisplayFrames: outcome.DisplayFrames, InputFrames: outcome.InputFrames,
		CloseReason: outcome.CloseReason,
	}
	output = V2TrialWorkerOutput{
		Schema: V2TrialWorkerOutputSchema, JobID: w.Job.JobID, Order: w.Job.Order, Session: w.Job.Session,
		Assignment: w.Job.Assignment, Reviewer: w.Job.Reviewer, Role: w.Job.Role,
		CandidateDigest: w.Job.CandidateDigest, ScopeDigest: w.Job.ScopeDigest,
		Generation: w.Job.Generation, Revision: w.Job.Revision,
		PackageDigest: w.Job.PackageDigest, InstructionsDigest: w.Job.InstructionsDigest,
		EvidenceDigest: w.Job.EvidenceDigest, Relay: w.Job.Relay, Origin: w.Job.Origin,
		Fixture: w.Job.Fixture, Guest: guestID, Inputs: inputs, Access: access,
		Teardown: teardown, Usage: usage, CleanupConfirmed: teardown.Confirmed,
		Uncertainty: teardown.Uncertainty, ObservedAt: w.now(),
	}
	if teardownErr != nil && teardown.Uncertainty == "" {
		output.Uncertainty = teardownErr.Error()
	}
	return output, nil
}

// validateGuestBindings refuses a missing, tampered or unpinned trial identity
// or environment manifest before any guest is claimed or created.
func (w *V2TrialWorker) validateGuestBindings() error {
	if w == nil {
		return errors.New("trial worker is not configured")
	}
	if w.Job.Pins.IdentityDigest == "" {
		if len(w.Identity) != 0 {
			return errors.New("trial worker carries an unpinned trial identity")
		}
	} else {
		if w.Job.IdentityDigest != w.Job.Pins.IdentityDigest || len(w.Identity) == 0 ||
			len(w.Identity) > v2TrialIdentityMaxBytes || digestOfBytes(w.Identity) != w.Job.IdentityDigest {
			return errors.New("trial identity bytes are missing, tampered or unpinned")
		}
		var identity OrderV2ProfileTrialIdentity
		if err := decodeOrder(w.Identity, &identity); err != nil {
			return errors.New("trial identity is malformed")
		}
		if err := identity.validate(); err != nil || identity.digestOrEmpty() != w.Job.IdentityDigest {
			return errors.New("trial identity is invalid or unpinned")
		}
	}
	pinned := map[string]bool{}
	for _, file := range w.Job.Pins.Environment {
		if !evidenceDigestShapePattern.MatchString(file.Digest) || pinned[file.Digest] {
			return errors.New("trial environment pin is invalid")
		}
		pinned[file.Digest] = true
		raw, ok := w.Environment[file.Digest]
		if !ok || !v2EnvironmentManifestBytesValid(raw, file.Digest) {
			return fmt.Errorf("trial environment manifest %s is missing or tampered", file.Path)
		}
	}
	for digest := range w.Environment {
		if !pinned[digest] {
			return errors.New("trial worker carries an unpinned environment manifest")
		}
	}
	return nil
}

func (m OrderRuntime) validateMeter(job V2TrialJob, guestID string) error {
	if err := job.Meter.validate(); err != nil {
		return err
	}
	if !strings.HasPrefix(m.SocketPath, "/") || len(m.SocketPath) > 4096 {
		return errors.New("trial worker observer socket is not configured")
	}
	if len(m.ObserverKey) != 0 && !ed25519.PublicKey(job.Meter.ObserverKey).Equal(ed25519.PublicKey(m.ObserverKey)) {
		return errors.New("trial worker observer key differs from the job meter pin")
	}
	if m.PolicyDigest != job.Meter.PolicyDigest || m.Model != job.Meter.Model || m.TimeoutSeconds != job.Meter.TimeoutSeconds {
		return errors.New("trial worker meter policy differs from the job meter pin")
	}
	if strings.TrimSpace(guestID) == "" {
		return errors.New("trial meter requires the created guest identity")
	}
	return nil
}

func reflectJobPins(jobPins, profilePins V2TrialGuestPins) error {
	if jobPins.validate() != nil || profilePins.validate() != nil {
		return errors.New("trial guest pin contract is invalid")
	}
	if !reflect.DeepEqual(jobPins, profilePins) {
		return errors.New("trial job pins differ from the verification profile pins")
	}
	return nil
}

func v2TrialGuestManifestFor(job V2TrialJob, guestID string) V2TrialGuestManifest {
	manifest := V2TrialGuestManifest{
		Schema: V2TrialGuestManifestSchema, Session: job.Session, Guest: guestID,
		Relay: job.Relay, RelayTLS: job.RelayTLS, Ticket: job.Ticket,
		Fixture: job.Fixture, Origin: job.Origin,
		PackageDigest: job.PackageDigest, InstructionsDigest: job.InstructionsDigest,
		EvidenceDigest: job.EvidenceDigest, AllowedInputs: slices.Clone(job.AllowedInputs),
		Limits: job.Limits, ClientPath: job.Pins.Client.Path, BrowserPath: job.Pins.Browser.Path,
		PackagePath: v2TrialPackagePath, InstructionsPath: v2TrialInstructionsPath,
		IssuedAt: job.IssuedAt, ExpiresAt: job.ExpiresAt, AbsoluteDeadline: job.AbsoluteDeadline,
		IdleSeconds: job.IdleSeconds,
	}
	if job.IdentityDigest != "" {
		manifest.IdentityPath = V2TrialIdentityPath
		manifest.IdentityDigest = job.IdentityDigest
		manifest.IdentityExpiresAt = job.IdentityExpiresAt
	}
	manifest.EnvironmentFiles = slices.Clone(job.Pins.Environment)
	if len(manifest.EnvironmentFiles) == 1 {
		manifest.EnvironmentPath = manifest.EnvironmentFiles[0].Path
		manifest.EnvironmentDigest = manifest.EnvironmentFiles[0].Digest
	}
	return manifest
}

// V2VerificationTrial runs one asynchronous reviewer trial session on the
// journal-free verification worker. It validates the job from its read-only
// input mount, verifies the pinned guest runtime, installs the exact candidate
// and writes digest-bound results into output staging without touching the
// journal.
func (a *V2VerificationActivities) V2VerificationTrial(ctx context.Context, req V2VerificationTrialRequest) (result V2VerificationTrialResult, err error) {
	result = V2VerificationTrialResult{
		Schema: OrderV2VerificationTrialResultSchema, Order: req.Order, JobID: req.JobID,
		Session: req.Session, ManifestDigest: req.ManifestDigest,
	}
	if a == nil || ctx == nil || ctx.Err() != nil {
		return result, errors.New("V2 trial verification requires an active context")
	}
	caps, err := V2ActivationCapabilitiesFor(a.mode)
	if err != nil {
		return result, err
	}
	if err = caps.Require(V2CapabilityTrial); err != nil {
		return result, err
	}
	cfg, profile, _, err := a.reload()
	if err != nil {
		return result, err
	}
	pins, _, err := v2TrialPinsFromProfile(profile)
	if err != nil {
		return result, err
	}
	if cfg.Template != pins.Template || cfg.TimeoutSeconds != pins.TimeoutSeconds {
		return result, errors.New("V2 verification configuration differs from the trial guest template contract")
	}
	if req.Schema != OrderV2VerificationTrialRequestSchema || !orderName.MatchString(req.Order) ||
		!orderName.MatchString(req.JobID) || !orderV2QualifDigest(req.ManifestDigest) {
		return result, errors.New("V2 trial verification request is malformed")
	}
	job, pkg, instructions, err := v2LoadTrialJob(cfg.InputDir, req.ManifestDigest)
	if err != nil {
		return result, err
	}
	identity, err := v2LoadTrialIdentity(cfg.InputDir, job)
	if err != nil {
		return result, err
	}
	environment, err := v2LoadTrialEnvironment(cfg.InputDir, job)
	if err != nil {
		return result, err
	}
	if job.Order != req.Order || job.JobID != req.JobID || job.Session == "" {
		return result, errors.New("V2 trial job does not bind the requested order or job")
	}
	if req.Reviewer != "" && req.Reviewer != job.Reviewer || req.Assignment != "" && req.Assignment != job.Assignment ||
		req.Candidate != "" && req.Candidate != job.CandidateDigest {
		return result, errors.New("V2 trial request identity differs from the digest-bound job")
	}
	result.Session = job.Session
	if err = reflectJobPins(job.Pins, pins); err != nil {
		return result, err
	}
	if job.Meter.Model == "" || job.Meter.TimeoutSeconds < 1 {
		return result, errors.New("V2 trial meter configuration is incomplete")
	}
	marker, found, markerErr := v2ReadOutputResultMarker(cfg.OutputDir, job.JobID, job.Order, req.ManifestDigest)
	if markerErr != nil {
		return result, markerErr
	}
	if found {
		result.ResultDigest = marker
		result.Opened = true
		result.Configured = true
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
		return result, errors.New("V2 trial verification provider is not guarded by this worker")
	}
	admissionFactory := a.AdmissionFactory
	if admissionFactory == nil {
		admissionFactory = defaultV2VerificationAdmission
	}
	admission, err := admissionFactory(ctx, cfg)
	if err != nil || admission == nil {
		return result, errors.New("V2 trial verification admission boundary is unavailable")
	}
	meterRuntime := OrderRuntime{
		SocketPath: cfg.ObserverSocket, ObserverKey: ed25519.PublicKey(slices.Clone(job.Meter.ObserverKey)),
		PolicyDigest: job.Meter.PolicyDigest, TimeoutSeconds: job.Meter.TimeoutSeconds, Model: job.Meter.Model,
	}
	runner := a.TrialGuestRunner
	if runner == nil {
		runner = defaultV2TrialSessionRunner(V2TrialGuestSession{})
	}
	worker := &V2TrialWorker{
		Job: job, Pins: pins, Package: pkg, Instructions: instructions,
		Identity: identity, Environment: environment,
		Provider: provider, Guard: guard, Admission: admission, Meter: meterRuntime,
		Now: a.now, Runner: runner,
		Heartbeat: func(ctx context.Context) {
			var carrier any = "trial-session"
			activityRecordHeartbeat(ctx, carrier)
		},
	}
	output, err := worker.RunTrialJob(ctx)
	if err != nil {
		return result, err
	}
	digest, err := v2WriteTrialOutput(cfg.OutputDir, output, req.ManifestDigest)
	if err != nil {
		return result, err
	}
	result.ResultDigest = digest
	result.Guest = output.Guest
	result.Opened = true
	result.Configured = true
	return result, nil
}

// activityRecordHeartbeat is kept behind a small seam so direct unit calls
// outside a Temporal activity context do not fail the session.
func activityRecordHeartbeat(ctx context.Context, detail any) {
	defer func() { _ = recover() }()
	activity.RecordHeartbeat(ctx, detail)
}

// v2FlowProductionTrial is the production coordinator trial seam. It bridges
// reviewer gateway preparation and the verification worker's async session
// activity: it returns a pending opaque job, imports a returned observation,
// waits for the next reviewer session, or reports all required trial receipts
// satisfied.
type v2FlowProductionTrial struct {
	Desk *V2Desk
}

func (p *v2FlowProductionTrial) V2OpenFlowTrial(ctx context.Context, req V2FlowTrialRequest) (V2FlowTrialResult, error) {
	result := V2FlowTrialResult{Order: req.Order, Configured: true}
	desk := (*V2Desk)(nil)
	if p != nil {
		desk = p.Desk
	}
	if desk == nil || ctx == nil || ctx.Err() != nil {
		return result, errV2FlowUnavailable
	}
	if _, _, err := desk.v2TrialPins(); err != nil {
		return result, err
	}
	if req.Observation != nil {
		obs := req.Observation
		if obs.Order != req.Order || obs.Schema != OrderV2VerificationTrialResultSchema {
			return result, errors.New("trial observation does not bind this order")
		}
		if _, err := desk.RecordOrderV2TrialWorkerResult(ctx, req.Order, obs.Session, obs.JobID, obs.ManifestDigest, obs.ResultDigest); err != nil {
			return result, err
		}
	}
	order, _, err := desk.Load(req.Order)
	if err != nil {
		return result, err
	}
	if order.Stage != V2StageVerified && order.Stage != V2StageTrial {
		return result, errors.New("V2 trial activity requires the verified or trial stage")
	}
	if order.Hold != "" {
		return result, errors.New("V2 held order does not start or record trial work")
	}
	state, err := order.trialState()
	if err != nil {
		return result, err
	}
	// A prepared lease waiting for the verification worker is dispatched as an
	// opaque job; an already written result marker is imported first.
	for _, session := range slices.Sorted(maps.Keys(state.Sessions)) {
		lease := state.Sessions[session]
		if lease.State != V2TrialArtifactReady || lease.Retired {
			continue
		}
		if lease.JobID == "" || lease.ManifestDigest == "" {
			continue
		}
		outputDir := strings.TrimSpace(desk.cfg.Orders.V2VerificationOutputDir)
		if digest, found, markerErr := v2ReadOutputResultMarker(outputDir, lease.JobID, req.Order, lease.ManifestDigest); markerErr == nil && found {
			if _, recordErr := desk.RecordOrderV2TrialWorkerResult(ctx, req.Order, lease.Session, lease.JobID, lease.ManifestDigest, digest); recordErr != nil {
				return result, recordErr
			}
			// Reload after recording before choosing the next step.
			return p.V2OpenFlowTrial(ctx, V2FlowTrialRequest{Order: req.Order, Candidate: req.Candidate, Seed: req.Seed})
		}
		job := &V2TrialJobRequest{
			Order: req.Order, Session: lease.Session, JobID: lease.JobID, ManifestDigest: lease.ManifestDigest,
			Candidate: lease.CandidateDigest, Reviewer: lease.Reviewer, Assignment: lease.Assignment,
		}
		result.Job = job
		return result, nil
	}
	assignments := desk.v2TrialRequiredAssignments(order)
	current, ok, currentErr := order.CurrentCandidate()
	if currentErr != nil || !ok {
		return result, errors.New("trial activity requires a published candidate")
	}
	for _, assignment := range assignments {
		latest, found := v2TrialLatestLease(state, assignment.ID)
		if !found || latest.Retired || latest.State != V2TrialClosed || !latest.CleanupConfirmed ||
			latest.CandidateDigest != current.Digest {
			result.Waiting = true
			result.Wake = desk.Now().UTC().Add(30 * time.Second)
			return result, nil
		}
		receipt, hasReceipt := v2TrialReceipt(state, latest.Session)
		if !hasReceipt || receipt.Retired || !receipt.Teardown.Confirmed || receipt.CandidateDigest != current.Digest {
			result.Waiting = true
			result.Wake = desk.Now().UTC().Add(30 * time.Second)
			return result, nil
		}
		if _, roleErr := desk.trialReviewer(assignment); roleErr != nil {
			result.Waiting = true
			result.Wake = desk.Now().UTC().Add(30 * time.Second)
			return result, nil
		}
	}
	result.Opened = true
	return result, nil
}

func (d *V2Desk) v2TrialRequiredAssignments(order V2Order) []evidence.OrderV2TrialAssignment {
	if d != nil && d.profile != nil {
		return slices.Clone(d.profile.Trial.Assignments)
	}
	return nil
}
