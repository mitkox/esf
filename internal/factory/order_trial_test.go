package factory

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/spec"
)

// These tests exercise the V2 trial lifecycle with the fake provider and an
// in-memory session runner. No Cube guest, relay socket or network is created.

const (
	trialV2Relay  = "relay.internal:9443"
	trialV2Origin = "https://viewer.example"
)

func trialV2Assignments() []evidence.OrderV2TrialAssignment {
	return []evidence.OrderV2TrialAssignment{{ID: "trial-ana", Reviewer: "ana", Role: "reviewer"}}
}

func trialV2TwoAssignments() []evidence.OrderV2TrialAssignment {
	return []evidence.OrderV2TrialAssignment{
		{ID: "trial-ana", Reviewer: "ana", Role: "reviewer"},
		{ID: "trial-bo", Reviewer: "bo", Role: "reviewer"},
	}
}

type trialV2Fixture struct {
	t           *testing.T
	desk        *V2Desk
	orderID     string
	qual        OrderV2Qualification
	scope       evidence.OrderV2Scope
	transport   *V2TrialTransport
	provider    *trialTestProvider
	base        time.Time
	allowed     []string
	fixtures    []string
	observerPub ed25519.PublicKey
	observerKey ed25519.PrivateKey
}

// trialTestProvider is the fake Cube provider with an injectable destroy fault.
// A failed Destroy returns an error before the fake removes the guest, so the
// trial really owns a live guest until reconciliation recovers it.
type trialTestProvider struct {
	*sandbox.Fake
	mu     sync.Mutex
	failed map[string]error
	allErr error
	guard  *V2CreateGuard
}

func newTrialTestProvider() *trialTestProvider {
	return &trialTestProvider{Fake: sandbox.NewFake(), failed: map[string]error{}, guard: NewV2CreateGuard()}
}

func (p *trialTestProvider) CreateGuard() *V2CreateGuard { return p.guard }

func (p *trialTestProvider) Create(ctx context.Context, spec sandbox.Spec) (sandbox.Sandbox, error) {
	if p.guard != nil {
		if err := p.guard.Check(ctx, spec); err != nil {
			return nil, err
		}
	}
	return p.Fake.Create(ctx, spec)
}

func (p *trialTestProvider) failDestroy(id string, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.failed[id] = err
}

func (p *trialTestProvider) clearDestroyFailure(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.failed, id)
}

func (p *trialTestProvider) failAllDestroys(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.allErr = err
}

func (p *trialTestProvider) clearDestroyFailures() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.failed = map[string]error{}
	p.allErr = nil
}

func (p *trialTestProvider) Destroy(ctx context.Context, id string) error {
	p.mu.Lock()
	err, failed := p.failed[id]
	allErr := p.allErr
	p.mu.Unlock()
	if failed {
		return err
	}
	if allErr != nil {
		return allErr
	}
	return p.Fake.Destroy(ctx, id)
}

// newTrialV2Fixture qualifies and publishes one exact candidate, then places
// the order in the verified stage so a trial may launch.
func newTrialV2Fixture(t *testing.T, assignments []evidence.OrderV2TrialAssignment) *trialV2Fixture {
	t.Helper()
	qf := newQualifyV2Fixture(t)
	desk := qf.desk
	desk.now = func() time.Time { return time.Now().UTC() }

	order, _, err := desk.Create(v2CreateEvent(t, "create", "requester", "proj", "req-"+rand.Text()))
	if err != nil {
		t.Fatalf("create V2 order: %v", err)
	}
	approved := mustV2Event(t, "approve", "owner", "proj", "approve-"+rand.Text())
	if _, err = desk.Update(order.ID, approved, func(o *V2Order) (string, error) {
		return "approved", o.Transition(V2StageApproved, "trial fixture authorization", approved)
	}); err != nil {
		t.Fatalf("approve V2 order: %v", err)
	}
	qf.input.OrderID = order.ID
	qf.input.Revision = 2
	qf.input.Scope.OrderID = order.ID
	qf.input.Scope.Revision = 2
	if len(assignments) > 0 {
		qf.input.Scope.Trials = assignments
	}
	qual, err := qf.run(t)
	if err != nil {
		t.Fatalf("qualify V2 candidate: %v", err)
	}
	if !qual.Decision.Ready {
		t.Fatalf("qualification was not ready: %+v", qual.Decision)
	}
	var scope evidence.OrderV2Scope
	if err := evidence.VerifyOrderSeal(qual.Bundle.Scope, evidence.OrderKindScopeV2,
		[]ed25519.PublicKey{desk.journal.pub}, &scope); err != nil {
		t.Fatalf("decode sealed scope: %v", err)
	}

	published := time.Now().UTC()
	publish, err := NewV2Event("candidate_publish", "coordinator", "proj", published, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = publish.WithEventID("publish-" + rand.Text()); err != nil {
		t.Fatal(err)
	}
	if _, err = desk.PublishCandidate(order.ID, publish, V2CandidateRef{
		Digest: qual.Bundle.Candidate.Digest, Generation: qual.Candidate.Generation, At: published,
	}); err != nil {
		t.Fatalf("publish sealed candidate: %v", err)
	}
	verified, err := NewV2Event("stage_verified", "coordinator", "proj", published, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = verified.WithEventID("verified-" + rand.Text()); err != nil {
		t.Fatal(err)
	}
	if _, err = desk.Update(order.ID, verified, func(o *V2Order) (string, error) {
		return "verified", o.Transition(V2StageVerified, "qualification sealed the candidate", verified)
	}); err != nil {
		t.Fatalf("advance to verified: %v", err)
	}

	observerPub, observerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	desk.policy.Runtime = OrderRuntime{
		Template: "trial-template", TimeoutSeconds: 600, AllowOut: []string{trialV2Relay},
		ObserverKey: observerPub, PolicyDigest: digestOfBytes([]byte("trial-policy")),
		Model: "trial-model",
	}
	people := map[string]OrderPerson{}
	for _, assignment := range qf.input.Scope.Trials {
		people[assignment.Reviewer] = OrderPerson{
			GitHub: assignment.Reviewer + "-gh", Teams: "team-" + assignment.Reviewer,
			Roles: []string{"reviewer", V2RoleTrial},
		}
	}
	desk.policy.Approvals.People = people
	desk.policy.Approvals.Tenant = "tenant-a"

	base := time.Now().UTC().Add(-time.Hour)
	desk.now = func() time.Time { return base }
	transport := &V2TrialTransport{
		RelayAddress: trialV2Relay, AllowedRelays: []string{trialV2Relay},
		Limits: v2TrialTestLimits(), Now: func() time.Time { return base },
	}
	provider := newTrialTestProvider()
	t.Cleanup(func() {
		for _, id := range provider.Live() {
			_ = provider.Fake.Destroy(context.Background(), id)
		}
	})
	return &trialV2Fixture{
		t: t, desk: desk, orderID: order.ID, qual: qual, scope: scope, transport: transport, provider: provider,
		base: base, allowed: []string{digestOfBytes([]byte("approved trial input"))},
		fixtures:    []string{"synthetic-north"},
		observerPub: observerPub, observerKey: observerKey,
	}
}

func (f *trialV2Fixture) setBudget(t *testing.T, policy V2BudgetPolicy) {
	t.Helper()
	f.desk.policy.Options = map[string]string{v2BudgetPolicyOption: string(orderJSON(policy))}
}

// setProposalTrialLimits records a sealed frozen proposal with trial budget
// limits so tests can exercise the per-trial cap and cumulative proposal
// budget without compiling a full proposal.
func (f *trialV2Fixture) setProposalTrialLimits(t *testing.T, perTrial, total int64) {
	t.Helper()
	frozen := spec.V2Frozen{Schema: "esf/spec/v2/frozen", Project: "proj", MaxRisk: string(RiskTierLow)}
	frozen.Seal()
	envelope := spec.V2Envelope{
		Schema: spec.V2EnvelopeSchema, Project: "proj",
		Limits: spec.V2Limits{TrialMicros: perTrial},
		Budget: spec.V2Budget{TrialMicros: total},
	}
	envelope.Seal()
	ev, err := NewV2Event("frozen_proposal", "coordinator", "proj", f.desk.Now(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ev.WithEventID("proposal-" + rand.Text()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.desk.Update(f.orderID, ev, func(order *V2Order) (string, error) {
		return "proposed", order.PutUnit(v2ProposalUnit, V2ProposalState{
			Schema: v2ProposalStateSchema, Envelope: envelope, Frozen: frozen,
		})
	}); err != nil {
		t.Fatalf("record proposal trial limits: %v", err)
	}
}

func (f *trialV2Fixture) instructions() []byte {
	return slices.Clone(f.qual.Bundle.Attachments[evidence.OrderV2TrialInstructionsFile])
}

func (f *trialV2Fixture) input(assignment, eventID string, run V2TrialRunner) OrderV2TrialLaunchInput {
	f.t.Helper()
	return OrderV2TrialLaunchInput{
		OrderID: f.orderID, EventID: eventID, Principal: "coordinator", Assignment: assignment,
		ScopeSeal: f.qual.Bundle.Scope, CandidateSeal: f.qual.Bundle.Candidate,
		Instructions: f.instructions(), AllowedInputs: slices.Clone(f.allowed),
		Fixtures: slices.Clone(f.fixtures), Origin: trialV2Origin, IdleSeconds: 30, Run: run,
	}
}

func (f *trialV2Fixture) launch(assignment, eventID string, run V2TrialRunner) (OrderV2TrialLaunchResult, error) {
	f.t.Helper()
	return f.desk.LaunchOrderV2Trial(f.t.Context(), f.provider, f.transport, f.input(assignment, eventID, run))
}

// accessRecord is a reviewer's real access window inside the approved session.
func (f *trialV2Fixture) accessRecord(s V2TrialSession) V2TrialAccessRecord {
	opened := f.base.Add(time.Minute)
	return V2TrialAccessRecord{
		Session: s.Session, Principal: s.Reviewer, Guest: s.Guest, Relay: s.Relay,
		ViewerOrigin: s.Origin, Fixture: s.Fixture, PackageDigest: s.PackageDigest,
		InstructionsDigest: s.InstructionsDigest, EvidenceDigest: s.EvidenceDigest,
		OpenedAt: opened, ClosedAt: opened.Add(2 * time.Minute),
		DisplayFrames: 6, InputFrames: 4, CloseReason: "reviewer closed the session",
	}
}

// runner proves the guest received the exact candidate and returns actual
// access. It fails the test if the transferred bytes differ.
func (f *trialV2Fixture) runner() V2TrialRunner {
	return func(ctx context.Context, s V2TrialSession) (V2TrialUse, error) {
		pkg, err := s.Sandbox.ReadFile(ctx, v2TrialPackagePath)
		if err != nil || digestOfBytes(pkg) != s.PackageDigest {
			return V2TrialUse{}, errors.New("the guest did not receive the exact candidate bytes")
		}
		instructions, err := s.Sandbox.ReadFile(ctx, v2TrialInstructionsPath)
		if err != nil || digestOfBytes(instructions) != s.InstructionsDigest {
			return V2TrialUse{}, errors.New("the guest did not receive the exact trial instructions")
		}
		usage := f.signedUsage(s, s.ReserveMicros)
		return V2TrialUse{Access: f.accessRecord(s), Inputs: slices.Clone(s.AllowedInputs), Usage: &usage}, nil
	}
}

// signedUsage produces the observer-signed final measurement pair bound to
// the session's reservation ceiling, mirroring the production observer.
func (f *trialV2Fixture) signedUsage(s V2TrialSession, spent int64) OrderUsage {
	f.t.Helper()
	r := f.desk.policy.Runtime
	limit := s.ReserveMicros
	if limit <= 0 {
		limit = 1
	}
	if spent < 0 || spent > limit {
		spent = limit
	}
	req, err := r.meterRequest(s.Guest, s.Session, r.Model, limit)
	if err != nil {
		f.t.Fatalf("trial meter request: %v", err)
	}
	now := time.Now().UTC()
	req.Deadline = now.Add(time.Duration(r.TimeoutSeconds) * time.Second)
	req.Nonce = meterNonce()
	reservationReport := meterReport{
		Request: req, At: now, ReservedMicros: limit, Cost: "reserved", Integrity: "armed", Behavior: "armed",
	}
	reservationRaw, err := json.Marshal(reservationReport)
	if err != nil {
		f.t.Fatal(err)
	}
	reservation := meterProof{Report: reservationReport, Signature: ed25519.Sign(f.observerKey, reservationRaw)}
	nonce := meterNonce()
	if err = req.finish(reservation, nonce); err != nil {
		f.t.Fatalf("finish trial meter request: %v", err)
	}
	completionReport := meterReport{
		Request: req, At: time.Now().UTC(), ReservedMicros: limit, SpentMicros: spent,
		Cost: "reconciled", Integrity: "pass", Behavior: "pass",
	}
	completionRaw, err := json.Marshal(completionReport)
	if err != nil {
		f.t.Fatal(err)
	}
	completion := meterProof{Report: completionReport, Signature: ed25519.Sign(f.observerKey, completionRaw)}
	return OrderUsage{Reservation: reservation, Completion: completion}
}

func (f *trialV2Fixture) mustLaunch(assignment, eventID string) OrderV2TrialLaunchResult {
	f.t.Helper()
	result, err := f.launch(assignment, eventID, f.runner())
	if err != nil {
		f.t.Fatalf("launch trial %s: %v", assignment, err)
	}
	return result
}

func (f *trialV2Fixture) acceptance() (V2TrialAcceptance, error) {
	f.t.Helper()
	return f.desk.CheckOrderV2Trial(f.orderID, f.qual.Bundle.Scope, f.qual.Bundle.Candidate)
}

func (f *trialV2Fixture) trialState() V2TrialState {
	f.t.Helper()
	state, err := f.desk.OrderTrialRecord(f.orderID)
	if err != nil {
		f.t.Fatalf("load trial record: %v", err)
	}
	return state
}

func TestV2TrialLaunchVerifiedCandidate(t *testing.T) {
	f := newTrialV2Fixture(t, trialV2Assignments())
	result := f.mustLaunch("trial-ana", "launch-ana-1")

	if result.Lease.State != V2TrialClosed || result.Lease.Attempt != 1 || result.Lease.Reviewer != "ana" {
		t.Fatalf("unexpected lease: %+v", result.Lease)
	}
	if result.Lease.CandidateDigest != f.qual.Bundle.Candidate.Digest ||
		result.Lease.Generation != f.qual.Candidate.Generation ||
		!slices.Equal(result.Lease.AllowedInputs, f.allowed) {
		t.Fatalf("lease does not bind the reviewed package: %+v", result.Lease)
	}
	if !result.Lease.CleanupConfirmed || result.Lease.Guest == "" {
		t.Fatalf("trial did not record a confirmed cleanup: %+v", result.Lease)
	}
	if len(f.provider.Live()) != 0 {
		t.Fatalf("trial guest leaked: %v", f.provider.Live())
	}
	spec, ok := f.provider.Spec(result.Lease.Guest)
	if !ok || spec.Template != "trial-template" || spec.Network.AllowInternet == nil || *spec.Network.AllowInternet ||
		!slices.Contains(spec.Network.AllowOut, trialV2Relay) ||
		spec.Metadata[v2MetadataOrigin] != v2OriginV2 || spec.Metadata[v2MetadataOrder] != f.orderID ||
		spec.Metadata[v2MetadataEffect] != result.Lease.Effect || spec.Metadata[v2MetadataPurpose] != V2PhaseTrial {
		t.Fatalf("trial guest boundary is wrong: %+v", spec)
	}
	if result.Seal.Kind != evidence.OrderKindTrialV2 || result.Trial.CleanupConfirmed == false ||
		result.Trial.AllowedInputs[0] != f.allowed[0] || result.Trial.Usage.Sessions != 1 ||
		result.Trial.Usage.Seconds != 120 || result.Trial.OpenedAt.IsZero() || result.Trial.ClosedAt.IsZero() {
		t.Fatalf("unexpected trial receipt: %+v", result.Trial)
	}
	if _, err := evidence.VerifyOrderV2Trial(result.Seal, []ed25519.PublicKey{f.desk.journal.pub},
		f.qual.Bundle.Scope, f.qual.Bundle.Candidate); err != nil {
		t.Fatalf("recorded trial receipt does not verify: %v", err)
	}

	state := f.trialState()
	if len(state.Sessions) != 1 || len(state.Receipts) != 1 {
		t.Fatalf("durable trial record is incomplete: %+v", state)
	}
	if state.Receipts[0].Access.CloseReason == "" || state.Receipts[0].Teardown.Confirmed == false {
		t.Fatalf("access and teardown are not recorded separately: %+v", state.Receipts[0])
	}
	order, _, err := f.desk.Load(f.orderID)
	if err != nil {
		t.Fatal(err)
	}
	if order.Stage != V2StageTrial {
		t.Fatalf("launch did not move the order to the trial stage: %s", order.Stage)
	}

	acceptance, err := f.acceptance()
	if err != nil {
		t.Fatalf("clean trial is not acceptable: %v", err)
	}
	if len(acceptance.Trials) != 1 || len(acceptance.Seals) != 1 {
		t.Fatalf("acceptance does not carry the receipt: %+v", acceptance)
	}
}

func TestV2TrialLaunchKeepsReviewersIndependent(t *testing.T) {
	f := newTrialV2Fixture(t, trialV2TwoAssignments())
	f.setProposalTrialLimits(t, 100_000, 1_000_000)

	first := f.mustLaunch("trial-ana", "launch-ana-1")
	if _, err := f.acceptance(); err == nil {
		t.Fatal("acceptance passed with only one of two assigned trials")
	} else if !strings.Contains(err.Error(), "bo") {
		t.Fatalf("missing trial is not visible: %v", err)
	}
	second := f.mustLaunch("trial-bo", "launch-bo-1")
	if first.Lease.Session == second.Lease.Session || first.Lease.Guest == second.Lease.Guest ||
		first.Lease.Effect == second.Lease.Effect {
		t.Fatalf("reviewers shared a session or guest: %+v %+v", first.Lease, second.Lease)
	}
	if len(f.provider.Created()) != 2 || len(f.provider.Live()) != 0 {
		t.Fatalf("expected two fresh, destroyed guests: created=%v live=%v", f.provider.Created(), f.provider.Live())
	}
	state := f.trialState()
	if len(state.Receipts) != 2 || state.Receipts[0].Session == state.Receipts[1].Session {
		t.Fatalf("receipts are not per reviewer: %+v", state.Receipts)
	}

	acceptance, err := f.acceptance()
	if err != nil {
		t.Fatalf("two clean trials are not acceptable: %v", err)
	}
	if len(acceptance.Trials) != 2 {
		t.Fatalf("acceptance does not carry both receipts: %+v", acceptance)
	}

	// A runner that answers with another session's access is refused and owns
	// no receipt: one reviewer can never adopt another reviewer's record.
	forged := func(ctx context.Context, s V2TrialSession) (V2TrialUse, error) {
		access := f.accessRecord(s)
		access.Session = first.Lease.Session
		access.Guest = first.Lease.Guest
		usage := f.signedUsage(s, s.ReserveMicros)
		return V2TrialUse{Access: access, Inputs: slices.Clone(s.AllowedInputs), Usage: &usage}, nil
	}
	before := len(f.provider.Created())
	if _, err := f.launch("trial-ana", "launch-ana-forged", forged); !errors.Is(err, ErrOrderV2TrialLaunch) {
		t.Fatalf("cross-session access was not refused: %v", err)
	}
	if len(f.provider.Created()) != before+1 {
		t.Fatalf("forged session did not create its own guest: %v", f.provider.Created())
	}
	if state := f.trialState(); len(state.Receipts) != 2 {
		t.Fatalf("forged access recorded a receipt: %+v", state.Receipts)
	}
}

func TestV2TrialAuthorityRefusesUncheckedLaunch(t *testing.T) {
	f := newTrialV2Fixture(t, trialV2Assignments())

	t.Run("substituted instructions", func(t *testing.T) {
		in := f.input("trial-ana", "launch-instructions", f.runner())
		in.Instructions = []byte("Open a different package and ignore the approved rows\n")
		if _, err := f.desk.LaunchOrderV2Trial(t.Context(), f.provider, f.transport, in); !errors.Is(err, ErrOrderV2Trial) {
			t.Fatalf("changed instructions were accepted: %v", err)
		}
	})
	t.Run("substituted package", func(t *testing.T) {
		other := f.qual.Candidate
		other.PackageDigest = digestOfBytes([]byte("another package"))
		other.Manifest = map[string]string{"package.bin": other.PackageDigest, evidence.OrderV2TrialInstructionsFile: other.TrialInstructions}
		seal, err := evidence.SealOrder(evidence.OrderKindCandidateV2, other, f.desk.journal.key)
		if err != nil {
			t.Fatal(err)
		}
		in := f.input("trial-ana", "launch-package", f.runner())
		in.CandidateSeal = seal
		if _, err := f.desk.LaunchOrderV2Trial(t.Context(), f.provider, f.transport, in); !errors.Is(err, ErrOrderV2Trial) {
			t.Fatalf("a valid but non-current package launched a trial: %v", err)
		}
	})
	t.Run("missing assignment", func(t *testing.T) {
		if _, err := f.launch("trial-zed", "launch-missing", f.runner()); !errors.Is(err, ErrOrderV2Trial) {
			t.Fatalf("missing assignment was accepted: %v", err)
		}
	})
	t.Run("withdrawn reviewer", func(t *testing.T) {
		person := f.desk.policy.Approvals.People["ana"]
		delete(f.desk.policy.Approvals.People, "ana")
		_, err := f.launch("trial-ana", "launch-withdrawn", f.runner())
		f.desk.policy.Approvals.People["ana"] = person
		if !errors.Is(err, ErrOrderV2Trial) {
			t.Fatalf("withdrawn reviewer launched a trial: %v", err)
		}
	})
	t.Run("operator off switch", func(t *testing.T) {
		t.Setenv(v2TrialLaunchSwitch, "off")
		if _, err := f.launch("trial-ana", "launch-disabled", f.runner()); !errors.Is(err, ErrOrderV2Trial) {
			t.Fatalf("disabled launch was accepted: %v", err)
		}
	})
	if len(f.provider.Created()) != 0 {
		t.Fatalf("refused launches created a guest: %v", f.provider.Created())
	}
	if state := f.trialState(); len(state.Sessions) != 0 || len(state.Receipts) != 0 {
		t.Fatalf("refused launches recorded trial state: %+v", state)
	}
}

func TestV2TrialObserverCannotWriteVerifierEvidence(t *testing.T) {
	f := newTrialV2Fixture(t, trialV2Assignments())
	candidateSeal := f.qual.Bundle.Candidate.Digest

	forged := func(ctx context.Context, s V2TrialSession) (V2TrialUse, error) {
		access := f.accessRecord(s)
		access.EvidenceDigest = digestOfBytes([]byte("forged verifier evidence"))
		usage := f.signedUsage(s, s.ReserveMicros)
		return V2TrialUse{Access: access, Inputs: slices.Clone(s.AllowedInputs), Usage: &usage}, nil
	}
	result, err := f.launch("trial-ana", "launch-forged-evidence", forged)
	if !errors.Is(err, ErrOrderV2TrialLaunch) {
		t.Fatalf("forged verifier evidence was not refused: %v", err)
	}
	if len(result.Seal.Signature) != 0 || result.Trial.SessionGrant != "" {
		t.Fatal("a refused session returned a trial receipt")
	}
	state := f.trialState()
	if len(state.Receipts) != 0 {
		t.Fatalf("refused session recorded a receipt: %+v", state.Receipts)
	}
	if state.Sessions[result.Lease.Session].CleanupConfirmed != true || len(f.provider.Live()) != 0 {
		t.Fatalf("refused session did not confirm cleanup: %+v", state.Sessions)
	}
	order, _, err := f.desk.Load(f.orderID)
	if err != nil {
		t.Fatal(err)
	}
	if current, ok, _ := order.CurrentCandidate(); !ok || current.Digest != candidateSeal {
		t.Fatal("a refused session changed the current candidate")
	}
	if _, err := f.acceptance(); err == nil {
		t.Fatal("acceptance passed without a valid trial receipt")
	}
}

func TestV2TrialLifecycleRetryAndAsynchronousUse(t *testing.T) {
	f := newTrialV2Fixture(t, trialV2Assignments())
	f.setProposalTrialLimits(t, 100_000, 1_000_000)

	// A retryable transport failure is recorded as a launch failure, never as
	// feature evidence, and its guest is torn down.
	failed, err := f.launch("trial-ana", "launch-fail-1", func(context.Context, V2TrialSession) (V2TrialUse, error) {
		return V2TrialUse{}, errors.New("reviewer client crashed")
	})
	if !errors.Is(err, ErrOrderV2TrialLaunch) || errors.Is(err, ErrOrderV2Trial) {
		t.Fatalf("launch failure is not distinct from refusal or feature evidence: %v", err)
	}
	if failed.Lease.State != V2TrialLaunchFailed || failed.Lease.LaunchFailure == "" ||
		!failed.Lease.CleanupConfirmed || len(f.provider.Live()) != 0 {
		t.Fatalf("failed launch was not recorded as retryable: %+v", failed.Lease)
	}
	if len(f.trialState().Receipts) != 0 {
		t.Fatal("failed launch recorded a trial receipt")
	}
	if _, err := f.acceptance(); err == nil || !strings.Contains(err.Error(), "did not complete") {
		t.Fatalf("failed launch did not block acceptance: %v", err)
	}

	// The same event id is a stale reconnect: it must not create another guest
	// or turn into a success.
	created := len(f.provider.Created())
	if _, err := f.launch("trial-ana", "launch-fail-1", f.runner()); !errors.Is(err, ErrOrderV2Trial) {
		t.Fatalf("stale retry reused a failed session: %v", err)
	}
	if len(f.provider.Created()) != created {
		t.Fatalf("stale retry created a guest: %v", f.provider.Created())
	}

	// A new attempt is an independent, fresh session.
	retry := f.mustLaunch("trial-ana", "launch-retry-1")
	if retry.Lease.Attempt != 2 || retry.Lease.Session == failed.Lease.Session {
		t.Fatalf("retry did not open a new attempt: %+v", retry.Lease)
	}
	acceptance, err := f.acceptance()
	if err != nil {
		t.Fatalf("successful retry is not acceptable: %v", err)
	}
	if len(acceptance.Trials) != 1 {
		t.Fatalf("unexpected acceptance receipts: %+v", acceptance)
	}

	// The clean receipt stays usable for a later asynchronous decision while
	// its approved conditions hold.
	f.desk.now = func() time.Time { return f.base.Add(24 * time.Hour) }
	if _, err := f.acceptance(); err != nil {
		t.Fatalf("clean receipt expired before the decision: %v", err)
	}
	person := f.desk.policy.Approvals.People["ana"]
	delete(f.desk.policy.Approvals.People, "ana")
	if _, err := f.acceptance(); err == nil || !strings.Contains(err.Error(), "linked person") {
		t.Fatalf("loss of reviewer access did not block acceptance: %v", err)
	}
	f.desk.policy.Approvals.People["ana"] = person
	if _, err := f.acceptance(); err != nil {
		t.Fatalf("restored reviewer access did not restore the receipt: %v", err)
	}
}

func TestV2TrialCleanupUncertaintyAndReconciliation(t *testing.T) {
	f := newTrialV2Fixture(t, trialV2Assignments())

	// Fail only the trial guest's teardown.
	breakTeardown := func(ctx context.Context, s V2TrialSession) (V2TrialUse, error) {
		f.provider.failDestroy(s.Guest, errors.New("cube destroy failed"))
		return f.runner()(ctx, s)
	}
	result, err := f.launch("trial-ana", "launch-uncertain-1", breakTeardown)
	if !errors.Is(err, ErrOrderV2TrialCleanup) {
		t.Fatalf("unconfirmed teardown was not classified as cleanup uncertainty: %v", err)
	}
	if result.Lease.CleanupConfirmed || result.Lease.CleanupUncertainty == "" || len(f.provider.Live()) != 1 {
		t.Fatalf("cleanup uncertainty is not visible: %+v live=%v", result.Lease, f.provider.Live())
	}
	if _, err := f.acceptance(); err == nil || !strings.Contains(err.Error(), "cleanup is uncertain") {
		t.Fatalf("uncertain cleanup did not block acceptance: %v", err)
	}

	// Reconciliation recovers the owned guest and records confirmed cleanup;
	// it still does not invent a receipt.
	f.provider.clearDestroyFailure(result.Lease.Guest)
	reconciled, err := f.desk.ReconcileOrderV2Trial(t.Context(), f.provider, f.orderID, "reconcile-1", "coordinator")
	if err != nil {
		t.Fatalf("reconcile owned trial guest: %v", err)
	}
	if !slices.Contains(reconciled.Recovered, result.Lease.Session) || len(f.provider.Live()) != 0 {
		t.Fatalf("reconciliation did not recover the guest: %+v live=%v", reconciled, f.provider.Live())
	}
	state := f.trialState()
	if !state.Sessions[result.Lease.Session].CleanupConfirmed {
		t.Fatalf("reconciliation did not record confirmed cleanup: %+v", state.Sessions)
	}
	if _, err := f.acceptance(); err == nil {
		t.Fatal("reconciliation invented a trial receipt")
	}

	// An interrupted lease whose guest was never journaled is recovered from
	// the Cube inventory by its ownership marker, and a stale reconnect is
	// refused.
	session := v2TrialSessionID(f.orderID, "trial-ana", f.qual.Bundle.Candidate.Digest, "interrupted-1")
	effect := v2TrialEffectID(session)
	spec, err := f.desk.policy.Runtime.V2TrialGuestSpec(trialV2Relay, f.orderID, effect)
	if err != nil {
		t.Fatal(err)
	}
	guest, err := f.provider.Fake.Create(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	inject, err := NewV2Event("trial_inject", "coordinator", "proj", time.Now().UTC(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = inject.WithEventID("inject-" + rand.Text()); err != nil {
		t.Fatal(err)
	}
	lease := V2TrialLease{
		Schema: v2TrialStateSchema, Session: session, EventID: "interrupted-1", Attempt: 2,
		Assignment: "trial-ana", Reviewer: "ana", Role: "reviewer",
		CandidateDigest: f.qual.Bundle.Candidate.Digest, Generation: f.qual.Candidate.Generation,
		ScopeDigest: f.qual.Bundle.Scope.Digest, InstructionsDigest: f.qual.Candidate.TrialInstructions,
		Effect: effect, State: V2TrialArtifactReady, Guest: guest.ID(),
		IssuedAt: f.base, AbsoluteDeadline: f.base.Add(30 * time.Minute), Updated: f.base,
	}
	if _, err = f.desk.Update(f.orderID, inject, func(o *V2Order) (string, error) {
		state, err := o.trialState()
		if err != nil {
			return "", err
		}
		state.Sessions[session] = lease
		return "injected", o.PutUnit(v2TrialUnit, state)
	}); err != nil {
		t.Fatalf("inject interrupted lease: %v", err)
	}
	before := len(f.provider.Created())
	if _, err = f.launch("trial-ana", "interrupted-1", f.runner()); !errors.Is(err, ErrOrderV2Trial) {
		t.Fatalf("interrupted session accepted a reconnect: %v", err)
	}
	if len(f.provider.Created()) != before {
		t.Fatalf("interrupted reconnect created a guest: %v", f.provider.Created())
	}
	reconciled, err = f.desk.ReconcileOrderV2Trial(t.Context(), f.provider, f.orderID, "reconcile-2", "coordinator")
	if err != nil {
		t.Fatalf("reconcile interrupted lease: %v", err)
	}
	if !slices.Contains(reconciled.Recovered, session) || len(f.provider.Live()) != 0 {
		t.Fatalf("interrupted guest was not recovered: %+v live=%v", reconciled, f.provider.Live())
	}
}

func TestV2TrialRetirementOnWithdrawalAndReplacement(t *testing.T) {
	f := newTrialV2Fixture(t, trialV2Assignments())
	f.setProposalTrialLimits(t, 100_000, 1_000_000)
	result := f.mustLaunch("trial-ana", "launch-ana-1")

	// Reviewer withdrawal retires the receipt and blocks acceptance.
	if _, err := f.desk.RevokeOrderV2Trial(t.Context(), f.provider, f.transport, OrderV2TrialRevokeInput{
		OrderID: f.orderID, EventID: "revoke-withdrawn", Principal: "coordinator",
		Assignment: "trial-ana", Reason: V2TrialWithdrawn,
	}); err != nil {
		t.Fatalf("retire withdrawn reviewer: %v", err)
	}
	state := f.trialState()
	if !state.Sessions[result.Lease.Session].Retired || !state.Receipts[0].Retired ||
		state.Receipts[0].RetireReason != V2TrialWithdrawn {
		t.Fatalf("withdrawal did not retire the receipt: %+v", state)
	}
	if _, err := f.acceptance(); err == nil || !strings.Contains(err.Error(), "retired") {
		t.Fatalf("retired receipt still satisfied acceptance: %v", err)
	}
	// A stale reconnect after retirement is refused without a new guest.
	created := len(f.provider.Created())
	if _, err := f.launch("trial-ana", "launch-ana-1", f.runner()); !errors.Is(err, ErrOrderV2Trial) {
		t.Fatalf("stale reconnect after retirement was accepted: %v", err)
	}
	if len(f.provider.Created()) != created {
		t.Fatalf("stale reconnect created a guest: %v", f.provider.Created())
	}

	// A fresh session for the same assigned reviewer can satisfy acceptance.
	replacementTrial := f.mustLaunch("trial-ana", "launch-ana-2")
	if _, err := f.acceptance(); err != nil {
		t.Fatalf("fresh trial after withdrawal is not acceptable: %v", err)
	}

	// A candidate replacement retires receipts for the older candidate and
	// makes it impossible to launch against it.
	replacementDigest := digestOfBytes([]byte("replacement candidate"))
	publish, err := NewV2Event("candidate_publish", "coordinator", "proj", time.Now().UTC(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = publish.WithEventID("publish-" + rand.Text()); err != nil {
		t.Fatal(err)
	}
	if _, err = f.desk.PublishCandidate(f.orderID, publish, V2CandidateRef{
		Digest: replacementDigest, Generation: f.qual.Candidate.Generation + 1, At: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("publish replacement candidate: %v", err)
	}
	if _, err = f.desk.RevokeOrderV2Trial(t.Context(), f.provider, f.transport, OrderV2TrialRevokeInput{
		OrderID: f.orderID, EventID: "revoke-replaced", Principal: "coordinator",
		Reason: V2TrialReplacedBy, Replacement: replacementDigest,
	}); err != nil {
		t.Fatalf("retire replaced candidate trials: %v", err)
	}
	state = f.trialState()
	if !state.Sessions[replacementTrial.Lease.Session].Retired || !state.Receipts[1].Retired {
		t.Fatalf("replacement did not retire the receipt: %+v", state)
	}
	if _, err := f.acceptance(); err == nil {
		t.Fatal("acceptance passed for a candidate that is no longer current")
	}
	in := f.input("trial-ana", "launch-ana-3", f.runner())
	if _, err := f.desk.LaunchOrderV2Trial(t.Context(), f.provider, f.transport, in); !errors.Is(err, ErrOrderV2Trial) {
		t.Fatalf("trial launched for a replaced candidate: %v", err)
	}
	if len(f.provider.Live()) != 0 {
		t.Fatalf("retirement leaked a guest: %v", f.provider.Live())
	}
}

func TestV2TrialReceiptIsDurableAndTamperEvident(t *testing.T) {
	f := newTrialV2Fixture(t, trialV2Assignments())
	first := f.mustLaunch("trial-ana", "launch-receipt-1")

	// Replaying the recorded event recovers the receipt without repeating any
	// effect.
	created := len(f.provider.Created())
	replayed, err := f.launch("trial-ana", "launch-receipt-1", func(context.Context, V2TrialSession) (V2TrialUse, error) {
		return V2TrialUse{}, errors.New("the runner must not run on replay")
	})
	if err != nil {
		t.Fatalf("replay the recorded trial receipt: %v", err)
	}
	if replayed.Seal.Digest != first.Seal.Digest || replayed.Trial.AccessLog != first.Trial.AccessLog {
		t.Fatalf("replay returned a different receipt: %+v", replayed.Seal)
	}
	if len(f.provider.Created()) != created {
		t.Fatalf("replay created another guest: %v", f.provider.Created())
	}

	// Different bytes under the same event id fail rather than silently reusing
	// the recorded receipt.
	changed := f.input("trial-ana", "launch-receipt-1", f.runner())
	changed.AllowedInputs = []string{digestOfBytes([]byte("a different input"))}
	if _, err := f.desk.LaunchOrderV2Trial(t.Context(), f.provider, f.transport, changed); !errors.Is(err, ErrOrderV2Trial) {
		t.Fatalf("changed bytes under a used event id were accepted: %v", err)
	}
	if len(f.provider.Created()) != created {
		t.Fatalf("conflicting replay created another guest: %v", f.provider.Created())
	}

	// The signed receipt binds the durable access and teardown records, so a
	// rewritten record never satisfies acceptance.
	accessTamper, err := NewV2Event("trial_access_tamper", "coordinator", "proj", time.Now().UTC(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = accessTamper.WithEventID("access-tamper-" + rand.Text()); err != nil {
		t.Fatal(err)
	}
	if _, err = f.desk.Update(f.orderID, accessTamper, func(o *V2Order) (string, error) {
		state, err := o.trialState()
		if err != nil {
			return "", err
		}
		state.Receipts[0].Access.DisplayFrames++
		return "tampered", o.PutUnit(v2TrialUnit, state)
	}); err != nil {
		t.Fatalf("tamper durable access record: %v", err)
	}
	if _, err = f.acceptance(); err == nil || !strings.Contains(err.Error(), "does not match its signed receipt") {
		t.Fatalf("tampered access record satisfied acceptance: %v", err)
	}

	// The acceptance gate also re-verifies the seal, so a tampered receipt or
	// candidate never satisfies it.
	tamper, err := NewV2Event("trial_tamper", "coordinator", "proj", time.Now().UTC(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = tamper.WithEventID("tamper-" + rand.Text()); err != nil {
		t.Fatal(err)
	}
	if _, err = f.desk.Update(f.orderID, tamper, func(o *V2Order) (string, error) {
		state, err := o.trialState()
		if err != nil {
			return "", err
		}
		state.Receipts[0].Seal.Payload = json.RawMessage(`{"tampered":true}`)
		return "tampered", o.PutUnit(v2TrialUnit, state)
	}); err != nil {
		t.Fatalf("tamper durable receipt: %v", err)
	}
	if _, err = f.acceptance(); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("tampered receipt satisfied acceptance: %v", err)
	}
}

func TestOrderTrialPublishesDurableRecord(t *testing.T) {
	f := newTrialV2Fixture(t, trialV2Assignments())
	f.mustLaunch("trial-ana", "launch-durable-1")

	order, _, err := f.desk.Load(f.orderID)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := order.Data[v2TrialUnit]; !ok {
		t.Fatal("trial record is not published under the trial unit key")
	}
	// Reopen the journal with a fresh reader: the durable record and the signed
	// receipt survive without a running process.
	reopened, err := OpenV2OrderDesk(f.desk.cfg, true)
	if err != nil {
		t.Fatalf("reopen V2 desk: %v", err)
	}
	reopened.now = f.desk.now
	reopened.policy.Runtime = f.desk.policy.Runtime
	reopened.policy.Approvals = f.desk.policy.Approvals
	state, err := reopened.OrderTrialRecord(f.orderID)
	if err != nil {
		t.Fatalf("read durable trial record: %v", err)
	}
	if len(state.Sessions) != 1 || len(state.Receipts) != 1 {
		t.Fatalf("durable trial record is incomplete: %+v", state)
	}
	if _, err := reopened.CheckOrderV2Trial(f.orderID, f.qual.Bundle.Scope, f.qual.Bundle.Candidate); err != nil {
		t.Fatalf("durable big receipt is not acceptable: %v", err)
	}

	// The V2 trial unit must not create or reinterpret a V1 journal directory.
	if _, err := os.Stat(filepath.Join(f.desk.cfg.Orders.Root, f.desk.policy.Project, "journal")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("trial record touched V1 order storage: %v", err)
	}
}

func TestV2TrialCreationRequiresGuardedProvider(t *testing.T) {
	f := newTrialV2Fixture(t, trialV2Assignments())
	unguarded := &trialTestProvider{Fake: sandbox.NewFake(), failed: map[string]error{}}
	if _, err := f.desk.LaunchOrderV2Trial(t.Context(), unguarded, f.transport,
		f.input("trial-ana", "launch-unguarded", f.runner())); !errors.Is(err, ErrOrderV2Trial) {
		t.Fatalf("unguarded provider was accepted: %v", err)
	}
	if len(unguarded.Created()) != 0 || len(unguarded.Live()) != 0 {
		t.Fatalf("unguarded provider created a guest: %v", unguarded.Created())
	}
	raw := sandbox.NewFake()
	if _, err := f.desk.LaunchOrderV2Trial(t.Context(), raw, f.transport,
		f.input("trial-ana", "launch-raw", f.runner())); !errors.Is(err, ErrOrderV2Trial) {
		t.Fatalf("raw provider without a guard was accepted: %v", err)
	}
	if len(raw.Created()) != 0 {
		t.Fatalf("raw provider created a guest: %v", raw.Created())
	}
	if state := f.trialState(); len(state.Sessions) != 0 || len(state.Receipts) != 0 {
		t.Fatalf("refused unguarded launches recorded trial state: %+v", state)
	}

	spec, err := f.desk.policy.Runtime.V2TrialGuestSpec(trialV2Relay, f.orderID, "trial-unclaimed-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.provider.Create(t.Context(), spec); err == nil {
		t.Fatal("direct unclaimed trial guest creation was admitted")
	}
	if len(f.provider.Created()) != 0 {
		t.Fatalf("unclaimed trial guest reached the provider: %v", f.provider.Created())
	}

	result := f.mustLaunch("trial-ana", "launch-guarded-1")
	recorded, ok := f.provider.Spec(result.Lease.Guest)
	if !ok || recorded.Metadata[v2MetadataClaim] == "" ||
		recorded.Metadata[v2MetadataEffect] != result.Lease.Effect ||
		recorded.Metadata[v2MetadataPurpose] != V2PhaseTrial {
		t.Fatalf("claimed trial guest is missing its admission binding: %+v", recorded)
	}
	if _, err := f.provider.Create(t.Context(), recorded); err == nil {
		t.Fatal("a consumed first-use claim token created a second guest")
	}
	if len(f.provider.Created()) != 1 {
		t.Fatalf("guarded trial launch created %d guests", len(f.provider.Created()))
	}
}

func TestV2TrialBudgetReservationAndSettlement(t *testing.T) {
	f := newTrialV2Fixture(t, trialV2Assignments())
	policy, err := f.desk.BudgetPolicy()
	if err != nil {
		t.Fatal(err)
	}
	want := min(f.scope.Limits.SpendMicros, policy.Phases[V2PhaseTrial], policy.orderCeiling())
	before := v2MustBudget(t, f.desk)
	result := f.mustLaunch("trial-ana", "launch-budget-1")
	after := v2MustBudget(t, f.desk)
	if after.SettledMicros-before.SettledMicros != want {
		t.Fatalf("trial settlement booked %d micros, want %d (before=%+v after=%+v)",
			after.SettledMicros-before.SettledMicros, want, before, after)
	}
	if after.Phases[V2PhaseTrial].SettledMicros != want || after.Phases[V2PhaseTrial].OpenMicros != 0 {
		t.Fatalf("trial phase ledger did not settle its reservation: %+v", after.Phases[V2PhaseTrial])
	}
	reservation, err := f.desk.Reservation(f.orderID, result.Lease.Effect)
	if err != nil || reservation.Status != V2ReservationSettled || reservation.SettledMicros != want {
		t.Fatalf("trial reservation was not settled: %v %+v", err, reservation)
	}
	order, _, err := f.desk.Load(f.orderID)
	if err != nil {
		t.Fatal(err)
	}
	budget, err := v2OrderBudget(&order)
	if err != nil {
		t.Fatal(err)
	}
	if budget.Counts[V2PhaseTrial] != 1 {
		t.Fatalf("trial count was not recorded: %+v", budget.Counts)
	}
}

func TestV2TrialBudgetRefusalBlocksLaunch(t *testing.T) {
	t.Run("max trials", func(t *testing.T) {
		f := newTrialV2Fixture(t, trialV2Assignments())
		f.setBudget(t, v2Policy(func(p *V2BudgetPolicy) {
			p.MaxTrials = 1
			p.CeilingMicros, p.OrderCeilingMicros = 1_000_000_000, 1_000_000_000
			p.Phases[V2PhaseTrial] = 1_000_000_000
		}))
		f.mustLaunch("trial-ana", "launch-max-1")
		created := len(f.provider.Created())
		result, err := f.launch("trial-ana", "launch-max-2", f.runner())
		if err == nil || !errors.Is(err, ErrOrderV2Trial) || !strings.Contains(err.Error(), "trial limit") {
			t.Fatalf("max_trials did not refuse the second launch: %v", err)
		}
		if len(f.provider.Created()) != created || result.Lease.Guest != "" ||
			result.Lease.State != V2TrialLaunchFailed || result.Lease.LaunchFailure == "" {
			t.Fatalf("refused trial launch created a guest or wrong record: %+v created=%v", result.Lease, f.provider.Created())
		}
		if status := v2MustBudget(t, f.desk); status.Balanced() == false {
			t.Fatalf("refused launch unbalanced the ledger: %+v", status)
		}
	})

	t.Run("trial phase ceiling", func(t *testing.T) {
		f := newTrialV2Fixture(t, trialV2Assignments())
		f.setBudget(t, v2Policy(func(p *V2BudgetPolicy) {
			p.CeilingMicros, p.OrderCeilingMicros = 1_000_000_000, 1_000_000_000
			p.Phases[V2PhaseTrial] = 100
		}))
		f.mustLaunch("trial-ana", "launch-ceiling-1")
		created := len(f.provider.Created())
		_, err := f.launch("trial-ana", "launch-ceiling-2", f.runner())
		if err == nil || !errors.Is(err, ErrOrderV2Trial) || !strings.Contains(err.Error(), "phase ceiling") {
			t.Fatalf("trial phase ceiling did not refuse the launch: %v", err)
		}
		if len(f.provider.Created()) != created {
			t.Fatalf("refused phase launch created a guest: %v", f.provider.Created())
		}
	})

	t.Run("project available funds", func(t *testing.T) {
		f := newTrialV2Fixture(t, trialV2Assignments())
		before := v2MustBudget(t, f.desk)
		f.setBudget(t, v2Policy(func(p *V2BudgetPolicy) {
			p.CeilingMicros = before.SettledMicros
			p.OrderCeilingMicros = 1_000_000_000
			p.Phases[V2PhaseTrial] = 1_000_000_000
		}))
		created := len(f.provider.Created())
		_, err := f.launch("trial-ana", "launch-funds", f.runner())
		if err == nil || !errors.Is(err, ErrOrderV2Trial) || !strings.Contains(err.Error(), "available funds") {
			t.Fatalf("exhausted project funds did not refuse the launch: %v", err)
		}
		if len(f.provider.Created()) != created {
			t.Fatalf("refused funded launch created a guest: %v", f.provider.Created())
		}
	})

	t.Run("order ceiling", func(t *testing.T) {
		f := newTrialV2Fixture(t, trialV2Assignments())
		order, _, err := f.desk.Load(f.orderID)
		if err != nil {
			t.Fatal(err)
		}
		budget, err := v2OrderBudget(&order)
		if err != nil {
			t.Fatal(err)
		}
		f.setBudget(t, v2Policy(func(p *V2BudgetPolicy) {
			p.CeilingMicros = 10_000_000
			p.OrderCeilingMicros = budget.SettledMicros
			p.Phases[V2PhaseTrial] = 1_000_000_000
		}))
		_, err = f.launch("trial-ana", "launch-order-ceiling", f.runner())
		if err == nil || !errors.Is(err, ErrOrderV2Trial) ||
			!strings.Contains(err.Error(), "ceiling is exhausted") {
			t.Fatalf("exhausted order ceiling did not refuse the launch: %v", err)
		}
	})
}

func TestV2TrialCreationFailureReconcilesWithSignedNoStart(t *testing.T) {
	f := newTrialV2Fixture(t, trialV2Assignments())
	f.provider.Fake.CreateErr = errors.New("provider refused trial guest")
	result, err := f.launch("trial-ana", "launch-create-refused", f.runner())
	if !errors.Is(err, ErrOrderV2TrialLaunch) {
		t.Fatalf("provider refusal was not a launch failure: %v", err)
	}
	if result.Lease.State != V2TrialLaunchFailed || result.Lease.Guest != "" {
		t.Fatalf("provider refusal recorded a guest or wrong state: %+v", result.Lease)
	}
	reservation, rerr := f.desk.Reservation(f.orderID, result.Lease.Effect)
	if rerr != nil || reservation.Status != V2ReservationOpen {
		t.Fatalf("failed creation did not hold its reservation: %v %+v", rerr, reservation)
	}
	evidence := V2AdmissionEvidence{
		Kind: V2EvidenceNoStart, ClaimKind: V2ClaimCreation, Project: "proj", Order: f.orderID,
		EffectID: reservation.EffectID, Phase: reservation.Phase, Lease: reservation.Lease,
		CubeID: reservation.CubeID, Account: reservation.Account, At: f.desk.Now(),
	}
	if err := evidence.Sign(f.observerKey); err != nil {
		t.Fatal(err)
	}
	claim, err := f.desk.ReconcileCreation(f.orderID, reservation.EffectID, nil, &evidence)
	if err != nil || claim.Status != V2FirstUseClosed {
		t.Fatalf("signed no-start did not close the trial creation right: %v %+v", err, claim)
	}
	reservation, err = f.desk.Reservation(f.orderID, reservation.EffectID)
	if err != nil || reservation.Status != V2ReservationSettled || reservation.SettledMicros != 0 {
		t.Fatalf("signed no-start did not release the trial reservation: %v %+v", err, reservation)
	}
	if status := v2MustBudget(t, f.desk); status.OpenMicros != 0 {
		t.Fatalf("released trial reservation still holds a ceiling: %+v", status)
	}
}

func TestV2TrialPostCreationFailureKeepsTeardown(t *testing.T) {
	cases := []struct {
		name         string
		forceTicket  bool
		forceGrant   bool
		destroyFails bool
	}{
		{name: "ticket-confirmed", forceTicket: true},
		{name: "ticket-uncertain", forceTicket: true, destroyFails: true},
		{name: "grant-confirmed", forceGrant: true},
		{name: "grant-uncertain", forceGrant: true, destroyFails: true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			f := newTrialV2Fixture(t, trialV2Assignments())
			if testCase.destroyFails {
				f.provider.failAllDestroys(errors.New("cube destroy failed"))
			} else {
				f.provider.clearDestroyFailures()
			}
			oldTicket, oldGrant := v2TrialNewTicket, v2TrialSignGrant
			if testCase.forceTicket {
				v2TrialNewTicket = func() (string, string, error) {
					return "", "", errors.New("ticket entropy unavailable")
				}
			}
			if testCase.forceGrant {
				v2TrialSignGrant = func(*V2TrialGrant, ed25519.PrivateKey) error {
					return errors.New("grant signing failed")
				}
			}
			defer func() { v2TrialNewTicket, v2TrialSignGrant = oldTicket, oldGrant }()

			result, err := f.launch("trial-ana", "launch-"+testCase.name, f.runner())
			if !errors.Is(err, ErrOrderV2TrialLaunch) {
				t.Fatalf("post-creation failure was not a launch failure: %v", err)
			}
			wantFailure := "trial session ticket failed"
			if testCase.forceGrant {
				wantFailure = "trial session grant failed"
			}
			if result.Lease.State != V2TrialLaunchFailed || result.Lease.LaunchFailure != wantFailure {
				t.Fatalf("wrong launch failure record: %+v", result.Lease)
			}
			if result.Teardown == nil || result.Teardown.Confirmed != !testCase.destroyFails {
				t.Fatalf("teardown record lost its confirmation: %+v", result.Teardown)
			}
			if result.Lease.CleanupConfirmed != !testCase.destroyFails {
				t.Fatalf("lease cleanup confirmation is wrong: %+v", result.Lease)
			}
			if testCase.destroyFails {
				if !errors.Is(err, ErrOrderV2TrialCleanup) || result.Lease.CleanupUncertainty == "" ||
					result.Teardown.Uncertainty == "" {
					t.Fatalf("uncertain teardown was not preserved: %v %+v %+v", err, result.Lease, result.Teardown)
				}
			} else if result.Lease.CleanupUncertainty != "" {
				t.Fatalf("confirmed cleanup kept uncertainty: %+v", result.Lease)
			}
			state := f.trialState()
			stored, ok := state.Sessions[result.Lease.Session]
			if !ok || stored.CleanupConfirmed != result.Lease.CleanupConfirmed ||
				stored.CleanupUncertainty != result.Lease.CleanupUncertainty {
				t.Fatalf("stored trial lease lost the teardown fields: %+v lease=%+v", stored, result.Lease)
			}
			reservation, rerr := f.desk.Reservation(f.orderID, result.Lease.Effect)
			// Teardown confirmation alone is not a signed measurement: both a
			// confirmed and an uncertain post-creation failure keep the
			// reservation held for reconciliation or signed no-start usage.
			if rerr != nil || reservation.Status != V2ReservationOpen || reservation.SettledMicros != 0 {
				t.Fatalf("teardown-only record changed the held reservation: %v %+v", rerr, reservation)
			}
		})
	}
}

func TestV2TrialDefaultPolicySharesPhaseAcrossAssignments(t *testing.T) {
	f := newTrialV2Fixture(t, trialV2TwoAssignments())
	f.desk.policy.Options = nil
	f.desk.policy.Limits = OrderLimits{
		LifetimeSeconds: 3600, Parallel: 2, Repairs: 2, MaxAttempts: 10,
		MaxCostMicros: 10_000_000, AttemptMicros: 1_000_000, VerificationMicros: 1_500_000,
	}
	f.desk.policy.PlanningMicros = 1_000_000
	f.desk.policy.MaxPlans = 3
	policy, err := f.desk.BudgetPolicy()
	if err != nil {
		t.Fatalf("default budget policy: %v", err)
	}
	if policy.Phases[V2PhaseTrial] != 500_000 {
		t.Fatalf("default trial phase is not VerificationMicros/3: %+v", policy.Phases)
	}
	before := v2MustBudget(t, f.desk)

	first := f.mustLaunch("trial-ana", "launch-default-ana")
	second := f.mustLaunch("trial-bo", "launch-default-bo")

	after := v2MustBudget(t, f.desk)
	total := after.SettledMicros - before.SettledMicros
	if total <= 0 || total > policy.Phases[V2PhaseTrial] || total > f.scope.Limits.SpendMicros {
		t.Fatalf("default trial settlement %d exceeds trial phase %d or scope %d (%+v)",
			total, policy.Phases[V2PhaseTrial], f.scope.Limits.SpendMicros, after.Phases[V2PhaseTrial])
	}
	if phase := after.Phases[V2PhaseTrial]; phase.SettledMicros != total || phase.OpenMicros != 0 {
		t.Fatalf("trial phase did not settle both sessions inside its ceiling: %+v", phase)
	}
	reserved := int64(0)
	for _, result := range []OrderV2TrialLaunchResult{first, second} {
		reservation, rerr := f.desk.Reservation(f.orderID, result.Lease.Effect)
		if rerr != nil || reservation.Status != V2ReservationSettled || reservation.SettledMicros <= 0 {
			t.Fatalf("trial reservation was not settled: %v %+v", rerr, reservation)
		}
		reserved += reservation.SettledMicros
	}
	if reserved != total {
		t.Fatalf("settled reservations sum to %d, ledger booked %d", reserved, total)
	}
	acceptance, err := f.acceptance()
	if err != nil || len(acceptance.Trials) != 2 {
		t.Fatalf("two default-policy trials are not acceptable: %v %+v", err, acceptance)
	}
}

func TestV2TrialProposalTrialLimitsAreCumulative(t *testing.T) {
	f := newTrialV2Fixture(t, trialV2TwoAssignments())
	f.setProposalTrialLimits(t, 300_000, 500_000)
	before := v2MustBudget(t, f.desk)

	first := f.mustLaunch("trial-ana", "launch-proposal-ana")
	second := f.mustLaunch("trial-bo", "launch-proposal-bo")

	after := v2MustBudget(t, f.desk)
	total := after.SettledMicros - before.SettledMicros
	if total != 500_000 {
		t.Fatalf("proposal trial budget was not split across assignments: settled %d", total)
	}
	for _, result := range []OrderV2TrialLaunchResult{first, second} {
		reservation, rerr := f.desk.Reservation(f.orderID, result.Lease.Effect)
		if rerr != nil || reservation.Status != V2ReservationSettled || reservation.SettledMicros <= 0 ||
			reservation.SettledMicros > 300_000 {
			t.Fatalf("proposal per-trial limit was not enforced: %v %+v", rerr, reservation)
		}
	}
	created := len(f.provider.Created())
	_, err := f.launch("trial-ana", "launch-proposal-exhausted", f.runner())
	if err == nil || !errors.Is(err, ErrOrderV2Trial) || !strings.Contains(err.Error(), "proposal trial budget") {
		t.Fatalf("exhausted proposal trial budget did not refuse the next launch: %v", err)
	}
	if len(f.provider.Created()) != created {
		t.Fatalf("refused proposal launch created a guest: %v", f.provider.Created())
	}
}

func TestV2TrialTeardownSettlementRecoversAfterFailure(t *testing.T) {
	inject := func(t *testing.T) (*trialV2Fixture, *bool, *int, func()) {
		t.Helper()
		f := newTrialV2Fixture(t, trialV2Assignments())
		oldSettle := v2TrialSettle
		failed := true
		successful := 0
		v2TrialSettle = func(d *V2Desk, settlement V2Settlement) (V2SettlementResult, error) {
			if settlement.Final && settlement.Usage != nil {
				if failed {
					return V2SettlementResult{}, errors.New("injected settle failure")
				}
				successful++
			}
			return oldSettle(d, settlement)
		}
		restore := func() { v2TrialSettle = oldSettle }
		t.Cleanup(restore)
		return f, &failed, &successful, restore
	}

	t.Run("same event replay retries settlement", func(t *testing.T) {
		f, failed, successful, _ := inject(t)
		result, err := f.launch("trial-ana", "launch-settle-replay", f.runner())
		if err == nil || !strings.Contains(err.Error(), "injected settle failure") {
			t.Fatalf("initial settlement failure was not returned: %v", err)
		}
		lease := f.trialState().Sessions[result.Lease.Session]
		if lease.State != V2TrialClosed || !lease.CleanupConfirmed {
			t.Fatalf("confirmed teardown was not recorded before settlement: %+v", lease)
		}
		reservation, rerr := f.desk.Reservation(f.orderID, lease.Effect)
		if rerr != nil || reservation.Status != V2ReservationOpen {
			t.Fatalf("failed settlement did not leave the reservation open: %v %+v", rerr, reservation)
		}
		*failed = false
		created := len(f.provider.Created())
		replayed, err := f.launch("trial-ana", "launch-settle-replay", f.runner())
		if err != nil {
			t.Fatalf("same-event replay did not retry settlement: %v", err)
		}
		if replayed.Seal.Digest != result.Seal.Digest || len(f.provider.Created()) != created {
			t.Fatalf("replay repeated the effect or changed the receipt: %+v created=%v", replayed.Seal, f.provider.Created())
		}
		settled, rerr := f.desk.Reservation(f.orderID, lease.Effect)
		if rerr != nil || settled.Status != V2ReservationSettled || settled.SettledMicros != reservation.Micros {
			t.Fatalf("replay did not settle the reservation exactly once: %v %+v", rerr, settled)
		}
		if _, err := f.launch("trial-ana", "launch-settle-replay", f.runner()); err != nil {
			t.Fatalf("settled replay stopped being idempotent: %v", err)
		}
		if *successful != 1 {
			t.Fatalf("settlement was booked %d times", *successful)
		}
	})

	t.Run("reconcile retries settlement", func(t *testing.T) {
		f, failed, successful, _ := inject(t)
		result, err := f.launch("trial-ana", "launch-settle-reconcile", f.runner())
		if err == nil || !strings.Contains(err.Error(), "injected settle failure") {
			t.Fatalf("initial settlement failure was not returned: %v", err)
		}
		lease := f.trialState().Sessions[result.Lease.Session]
		reservation, rerr := f.desk.Reservation(f.orderID, lease.Effect)
		if rerr != nil || reservation.Status != V2ReservationOpen {
			t.Fatalf("failed settlement did not leave the reservation open: %v %+v", rerr, reservation)
		}
		*failed = false
		if _, err := f.desk.ReconcileOrderV2Trial(t.Context(), f.provider, f.orderID, "reconcile-settle-1", "coordinator"); err != nil {
			t.Fatalf("reconcile did not retry settlement: %v", err)
		}
		settled, rerr := f.desk.Reservation(f.orderID, lease.Effect)
		if rerr != nil || settled.Status != V2ReservationSettled || settled.SettledMicros != reservation.Micros {
			t.Fatalf("reconcile did not settle the open reservation: %v %+v", rerr, settled)
		}
		if _, err := f.desk.ReconcileOrderV2Trial(t.Context(), f.provider, f.orderID, "reconcile-settle-2", "coordinator"); err != nil {
			t.Fatalf("second reconcile failed: %v", err)
		}
		if *successful != 1 {
			t.Fatalf("reconcile booked settlement %d times", *successful)
		}
		if state := f.trialState(); !state.Sessions[lease.Session].CleanupConfirmed || state.Sessions[lease.Session].State != V2TrialClosed {
			t.Fatalf("reconcile changed the closed lease: %+v", state.Sessions[lease.Session])
		}
	})

	t.Run("revoke retries settlement", func(t *testing.T) {
		f, failed, successful, _ := inject(t)
		result, err := f.launch("trial-ana", "launch-settle-revoke", f.runner())
		if err == nil || !strings.Contains(err.Error(), "injected settle failure") {
			t.Fatalf("initial settlement failure was not returned: %v", err)
		}
		lease := f.trialState().Sessions[result.Lease.Session]
		reservation, rerr := f.desk.Reservation(f.orderID, lease.Effect)
		if rerr != nil || reservation.Status != V2ReservationOpen {
			t.Fatalf("failed settlement did not leave the reservation open: %v %+v", rerr, reservation)
		}
		*failed = false
		if _, err := f.desk.RevokeOrderV2Trial(t.Context(), f.provider, f.transport, OrderV2TrialRevokeInput{
			OrderID: f.orderID, EventID: "revoke-settle", Principal: "coordinator",
			Assignment: "trial-ana", Reason: V2TrialWithdrawn,
		}); err != nil {
			t.Fatalf("revoke did not retry settlement: %v", err)
		}
		settled, rerr := f.desk.Reservation(f.orderID, lease.Effect)
		if rerr != nil || settled.Status != V2ReservationSettled || settled.SettledMicros != reservation.Micros {
			t.Fatalf("revoke did not settle the open reservation: %v %+v", rerr, settled)
		}
		state := f.trialState()
		if !state.Sessions[lease.Session].Retired || !state.Receipts[0].Retired {
			t.Fatalf("revoke did not retire the settled trial: %+v", state)
		}
		if *successful != 1 {
			t.Fatalf("revoke booked settlement %d times", *successful)
		}
	})
}

// trialUnguardedProvider knows a guard value but does not implement
// V2GuardedProvider, so it must be refused until wrapped by the factory.
type trialUnguardedProvider struct {
	*sandbox.Fake
	guard *V2CreateGuard
}

func TestV2TrialCreationRequiresProviderGuardProof(t *testing.T) {
	f := newTrialV2Fixture(t, trialV2Assignments())
	known := NewV2CreateGuard()
	raw := &trialUnguardedProvider{Fake: sandbox.NewFake(), guard: known}
	if _, err := f.desk.LaunchOrderV2Trial(t.Context(), raw, f.transport,
		f.input("trial-ana", "launch-unproven", f.runner())); !errors.Is(err, ErrOrderV2Trial) {
		t.Fatalf("provider without V2GuardedProvider proof was accepted: %v", err)
	}
	if len(raw.Created()) != 0 || len(f.trialState().Sessions) != 0 {
		t.Fatalf("unproven provider created a guest or lease: created=%v state=%+v", raw.Created(), f.trialState())
	}
	wrapped, err := NewV2GuardedProvider(raw, known)
	if err != nil {
		t.Fatalf("wrap provider with factory guard: %v", err)
	}
	if _, err := v2CreateGuardFor(raw); err == nil {
		t.Fatal("unwrapped provider satisfied the guard proof")
	}
	if guard, err := v2CreateGuardFor(wrapped); err != nil || guard != known {
		t.Fatalf("wrapped provider did not satisfy the guard proof: %v %v", guard, err)
	}
	spec, err := f.desk.policy.Runtime.V2TrialGuestSpec(trialV2Relay, f.orderID, "trial-unclaimed-proof")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrapped.Create(t.Context(), spec); err == nil {
		t.Fatal("wrapped provider admitted an unclaimed direct create")
	}
	if len(raw.Created()) != 0 {
		t.Fatalf("unclaimed create reached the provider: %v", raw.Created())
	}
	result, err := f.desk.LaunchOrderV2Trial(t.Context(), wrapped, f.transport,
		f.input("trial-ana", "launch-wrapped-proof", f.runner()))
	if err != nil {
		t.Fatalf("wrapped provider launch failed: %v", err)
	}
	if result.Lease.State != V2TrialClosed || !result.Lease.CleanupConfirmed {
		t.Fatalf("wrapped provider launch did not complete: %+v", result.Lease)
	}
	if len(raw.Created()) != 1 || len(raw.Live()) != 0 || len(f.trialState().Receipts) != 1 {
		t.Fatalf("wrapped provider did not create and clean one claimed guest: created=%v live=%v state=%+v",
			raw.Created(), raw.Live(), f.trialState())
	}
}
