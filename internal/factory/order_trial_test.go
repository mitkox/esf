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
)

// These tests exercise the U12 trial lifecycle with the fake provider and an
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
	t         *testing.T
	desk      *V2Desk
	orderID   string
	qual      OrderV2Qualification
	scope     evidence.OrderV2Scope
	transport *V2TrialTransport
	provider  *trialTestProvider
	base      time.Time
	allowed   []string
	fixtures  []string
}

// trialTestProvider is the fake Cube provider with an injectable destroy fault.
// A failed Destroy returns an error before the fake removes the guest, so the
// trial really owns a live guest until reconciliation recovers it.
type trialTestProvider struct {
	*sandbox.Fake
	mu     sync.Mutex
	failed map[string]error
}

func newTrialTestProvider() *trialTestProvider {
	return &trialTestProvider{Fake: sandbox.NewFake(), failed: map[string]error{}}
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

func (p *trialTestProvider) Destroy(ctx context.Context, id string) error {
	p.mu.Lock()
	err, failed := p.failed[id]
	p.mu.Unlock()
	if failed {
		return err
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

	desk.policy.Runtime = OrderRuntime{Template: "trial-template", TimeoutSeconds: 600, AllowOut: []string{trialV2Relay}}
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
		fixtures: []string{"synthetic-north"},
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
		return V2TrialUse{Access: f.accessRecord(s), Inputs: slices.Clone(s.AllowedInputs)}, nil
	}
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
		return V2TrialUse{Access: access, Inputs: slices.Clone(s.AllowedInputs)}, nil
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
		return V2TrialUse{Access: access, Inputs: slices.Clone(s.AllowedInputs)}, nil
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
	guest, err := f.provider.Create(t.Context(), spec)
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
