package factory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/sandbox"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"
)

// newVerifiedTrialFixture drives the existing split qualification path through
// its real coordinator prepare/record and journal-free verification activity
// so the order has a current sealed scope, grant and published candidate.
func newVerifiedTrialFixture(t *testing.T) *v2VerificationFixture {
	t.Helper()
	return newVerifiedTrialFixtureWithProfile(t, nil)
}

func newVerifiedTrialFixtureWithProfile(t *testing.T, mutate func(*OrderV2Profile)) *v2VerificationFixture {
	t.Helper()
	f := v2VerificationFixtureWithProfile(t, mutate)
	f.startAdmission()
	coord := f.coordinatorActivities()
	prepared, err := coord.V2FlowQualifPrepare(t.Context(), V2FlowSealRequest{Order: f.order.ID, Seed: "trial-seed"})
	if err != nil || !prepared.Configured {
		t.Fatalf("qualification prepare: %+v %v", prepared, err)
	}
	worker, _ := f.workerActivities(nil)
	verified, err := worker.V2VerificationQualify(t.Context(), prepared.Request)
	if err != nil || verified.ResultDigest == "" {
		t.Fatalf("qualification verify: %+v %v", verified, err)
	}
	recorded, err := coord.V2FlowQualifRecord(t.Context(), V2FlowQualifRecordRequest{
		Schema: orderV2VerificationPreparedSchema, Order: f.order.ID, JobID: prepared.JobID,
		ManifestDigest: prepared.ManifestDigest, ResultDigest: verified.ResultDigest,
	})
	if err != nil || !recorded.Ready {
		t.Fatalf("qualification record: %+v %v", recorded, err)
	}
	relay := f.profile.profile.Trial.AllowOut[0]
	f.cfg.Orders.V2TrialRelay = relay
	f.desk.cfg.Orders.V2TrialRelay = relay
	order, _, err := f.desk.Load(f.order.ID)
	if err != nil || order.Stage != V2StageVerified {
		t.Fatalf("trial fixture stage = %s err=%v", order.Stage, err)
	}
	f.order = order
	return f
}

func trialTestAssignment(f *v2VerificationFixture) (id, reviewer string) {
	for _, assignment := range f.profile.profile.Trial.Assignments {
		return assignment.ID, assignment.Reviewer
	}
	panic("profile has no trial assignment")
}

func beginVerifiedTrial(t *testing.T, f *v2VerificationFixture, eventID string) V2TrialBeginResult {
	t.Helper()
	assignment, reviewer := trialTestAssignment(f)
	begin, err := f.desk.BeginOrderV2Trial(t.Context(), V2TrialBeginRequest{
		OrderID: f.order.ID, EventID: eventID, Principal: reviewer, Assignment: assignment,
	})
	if err != nil {
		order, _, _ := f.desk.Load(f.order.ID)
		var state V2DecisionState
		_ = order.Unit(v2DecisionUnit, &state)
		state.init()
		t.Fatalf("begin async trial: %v", err)
	}
	return begin
}

// trialWorkerProvider creates disposable fake guests whose template carries
// the profile-pinned /opt programs and a private temp workspace, so the worker
// can verify pins, install candidate bytes and write the owner-only manifest.
type trialWorkerProvider struct {
	*sandbox.Fake
	mu            sync.Mutex
	guard         *V2CreateGuard
	template      string
	programs      map[string][]byte
	roots         map[string]string
	failDests     map[string]error
	allErr        error
	failWritePath string
	failWriteErr  error
	t             *testing.T
	manifests     []V2TrialGuestManifest
}

func newTrialWorkerProvider(t *testing.T, profile OrderV2Profile) *trialWorkerProvider {
	t.Helper()
	programs := map[string][]byte{}
	add := func(pin OrderV2ProgramPin, name string) {
		programs[pin.Path] = []byte("v2-program-" + name)
	}
	add(profile.Programs.TrialClient, "trial-client")
	add(profile.Programs.TrialBrowser, "trial-browser")
	for _, pin := range profile.Trial.Immutable {
		if _, ok := programs[pin.Path]; !ok {
			programs[pin.Path] = []byte("v2-program-" + filepath.Base(pin.Path))
		}
	}
	return &trialWorkerProvider{
		Fake: sandbox.NewFake(), t: t, template: profile.Trial.Template, programs: programs,
		roots: map[string]string{}, failDests: map[string]error{},
	}
}

func (p *trialWorkerProvider) CreateGuard() *V2CreateGuard { return p.guard }

func (p *trialWorkerProvider) Create(ctx context.Context, spec sandbox.Spec) (sandbox.Sandbox, error) {
	if p.guard != nil {
		if err := p.guard.Check(ctx, spec); err != nil {
			return nil, err
		}
	}
	sb, err := p.Fake.Create(ctx, spec)
	if err != nil {
		return nil, err
	}
	root := p.t.TempDir()
	p.mu.Lock()
	p.roots[sb.ID()] = root
	programs := make(map[string][]byte, len(p.programs))
	for path, data := range p.programs {
		programs[path] = bytes.Clone(data)
	}
	failWritePath, failWriteErr := p.failWritePath, p.failWriteErr
	p.mu.Unlock()
	return &trialWorkerGuest{
		Sandbox: sb, root: root, template: p.template, programs: programs,
		failWritePath: failWritePath, failWriteErr: failWriteErr,
	}, nil
}

func (p *trialWorkerProvider) Destroy(ctx context.Context, id string) error {
	p.mu.Lock()
	err, failed := p.failDests[id]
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

func (p *trialWorkerProvider) failDestroy(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.failDests[id] = errors.New("fake trial destroy failed")
}

func (p *trialWorkerProvider) clearDestroyFailures() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.failDests = map[string]error{}
	p.allErr = nil
}

type trialWorkerGuest struct {
	sandbox.Sandbox
	root          string
	template      string
	programs      map[string][]byte
	failWritePath string
	failWriteErr  error
}

func (g *trialWorkerGuest) Template() string { return g.template }

func (g *trialWorkerGuest) ReadFile(ctx context.Context, path string) ([]byte, error) {
	full := filepath.Join(g.root, path)
	data, err := os.ReadFile(full)
	if err == nil {
		return data, nil
	}
	if os.IsNotExist(err) {
		if data, ok := g.programs[path]; ok {
			return bytes.Clone(data), nil
		}
	}
	return nil, err
}

func (g *trialWorkerGuest) WriteFile(ctx context.Context, path string, data []byte) error {
	if g.failWritePath != "" && path == g.failWritePath && g.failWriteErr != nil {
		return g.failWriteErr
	}
	full := filepath.Join(g.root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
		return err
	}
	return os.WriteFile(full, data, 0600)
}

func (g *trialWorkerGuest) Execute(ctx context.Context, cmd sandbox.Command) (sandbox.Execution, error) {
	if len(cmd.Argv) == 0 || !strings.HasPrefix(cmd.Argv[0], "/opt/") {
		return sandbox.Execution{}, errors.New("unexpected trial guest command")
	}
	return sandbox.Execution{Stdout: "ok\n"}, nil
}

// attachTrialWorker installs the fake provider and guest runner on a real
// journal-free verification activity set.
func attachTrialWorker(t *testing.T, f *v2VerificationFixture) (*V2VerificationActivities, *trialWorkerProvider) {
	t.Helper()
	acts, _ := f.workerActivities(nil)
	provider := newTrialWorkerProvider(t, f.profile.profile)
	acts.ProviderFactory = func(_ OrderV2VerificationConfig, guard *V2CreateGuard) (sandbox.Provider, error) {
		provider.guard = guard
		return provider, nil
	}
	acts.TrialGuestRunner = func(ctx context.Context, s V2TrialGuestSession) (V2TrialGuestOutcome, error) {
		raw, err := s.Guest.ReadFile(ctx, V2TrialGuestManifestPath)
		if err != nil {
			return V2TrialGuestOutcome{}, err
		}
		var manifest V2TrialGuestManifest
		if err = decodeOrder(raw, &manifest); err != nil {
			return V2TrialGuestOutcome{}, err
		}
		if manifest.Session != s.Job.Session || manifest.Guest != s.Job.Session && manifest.Guest == "" {
			return V2TrialGuestOutcome{}, errors.New("fixture guest manifest does not bind its session")
		}
		for _, forbidden := range []string{"reviewer-grant", "journal", "gateway.intake", "model-secret"} {
			if strings.Contains(string(raw), forbidden) {
				return V2TrialGuestOutcome{}, errors.New("fixture guest manifest leaked a forbidden secret")
			}
		}
		provider.mu.Lock()
		provider.manifests = append(provider.manifests, manifest)
		provider.mu.Unlock()
		return V2TrialGuestOutcome{
			OpenedAt: s.Job.IssuedAt.Add(time.Minute), ClosedAt: s.Job.IssuedAt.Add(2 * time.Minute),
			DisplayFrames: 3, InputFrames: 2, Inputs: []string{s.Job.AllowedInputs[0]},
			CloseReason: "reviewer ended the trial session",
		}, nil
	}
	return acts, provider
}

func TestV2TrialAsyncBeginBindsReviewerAndProfilePins(t *testing.T) {
	f := newVerifiedTrialFixture(t)
	assignment, reviewer := trialTestAssignment(f)
	current, ok, err := f.order.CurrentCandidate()
	if err != nil || !ok {
		t.Fatal(err)
	}
	begin := beginVerifiedTrial(t, f, "begin-ana-1")
	if begin.Schema != V2TrialJobSchema || begin.Order != f.order.ID || begin.Assignment != assignment ||
		begin.Reviewer != reviewer || begin.CandidateDigest != current.Digest || begin.JobID == "" ||
		!orderV2QualifDigest(begin.ManifestDigest) {
		t.Fatalf("async begin result is not reviewer/candidate bound: %+v", begin)
	}
	if begin.Grant.Assignment != assignment || begin.Grant.Generation != current.Generation ||
		begin.Grant.Principal != reviewer || begin.Grant.Role != V2TrialRole ||
		begin.ViewerAssertion.Reviewer != reviewer || begin.ViewerAssertion.Assignment != assignment ||
		begin.ViewerAssertion.Session != begin.Session {
		t.Fatalf("grant or viewer assertion lost the binding: %+v %+v", begin.Grant, begin.ViewerAssertion)
	}
	if err = VerifyV2TrialGrant(begin.Grant, f.desk.journal.pub, f.desk.Now()); err != nil {
		t.Fatalf("grant does not verify: %v", err)
	}
	if err = VerifyV2TrialViewerAssertion(begin.ViewerAssertion, f.desk.journal.pub, f.desk.Now()); err != nil {
		t.Fatalf("viewer assertion does not verify: %v", err)
	}
	if VerifyV2TrialGrant(begin.Grant, f.desk.journal.pub, f.desk.Now().Add(2*time.Hour)) == nil {
		t.Fatal("expired trial grant still verified")
	}
	// Job projection is materialized digest-addressed in the input mount and
	// binds the exact candidate/instructions bytes and profile control pins.
	job, pkg, instructions, err := v2LoadTrialJob(f.inputDir, begin.ManifestDigest)
	if err != nil || job.JobID != begin.JobID || job.Session != begin.Session ||
		digestOfBytes(pkg) != job.PackageDigest || digestOfBytes(instructions) != job.InstructionsDigest {
		t.Fatalf("trial job input projection: %+v %v", job, err)
	}
	if job.Pins.Template != f.profile.profile.Trial.Template {
		t.Fatalf("trial job lost profile template pins: %+v", job.Pins)
	}
	if job.Pins.Client != f.profile.profile.Programs.TrialClient ||
		job.Pins.Browser != f.profile.profile.Programs.TrialBrowser {
		t.Fatalf("trial job lost pinned guest browser/client: %+v", job.Pins)
	}
	if err = job.Pins.validate(); err != nil {
		t.Fatal(err)
	}
	// A repeated begin with the same event identity returns the same session
	// and signed material without a second reservation.
	before := v2MustBudget(t, f.desk)
	again, err := f.desk.BeginOrderV2Trial(t.Context(), V2TrialBeginRequest{
		OrderID: f.order.ID, EventID: "begin-ana-1", Principal: reviewer, Assignment: assignment,
	})
	if err != nil || again.Session != begin.Session || again.ManifestDigest != begin.ManifestDigest ||
		!reflect.DeepEqual(again.Grant, begin.Grant) {
		t.Fatalf("replayed begin did not return the recorded session: %+v %v", again, err)
	}
	if after := v2MustBudget(t, f.desk); after.OpenMicros != before.OpenMicros || after.SettledMicros != before.SettledMicros {
		t.Fatalf("replayed begin changed the budget: before=%+v after=%+v", before, after)
	}
	// A second distinct begin while the session is open is refused.
	if _, err = f.desk.BeginOrderV2Trial(t.Context(), V2TrialBeginRequest{
		OrderID: f.order.ID, EventID: "begin-ana-2", Principal: reviewer, Assignment: assignment,
	}); !errors.Is(err, ErrOrderV2Trial) {
		t.Fatalf("second open trial session was accepted: %v", err)
	}
}

func TestV2TrialAsyncBeginRefusesWrongAuthorityAndTampering(t *testing.T) {
	f := newVerifiedTrialFixture(t)
	assignment, reviewer := trialTestAssignment(f)
	other := "carol"
	if other == reviewer {
		other = "alice"
	}
	cases := []struct {
		name    string
		mutate  func(*V2TrialBeginRequest)
		prepare func(*v2VerificationFixture)
	}{
		{"wrong principal", func(in *V2TrialBeginRequest) { in.Principal = other }, nil},
		{"missing assignment", func(in *V2TrialBeginRequest) { in.Assignment = "trial-missing" }, nil},
		{"wrong candidate", func(in *V2TrialBeginRequest) { in.CandidateDigest = digestOfBytes([]byte("other-candidate")) }, nil},
		{"withdrawn reviewer role", nil, func(f *v2VerificationFixture) {
			person := f.desk.policy.Approvals.People[reviewer]
			person.Roles = []string{"implementer"}
			f.desk.policy.Approvals.People[reviewer] = person
		}},
		{"tampered trial.md", nil, func(f *v2VerificationFixture) {
			path := f.profile.profile.Trial.Instructions.Path
			if err := os.WriteFile(path, []byte("tampered trial instructions\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newVerifiedTrialFixture(t)
			restore := f.desk.policy.Approvals.People[reviewer]
			if tc.mutate != nil {
				in := V2TrialBeginRequest{OrderID: f.order.ID, EventID: "bad-begin", Principal: reviewer, Assignment: assignment}
				tc.mutate(&in)
				if _, err := f.desk.BeginOrderV2Trial(t.Context(), in); !errors.Is(err, ErrOrderV2Trial) {
					t.Fatalf("refused request returned %v", err)
				}
			} else {
				if tc.prepare != nil {
					tc.prepare(f)
				}
				if _, err := f.desk.BeginOrderV2Trial(t.Context(), V2TrialBeginRequest{
					OrderID: f.order.ID, EventID: "bad-begin", Principal: reviewer, Assignment: assignment,
				}); !errors.Is(err, ErrOrderV2Trial) {
					t.Fatalf("refused request returned %v", err)
				}
			}
			f.desk.policy.Approvals.People[reviewer] = restore
			state := f.deskV2TrialState(t)
			if len(state.Sessions) != 0 || len(state.Receipts) != 0 {
				t.Fatalf("refused begin mutated trial state: %+v", state)
			}
			if status := v2MustBudget(t, f.desk); status.OpenMicros != 0 {
				t.Fatalf("refused begin reserved budget: %+v", status)
			}
		})
	}
}

func (f *v2VerificationFixture) deskV2TrialState(t *testing.T) V2TrialState {
	t.Helper()
	order, _, err := f.desk.Load(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	state, err := order.trialState()
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func TestV2TrialWorkerAsyncSessionServesAndSettlesSignedUsage(t *testing.T) {
	f := newVerifiedTrialFixture(t)
	begin := beginVerifiedTrial(t, f, "begin-worker-1")
	acts, provider := attachTrialWorker(t, f)
	result, err := acts.V2VerificationTrial(t.Context(), V2VerificationTrialRequest{
		Schema: OrderV2VerificationTrialRequestSchema, Order: f.order.ID, JobID: begin.JobID,
		Session: begin.Session, ManifestDigest: begin.ManifestDigest,
		Candidate: begin.CandidateDigest, Reviewer: begin.Reviewer, Assignment: begin.Assignment,
	})
	if err != nil || !result.Opened || !result.Configured || result.ResultDigest == "" || result.Guest == "" {
		t.Fatalf("verification trial activity: %+v %v", result, err)
	}
	if len(provider.Live()) != 0 {
		t.Fatalf("trial worker leaked guests: %v", provider.Live())
	}
	provider.mu.Lock()
	manifests := append([]V2TrialGuestManifest(nil), provider.manifests...)
	provider.mu.Unlock()
	if len(manifests) != 1 || manifests[0].Guest != result.Guest ||
		manifests[0].Session != begin.Session || manifests[0].Fixture != begin.Grant.Fixtures[0] ||
		manifests[0].Origin != begin.Origin {
		t.Fatalf("guest manifest not bound to session/guest/fixture/origin: %+v", manifests)
	}
	// Replaying the activity returns the recorded output digest without a
	// second guest.
	created := len(provider.Created())
	replay, err := acts.V2VerificationTrial(t.Context(), V2VerificationTrialRequest{
		Schema: OrderV2VerificationTrialRequestSchema, Order: f.order.ID, JobID: begin.JobID,
		Session: begin.Session, ManifestDigest: begin.ManifestDigest,
	})
	if err != nil || replay.ResultDigest != result.ResultDigest || !replay.Replayed || len(provider.Created()) != created {
		t.Fatalf("trial worker replay: %+v %v created=%v", replay, err, provider.Created())
	}
	// The coordinator imports the digest-bound output, seals the trial receipt
	// and settles actual spend from the signed measurement, not the hold.
	f.desk.now = func() time.Time { return begin.IssuedAt.Add(3 * time.Minute) }
	recorded, err := f.desk.RecordOrderV2TrialWorkerResult(t.Context(), f.order.ID, begin.Session, begin.JobID, begin.ManifestDigest, result.ResultDigest)
	if err != nil || recorded.Seal == nil || recorded.Trial == nil || recorded.Lease.State != V2TrialClosed || !recorded.Lease.CleanupConfirmed {
		t.Fatalf("record trial worker result: %+v %v", recorded, err)
	}
	reservation, err := f.desk.Reservation(f.order.ID, v2TrialEffectID(begin.Session))
	if err != nil || reservation.Status != V2ReservationSettled || reservation.SettledMicros != f.observer.spent {
		t.Fatalf("trial signed usage settlement = %+v %v want spent %d", reservation, err, f.observer.spent)
	}
	if recorded.Trial.Usage.Sessions != 1 || recorded.Trial.Usage.Seconds < 1 {
		t.Fatalf("trial evidence lost access usage separation: %+v", recorded.Trial)
	}
	state := f.deskV2TrialState(t)
	if len(state.Receipts) != 1 || state.Receipts[0].Session != begin.Session || state.Receipts[0].Retired {
		t.Fatalf("trial receipt not recorded durably: %+v", state.Receipts)
	}
	// The imported result is idempotent on replay.
	again, err := f.desk.RecordOrderV2TrialWorkerResult(t.Context(), f.order.ID, begin.Session, begin.JobID, begin.ManifestDigest, result.ResultDigest)
	if err != nil || again.Seal == nil || again.Seal.Digest != recorded.Seal.Digest {
		t.Fatalf("record replay: %+v %v", again, err)
	}
}

func TestV2TrialWorkerRefusesUnpinnedGuestTemplate(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*trialWorkerProvider)
	}{
		{"missing client pin", func(p *trialWorkerProvider) {
			p.programs = map[string][]byte{}
		}},
		{"mismatched client digest", func(p *trialWorkerProvider) {
			for path := range p.programs {
				if strings.Contains(path, "trial-client") {
					p.programs[path] = []byte("substituted client")
				}
			}
		}},
		{"wrong template", func(p *trialWorkerProvider) { p.template = "wrong-template" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newVerifiedTrialFixture(t)
			begin := beginVerifiedTrial(t, f, "begin-pin-1")
			acts, provider := attachTrialWorker(t, f)
			tc.mutate(provider)
			_, err := acts.V2VerificationTrial(t.Context(), V2VerificationTrialRequest{
				Schema: OrderV2VerificationTrialRequestSchema, Order: f.order.ID, JobID: begin.JobID,
				Session: begin.Session, ManifestDigest: begin.ManifestDigest,
			})
			if err == nil {
				t.Fatal("unpinned guest template launched a trial session")
			}
			if len(provider.Live()) != 0 {
				t.Fatalf("refused pinned guest was not torn down: %v", provider.Live())
			}
			if _, found, markerErr := v2ReadOutputResultMarker(f.outputDir, begin.JobID, f.order.ID, begin.ManifestDigest); markerErr != nil || found {
				t.Fatalf("refused pinned guest wrote a result marker: found=%v err=%v", found, markerErr)
			}
			if reservation, _ := f.desk.Reservation(f.order.ID, v2TrialEffectID(begin.Session)); reservation.Status == V2ReservationSettled {
				t.Fatal("refused pinned guest settled its reservation")
			}
		})
	}
}

func TestV2TrialWorkerJoinsUnconfirmedCleanupOnInstallFailure(t *testing.T) {
	for _, tc := range []struct {
		name   string
		path   string
		mutate func(*testing.T, *OrderV2Profile)
	}{
		{"environment", V2EnvironmentManifestPath, func(t *testing.T, p *OrderV2Profile) {
			raw := []byte(`{"schema":"esf/order/environment/v2","platform_contract_version":"v1","database":{"endpoint":"db.lab.example:5432","password":"pw-{{attempt}}"},"ca_pem":"lab-ca"}`)
			path := filepath.Join(t.TempDir(), "environment.json")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			p.Environment.Manifest = OrderV2ProgramPin{Path: path, Digest: digestOfBytes(raw)}
		}},
		{"identity", V2TrialIdentityPath, func(t *testing.T, p *OrderV2Profile) {
			p.Trial.Identity = OrderV2ProfileTrialIdentity{
				Username: "trial-viewer-1", Password: "trial-scoped-pass-1", Role: "viewer",
				Realm: "indos", ClientID: "indos-trial", TTLSeconds: 300,
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newVerifiedTrialFixtureWithProfile(t, func(p *OrderV2Profile) { tc.mutate(t, p) })
			begin := beginVerifiedTrial(t, f, "begin-install-fail-1")
			acts, provider := attachTrialWorker(t, f)
			provider.mu.Lock()
			provider.failWritePath = tc.path
			provider.failWriteErr = errors.New("fake " + tc.name + " write failed")
			provider.allErr = errors.New("fake destroy failed")
			provider.mu.Unlock()
			_, err := acts.V2VerificationTrial(t.Context(), V2VerificationTrialRequest{
				Schema: OrderV2VerificationTrialRequestSchema, Order: f.order.ID, JobID: begin.JobID,
				Session: begin.Session, ManifestDigest: begin.ManifestDigest,
			})
			if err == nil || !strings.Contains(err.Error(), "fake "+tc.name+" write failed") ||
				!strings.Contains(err.Error(), "cleanup is unconfirmed") {
				t.Fatalf("install failure did not propagate teardown failure: %v", err)
			}
			if len(provider.Live()) != 1 {
				t.Fatalf("failed destroy was not reflected as a live guest: %v", provider.Live())
			}
		})
	}
}

func TestV2TrialUncertainCleanupAndBadUsageHoldCeiling(t *testing.T) {
	t.Run("cleanup unconfirmed holds then reconcile recovers", func(t *testing.T) {
		f := newVerifiedTrialFixture(t)
		begin := beginVerifiedTrial(t, f, "begin-clean-1")
		acts, provider := attachTrialWorker(t, f)
		provider.failDests = map[string]error{}
		provider.mu.Lock()
		provider.allErr = errors.New("fake destroy failed")
		provider.mu.Unlock()
		result, err := acts.V2VerificationTrial(t.Context(), V2VerificationTrialRequest{
			Schema: OrderV2VerificationTrialRequestSchema, Order: f.order.ID, JobID: begin.JobID,
			Session: begin.Session, ManifestDigest: begin.ManifestDigest,
		})
		if err != nil || result.ResultDigest == "" {
			t.Fatalf("worker cleanup outcome: %+v %v", result, err)
		}
		if len(provider.Live()) != 1 {
			t.Fatalf("uncertain cleanup left %v guests", provider.Live())
		}
		f.desk.now = func() time.Time { return begin.IssuedAt.Add(3 * time.Minute) }
		_, err = f.desk.RecordOrderV2TrialWorkerResult(t.Context(), f.order.ID, begin.Session, begin.JobID, begin.ManifestDigest, result.ResultDigest)
		if err == nil || !errors.Is(err, ErrOrderV2TrialCleanup) {
			t.Fatalf("unconfirmed cleanup recorded a receipt: %v", err)
		}
		reservation, _ := f.desk.Reservation(f.order.ID, v2TrialEffectID(begin.Session))
		if reservation.Status != V2ReservationOpen || reservation.SettledMicros != 0 {
			t.Fatalf("unconfirmed cleanup settled the reservation: %+v", reservation)
		}
		if state := f.deskV2TrialState(t); len(state.Receipts) != 0 || state.Sessions[begin.Session].CleanupConfirmed {
			t.Fatalf("unconfirmed cleanup invented a receipt: %+v", state)
		}
		// Reconcile destroys the owned guest by its recorded identity and
		// records confirmation without inventing a receipt or booking spend.
		provider.clearDestroyFailures()
		reconciled, err := f.desk.ReconcileOrderV2Trial(t.Context(), provider, f.order.ID, "reconcile-trial-1", "coordinator")
		if err != nil || len(reconciled.Recovered) != 1 || len(provider.Live()) != 0 {
			t.Fatalf("reconcile owned trial guest: %+v %v live=%v", reconciled, err, provider.Live())
		}
		state := f.deskV2TrialState(t)
		if !state.Sessions[begin.Session].CleanupConfirmed || len(state.Receipts) != 0 {
			t.Fatalf("reconcile invented a receipt or lost cleanup: %+v", state)
		}
		reservation, err = f.desk.Reservation(f.order.ID, v2TrialEffectID(begin.Session))
		if err != nil || reservation.Status != V2ReservationSettled || reservation.SettledMicros != f.observer.spent {
			t.Fatalf("reconcile did not settle the preserved signed usage: %+v %v", reservation, err)
		}
	})
	for _, tc := range []struct {
		name   string
		mutate func(*testing.T, *v2VerificationFixture, *V2TrialWorkerOutput)
	}{
		{"missing signed usage", func(t *testing.T, f *v2VerificationFixture, out *V2TrialWorkerOutput) {
			out.Usage = OrderUsage{}
		}},
		{"tampered signed usage", func(t *testing.T, f *v2VerificationFixture, out *V2TrialWorkerOutput) {
			if len(out.Usage.Completion.Signature) != 0 {
				out.Usage.Completion.Signature[0] ^= 0xff
			}
		}},
		{"stale signed usage", func(t *testing.T, f *v2VerificationFixture, out *V2TrialWorkerOutput) {
			report := out.Usage.Reservation.Report
			report.At = report.At.Add(-2 * time.Hour)
			raw, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			out.Usage.Reservation.Signature = ed25519.Sign(f.observer.key, raw)
		}},
	} {
		t.Run(tc.name+" holds ceiling", func(t *testing.T) {
			f := newVerifiedTrialFixture(t)
			begin := beginVerifiedTrial(t, f, "begin-badusage-1")
			acts, provider := attachTrialWorker(t, f)
			result, err := acts.V2VerificationTrial(t.Context(), V2VerificationTrialRequest{
				Schema: OrderV2VerificationTrialRequestSchema, Order: f.order.ID, JobID: begin.JobID,
				Session: begin.Session, ManifestDigest: begin.ManifestDigest,
			})
			if err != nil || len(provider.Live()) != 0 {
				t.Fatalf("worker session: %+v %v live=%v", result, err, provider.Live())
			}
			output, err := v2ReadTrialOutput(f.outputDir, begin.JobID, f.order.ID, begin.ManifestDigest, result.ResultDigest)
			if err != nil {
				t.Fatal(err)
			}
			tc.mutate(t, f, &output)
			if err = os.RemoveAll(f.outputDir); err != nil {
				t.Fatal(err)
			}
			if err = os.MkdirAll(f.outputDir, 0700); err != nil {
				t.Fatal(err)
			}
			tamperedDigest, err := v2WriteTrialOutput(f.outputDir, output, begin.ManifestDigest)
			if err != nil {
				t.Fatalf("write tampered output fixture: %v", err)
			}
			f.desk.now = func() time.Time { return begin.IssuedAt.Add(3 * time.Minute) }
			_, err = f.desk.RecordOrderV2TrialWorkerResult(t.Context(), f.order.ID, begin.Session, begin.JobID, begin.ManifestDigest, tamperedDigest)
			if err == nil {
				t.Fatal("unusable trial signed usage was accepted")
			}
			reservation, rerr := f.desk.Reservation(f.order.ID, v2TrialEffectID(begin.Session))
			if rerr != nil || reservation.Status != V2ReservationOpen || reservation.SettledMicros != 0 {
				t.Fatalf("unusable trial usage settled or released the reservation: %v %+v", rerr, reservation)
			}
			state := f.deskV2TrialState(t)
			if len(state.Receipts) != 0 {
				t.Fatalf("unusable trial usage invented a receipt: %+v", state.Receipts)
			}
			if state.Sessions[begin.Session].State != V2TrialLaunchFailed {
				t.Fatalf("unusable trial usage did not record the launch failure: %+v", state.Sessions[begin.Session])
			}
		})
	}
}

var _ = json.Marshal
var _ = rand.Text
var _ = ed25519.PublicKey{}
var _ = evidence.OrderKindScopeV2
var _ = slices.Clone[[]string]

func trialGatewayActionForTest(t *testing.T, f *v2VerificationFixture, purpose, order, assignment, person, role, requestID, candidate string) V2TrialGatewayAction {
	t.Helper()
	if len(f.desk.policy.Approvals.DecisionKey) != ed25519.PublicKeySize {
		pub, _ := f.profile.gatewayKey.Public().(ed25519.PublicKey)
		f.desk.policy.Approvals.DecisionKey = append([]byte(nil), pub...)
	}
	now := f.desk.Now().UTC()
	action := V2TrialGatewayAction{
		Version: V2TrialGatewayActionVersion, Purpose: purpose, Project: f.desk.Project(),
		TenantID: f.desk.policy.Approvals.Tenant, Person: person, Role: role, Order: order,
		Assignment: assignment, CandidateDigest: candidate, Session: assignment, RequestID: requestID,
		IssuedAt: now, ExpiresAt: now.Add(time.Minute),
	}
	if purpose == V2TrialPurposeEnd {
		action.Assignment = ""
		action.Session = order // caller passes session through order argument
	}
	if err := SignV2TrialGatewayAction(&action, f.profile.gatewayKey); err != nil {
		t.Fatalf("sign trial gateway action: %v", err)
	}
	return action
}

func testTrialGatewayBeginAction(f *v2VerificationFixture, assignment, reviewer, role, requestID, candidate string) V2TrialGatewayAction {
	now := f.desk.Now().UTC()
	action := V2TrialGatewayAction{
		Version: V2TrialGatewayActionVersion, Purpose: V2TrialPurposeBegin, Project: f.desk.Project(),
		TenantID: f.desk.policy.Approvals.Tenant, Person: reviewer, Role: role, Order: f.order.ID,
		Assignment: assignment, CandidateDigest: candidate, RequestID: requestID,
		IssuedAt: now, ExpiresAt: now.Add(time.Minute),
	}
	if err := SignV2TrialGatewayAction(&action, f.profile.gatewayKey); err != nil {
		panic(err)
	}
	return action
}

func testTrialGatewayEndAction(f *v2VerificationFixture, session, reviewer, role, requestID string) V2TrialGatewayAction {
	now := f.desk.Now().UTC()
	action := V2TrialGatewayAction{
		Version: V2TrialGatewayActionVersion, Purpose: V2TrialPurposeEnd, Project: f.desk.Project(),
		TenantID: f.desk.policy.Approvals.Tenant, Person: reviewer, Role: role, Order: f.order.ID,
		Session: session, RequestID: requestID, IssuedAt: now, ExpiresAt: now.Add(time.Minute),
	}
	if err := SignV2TrialGatewayAction(&action, f.profile.gatewayKey); err != nil {
		panic(err)
	}
	return action
}

func startTrialServiceSocket(t *testing.T, f *v2VerificationFixture) (*V2TrialService, *V2TrialClient, string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "trial.sock")
	f.desk.cfg.Orders.V2TrialSocket = socket
	service, err := NewV2TrialService(f.desk)
	if err != nil {
		t.Fatalf("new trial service: %v", err)
	}
	ready := make(chan struct{})
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(t.Context())
	go func() { done <- service.serve(ctx, socket, func() { close(ready) }) }()
	select {
	case <-ready:
	case err = <-done:
		cancel()
		t.Fatalf("trial service stopped before ready: %v", err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("trial service did not start")
	}
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("trial service did not stop")
		}
	})
	client, err := NewV2TrialClient(socket)
	if err != nil {
		t.Fatal(err)
	}
	return service, client, socket
}

func TestV2TrialCoordinatorServiceBindingsChecksAndSignedControls(t *testing.T) {
	f := newVerifiedTrialFixture(t)
	assignment, reviewer := trialTestAssignment(f)
	service, client, socket := startTrialServiceSocket(t, f)
	if info, err := os.Lstat(socket); err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm()&0077 != 0 {
		t.Fatalf("trial service socket is not private: %+v %v", info, err)
	}
	// Failed/unsigned starts must not create a lease.
	if _, err := client.Begin(t.Context(), V2TrialGatewayAction{
		Version: V2TrialGatewayActionVersion, Purpose: V2TrialPurposeBegin, Project: "proj",
		Order: f.order.ID, Assignment: assignment, Person: reviewer, RequestID: "unsigned-begin",
		IssuedAt: f.desk.Now().UTC(), ExpiresAt: f.desk.Now().UTC().Add(time.Minute),
	}); err == nil {
		t.Fatal("unsigned trial begin was accepted")
	}
	candidate, ok, err := f.order.CurrentCandidate()
	if err != nil || !ok {
		t.Fatal(err)
	}
	controls := make(chan V2TrialControlFrame, 8)
	subCtx, stopSub := context.WithCancel(t.Context())
	go func() {
		_ = client.SubscribeRelay(subCtx, func(frame V2TrialControlFrame) error {
			controls <- frame
			return nil
		})
	}()
	t.Cleanup(stopSub)
	time.Sleep(100 * time.Millisecond)
	beginAction := testTrialGatewayBeginAction(f, assignment, reviewer, "reviewer", "svc-begin-1", candidate.Digest)
	begin, err := client.Begin(t.Context(), beginAction)
	if err != nil || begin.Session == "" || begin.Grant.Principal != reviewer {
		t.Fatalf("trial service begin: %+v %v", begin, err)
	}
	select {
	case frame := <-controls:
		if frame.Type != v2TrialControlAuthorize || frame.Grant == nil || frame.Grant.Session != begin.Session {
			t.Fatalf("open control frame: %+v", frame)
		}
		if err := VerifyV2TrialControlFrame(frame, f.desk.journal.pub); err != nil {
			t.Fatalf("open control frame does not verify: %v", err)
		}
		foreignPub, _, _ := ed25519.GenerateKey(rand.Reader)
		if VerifyV2TrialControlFrame(frame, foreignPub) == nil {
			t.Fatal("wrong-key open control frame verified")
		}
		if err := VerifyV2TrialControlFrame(V2TrialControlFrame{Version: frame.Version, Type: frame.Type, Session: frame.Session}, f.desk.journal.pub); err == nil {
			t.Fatal("unsigned control frame verified")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no signed open control frame was delivered")
	}
	// Replayed begin request is idempotent and returns the same session.
	replay, err := client.Begin(t.Context(), beginAction)
	if err != nil || replay.Session != begin.Session || !reflect.DeepEqual(replay.Grant, begin.Grant) {
		t.Fatalf("replayed service begin: %+v %v", replay, err)
	}
	// Wrong reviewer signed action is refused.
	wrongReviewer := testTrialGatewayBeginAction(f, assignment, "carol", "reviewer", "svc-begin-wrong", candidate.Digest)
	if _, err = client.Begin(t.Context(), wrongReviewer); err == nil {
		t.Fatal("non-assigned reviewer begin was accepted")
	}
	// Check succeeds for the live grant and fails when the reviewer role is withdrawn.
	if err = client.Check(t.Context(), begin.Grant, "authorize", ""); err != nil {
		t.Fatalf("coordinator check refused live grant: %v", err)
	}
	person := f.desk.policy.Approvals.People[reviewer]
	withdrawn := person
	withdrawn.Roles = []string{"implementer"}
	f.desk.policy.Approvals.People[reviewer] = withdrawn
	if err = client.Check(t.Context(), begin.Grant, "authorize", ""); err == nil {
		t.Fatal("withdrawn reviewer role still passed coordinator check")
	}
	f.desk.policy.Approvals.People[reviewer] = person
	// Guest attachment binds the exact disposable guest identity.
	guestID := "guest-trial-1"
	attached, err := client.Attach(t.Context(), f.order.ID, begin.Session, guestID)
	if err != nil || attached.Guest != guestID {
		t.Fatalf("attach trial guest: %+v %v", attached, err)
	}
	if err = client.Check(t.Context(), begin.Grant, "guest", guestID); err != nil {
		t.Fatalf("coordinator guest check refused the attached guest: %v", err)
	}
	if err = client.Check(t.Context(), begin.Grant, "guest", "guest-other"); err == nil {
		t.Fatal("coordinator guest check accepted another guest")
	}
	// End by the wrong principal is refused; the reviewer's end closes access.
	stolenEnd := testTrialGatewayEndAction(f, begin.Session, "carol", "reviewer", "svc-end-stolen")
	if _, err = client.End(t.Context(), stolenEnd); err == nil {
		t.Fatal("wrong principal ended the trial session")
	}
	endOut, err := client.End(t.Context(), testTrialGatewayEndAction(f, begin.Session, reviewer, "reviewer", "svc-end-1"))
	if err != nil || endOut.EndRequestedAt.IsZero() {
		t.Fatalf("reviewer trial end: %+v %v", endOut, err)
	}
	if err = client.Check(t.Context(), begin.Grant, "frame", ""); err == nil {
		t.Fatal("ended trial session still passed coordinator check")
	}
	select {
	case frame := <-controls:
		if frame.Type != v2TrialControlClose || frame.Session != begin.Session {
			t.Fatalf("close control frame: %+v", frame)
		}
		if err := VerifyV2TrialControlFrame(frame, f.desk.journal.pub); err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no signed close control frame was delivered")
	}
	// A service broadcast revoke is signed with the coordinator key too.
	if err = service.BroadcastRevoke(begin.Session, "assignment withdrawn"); err != nil {
		t.Fatal(err)
	}
	select {
	case frame := <-controls:
		if frame.Type != v2TrialControlRevoke || frame.Session != begin.Session {
			t.Fatalf("revoke control frame: %+v", frame)
		}
		if err := VerifyV2TrialControlFrame(frame, f.desk.journal.pub); err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no signed revoke control frame was delivered")
	}
}

func TestV2TrialCoordinatorCheckDeniesReplacementAndExpiry(t *testing.T) {
	t.Run("candidate replacement", func(t *testing.T) {
		f := newVerifiedTrialFixture(t)
		assignment, reviewer := trialTestAssignment(f)
		begin := beginVerifiedTrial(t, f, "begin-replace-1")
		_ = assignment
		_ = reviewer
		if err := f.desk.CheckOrderV2TrialGrant(t.Context(), begin.Grant, "authorize", ""); err != nil {
			t.Fatalf("live grant refused: %v", err)
		}
		publish, err := NewV2Event("candidate_publish", "coordinator", "proj", time.Now().UTC(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err = publish.WithEventID("publish-trial-replace"); err != nil {
			t.Fatal(err)
		}
		if _, err = f.desk.PublishCandidate(f.order.ID, publish, V2CandidateRef{
			Digest: digestOfBytes([]byte("replacement trial candidate")), Generation: f.order.Generation + 1, At: time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}
		if err = f.desk.CheckOrderV2TrialGrant(t.Context(), begin.Grant, "frame", ""); err == nil {
			t.Fatal("candidate replacement did not revoke trial access")
		}
	})
	t.Run("expired lease", func(t *testing.T) {
		f := newVerifiedTrialFixture(t)
		begin := beginVerifiedTrial(t, f, "begin-expire-1")
		if err := f.desk.CheckOrderV2TrialGrant(t.Context(), begin.Grant, "authorize", ""); err != nil {
			t.Fatalf("live grant refused: %v", err)
		}
		f.desk.now = func() time.Time { return begin.ExpiresAt.Add(time.Minute) }
		if err := f.desk.CheckOrderV2TrialGrant(t.Context(), begin.Grant, "frame", ""); err == nil {
			t.Fatal("expired trial lease passed coordinator check")
		}
	})
}

func TestV2FlowProductionTrialPreparesDispatchesAndRecordsAsyncSession(t *testing.T) {
	f := newVerifiedTrialFixture(t)
	begin := beginVerifiedTrial(t, f, "begin-flow-1")
	coord := &V2FlowActivities{Desk: f.desk, Trial: &v2FlowProductionTrial{Desk: f.desk}}
	worker, provider := attachTrialWorker(t, f)
	trialReq := V2FlowTrialRequest{Order: f.order.ID, Candidate: begin.CandidateDigest, Seed: "flow-seed"}
	dispatched, err := coord.V2FlowTrial(t.Context(), trialReq)
	if err != nil || !dispatched.Configured || dispatched.Job == nil ||
		dispatched.Job.JobID != begin.JobID || dispatched.Job.ManifestDigest != begin.ManifestDigest ||
		dispatched.Job.Order != f.order.ID || dispatched.Job.Session != begin.Session {
		t.Fatalf("production V2FlowTrial did not hand off the prepared async job: %+v %v", dispatched, err)
	}
	verified, err := worker.V2VerificationTrial(t.Context(), dispatched.Job.Request())
	if err != nil || verified.ResultDigest == "" || len(provider.Live()) != 0 {
		t.Fatalf("verification queue trial activity: %+v %v live=%v", verified, err, provider.Live())
	}
	f.desk.now = func() time.Time { return begin.IssuedAt.Add(3 * time.Minute) }
	recorded, err := coord.V2FlowTrial(t.Context(), V2FlowTrialRequest{
		Order: f.order.ID, Candidate: begin.CandidateDigest, Seed: "flow-seed", Observation: &verified,
	})
	if err != nil || !recorded.Configured || !recorded.Opened {
		t.Fatalf("production V2FlowTrial did not record the observed session: %+v %v", recorded, err)
	}
	state := f.deskV2TrialState(t)
	if len(state.Receipts) != 1 || state.Receipts[0].Session != begin.Session {
		t.Fatalf("async flow recorded no trial receipt: %+v", state.Receipts)
	}
	reservation, err := f.desk.Reservation(f.order.ID, v2TrialEffectID(begin.Session))
	if err != nil || reservation.Status != V2ReservationSettled || reservation.SettledMicros != f.observer.spent {
		t.Fatalf("async flow did not settle signed usage: %+v %v", reservation, err)
	}
}

func TestV2OrderWorkflowRunsProductionAsyncTrialSession(t *testing.T) {
	f := newVerifiedTrialFixture(t)
	begin := beginVerifiedTrial(t, f, "workflow-trial-begin-1")
	acts, provider := attachTrialWorker(t, f)
	coord := &V2FlowActivities{
		Desk:   f.desk,
		Trial:  &v2FlowProductionTrial{Desk: f.desk},
		Guests: func(context.Context) ([]sandbox.Info, error) { return nil, nil },
	}
	var suite testsuite.WorkflowTestSuite
	env := suite.NewTestWorkflowEnvironment()
	env.SetStartWorkflowOptions(client.StartWorkflowOptions{ID: V2OrderFlowID(f.order.ID), TaskQueue: "orders-v2"})
	env.SetTestTimeout(60 * time.Second)
	env.RegisterWorkflowWithOptions(V2OrderWorkflow, workflow.RegisterOptions{Name: V2OrderWorkflowName})
	for _, reg := range []struct {
		name string
		fn   any
	}{
		{"V2FlowSnapshot", coord.V2FlowSnapshot},
		{"V2FlowRecover", coord.V2FlowRecover},
		{"V2FlowHold", coord.V2FlowHold},
		{"V2FlowTrial", coord.V2FlowTrial},
		{"V2VerificationTrial", acts.V2VerificationTrial},
	} {
		env.RegisterActivityWithOptions(reg.fn, activity.RegisterOptions{Name: reg.name})
	}
	env.ExecuteWorkflow(V2OrderWorkflow, V2FlowInput{
		Schema: v2FlowInputSchema, Order: f.order.ID,
		ExecutionQueue: "orders-v2-execution", VerificationQueue: "orders-v2-verification",
	})
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("production async trial workflow: %v", err)
	}
	if len(provider.Live()) != 0 {
		t.Fatalf("workflow trial left live guests: %v", provider.Live())
	}
	state := f.deskV2TrialState(t)
	if len(state.Receipts) != 1 || state.Receipts[0].Session != begin.Session || state.Receipts[0].Retired {
		t.Fatalf("workflow did not record the async trial receipt: %+v", state.Receipts)
	}
	reservation, err := f.desk.Reservation(f.order.ID, v2TrialEffectID(begin.Session))
	if err != nil || reservation.Status != V2ReservationSettled || reservation.SettledMicros != f.observer.spent {
		t.Fatalf("workflow trial settlement = %+v %v", reservation, err)
	}
}

type trialDeadlineGuest struct {
	sandbox.Sandbox
	calls    [][]string
	deadline time.Time
	hasLimit bool
}

func (g *trialDeadlineGuest) Execute(ctx context.Context, cmd sandbox.Command) (sandbox.Execution, error) {
	g.calls = append(g.calls, append([]string(nil), cmd.Argv...))
	g.deadline, g.hasLimit = ctx.Deadline()
	return sandbox.Execution{Stdout: "ok\n"}, nil
}

func TestV2TrialProductionGuestRunnerRunsPinnedProgramsWithDeadline(t *testing.T) {
	pins := trialGuestTestPins(t)
	now := time.Now().UTC()
	job := V2TrialJob{
		Schema: V2TrialJobSchema, Version: 1, JobID: "trial-job-runner", Order: "v2-order-runner",
		Session: "trial-session-runner", Assignment: "trial-bob", Reviewer: "bob", Role: "reviewer",
		Effect: "effect-runner", Account: "acct", ReserveMicros: 10, CandidateDigest: "sha256:" + strings.Repeat("a", 64),
		ScopeDigest: "sha256:" + strings.Repeat("b", 64), Generation: 1, Revision: 1,
		PackageDigest: "sha256:" + strings.Repeat("c", 64), InstructionsDigest: "sha256:" + strings.Repeat("d", 64),
		EvidenceDigest: "sha256:" + strings.Repeat("e", 64), Relay: "relay.example:9443", RelayTLS: true,
		Origin: pins.Origin, Fixture: pins.Fixtures[0], Fixtures: []string{pins.Fixtures[0]},
		AllowedInputs: []string{pins.AllowedInputs[0]}, IdleSeconds: 30, Limits: defaultV2TrialLimits(),
		IssuedAt: now, ExpiresAt: now.Add(15 * time.Minute), AbsoluteDeadline: now.Add(10 * time.Minute),
		Pins: pins, Ticket: "ticket", InputDigest: "sha256:" + strings.Repeat("f", 64),
	}
	guest := &trialDeadlineGuest{}
	runner := defaultV2TrialSessionRunner(V2TrialGuestSession{})
	if _, err := runner(t.Context(), V2TrialGuestSession{Job: job, Guest: guest, Pins: pins}); err != nil {
		t.Fatalf("production guest runner: %v", err)
	}
	wantArgv := []string{pins.Client.Path, pins.Browser.Path, V2TrialGuestManifestPath}
	if len(guest.calls) != 1 || !slices.Equal(guest.calls[0], wantArgv) {
		t.Fatalf("guest runner executed %v, want %v", guest.calls, wantArgv)
	}
	if !guest.hasLimit || !guest.deadline.Equal(job.AbsoluteDeadline) {
		t.Fatalf("guest runner deadline = %v (set=%v), want absolute deadline %v", guest.deadline, guest.hasLimit, job.AbsoluteDeadline)
	}
	// An already-expired grant never starts the guest client.
	expired := &trialDeadlineGuest{}
	job.ExpiresAt = now.Add(-time.Second)
	if _, err := runner(t.Context(), V2TrialGuestSession{Job: job, Guest: expired, Pins: pins}); err == nil {
		t.Fatal("guest runner started after the grant expired")
	}
	if len(expired.calls) != 0 {
		t.Fatalf("expired guest runner still executed %v", expired.calls)
	}
}

func TestV2TrialReviewerEndBeforeWorkerResultStillRecordsReceipt(t *testing.T) {
	f := newVerifiedTrialFixture(t)
	begin := beginVerifiedTrial(t, f, "begin-end-record-1")
	acts, provider := attachTrialWorker(t, f)
	result, err := acts.V2VerificationTrial(t.Context(), V2VerificationTrialRequest{
		Schema: OrderV2VerificationTrialRequestSchema, Order: f.order.ID, JobID: begin.JobID,
		Session: begin.Session, ManifestDigest: begin.ManifestDigest,
	})
	if err != nil || result.ResultDigest == "" || len(provider.Live()) != 0 {
		t.Fatalf("worker trial session: %+v %v live=%v", result, err, provider.Live())
	}
	ended, err := f.desk.EndOrderV2Trial(t.Context(), f.order.ID, begin.Session, begin.Reviewer, "reviewer-end-1")
	if err != nil || ended.EndRequestedAt.IsZero() {
		t.Fatalf("reviewer end: %+v %v", ended, err)
	}
	if err = f.desk.CheckOrderV2TrialGrant(t.Context(), begin.Grant, "frame", ""); err == nil {
		t.Fatal("ended trial lease still passed coordinator check")
	}
	f.desk.now = func() time.Time { return begin.IssuedAt.Add(3 * time.Minute) }
	recorded, err := f.desk.RecordOrderV2TrialWorkerResult(t.Context(), f.order.ID, begin.Session, begin.JobID, begin.ManifestDigest, result.ResultDigest)
	if err != nil || recorded.Seal == nil || recorded.Lease.State != V2TrialClosed {
		t.Fatalf("record after reviewer end: %+v %v", recorded, err)
	}
	reservation, err := f.desk.Reservation(f.order.ID, v2TrialEffectID(begin.Session))
	if err != nil || reservation.Status != V2ReservationSettled || reservation.SettledMicros != f.observer.spent {
		t.Fatalf("reviewer-ended trial settlement = %+v %v", reservation, err)
	}
}
