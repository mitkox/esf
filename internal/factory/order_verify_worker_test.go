package factory

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/sandbox"
)

// v2VerificationFixture builds one profile-authorized V2 order in Running with
// two captured code attempts whose projections are stored in the journal. It
// is the coordinator-side fixture for split qualification tests.
type v2VerificationFixture struct {
	t           *testing.T
	profile     *v2ProfileDeskFixture
	desk        *V2Desk
	order       V2Order
	scope       evidence.OrderV2Scope
	scopeSeal   evidence.OrderSeal
	observer    *v2PlanMeterObserver
	cfg         Config
	root        string
	inputDir    string
	outputDir   string
	configFile  string
	role        OrderV2VerificationConfig
	workerCfg   Config
	admission   string
	stopAdmit   func()
	attemptRepo map[string]string
	attemptTree map[string]string
}

func v2VerificationFixtureFor(t *testing.T) *v2VerificationFixture {
	t.Helper()
	return v2VerificationFixtureWithProfile(t, nil)
}

func v2VerificationFixtureWithProfile(t *testing.T, mutate func(*OrderV2Profile)) *v2VerificationFixture {
	t.Helper()
	f := v2ProfileDesk(t)
	if mutate != nil {
		mutate(&f.profile)
		raw, err := json.Marshal(f.profile)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(f.profileFile, raw, 0600); err != nil {
			t.Fatal(err)
		}
		loaded, err := LoadOrderV2Profile(f.profileFile)
		if err != nil {
			t.Fatalf("mutated profile: %v", err)
		}
		f.profile = loaded
		f.desk.profile = &loaded
	}
	obs := f.preparePlanning(t, 17, 0)
	if err := os.Chmod(obs.runtime.SocketPath, 0600); err != nil {
		t.Fatal(err)
	}
	v2BindProfileCutover(t, f, obs.key, 0)
	// The profile fixture's captured paths are src/*; keep risk evaluation low
	// for this fixture while preserving the real frozen scope and grant.
	f.desk.policy.WorkType = "docs"
	riskPolicy := f.cfg.Policies["standard"]
	riskPolicy.DocsAllowlist = append(riskPolicy.DocsAllowlist, "src/")
	f.cfg.Policies["standard"] = riskPolicy
	f.desk.cfg = f.cfg
	provider, guarded := newV2PlanTestProvider(t, f.profile, v2TestProgram)
	planner, err := NewV2ProgramPlanner(f.desk, f.profile, guarded)
	if err != nil {
		t.Fatal(err)
	}
	order := f.createOrderRequest(t, "request-verify")
	res, err := f.desk.PlanV2Order(t.Context(), order.ID, planner, V2LifecycleOptions{
		Authority: f.access, RouteScope: true, At: f.clock,
	})
	if err != nil || !res.Routed {
		t.Fatalf("plan order: %+v %v", res, err)
	}
	f.authorizeScope(t, order.ID, res.Route)
	// Transition the authorized order to Running, as the coordinator start
	// activity does, then admit and capture both code attempts through the real
	// attempt runner.
	startEvent := v2ProfileEvent(t, "start", "coordinator", f.desk.Project(), "start-execution", f.clock, map[string]string{"step": "start"})
	if _, err = f.desk.Update(order.ID, startEvent, func(o *V2Order) (string, error) {
		return "running", o.Transition(V2StageRunning, "execution started", startEvent)
	}); err != nil {
		t.Fatalf("start running: %v", err)
	}
	admitEvent := v2ProfileEvent(t, "admit", "coordinator", f.desk.Project(), "admit-1", f.clock, map[string]string{"step": "admit-1"})
	attempts, err := f.desk.V2AdmitAttempts(order.ID, admitEvent)
	if err != nil || len(attempts) != 2 {
		t.Fatalf("admit attempts: %+v %v", attempts, err)
	}
	patches := map[string]map[string]string{
		"api-export": {"src/app.go": "package app\n\nfunc Export() {}\n\n// verified\n"},
		"web-ui":     {"src/ui.js": "export const rows = [];\nexport const site = 'north';\n// verified\n"},
	}
	attemptRepo := map[string]string{}
	attemptTree := map[string]string{}
	for _, attempt := range attempts {
		repo, ok := f.desk.policy.Repositories[attempt.Repository]
		if !ok {
			t.Fatalf("attempt repository %q is not enrolled", attempt.Repository)
		}
		source := strings.TrimPrefix(repo.Source, "local:")
		change, ok := patches[attempt.Task]
		if !ok {
			t.Fatalf("no fixture patch for %q", attempt.Task)
		}
		patch := v2PatchFiles(t, source, change)
		stager := V2SandboxStager{Sandbox: v2LocalSandbox{}, Directory: v2Clone(t, source)}
		executor := v2ExecutorFunc(func(ctx context.Context, req V2AttemptExecution) (V2AttemptResult, error) {
			result, err := v2ChangeExecutor(patch).V2Execute(ctx, req)
			if err != nil {
				return result, err
			}
			result.Usage = V2AttemptUsage{Micros: 10, Receipt: digestOfBytes([]byte("verification-fixture-attempt-usage"))}
			return result, nil
		})
		settlement, err := f.desk.V2RunAttempt(t.Context(), order.ID, attempt.ID, stager, executor)
		if err != nil || !settlement.Credited {
			status, _ := f.desk.V2ExecutionStatusFor(order.ID)
			t.Fatalf("run attempt %q: %+v %v failures=%+v attempts=%+v", attempt.Task, settlement, err, status.Failures, status.Attempts)
		}
		attemptRepo[attempt.Task] = attempt.Repository
	}
	status, err := f.desk.V2ExecutionStatusFor(order.ID)
	if err != nil {
		t.Fatalf("execution status: %v", err)
	}
	for _, output := range status.Outputs {
		attemptTree[output.Task] = output.OutputTree
	}
	_ = provider
	// Verification input and output staging are separate canonical owner-only
	// directories.
	root := v2TestDir(t)
	if root, err = filepath.EvalSymlinks(root); err != nil {
		t.Fatal(err)
	}
	inputDir := filepath.Join(root, "verify-input")
	outputDir := filepath.Join(root, "verify-output")
	for _, dir := range []string{inputDir, outputDir} {
		if err = os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	socketDir, err := os.MkdirTemp("/tmp", "esf-vfy-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	if err = os.Chmod(socketDir, 0700); err != nil {
		t.Fatal(err)
	}
	admission := filepath.Join(socketDir, "admission.sock")
	// The coordinator config gets the verification mounts and admission socket.
	f.cfg.Orders.V2VerificationInputDir = inputDir
	f.cfg.Orders.V2VerificationOutputDir = outputDir
	f.cfg.Orders.V2VerificationQueue = "orders-v2-verification"
	f.cfg.Orders.V2AdmissionSocket = admission
	f.desk.cfg = f.cfg
	// Dedicated role config (no journal, policy, model or gateway authority).
	role := OrderV2VerificationConfig{
		Schema: OrderV2VerificationConfigSchema, Version: OrderV2VerificationConfigVersion,
		Project: "proj", Queue: "orders-v2-verification",
		Template: f.profile.Trial.Template, TimeoutSeconds: f.profile.Trial.TimeoutSeconds,
		AllowOut:       append([]string(nil), f.profile.Trial.AllowOut...),
		ObserverSocket: obs.runtime.SocketPath, AdmissionSocket: admission,
		ProfileFile: f.profileFile, InputDir: inputDir, OutputDir: outputDir,
		Cube: OrderV2VerificationCube{APIURL: "http://127.0.0.1:4000"},
	}
	configFile := filepath.Join(root, "verification-config.json")
	raw, err := json.Marshal(role)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(configFile, raw, 0600); err != nil {
		t.Fatal(err)
	}
	// Minimal journal-free worker host config: shared config carries no policy,
	// key, token, journal, harness or delivery authority.
	workerCfg := Config{Orders: OrderConfig{
		V2Mode: V2Protected, V2Queue: "orders-v2", V2ExecutionQueue: "orders-v2-execution",
		V2VerificationQueue: "orders-v2-verification", V2VerificationConfigFile: configFile,
		V2ProfileFile: f.profileFile, V2VerificationInputDir: inputDir, V2VerificationOutputDir: outputDir,
	}}
	scope, seal, _, err := f.desk.OrderV2ScopeForGrant(order.ID)
	if err != nil {
		t.Fatalf("scope for grant: %v", err)
	}
	loaded, _, err := f.desk.Load(order.ID)
	if err != nil {
		t.Fatal(err)
	}
	return &v2VerificationFixture{
		t: t, profile: f, desk: f.desk, order: loaded, scope: scope, scopeSeal: seal, observer: obs,
		cfg: f.cfg, root: root, inputDir: inputDir, outputDir: outputDir, configFile: configFile,
		role: role, workerCfg: workerCfg, admission: admission,
		attemptRepo: attemptRepo, attemptTree: attemptTree,
	}
}

func (f *v2VerificationFixture) startAdmission() {
	f.t.Helper()
	if f.stopAdmit != nil {
		return
	}
	stop, err := startV2AdmissionSocket(context.Background(), f.cfg, f.desk)
	if err != nil {
		f.t.Fatalf("start admission socket: %v", err)
	}
	f.stopAdmit = stop
	f.t.Cleanup(stop)
}

func (f *v2VerificationFixture) fixturesForScope() map[string][]byte {
	fixtures := map[string][]byte{}
	candidates := [][]byte{
		[]byte("fixture-replay"), []byte("fixture-site"), []byte("fixture-visible"),
		[]byte("fixture-replay\n"), []byte("fixture-site\n"),
	}
	for name, check := range f.scope.Checks {
		if check.Family == evidence.OrderV2FamilyManual || check.FixtureDigest == "" {
			continue
		}
		for _, candidate := range candidates {
			if digestOfBytes(candidate) == check.FixtureDigest {
				fixtures[name] = candidate
				break
			}
		}
		if _, ok := fixtures[name]; !ok {
			f.t.Fatalf("no fixture bytes for check %q digest %s", name, check.FixtureDigest)
		}
	}
	return fixtures
}

func (f *v2VerificationFixture) coordinatorActivities() *V2FlowActivities {
	return &V2FlowActivities{Desk: f.desk}
}

func (f *v2VerificationFixture) workerActivities(providerFaults *qualifyV2Faults) (*V2VerificationActivities, *qualifyV2Provider) {
	f.t.Helper()
	pins, err := v2ProfileQualifyPins(f.profile.profile)
	if err != nil {
		f.t.Fatal(err)
	}
	base := f.scope.Repositories["api"].Base
	tree := f.attemptTree["api-export"]
	if tree == "" {
		f.t.Fatalf("no api attempt tree: %v", f.attemptTree)
	}
	provider := newQualifyV2Provider(f.t, pins, f.scope, f.fixturesForScope(), base, tree)
	if providerFaults != nil {
		provider.faults = *providerFaults
	}
	provider.guard = nil // the wrapper enforces the worker's single creation guard
	acts, err := NewV2VerificationActivities(f.workerCfg)
	if err != nil {
		f.t.Fatalf("verification activities: %v", err)
	}
	acts.ProviderFactory = func(_ OrderV2VerificationConfig, guard *V2CreateGuard) (sandbox.Provider, error) {
		return NewV2GuardedProvider(provider, guard)
	}
	return acts, provider
}

func TestV2VerificationWorkerEndToEndRecordsCandidate(t *testing.T) {
	f := v2VerificationFixtureFor(t)
	f.startAdmission()
	coord := f.coordinatorActivities()
	worker, _ := f.workerActivities(nil)
	prepared, err := coord.V2FlowQualifPrepare(t.Context(), V2FlowSealRequest{Order: f.order.ID, Seed: "seed"})
	if err != nil || !prepared.Configured || prepared.JobID == "" || !orderV2QualifDigest(prepared.ManifestDigest) {
		t.Fatalf("prepare: %+v %v", prepared, err)
	}
	verified, err := worker.V2VerificationQualify(t.Context(), prepared.Request)
	if err != nil || verified.ResultDigest == "" || verified.JobID != prepared.JobID {
		t.Fatalf("worker verify: %+v %v", verified, err)
	}
	recorded, err := coord.V2FlowQualifRecord(t.Context(), V2FlowQualifRecordRequest{
		Schema: orderV2VerificationPreparedSchema, Order: f.order.ID, JobID: prepared.JobID,
		ManifestDigest: prepared.ManifestDigest, ResultDigest: verified.ResultDigest,
	})
	if err != nil || !recorded.Ready || recorded.Candidate == "" {
		t.Fatalf("record: %+v %v", recorded, err)
	}
	order, _, err := f.desk.Load(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	if order.Stage != V2StageVerified {
		t.Fatalf("stage = %s, want Verified", order.Stage)
	}
	current, ok, err := order.CurrentCandidate()
	if err != nil || !ok || current.Digest != recorded.Candidate || current.Generation != order.Generation {
		t.Fatalf("published candidate: %+v %v %v", current, ok, err)
	}
}

var _ = ed25519.PublicKey{}
var _ = errors.New

// v2RefusingAdmission is a narrow fake admission peer used to prove the worker
// never creates a guest after a denied claim or lost admission reply.
type v2RefusingAdmission struct {
	status string
	err    error
	calls  int
}

func (a *v2RefusingAdmission) result(req V2FirstUseRequest) (V2FirstUseClaim, error) {
	a.calls++
	if a.err != nil {
		return V2FirstUseClaim{}, a.err
	}
	return V2FirstUseClaim{
		EffectID: req.EffectID, Kind: req.Kind, Phase: req.Phase, Lease: req.Lease,
		CubeID: req.CubeID, Account: req.Account, Generation: req.Generation, Status: a.status,
	}, nil
}

func (a *v2RefusingAdmission) ClaimFirstUse(_ context.Context, _ string, req V2FirstUseRequest) (V2FirstUseClaim, error) {
	return a.result(req)
}
func (a *v2RefusingAdmission) BeginFirstUse(_ context.Context, _ string, req V2FirstUseRequest) (V2FirstUseClaim, error) {
	return a.result(req)
}
func (a *v2RefusingAdmission) RecordFirstUse(_ context.Context, _ string, req V2FirstUseRequest) (V2FirstUseClaim, error) {
	return a.result(req)
}
func (a *v2RefusingAdmission) ClaimMetering(_ context.Context, _ string, req V2FirstUseRequest) (V2FirstUseClaim, error) {
	return a.result(req)
}
func (a *v2RefusingAdmission) BeginMetering(_ context.Context, _ string, req V2FirstUseRequest) (V2FirstUseClaim, error) {
	return a.result(req)
}

func TestV2VerificationRecordRefusesTamperedOutputsWithoutSettlement(t *testing.T) {
	f := v2VerificationFixtureFor(t)
	f.startAdmission()
	coord := f.coordinatorActivities()
	worker, _ := f.workerActivities(nil)
	prepared, err := coord.V2FlowQualifPrepare(t.Context(), V2FlowSealRequest{Order: f.order.ID, Seed: "seed"})
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	verified, err := worker.V2VerificationQualify(t.Context(), prepared.Request)
	if err != nil {
		t.Fatalf("worker verify: %v", err)
	}
	before, err := f.desk.Budget()
	if err != nil {
		t.Fatal(err)
	}
	rawResult, err := v2ReadOutputBlob(f.outputDir, verified.ResultDigest, 64<<20)
	if err != nil {
		t.Fatalf("read worker result: %v", err)
	}
	base := func() V2VerificationOutput {
		var out V2VerificationOutput
		if err := decodeOrder(rawResult, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	cases := []struct {
		name   string
		mutate func(*V2VerificationOutput)
	}{
		{"wrong pins", func(out *V2VerificationOutput) { out.Pins.Template = "wrong-template" }},
		{"wrong challenge", func(out *V2VerificationOutput) { out.Challenge = "stale-challenge" }},
		{"missing observation", func(out *V2VerificationOutput) {
			for i := range out.Results {
				if out.Results[i].Status == evidence.OrderV2StatusPass {
					out.Results = append(out.Results[:i], out.Results[i+1:]...)
					break
				}
			}
		}},
		{"tampered observation", func(out *V2VerificationOutput) {
			for i := range out.Results {
				if out.Results[i].Status == evidence.OrderV2StatusPass {
					out.Results[i].Actual = "forged"
					break
				}
			}
		}},
		{"tampered signed usage", func(out *V2VerificationOutput) {
			if len(out.Usage) == 0 || len(out.Usage[0].Usage.Completion.Signature) == 0 {
				t.Fatal("fixture output has no signed usage")
			}
			out.Usage[0].Usage.Completion.Signature[0] ^= 0xff
		}},
		{"unmeasured usage", func(out *V2VerificationOutput) { out.Usage = nil }},
		{"unconfirmed cleanup", func(out *V2VerificationOutput) {
			if len(out.Cleanups) == 0 {
				t.Fatal("fixture output has no cleanup confirmations")
			}
			out.Cleanups[0].Confirmed = false
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := base()
			tc.mutate(&out)
			raw, err := json.Marshal(out)
			if err != nil {
				t.Fatal(err)
			}
			digest := digestOfBytes(raw)
			if err = v2WriteOutputBlob(f.outputDir, digest, raw, 64<<20); err != nil {
				t.Fatal(err)
			}
			recorded, err := coord.V2FlowQualifRecord(t.Context(), V2FlowQualifRecordRequest{
				Schema: orderV2VerificationPreparedSchema, Order: f.order.ID, JobID: prepared.JobID,
				ManifestDigest: prepared.ManifestDigest, ResultDigest: digest,
			})
			if err == nil || recorded.Ready || recorded.Candidate != "" {
				t.Fatalf("tampered output was accepted: %+v %v", recorded, err)
			}
			order, _, loadErr := f.desk.Load(f.order.ID)
			if loadErr != nil {
				t.Fatal(loadErr)
			}
			if order.Stage != V2StageRunning {
				t.Fatalf("failed record changed stage to %s", order.Stage)
			}
			if candidate, ok, currentErr := order.CurrentCandidate(); currentErr != nil || ok || candidate.Digest != "" {
				t.Fatalf("failed record published a candidate: %+v %v", candidate, currentErr)
			}
			after, budgetErr := f.desk.Budget()
			if budgetErr != nil {
				t.Fatal(budgetErr)
			}
			if after.SettledMicros != before.SettledMicros || after.OpenMicros <= 0 {
				t.Fatalf("failed record spent or released reservations: before=%+v after=%+v", before, after)
			}
			closure, closureErr := v2ClosureStateFor(&order)
			if closureErr != nil || len(closure.Candidates) != 0 {
				t.Fatalf("failed record stored candidate evidence: %+v %v", closure, closureErr)
			}
		})
	}
	// A tampered exported artifact is refused even if its manifest digest is
	// unchanged; no artifact or result substitution can seal a candidate.
	t.Run("tampered artifact bytes", func(t *testing.T) {
		out := base()
		digest := out.Manifest["package.bin"]
		path := filepath.Join(f.outputDir, orderV2VerificationBlobDir, strings.TrimPrefix(digest, "sha256:"))
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("forged package"), 0600); err != nil {
			t.Fatal(err)
		}
		recorded, err := coord.V2FlowQualifRecord(t.Context(), V2FlowQualifRecordRequest{
			Schema: orderV2VerificationPreparedSchema, Order: f.order.ID, JobID: prepared.JobID,
			ManifestDigest: prepared.ManifestDigest, ResultDigest: verified.ResultDigest,
		})
		if err == nil || recorded.Ready || recorded.Candidate != "" {
			t.Fatalf("tampered artifact was accepted: %+v %v", recorded, err)
		}
	})
}

func TestV2VerificationFailedWorkerLeavesReservationsHeld(t *testing.T) {
	f := v2VerificationFixtureFor(t)
	f.startAdmission()
	coord := f.coordinatorActivities()
	prepared, err := coord.V2FlowQualifPrepare(t.Context(), V2FlowSealRequest{Order: f.order.ID, Seed: "seed"})
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	before, err := f.desk.Budget()
	if err != nil {
		t.Fatal(err)
	}
	worker, provider := f.workerActivities(&qualifyV2Faults{installFails: true})
	if _, err = worker.V2VerificationQualify(t.Context(), prepared.Request); err == nil {
		t.Fatal("failed target installer was reported as verified")
	}
	if len(provider.Live()) != 0 {
		t.Fatalf("failed worker left %d guests live", len(provider.Live()))
	}
	if _, exists, markerErr := v2ReadOutputResultMarker(f.outputDir, prepared.JobID, f.order.ID, prepared.ManifestDigest); markerErr != nil || exists {
		t.Fatalf("failed worker wrote a result marker: %v", markerErr)
	}
	order, _, err := f.desk.Load(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	if order.Stage != V2StageRunning {
		t.Fatalf("failed worker changed the order stage: %s", order.Stage)
	}
	if candidate, ok, _ := order.CurrentCandidate(); ok || candidate.Digest != "" {
		t.Fatalf("failed worker published a candidate: %+v", candidate)
	}
	after, err := f.desk.Budget()
	if err != nil {
		t.Fatal(err)
	}
	if after.SettledMicros != before.SettledMicros || after.OpenMicros <= 0 || after.Phases[V2PhaseVerification].OpenMicros <= 0 {
		t.Fatalf("failed worker booked or released reservations: before=%+v after=%+v", before, after)
	}
}

func TestV2VerificationCleanupFailureLeavesNoCandidate(t *testing.T) {
	f := v2VerificationFixtureFor(t)
	f.startAdmission()
	coord := f.coordinatorActivities()
	prepared, err := coord.V2FlowQualifPrepare(t.Context(), V2FlowSealRequest{Order: f.order.ID, Seed: "seed"})
	if err != nil {
		t.Fatal(err)
	}
	worker, provider := f.workerActivities(&qualifyV2Faults{cleanupUnconfirmed: true})
	if _, err = worker.V2VerificationQualify(t.Context(), prepared.Request); err == nil {
		t.Fatal("unconfirmed cleanup was reported as verified")
	}
	if len(provider.Live()) == 0 {
		t.Fatal("cleanupUnconfirmed fixture did not leave a live guest")
	}
	// Manually destroy the leaked fixture guest so the test leaves no provider
	// live state behind; production reconciliation owns this path.
	provider.faults.cleanupUnconfirmed = false
	for _, info := range mustV2ProviderList(t, provider) {
		_ = provider.Destroy(t.Context(), info.ID)
	}
	if _, exists, _ := v2ReadOutputResultMarker(f.outputDir, prepared.JobID, f.order.ID, prepared.ManifestDigest); exists {
		t.Fatal("unconfirmed cleanup still wrote a result")
	}
	order, _, err := f.desk.Load(f.order.ID)
	if err != nil || order.Stage != V2StageRunning {
		t.Fatalf("cleanup failure changed the order: %+v %v", order, err)
	}
}

func mustV2ProviderList(t *testing.T, p *qualifyV2Provider) []sandbox.Info {
	t.Helper()
	infos, err := p.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return infos
}

func TestV2VerificationRestartReusesJobAndResultWithoutCharge(t *testing.T) {
	f := v2VerificationFixtureFor(t)
	f.startAdmission()
	coord := f.coordinatorActivities()
	prepared, err := coord.V2FlowQualifPrepare(t.Context(), V2FlowSealRequest{Order: f.order.ID, Seed: "seed"})
	if err != nil {
		t.Fatal(err)
	}
	firstBudget, err := f.desk.Budget()
	if err != nil {
		t.Fatal(err)
	}
	// Replaying prepare reuses the recorded deterministic job and reservations.
	againPrepared, err := coord.V2FlowQualifPrepare(t.Context(), V2FlowSealRequest{Order: f.order.ID, Seed: "another-seed"})
	if err != nil || againPrepared.JobID != prepared.JobID || againPrepared.ManifestDigest != prepared.ManifestDigest ||
		!orderV2QualifSameJSON(againPrepared.Request, prepared.Request) {
		t.Fatalf("prepare replay differs: %+v %v", againPrepared, err)
	}
	replayBudget, err := f.desk.Budget()
	if err != nil {
		t.Fatal(err)
	}
	if replayBudget.OpenMicros != firstBudget.OpenMicros || replayBudget.SettledMicros != firstBudget.SettledMicros {
		t.Fatalf("prepare replay charged twice: first=%+v replay=%+v", firstBudget, replayBudget)
	}
	worker, _ := f.workerActivities(nil)
	verified, err := worker.V2VerificationQualify(t.Context(), prepared.Request)
	if err != nil {
		t.Fatal(err)
	}
	// A second worker instance sees the recorded result marker before it
	// constructs any provider or admission client and returns the same result.
	providerCalls, admissionCalls := 0, 0
	restarted := *worker
	restarted.ProviderFactory = func(OrderV2VerificationConfig, *V2CreateGuard) (sandbox.Provider, error) {
		providerCalls++
		return nil, errors.New("restart must not create a provider")
	}
	restarted.AdmissionFactory = func(context.Context, OrderV2VerificationConfig) (V2VerificationAdmission, error) {
		admissionCalls++
		return nil, errors.New("restart must not claim again")
	}
	replayed, err := restarted.V2VerificationQualify(t.Context(), prepared.Request)
	if err != nil || !replayed.Replayed || replayed.ResultDigest != verified.ResultDigest || providerCalls != 0 || admissionCalls != 0 {
		t.Fatalf("restart replay = %+v err=%v providerCalls=%d admissionCalls=%d", replayed, err, providerCalls, admissionCalls)
	}
	recorded, err := coord.V2FlowQualifRecord(t.Context(), V2FlowQualifRecordRequest{
		Schema: orderV2VerificationPreparedSchema, Order: f.order.ID, JobID: prepared.JobID,
		ManifestDigest: prepared.ManifestDigest, ResultDigest: verified.ResultDigest,
	})
	if err != nil || !recorded.Ready || recorded.Candidate == "" {
		t.Fatalf("record: %+v %v", recorded, err)
	}
	settled, err := f.desk.Budget()
	if err != nil {
		t.Fatal(err)
	}
	// Record replay is idempotent and books no second charge.
	replayedRecord, err := coord.V2FlowQualifRecord(t.Context(), V2FlowQualifRecordRequest{
		Schema: orderV2VerificationPreparedSchema, Order: f.order.ID, JobID: prepared.JobID,
		ManifestDigest: prepared.ManifestDigest, ResultDigest: verified.ResultDigest,
	})
	if err != nil || !replayedRecord.Ready || replayedRecord.Candidate != recorded.Candidate {
		t.Fatalf("record replay = %+v %v", replayedRecord, err)
	}
	after, err := f.desk.Budget()
	if err != nil {
		t.Fatal(err)
	}
	if after.SettledMicros != settled.SettledMicros || settled.OpenMicros != 0 || settled.SettledMicros <= replayBudget.SettledMicros {
		t.Fatalf("record settlement/replay wrong: settled=%+v replay=%+v after=%+v", settled, replayBudget, after)
	}
}

func TestV2VerificationAdmissionFailurePreventsGuestCreation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status string
		err    error
	}{
		{name: "denied first-use claim", status: "denied"},
		{name: "lost admission reply", err: errors.New("admission reply lost")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := v2VerificationFixtureFor(t)
			coord := f.coordinatorActivities()
			prepared, err := coord.V2FlowQualifPrepare(t.Context(), V2FlowSealRequest{Order: f.order.ID, Seed: "seed"})
			if err != nil {
				t.Fatal(err)
			}
			var provider *qualifyV2Provider
			worker, _ := f.workerActivities(nil)
			worker.ProviderFactory = func(_ OrderV2VerificationConfig, guard *V2CreateGuard) (sandbox.Provider, error) {
				pins, pinErr := v2ProfileQualifyPins(f.profile.profile)
				if pinErr != nil {
					return nil, pinErr
				}
				p := newQualifyV2Provider(t, pins, f.scope, f.fixturesForScope(), f.scope.Repositories["api"].Base, f.attemptTree["api-export"])
				p.guard = nil
				provider = p
				return NewV2GuardedProvider(p, guard)
			}
			refusing := &v2RefusingAdmission{status: tc.status, err: tc.err}
			worker.AdmissionFactory = func(context.Context, OrderV2VerificationConfig) (V2VerificationAdmission, error) {
				return refusing, nil
			}
			if _, err = worker.V2VerificationQualify(t.Context(), prepared.Request); err == nil {
				t.Fatalf("worker succeeded after %s", tc.name)
			}
			if refusing.calls == 0 {
				t.Fatal("worker never consulted admission before guest creation")
			}
			if provider == nil || len(provider.guests) != 0 || len(provider.Live()) != 0 {
				t.Fatalf("admission refusal still created a guest: %+v", provider)
			}
			if _, exists, _ := v2ReadOutputResultMarker(f.outputDir, prepared.JobID, f.order.ID, prepared.ManifestDigest); exists {
				t.Fatal("admission refusal wrote a result")
			}
		})
	}
	t.Run("held order after prepare", func(t *testing.T) {
		f := v2VerificationFixtureFor(t)
		f.startAdmission()
		coord := f.coordinatorActivities()
		prepared, err := coord.V2FlowQualifPrepare(t.Context(), V2FlowSealRequest{Order: f.order.ID, Seed: "seed"})
		if err != nil {
			t.Fatal(err)
		}
		event := v2ProfileEvent(t, "hold", "coordinator", f.desk.Project(), "hold-before-worker", f.profile.clock, map[string]string{"step": "hold"})
		if _, err = f.desk.Update(f.order.ID, event, func(order *V2Order) (string, error) {
			order.Hold = "operator"
			return "held", order.Transition(V2StageHeld, "held before verification", event)
		}); err != nil {
			t.Fatal(err)
		}
		var provider *qualifyV2Provider
		worker, _ := f.workerActivities(nil)
		worker.ProviderFactory = func(_ OrderV2VerificationConfig, guard *V2CreateGuard) (sandbox.Provider, error) {
			p := newQualifyV2Provider(t, mustV2Pins(t, f), f.scope, f.fixturesForScope(), f.scope.Repositories["api"].Base, f.attemptTree["api-export"])
			p.guard = nil
			provider = p
			return NewV2GuardedProvider(p, guard)
		}
		if _, err = worker.V2VerificationQualify(t.Context(), prepared.Request); err == nil {
			t.Fatal("held order still admitted verification")
		}
		if provider != nil && (len(provider.guests) != 0 || len(provider.Live()) != 0) {
			t.Fatalf("held order created a guest: %+v", provider)
		}
	})
}

func mustV2Pins(t *testing.T, f *v2VerificationFixture) OrderV2QualifyPins {
	t.Helper()
	pins, err := v2ProfileQualifyPins(f.profile.profile)
	if err != nil {
		t.Fatal(err)
	}
	return pins
}

func TestV2OrderWorkflowDispatchesSplitVerificationOnVerificationQueue(t *testing.T) {
	f := v2VerificationFixtureFor(t)
	f.startAdmission()
	workerActs, provider := f.workerActivities(nil)
	trialCalls := 0
	coord := &V2FlowActivities{
		Desk: f.desk,
		Guests: func(context.Context) ([]sandbox.Info, error) {
			return nil, nil
		},
		Trial: v2FlowTrialFunc(func(_ context.Context, req V2FlowTrialRequest) (V2FlowTrialResult, error) {
			trialCalls++
			return V2FlowTrialResult{Order: req.Order, Opened: true, Configured: true}, nil
		}),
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
		{"V2FlowQualifPrepare", coord.V2FlowQualifPrepare},
		{"V2FlowQualifRecord", coord.V2FlowQualifRecord},
		{"V2FlowTrial", coord.V2FlowTrial},
		{"V2VerificationQualify", workerActs.V2VerificationQualify},
	} {
		env.RegisterActivityWithOptions(reg.fn, activity.RegisterOptions{Name: reg.name})
	}
	env.ExecuteWorkflow(V2OrderWorkflow, V2FlowInput{
		Schema: v2FlowInputSchema, Order: f.order.ID,
		ExecutionQueue: "orders-v2-execution", VerificationQueue: "orders-v2-verification",
	})
	if err := env.GetWorkflowError(); err != nil {
		t.Fatalf("split qualification workflow: %v", err)
	}
	if trialCalls != 1 {
		t.Fatalf("trial calls = %d, want 1", trialCalls)
	}
	if len(provider.guests) != 3 || len(provider.Live()) != 0 {
		t.Fatalf("worker created %d guests (%d live), want 3 destroyed", len(provider.guests), len(provider.Live()))
	}
	order, _, err := f.desk.Load(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	if order.Stage != V2StageVerified {
		t.Fatalf("workflow recorded stage %s, want Verified", order.Stage)
	}
	candidate, ok, err := order.CurrentCandidate()
	if err != nil || !ok || candidate.Digest == "" || candidate.Generation != order.Generation {
		t.Fatalf("workflow candidate = %+v ok=%v err=%v", candidate, ok, err)
	}
	budget, err := f.desk.Budget()
	if err != nil || !budget.Balanced() || budget.OpenMicros != 0 || budget.SettledMicros != 3*17+3*17 {
		t.Fatalf("workflow budget = %+v err=%v", budget, err)
	}
}

func TestV2VerificationWorkerReloadAndIOBoundaryFailClosed(t *testing.T) {
	f := v2VerificationFixtureFor(t)
	f.startAdmission()
	coord := f.coordinatorActivities()
	prepared, err := coord.V2FlowQualifPrepare(t.Context(), V2FlowSealRequest{Order: f.order.ID, Seed: "seed"})
	if err != nil {
		t.Fatal(err)
	}
	rawConfig, err := os.ReadFile(f.configFile)
	if err != nil {
		t.Fatal(err)
	}
	rawProfile, err := os.ReadFile(f.profile.profileFile)
	if err != nil {
		t.Fatal(err)
	}
	restoreFiles := func() {
		if err := os.WriteFile(f.configFile, rawConfig, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.profile.profileFile, rawProfile, 0600); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(f.outputDir, 0700)
	}
	defer restoreFiles()

	t.Run("config changed after startup", func(t *testing.T) {
		worker, _ := f.workerActivities(nil)
		changed := f.role
		changed.TimeoutSeconds++
		raw, _ := json.Marshal(changed)
		if err = os.WriteFile(f.configFile, raw, 0600); err != nil {
			t.Fatal(err)
		}
		providerCalls, admissionCalls := 0, 0
		worker.ProviderFactory = func(OrderV2VerificationConfig, *V2CreateGuard) (sandbox.Provider, error) {
			providerCalls++
			return nil, errors.New("changed config must fail before provider creation")
		}
		worker.AdmissionFactory = func(context.Context, OrderV2VerificationConfig) (V2VerificationAdmission, error) {
			admissionCalls++
			return nil, errors.New("changed config must fail before admission")
		}
		if _, err = worker.V2VerificationQualify(t.Context(), prepared.Request); err == nil {
			t.Fatal("worker accepted configuration changed after startup")
		}
		if providerCalls != 0 || admissionCalls != 0 {
			t.Fatalf("changed config reached provider/admission: %d/%d", providerCalls, admissionCalls)
		}
		restoreFiles()
	})
	t.Run("profile changed after startup", func(t *testing.T) {
		worker, _ := f.workerActivities(nil)
		changed := f.profile.profile
		changed.Limits.Parallel = 1
		raw, _ := json.Marshal(changed)
		if err = os.WriteFile(f.profile.profileFile, raw, 0600); err != nil {
			t.Fatal(err)
		}
		providerCalls := 0
		worker.ProviderFactory = func(OrderV2VerificationConfig, *V2CreateGuard) (sandbox.Provider, error) {
			providerCalls++
			return nil, errors.New("changed profile must fail before provider")
		}
		if _, err = worker.V2VerificationQualify(t.Context(), prepared.Request); err == nil {
			t.Fatal("worker accepted a profile changed after startup")
		}
		if providerCalls != 0 {
			t.Fatalf("changed profile reached provider %d times", providerCalls)
		}
		restoreFiles()
	})
	t.Run("output staging not writable", func(t *testing.T) {
		worker, _ := f.workerActivities(nil)
		if err = os.Chmod(f.outputDir, 0500); err != nil {
			t.Fatal(err)
		}
		providerCalls := 0
		worker.ProviderFactory = func(OrderV2VerificationConfig, *V2CreateGuard) (sandbox.Provider, error) {
			providerCalls++
			return nil, errors.New("unwritable staging must fail before provider")
		}
		if _, err = worker.V2VerificationQualify(t.Context(), prepared.Request); err == nil {
			t.Fatal("worker accepted an unwritable output mount")
		}
		if providerCalls != 0 {
			t.Fatalf("unwritable output mount reached provider %d times", providerCalls)
		}
		_ = os.Chmod(f.outputDir, 0700)
	})
	t.Run("path traversal request", func(t *testing.T) {
		request := prepared.Request
		request.JobID = "../escape"
		worker, _ := f.workerActivities(nil)
		if _, err = worker.V2VerificationQualify(t.Context(), request); err == nil {
			t.Fatal("worker accepted a path traversal job id")
		}
		entries, readErr := os.ReadDir(f.outputDir)
		if readErr != nil || len(entries) != 0 {
			t.Fatalf("path traversal wrote output staging: %v %v", entries, readErr)
		}
	})
	t.Run("drain capability refuses before guest", func(t *testing.T) {
		drainCfg := f.workerCfg
		drainCfg.Orders.V2Mode = V2Drain
		worker, err := NewV2VerificationActivities(drainCfg)
		if err != nil {
			t.Fatalf("drain role config rejected at startup: %v", err)
		}
		providerCalls := 0
		worker.ProviderFactory = func(OrderV2VerificationConfig, *V2CreateGuard) (sandbox.Provider, error) {
			providerCalls++
			return nil, errors.New("drain must fail before provider creation")
		}
		if _, err = worker.V2VerificationQualify(t.Context(), prepared.Request); err == nil {
			t.Fatal("drain mode admitted a new verification guest")
		}
		if providerCalls != 0 {
			t.Fatalf("drain mode reached provider %d times", providerCalls)
		}
	})
}

func TestV2VerificationSafePathsRejectTraversal(t *testing.T) {
	root, err := filepath.EvalSymlinks(v2TestDir(t))
	if err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(root, "output")
	if err = os.Mkdir(output, 0700); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"../escape", "/absolute", "a/../../escape", "a//b", `a\b`, ""} {
		if _, err := v2SafeOutputPath(output, rel); err == nil {
			t.Fatalf("unsafe output path %q accepted", rel)
		}
	}
	for _, digest := range []string{"../escape", "sha256:../../escape", "sha256:short", ""} {
		if _, err := v2ReadOutputBlob(output, digest, 1024); err == nil {
			t.Fatalf("unsafe output blob digest %q accepted", digest)
		}
		if err := v2WriteOutputBlob(output, digest, []byte("data"), 1024); err == nil {
			t.Fatalf("unsafe output blob write %q accepted", digest)
		}
	}
	digest := digestOfBytes([]byte("safe-output"))
	path, err := v2SafeOutputPath(output, "safe/../escape")
	if err == nil || path != "" {
		t.Fatalf("safe path helper accepted traversal: %q %v", path, err)
	}
	if err := v2WriteOutputBlob(output, digest, []byte("safe-output"), 1024); err != nil {
		t.Fatal(err)
	}
	got, err := v2ReadOutputBlob(output, digest, 1024)
	if err != nil || string(got) != "safe-output" {
		t.Fatalf("safe digest-addressed output round trip = %q %v", got, err)
	}
}

func TestV2VerificationPrepareRequiresBoundCutover(t *testing.T) {
	f := v2VerificationFixtureFor(t)
	coord := f.coordinatorActivities()
	if err := os.Remove(f.desk.cutoverPath()); err != nil {
		t.Fatal(err)
	}
	prepared, err := coord.V2FlowQualifPrepare(t.Context(), V2FlowSealRequest{Order: f.order.ID, Seed: "seed"})
	if err == nil || prepared.Configured {
		t.Fatalf("qualification prepared without a bound cutover: %+v", prepared)
	}
	if entries, readErr := os.ReadDir(f.inputDir); readErr != nil || len(entries) != 0 {
		t.Fatalf("missing cutover materialized input: %v %v", entries, readErr)
	}
	before, budgetErr := f.desk.Budget()
	_ = before
	// Rebind a valid cutover and confirm prepare now succeeds exactly once.
	v2BindProfileCutover(t, f.profile, f.observer.key, 0)
	prepared, err = coord.V2FlowQualifPrepare(t.Context(), V2FlowSealRequest{Order: f.order.ID, Seed: "seed"})
	if err != nil || !prepared.Configured {
		t.Fatalf("valid cutover did not admit prepare: %+v %v", prepared, err)
	}
	_ = budgetErr
}

func TestV2VerificationWorkerVisibleCapturePath(t *testing.T) {
	f := v2VerificationFixtureWithProfile(t, func(profile *OrderV2Profile) {
		family := profile.CheckFamilies["site-selection"]
		family.Visible = true
		profile.CheckFamilies["site-selection"] = family
	})
	f.startAdmission()
	coord := f.coordinatorActivities()
	prepared, err := coord.V2FlowQualifPrepare(t.Context(), V2FlowSealRequest{Order: f.order.ID, Seed: "seed"})
	if err != nil {
		t.Fatalf("visible prepare: %v", err)
	}
	worker, provider := f.workerActivities(nil)
	verified, err := worker.V2VerificationQualify(t.Context(), prepared.Request)
	if err != nil {
		t.Fatalf("visible worker: %v", err)
	}
	if len(provider.guests) != 4 || len(provider.Live()) != 0 {
		t.Fatalf("visible qualification guests = %d live=%d, want 4 destroyed", len(provider.guests), len(provider.Live()))
	}
	raw, err := v2ReadOutputBlob(f.outputDir, verified.ResultDigest, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	var output V2VerificationOutput
	if err = decodeOrder(raw, &output); err != nil {
		t.Fatal(err)
	}
	if len(output.Media) != 1 || output.Media[0].ID == "" || output.Media[0].RawProofDigest == "" ||
		output.Media[0].SanitizedDigest == output.Media[0].RawProofDigest || len(output.RawMedia) != 1 {
		t.Fatalf("visible output media is not bound: %+v raw=%v", output.Media, output.RawMedia)
	}
	recorded, err := coord.V2FlowQualifRecord(t.Context(), V2FlowQualifRecordRequest{
		Schema: orderV2VerificationPreparedSchema, Order: f.order.ID, JobID: prepared.JobID,
		ManifestDigest: prepared.ManifestDigest, ResultDigest: verified.ResultDigest,
	})
	if err != nil || !recorded.Ready || recorded.Candidate == "" {
		t.Fatalf("visible record: %+v %v", recorded, err)
	}
	order, _, err := f.desk.Load(f.order.ID)
	if err != nil || order.Stage != V2StageVerified {
		t.Fatalf("visible order stage = %s err=%v", order.Stage, err)
	}
	if _, ok, err := order.CurrentCandidate(); err != nil || !ok {
		t.Fatalf("visible candidate missing: %v", err)
	}
}
