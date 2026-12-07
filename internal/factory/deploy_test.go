package factory

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/deploy"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/tomlx"
)

// The deploy and rollback tests. They exercise the real durable stores and the
// real activity code against a fake at the provider boundary. What is under
// test is whether the lifecycle deploys only a verified merged revision, writes
// the receipt before dispatch, completes only from an independent observation,
// rolls back only when the migration class permits it, and never turns a 2xx,
// an adapter claim or a lost response into completion.

const (
	// testDeployPriorSHA is the operator-recorded prior deployment the fake
	// target reports before the lifecycle deploys.
	testDeployPriorSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	// testDeployAltSHA is a revision the target reports when another deployment
	// superseded the change.
	testDeployAltSHA = "dddddddddddddddddddddddddddddddddddddddd"
)

// ── Provider-boundary fake ─────────────────────────────────────────────────

// fakeDeployer is a deploy adapter that runs a small in-memory target. It
// records the observations the lifecycle's independent reads see, separately
// from the receipt its dispatch returns, so a test can make the two disagree.
type fakeDeployer struct {
	mu sync.Mutex

	caps       deploy.Capabilities
	operations map[string]deploy.Observation
	current    deploy.Observation

	deployFn   func(request deploy.DeployRequest, fake *fakeDeployer) (deploy.DeploymentReceipt, error)
	rollbackFn func(request deploy.RollbackRequest, fake *fakeDeployer) (deploy.RollbackReceipt, error)
	statusFn   func(query deploy.StatusQuery, fake *fakeDeployer) (deploy.Observation, error)

	deployCalls   int
	rollbackCalls int
	statusCalls   int
	effects       int
	concurrent    int
	maxConcurrent int
	delay         time.Duration
}

func newFakeDeployer() *fakeDeployer {
	return &fakeDeployer{
		caps: deploy.Capabilities{
			IdempotencyKey:         true,
			OperationStatus:        true,
			PostDeployVerification: true,
			Rollback:               true,
		},
		operations: map[string]deploy.Observation{},
		current: deploy.Observation{
			Revision:   testDeployPriorSHA,
			Generation: 4,
			Health:     deploy.HealthHealthy,
			ObservedAt: time.Now().UTC(),
		},
	}
}

func (f *fakeDeployer) Name() string { return deploy.ProviderHTTP }

func (f *fakeDeployer) Capabilities() deploy.Capabilities {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.caps
}

func (f *fakeDeployer) Deploy(_ context.Context, request deploy.DeployRequest) (deploy.DeploymentReceipt, error) {
	f.mu.Lock()
	f.deployCalls++
	f.concurrent++
	if f.concurrent > f.maxConcurrent {
		f.maxConcurrent = f.concurrent
	}
	delay, fn := f.delay, f.deployFn
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.concurrent--
		f.mu.Unlock()
	}()
	if delay > 0 {
		time.Sleep(delay)
	}
	if fn != nil {
		return fn(request, f)
	}
	return f.defaultDeploy(request), nil
}

// defaultDeploy models a target that applies the deploy exactly once and then
// reports the same operation on every later read.
func (f *fakeDeployer) defaultDeploy(request deploy.DeployRequest) deploy.DeploymentReceipt {
	now := time.Now().UTC()
	generation := request.Prior.Generation + 1
	f.mu.Lock()
	if _, exists := f.operations[request.OperationID]; !exists {
		f.effects++
	}
	observation := deploy.Observation{
		OperationID:      request.OperationID,
		ExternalDeployID: "ext-" + request.OperationID,
		State:            deploy.OperationSucceeded,
		Revision:         request.Revision,
		Generation:       generation,
		Health:           deploy.HealthHealthy,
		ObservedAt:       now,
	}
	f.operations[request.OperationID] = observation
	f.current = observation
	f.mu.Unlock()
	return deploy.DeploymentReceipt{
		Provider:           deploy.ProviderHTTP,
		Target:             request.Target,
		Environment:        request.Target.Environment,
		Revision:           request.Revision,
		ArtifactDigest:     request.ArtifactDigest,
		EvidenceDigest:     request.EvidenceDigest,
		Approver:           request.Approver,
		PolicyDigest:       request.PolicyDigest,
		OperationID:        request.OperationID,
		ExternalDeployID:   observation.ExternalDeployID,
		PriorRevision:      request.Prior.Revision,
		PriorGeneration:    request.Prior.Generation,
		ObservedRevision:   observation.Revision,
		ObservedGeneration: observation.Generation,
		ObservedHealth:     observation.Health,
		RollbackClass:      request.RollbackClass,
		Completion:         deploy.CompletionDeployedAndVerified,
		Status:             deploy.StatusDeployed,
		CreatedAt:          now,
		DispatchedAt:       now,
		ObservedAt:         now,
		FinishedAt:         now,
	}
}

func (f *fakeDeployer) Status(_ context.Context, query deploy.StatusQuery) (deploy.Observation, error) {
	f.mu.Lock()
	f.statusCalls++
	fn := f.statusFn
	f.mu.Unlock()
	if fn != nil {
		return fn(query, f)
	}
	return f.defaultStatus(query)
}

// defaultStatus reports the recorded operation or the target's current state.
func (f *fakeDeployer) defaultStatus(query deploy.StatusQuery) (deploy.Observation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if query.OperationID == "" {
		return f.current, nil
	}
	observation, ok := f.operations[query.OperationID]
	if !ok {
		return deploy.Observation{}, deploy.ErrOperationNotFound
	}
	return observation, nil
}

// setDeployDelay makes each deploy dispatch hold the target for a testing
// interval, so a concurrency serialization test can observe overlapping calls.
func (f *fakeDeployer) setDeployDelay(delay time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.delay = delay
}

func (f *fakeDeployer) Rollback(_ context.Context, request deploy.RollbackRequest) (deploy.RollbackReceipt, error) {
	f.mu.Lock()
	f.rollbackCalls++
	fn := f.rollbackFn
	f.mu.Unlock()
	if fn != nil {
		return fn(request, f)
	}
	return f.defaultRollback(request), nil
}

// defaultRollback models restoring the recorded prior revision.
func (f *fakeDeployer) defaultRollback(request deploy.RollbackRequest) deploy.RollbackReceipt {
	now := time.Now().UTC()
	generation := request.Prior.Generation + 1
	f.mu.Lock()
	f.effects++
	observation := deploy.Observation{
		OperationID:      request.OperationID,
		ExternalDeployID: "ext-" + request.OperationID,
		State:            deploy.OperationRolledBack,
		Revision:         request.Prior.Revision,
		Generation:       generation,
		Health:           deploy.HealthHealthy,
		ObservedAt:       now,
	}
	f.operations[request.OperationID] = observation
	f.current = observation
	f.mu.Unlock()
	return deploy.RollbackReceipt{
		Provider:           deploy.ProviderHTTP,
		Target:             request.Target,
		Environment:        request.Target.Environment,
		OperationID:        request.OperationID,
		FailedOperationID:  request.FailedOperationID,
		FailedRevision:     request.FailedRevision,
		FailedGeneration:   request.FailedGeneration,
		ExternalDeployID:   observation.ExternalDeployID,
		Revision:           request.Prior.Revision,
		ArtifactDigest:     request.ArtifactDigest,
		EvidenceDigest:     request.EvidenceDigest,
		PolicyDigest:       request.PolicyDigest,
		PriorRevision:      request.Prior.Revision,
		PriorGeneration:    request.Prior.Generation,
		ObservedRevision:   observation.Revision,
		ObservedGeneration: observation.Generation,
		ObservedHealth:     observation.Health,
		RollbackClass:      request.RollbackClass,
		Completion:         deploy.CompletionRolledBack,
		Status:             deploy.StatusRolledBack,
		CreatedAt:          now,
		DispatchedAt:       now,
		ObservedAt:         now,
		FinishedAt:         now,
	}
}

func (f *fakeDeployer) setDeployFn(fn func(deploy.DeployRequest, *fakeDeployer) (deploy.DeploymentReceipt, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deployFn = fn
}

func (f *fakeDeployer) setRollbackFn(fn func(deploy.RollbackRequest, *fakeDeployer) (deploy.RollbackReceipt, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rollbackFn = fn
}

func (f *fakeDeployer) setStatusFn(fn func(deploy.StatusQuery, *fakeDeployer) (deploy.Observation, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statusFn = fn
}

func (f *fakeDeployer) counts() (deployCalls, rollbackCalls, statusCalls, effects int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.deployCalls, f.rollbackCalls, f.statusCalls, f.effects
}

func (f *fakeDeployer) peakDeployConcurrency() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.maxConcurrent
}

func (f *fakeDeployer) observation(operationID string) (deploy.Observation, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	observation, ok := f.operations[operationID]
	return observation, ok
}

// ── Fixtures ────────────────────────────────────────────────────────────────

type deployFixture struct {
	*lifecycleForgeFixture
	fake  *fakeDeployer
	store *DeploymentReceiptStore
}

func deployTestTokenFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "deploy.token")
	if err := os.WriteFile(path, []byte(strings.Repeat("d", 32)+"\n"), 0o600); err != nil {
		t.Fatalf("write deploy credential: %v", err)
	}
	return path
}

func deployTestTargetConfig(t *testing.T, tokenFile string) DeployTargetConfig {
	t.Helper()
	return DeployTargetConfig{
		Enabled:          true,
		Environment:      "staging",
		CompletionClass:  string(deploy.CompletionDeployedAndVerified),
		RollbackClass:    string(deploy.RollbackSafe),
		PriorRevision:    testDeployPriorSHA,
		PriorGeneration:  4,
		Endpoint:         "https://deploy.example.com",
		DeployPath:       "/v1/deploy",
		StatusPath:       "/v1/status",
		RollbackPath:     "/v1/rollback",
		TokenFile:        tokenFile,
		RequestTimeout:   tomlx.FromStd(5 * time.Second),
		MaxAttempts:      2,
		RetryBaseBackoff: tomlx.FromStd(10 * time.Millisecond),
		RetryMaxBackoff:  tomlx.FromStd(50 * time.Millisecond),
		MaxResponseBytes: 4096,
		PollInterval:     tomlx.FromStd(10 * time.Millisecond),
		PollTimeout:      tomlx.FromStd(100 * time.Millisecond),
		Capabilities: DeployCapabilitiesConfig{
			IdempotencyKey:         true,
			OperationStatus:        true,
			PostDeployVerification: true,
			Rollback:               true,
		},
	}
}

// deployTargetBinding builds the runtime binding for the "staging" target.
func deployTargetBinding(fake *fakeDeployer, rollbackClass deploy.RollbackClass) LifecycleDeployTarget {
	return LifecycleDeployTarget{
		Target: deploy.Target{
			Name:            "staging",
			Environment:     "staging",
			CompletionClass: deploy.CompletionDeployedAndVerified,
			RollbackClass:   rollbackClass,
		},
		Baseline: deploy.DeploymentBaseline{Revision: testDeployPriorSHA, Generation: 4},
		Deployer: fake,
	}
}

// attachDeploySurface installs a configured "staging" deploy target on a
// merge-capable fixture.
func attachDeploySurface(t *testing.T, base *lifecycleForgeFixture, rollbackClass deploy.RollbackClass, mutate func(*LifecycleDeployTarget)) (*deployFixture, *fakeDeployer) {
	t.Helper()
	fake := newFakeDeployer()
	store, err := NewDeploymentReceiptStore(base.root)
	if err != nil {
		t.Fatalf("NewDeploymentReceiptStore: %v", err)
	}
	binding := deployTargetBinding(fake, rollbackClass)
	if mutate != nil {
		mutate(&binding)
	}
	base.delivery.Deploy = &LifecycleDeployOptions{
		Targets: map[string]LifecycleDeployTarget{"staging": binding},
		Store:   store,
		Timeout: 2 * time.Minute,
	}
	base.rebuildActs(t)
	return &deployFixture{lifecycleForgeFixture: base, fake: fake, store: store}, fake
}

// setDeployTarget records the operator mapping's target and environment on the
// durable triage record.
func setDeployTarget(t *testing.T, fixture *deployFixture) {
	t.Helper()
	fixture.writeTriage(t, func(triage *RiskTriageRecord) {
		triage.DeploymentTarget = "staging"
		triage.Environment = "staging"
	})
}

// newDeployFixture builds the merge-capable fixture with a configured deploy
// surface, but leaves the change at READY so a workflow test can drive the
// whole path. The mapping is set before the workflow runs, exactly as intake
// would.
func newDeployFixture(t *testing.T, changeID, runID string) (*deployFixture, *fakeDeployer) {
	t.Helper()
	return newDeployFixtureWith(t, changeID, runID, deploy.RollbackSafe, nil)
}

func newDeployFixtureWith(t *testing.T, changeID, runID string, rollbackClass deploy.RollbackClass, mutate func(*LifecycleDeployTarget)) (*deployFixture, *fakeDeployer) {
	t.Helper()
	base, _ := newMergeForgeFixture(t, changeID, runID)
	fixture, fake := attachDeploySurface(t, base, rollbackClass, mutate)
	setDeployTarget(t, fixture)
	return fixture, fake
}

// newMergedDeployFixture drives the real merge activities to MERGED so a deploy
// activity test starts from durable verified-merge truth. The deploy mapping is
// recorded after the merge, which keeps the pre-existing approval and merge
// evidence exactly as U7 produced it.
func newMergedDeployFixture(t *testing.T, changeID, runID string) (*deployFixture, *fakeDeployer) {
	t.Helper()
	return newMergedDeployFixtureWith(t, changeID, runID, deploy.RollbackSafe, nil)
}

func newMergedDeployFixtureWith(t *testing.T, changeID, runID string, rollbackClass deploy.RollbackClass, mutate func(*LifecycleDeployTarget)) (*deployFixture, *fakeDeployer) {
	t.Helper()
	base, _ := newMergeForgeFixture(t, changeID, runID)
	fixture, fake := attachDeploySurface(t, base, rollbackClass, mutate)
	fixture.driveToMerged(t)
	setDeployTarget(t, fixture)
	return fixture, fake
}

func (f *deployFixture) driveToMerged(t *testing.T) {
	t.Helper()
	f.reachMergeReady(t)
	gate := f.reachMerging(t)
	ctx := context.Background()
	dispatched, err := f.acts.MergeApprovedChange(ctx, LifecycleMergeDispatchInput{
		ChangeID:    f.changeID,
		OperationID: gate.OperationID,
	})
	if err != nil {
		t.Fatalf("MergeApprovedChange: %v", err)
	}
	if dispatched.Outcome != MergeOutcomeMerged {
		t.Fatalf("merge outcome = %q (detail: %s)", dispatched.Outcome, dispatched.Reason)
	}
	if _, err := f.acts.RecordVerifiedMerge(ctx, LifecycleMergeRecordInput{
		ChangeID:    f.changeID,
		OperationID: gate.OperationID,
	}); err != nil {
		t.Fatalf("RecordVerifiedMerge: %v", err)
	}
	if state := f.state(t); state != LifecycleMerged {
		t.Fatalf("fixture state = %q, want MERGED", state)
	}
}

// deployWorkflow runs the lifecycle from READY through merge and deploy.
func (f *deployFixture) deployWorkflow(t *testing.T) (LifecycleResult, error) {
	t.Helper()
	return f.deployWorkflowWith(t, nil)
}

// deployWorkflowWith runs the lifecycle with a mutated workflow input.
func (f *deployFixture) deployWorkflowWith(t *testing.T, mutate func(*LifecycleWorkflowInput)) (LifecycleResult, error) {
	t.Helper()
	f.withoutCI(t)
	f.forge.reviews = []forge.Review{f.reviewFor("bob", forge.ReviewApprove)}
	env := f.newWorkflowEnv()
	f.mockChildSucceeds(t, env)
	in := f.input()
	if mutate != nil {
		mutate(&in)
	}
	return f.run(env, in)
}

func (f *deployFixture) deployReceipts(t *testing.T) []DeploymentOperationRecord {
	t.Helper()
	records, err := f.store.ListDeployments(f.changeID)
	if err != nil {
		t.Fatalf("ListDeployments: %v", err)
	}
	return records
}

func (f *deployFixture) rollbackRecords(t *testing.T) []RollbackOperationRecord {
	t.Helper()
	records, err := f.store.ListRollbacks(f.changeID)
	if err != nil {
		t.Fatalf("ListRollbacks: %v", err)
	}
	return records
}

func (f *deployFixture) deploymentBlock(t *testing.T) DeploymentBlockRecord {
	t.Helper()
	record, err := f.store.LoadBlock(f.changeID)
	if err != nil {
		t.Fatalf("LoadBlock: %v", err)
	}
	return record
}

func (f *deployFixture) classification(t *testing.T) DeploymentClassificationRecord {
	t.Helper()
	record, err := f.store.LoadClassification(f.changeID)
	if err != nil {
		t.Fatalf("LoadClassification: %v", err)
	}
	return record
}

// ── Configuration ───────────────────────────────────────────────────────────

func TestDeployConfigurationIsDisabledByDefault(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")

	cfg := Default()
	if len(cfg.Deploy) != 0 {
		t.Fatalf("default deploy targets = %+v, want none", cfg.Deploy)
	}
	// A disabled lifecycle builds no deploy surface even when a target section
	// names an impossible credential file, so the deploy section reads nothing.
	cfg.Deploy = map[string]DeployTargetConfig{
		"staging": deliverDisabledTargetConfig("/nonexistent/deploy.token"),
	}
	cfg.Hardening.AcknowledgeOpenEgress = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a disabled deploy target changed the default configuration contract: %v", err)
	}
	delivery, err := lifecycleDeliveryFromConfig(cfg, t.TempDir())
	if err != nil {
		t.Fatalf("disabled lifecycle built a deploy surface: %v", err)
	}
	if delivery.Deploy != nil {
		t.Fatalf("disabled lifecycle built a deploy surface: %+v", delivery.Deploy)
	}
}

func deliverDisabledTargetConfig(tokenFile string) DeployTargetConfig {
	target := DeployTargetConfig{
		Enabled:         false,
		Environment:     "staging",
		CompletionClass: string(deploy.CompletionDeployedAndVerified),
		RollbackClass:   string(deploy.RollbackSafe),
		PriorRevision:   testDeployPriorSHA,
		TokenFile:       tokenFile,
	}
	return target
}

func TestDeployConfigRefusesAnEnabledTargetWithoutACredential(t *testing.T) {
	cfg := forgeTestConfig(t)
	cfg.Forge.Mapping.DeployTarget = "staging"
	cfg.Forge.Mapping.Environment = "staging"
	target := deployTestTargetConfig(t, "/nonexistent/deploy.token")
	cfg.Deploy = map[string]DeployTargetConfig{"staging": target}

	err := cfg.Validate()
	if err == nil {
		t.Fatal("an enabled deploy target without a readable credential was accepted")
	}
	if !strings.Contains(err.Error(), "token_file") && !strings.Contains(err.Error(), "token file") {
		t.Fatalf("error %q does not name the credential file", err)
	}
}

func TestDeployConfigRequiresTheLifecycleWorker(t *testing.T) {
	cfg := forgeTestConfig(t)
	cfg.Lifecycle.Enabled = false
	cfg.Forge.Enabled = false
	cfg.Forge.Mapping = forge.Mapping{}
	cfg.Deploy = map[string]DeployTargetConfig{"staging": deployTestTargetConfig(t, deployTestTokenFile(t))}
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "lifecycle") {
		t.Fatalf("an enabled deploy target without the lifecycle was accepted: %v", err)
	}
}

func TestDeployConfigCrossChecksTheForgeMapping(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{"unknown mapped target", func(c *Config) { c.Forge.Mapping.DeployTarget = "production" }, "deploy_target"},
		{"mapped target disabled", func(c *Config) {
			target := c.Deploy["staging"]
			target.Enabled = false
			c.Deploy["staging"] = target
		}, "disabled"},
		{"environment mismatch", func(c *Config) { c.Forge.Mapping.Environment = "production" }, "environment"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			cfg := forgeTestConfig(t)
			cfg.Forge.Mapping.DeployTarget = "staging"
			cfg.Forge.Mapping.Environment = "staging"
			cfg.Deploy = map[string]DeployTargetConfig{"staging": deployTestTargetConfig(t, deployTestTokenFile(t))}
			tc.mutate(&cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("%s accepted", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestDeployConfigRefusesANoDeployStepTargetWithAnEndpoint(t *testing.T) {
	cfg := forgeTestConfig(t)
	cfg.Forge.Mapping.DeployTarget = "staging"
	cfg.Forge.Mapping.Environment = "staging"
	target := deployTestTargetConfig(t, deployTestTokenFile(t))
	target.CompletionClass = string(deploy.CompletionMergedNoDeploy)
	cfg.Deploy = map[string]DeployTargetConfig{"staging": target}
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "no deploy step") {
		t.Fatalf("a no-deploy-step target with an HTTP endpoint was accepted: %v", err)
	}
}

// ── Refusals ────────────────────────────────────────────────────────────────

func TestDeployRefusesWithoutPriorBaseline(t *testing.T) {
	fixture, fake := newDeployFixtureWith(t, "change-deploy-baseline", "run-deploy-baseline", deploy.RollbackSafe,
		func(binding *LifecycleDeployTarget) {
			binding.Baseline = deploy.DeploymentBaseline{}
		})
	result, err := fixture.deployWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleBlocked {
		t.Fatalf("state = %q, want BLOCKED (detail: %s)", result.State, result.Detail)
	}
	if calls, _, _, _ := fake.counts(); calls != 0 {
		t.Fatalf("deploy dispatched %d times without a prior baseline", calls)
	}
	block := fixture.deploymentBlock(t)
	if block.FailureClass != DeployBlockNoPriorBaseline {
		t.Fatalf("block record = %+v, want the no-prior-baseline class", block)
	}
}

func TestDeployRefusesAnUnknownMappedTarget(t *testing.T) {
	fixture, fake := newDeployFixture(t, "change-deploy-unknown", "run-deploy-unknown")
	fixture.writeTriage(t, func(triage *RiskTriageRecord) {
		triage.DeploymentTarget = "production"
	})
	result, err := fixture.deployWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleBlocked {
		t.Fatalf("state = %q, want BLOCKED (detail: %s)", result.State, result.Detail)
	}
	if calls, _, _, _ := fake.counts(); calls != 0 {
		t.Fatalf("deploy dispatched %d times for an unconfigured target", calls)
	}
}

func TestDeployRefusesWithoutMergeEvidence(t *testing.T) {
	fixture, fake := newMergedDeployFixture(t, "change-deploy-no-merge", "run-deploy-no-merge")
	// Remove the durable merge operation the deploy binding must prove.
	mergeRecord, err := ReadMergeOperation(fixture.root, fixture.changeID, fixture.loadChange(t).Lifecycle.Merge.OperationID)
	if err != nil {
		t.Fatalf("ReadMergeOperation: %v", err)
	}
	mergePath, pathErr := mergeOperationPath(fixture.root, fixture.changeID, mergeRecord.OperationID)
	if pathErr != nil {
		t.Fatalf("resolve merge receipt path: %v", pathErr)
	}
	if err := os.Remove(mergePath); err != nil {
		t.Fatalf("remove merge receipt: %v", err)
	}
	prepared, err := fixture.acts.PrepareDeployment(context.Background(), LifecycleDeployPrepareInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("PrepareDeployment: %v", err)
	}
	if prepared.Outcome != DeployOutcomeRefused || prepared.FailureClass != DeployBlockNoMergeEvidence {
		t.Fatalf("prepare = %+v, want a no-merge-evidence refusal", prepared)
	}
	if calls, _, _, _ := fake.counts(); calls != 0 {
		t.Fatalf("deploy dispatched %d times without merge evidence", calls)
	}
}

func TestDeployDryRunDispatchesNothing(t *testing.T) {
	fixture, fake := newMergedDeployFixture(t, "change-deploy-dryrun", "run-deploy-dryrun")
	ctx := context.Background()
	prepared, err := fixture.acts.PrepareDeployment(ctx, LifecycleDeployPrepareInput{
		ChangeID: fixture.changeID,
		DryRun:   true,
	})
	if err != nil {
		t.Fatalf("PrepareDeployment: %v", err)
	}
	if prepared.Outcome != DeployOutcomeDryRun {
		t.Fatalf("prepare outcome = %q, want dry-run (detail: %s)", prepared.Outcome, prepared.Reason)
	}
	recorded, err := fixture.acts.RecordDryRunDeployment(ctx, LifecycleDryRunDeploymentInput{
		ChangeID:    fixture.changeID,
		OperationID: prepared.OperationID,
	})
	if err != nil {
		t.Fatalf("RecordDryRunDeployment: %v", err)
	}
	if recorded.Outcome != DeployOutcomeDryRun {
		t.Fatalf("recorded outcome = %q (detail: %s)", recorded.Outcome, recorded.Reason)
	}
	if calls, _, _, effects := fake.counts(); calls != 0 || effects != 0 {
		t.Fatalf("dry run dispatched %d deploys with %d effects", calls, effects)
	}
	if state := fixture.state(t); state != LifecycleMerged {
		t.Fatalf("dry-run state = %q, want MERGED", state)
	}
	records := fixture.deployReceipts(t)
	if len(records) != 1 || !records[0].DryRun || records[0].State != DeployOperationDryRun {
		t.Fatalf("dry-run records = %+v, want one dry-run intent", records)
	}
}

// ── Deploy success and verification ─────────────────────────────────────────

func (f *deployFixture) preparedDispatch(t *testing.T) LifecycleDeployPrepareOutput {
	t.Helper()
	prepared, err := f.acts.PrepareDeployment(context.Background(), LifecycleDeployPrepareInput{ChangeID: f.changeID})
	if err != nil {
		t.Fatalf("PrepareDeployment: %v", err)
	}
	if prepared.Outcome != DeployOutcomeDeploy {
		t.Fatalf("prepare outcome = %q, want deploy (detail: %s)", prepared.Outcome, prepared.Reason)
	}
	return prepared
}

func (f *deployFixture) advanceToDeploying(t *testing.T) {
	t.Helper()
	if _, err := f.acts.AdvanceLifecycle(context.Background(), LifecycleAdvanceInput{
		ChangeID: f.changeID,
		Path:     []ChangeState{LifecycleMerged, LifecycleDeploying},
		Actor:    LifecycleSystemActor,
		Reason:   "test deploy dispatch",
	}); err != nil {
		t.Fatalf("advance to deploying: %v", err)
	}
}

// failedDeploymentReceiptFor builds the adapter receipt of a definitive failed
// deploy.
func failedDeploymentReceiptFor(request deploy.DeployRequest, failureClass string) deploy.DeploymentReceipt {
	now := time.Now().UTC()
	return deploy.DeploymentReceipt{
		Provider:        deploy.ProviderHTTP,
		Target:          request.Target,
		Environment:     request.Target.Environment,
		Revision:        request.Revision,
		ArtifactDigest:  request.ArtifactDigest,
		EvidenceDigest:  request.EvidenceDigest,
		Approver:        request.Approver,
		PolicyDigest:    request.PolicyDigest,
		OperationID:     request.OperationID,
		PriorRevision:   request.Prior.Revision,
		PriorGeneration: request.Prior.Generation,
		RollbackClass:   request.RollbackClass,
		Status:          deploy.StatusFailed,
		FailureClass:    failureClass,
		CreatedAt:       now,
		DispatchedAt:    now,
		FinishedAt:      now,
	}
}

func TestDeploySucceedsAndCompletesAfterIndependentVerification(t *testing.T) {
	fixture, fake := newDeployFixture(t, "change-deploy-ok", "run-deploy-ok")
	result, err := fixture.deployWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleDeployed {
		t.Fatalf("state = %q, want DEPLOYED (detail: %s)", result.State, result.Detail)
	}
	records := fixture.deployReceipts(t)
	if len(records) != 1 {
		t.Fatalf("deploy receipts = %+v, want exactly one", records)
	}
	record := records[0]
	if record.State != DeployOperationVerified || record.Receipt == nil {
		t.Fatalf("record = %+v, want one verified receipt", record)
	}
	if err := record.Receipt.Validate(); err != nil {
		t.Fatalf("verified receipt is not authoritative: %v", err)
	}
	// The provider merged by creating a commit: the deploy must name the merged
	// revision, not the reviewed head it was approved at.
	if record.Revision != testMergeCommit || record.Receipt.Revision != testMergeCommit ||
		record.Receipt.ObservedRevision != testMergeCommit || record.Receipt.ObservedGeneration != 5 {
		t.Fatalf("receipt observed revision/generation = %q/%d, want %q/5",
			record.Receipt.ObservedRevision, record.Receipt.ObservedGeneration, testMergeCommit)
	}
	triage, err := fixture.triage.Load(fixture.changeID)
	if err != nil {
		t.Fatalf("load triage: %v", err)
	}
	publication := fixture.publicationRecord(t)
	if record.ArtifactDigest != triage.ArtifactDigest ||
		record.EvidenceDigest != publication.RunEvidenceDigest ||
		record.PolicyDigest != triage.PolicyDigest ||
		record.Approver != deployApprover(triage) {
		t.Fatalf("deploy receipt bindings = %+v, want the merge artifact, run evidence, policy and approver", record)
	}
	if record.PriorRevision != testDeployPriorSHA || record.PriorGeneration != 4 {
		t.Fatalf("deploy baseline = %q/%d, want the current prior deployment %q/4",
			record.PriorRevision, record.PriorGeneration, testDeployPriorSHA)
	}
	if calls, rollbacks, statusReads, effects := fake.counts(); calls != 1 || rollbacks != 0 || statusReads == 0 || effects != 1 {
		t.Fatalf("adapter calls=%d rollbacks=%d status=%d effects=%d, want one deploy, no rollback and factory reads",
			calls, rollbacks, statusReads, effects)
	}
	change := fixture.loadChange(t)
	if change.Lifecycle.Merge == nil || change.Lifecycle.Merge.Commit != testMergeCommit ||
		change.Lifecycle.Merge.Revision != testSHA {
		t.Fatalf("merge record = %+v, want the reviewed head %q merged as commit %q",
			change.Lifecycle.Merge, testSHA, testMergeCommit)
	}
	if change.Lifecycle.Deploy == nil || change.Lifecycle.Deploy.OperationID != record.OperationID {
		t.Fatalf("change deploy record = %+v", change.Lifecycle.Deploy)
	}
	if change.Lifecycle.Deploy.Revision != testMergeCommit {
		t.Fatalf("recorded deploy revision = %q, want the merge commit %q", change.Lifecycle.Deploy.Revision, testMergeCommit)
	}
	if len(fixture.historyHas(t, LifecycleMerged, LifecycleDeploying)) == 0 ||
		len(fixture.historyHas(t, LifecycleDeploying, LifecyclePostDeployVerify)) == 0 ||
		len(fixture.historyHas(t, LifecyclePostDeployVerify, LifecycleDeployed)) == 0 {
		t.Fatalf("deploy phase history is incomplete: %+v", change.Lifecycle.History)
	}
}

// TestDeploySquashMergeDispatchesTheMergeCommit covers a provider merge that
// creates a new commit instead of fast-forwarding: the merged revision differs
// from the reviewed head, and only the merged revision may be deployed. The
// operation id is derived from it, every artifact/evidence/policy/approval
// binding is retained, and the change records the merged revision.
func TestDeploySquashMergeDispatchesTheMergeCommit(t *testing.T) {
	fixture, fake := newMergedDeployFixture(t, "change-deploy-squash", "run-deploy-squash")
	change := fixture.loadChange(t)
	if change.Lifecycle.Merge == nil || change.Lifecycle.Merge.Revision != testSHA ||
		change.Lifecycle.Merge.Commit != testMergeCommit {
		t.Fatalf("merge record = %+v, want reviewed head %q merged as %q",
			change.Lifecycle.Merge, testSHA, testMergeCommit)
	}
	prepared := fixture.preparedDispatch(t)
	if prepared.Revision != testMergeCommit {
		t.Fatalf("prepared revision = %q, want the merge commit %q", prepared.Revision, testMergeCommit)
	}
	if want := deploy.DeployOperationID("staging", testMergeCommit); prepared.OperationID != want {
		t.Fatalf("prepared operation id = %q, want the merge-commit operation %q", prepared.OperationID, want)
	}
	fixture.advanceToDeploying(t)
	dispatched, err := fixture.acts.DeployMergedChange(context.Background(), LifecycleDeployInput{
		ChangeID: fixture.changeID, OperationID: prepared.OperationID,
	})
	if err != nil {
		t.Fatalf("DeployMergedChange: %v", err)
	}
	if dispatched.Outcome != DeployOutcomeDeployed || dispatched.Revision != testMergeCommit {
		t.Fatalf("dispatch = %+v, want a verified deploy of %q", dispatched, testMergeCommit)
	}
	observation, ok := fake.observation(prepared.OperationID)
	if !ok || observation.Revision != testMergeCommit {
		t.Fatalf("target observation = %+v, want revision %q", observation, testMergeCommit)
	}
	completed, err := fixture.acts.RecordVerifiedDeployment(context.Background(), LifecycleDeployCompletionInput{
		ChangeID: fixture.changeID, OperationID: prepared.OperationID,
	})
	if err != nil {
		t.Fatalf("RecordVerifiedDeployment: %v", err)
	}
	if completed.State != LifecycleDeployed || completed.Revision != testMergeCommit {
		t.Fatalf("completion = %+v, want DEPLOYED at %q", completed, testMergeCommit)
	}
	records := fixture.deployReceipts(t)
	if len(records) != 1 || records[0].Revision != testMergeCommit ||
		records[0].Receipt == nil || records[0].Receipt.ObservedRevision != testMergeCommit {
		t.Fatalf("deploy receipts = %+v, want the merge commit as the deployed and observed revision", records)
	}
	if recorded := fixture.loadChange(t).Lifecycle.Deploy; recorded == nil || recorded.Revision != testMergeCommit {
		t.Fatalf("change deploy record = %+v, want revision %q", recorded, testMergeCommit)
	}
}

// TestDeployRefusesWhenTheChangeAndReceiptDisagreeOnTheMergeCommit proves the
// deploy facts cross-check the change's merge commit against the verified merge
// receipt, so a rewritten change record cannot deploy an unauthorized revision.
func TestDeployRefusesWhenTheChangeAndReceiptDisagreeOnTheMergeCommit(t *testing.T) {
	fixture, fake := newMergedDeployFixture(t, "change-deploy-merge-disagree", "run-deploy-merge-disagree")
	if _, err := fixture.changes.updateLifecycle(fixture.changeID, time.Now().UTC(), func(lifecycle *ChangeLifecycle) error {
		lifecycle.Merge.Commit = testDeployAltSHA
		return nil
	}); err != nil {
		t.Fatalf("rewrite change merge commit: %v", err)
	}
	prepared, err := fixture.acts.PrepareDeployment(context.Background(), LifecycleDeployPrepareInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("PrepareDeployment: %v", err)
	}
	if prepared.Outcome != DeployOutcomeRefused || prepared.FailureClass != DeployBlockNoMergeEvidence {
		t.Fatalf("prepare = %+v, want a no-merge-evidence refusal", prepared)
	}
	if calls, _, _, _ := fake.counts(); calls != 0 {
		t.Fatalf("a disagreeing merge record dispatched %d deploys", calls)
	}
}

func TestDeployObservationMismatchDoesNotComplete(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*deploy.Observation)
	}{
		{"revision", func(observation *deploy.Observation) { observation.Revision = testDeployAltSHA }},
		{"generation", func(observation *deploy.Observation) { observation.Generation = 4 }},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			// A forward-only migration never auto-rolls back, so the mismatch
			// ends with a human instead of hiding in a rollback.
			fixture, fake := newDeployFixtureWith(t, "change-deploy-mismatch", "run-deploy-mismatch", deploy.RollbackForwardOnly, nil)
			fake.setStatusFn(func(query deploy.StatusQuery, fake *fakeDeployer) (deploy.Observation, error) {
				observation, err := fake.defaultStatus(query)
				if err != nil {
					return observation, err
				}
				tc.mutate(&observation)
				return observation, nil
			})
			result, err := fixture.deployWorkflow(t)
			if err != nil {
				t.Fatalf("lifecycle workflow: %v", err)
			}
			if result.State == LifecycleDeployed {
				t.Fatal("a mismatched observation completed as DEPLOYED")
			}
			if result.State != LifecycleNeedsHuman {
				t.Fatalf("state = %q, want NEEDS_HUMAN (detail: %s)", result.State, result.Detail)
			}
			records := fixture.deployReceipts(t)
			if len(records) != 1 || records[0].State != DeployOperationFailed || records[0].FailureClass != deploy.FailureObservedMismatch {
				t.Fatalf("deploy records = %+v, want one observed-mismatch failure", records)
			}
			if _, rollbacks, _, effects := fake.counts(); rollbacks != 0 || effects != 1 {
				t.Fatalf("rollbacks=%d effects=%d, want no rollback and one dispatch", rollbacks, effects)
			}
		})
	}
}

// ── No deploy step and disabled deploy ──────────────────────────────────────

func TestDeployTargetWithNoDeployStepCompletesMergedNoDeploy(t *testing.T) {
	fixture, fake := newDeployFixtureWith(t, "change-deploy-nostep", "run-deploy-nostep", deploy.RollbackSafe,
		func(binding *LifecycleDeployTarget) {
			binding.Target.CompletionClass = deploy.CompletionMergedNoDeploy
			binding.Target.RollbackClass = ""
			binding.Deployer = nil
		})
	result, err := fixture.deployWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleMergedNoDeploy {
		t.Fatalf("state = %q, want MERGED_NO_DEPLOY (detail: %s)", result.State, result.Detail)
	}
	classification := fixture.classification(t)
	if classification.CompletionClass != deploy.CompletionMergedNoDeploy {
		t.Fatalf("classification = %+v, want merged-with-no-deploy", classification)
	}
	if calls, _, _, effects := fake.counts(); calls != 0 || effects != 0 {
		t.Fatalf("no-deploy-step target dispatched %d deploys with %d effects", calls, effects)
	}
	if len(fixture.deployReceipts(t)) != 0 {
		t.Fatal("a no-deploy-step target wrote a deployment receipt")
	}
}

func TestDeployUnconfiguredLifecycleStopsAtMerged(t *testing.T) {
	fixture, _ := newMergeForgeFixture(t, "change-deploy-off", "run-deploy-off")
	fixture.withoutCI(t)
	fixture.forge.reviews = []forge.Review{fixture.reviewFor("bob", forge.ReviewApprove)}
	env := fixture.newWorkflowEnv()
	fixture.mockChildSucceeds(t, env)
	result, err := fixture.run(env, fixture.input())
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleMerged {
		t.Fatalf("state = %q, want MERGED while deploy is disabled (detail: %s)", result.State, result.Detail)
	}
	if _, err := os.Stat(filepath.Join(fixture.root, ChangeDirName, "deploy")); !os.IsNotExist(err) {
		t.Fatalf("a deploy-disabled lifecycle wrote deploy state: %v", err)
	}
}

// ── Rollback path ───────────────────────────────────────────────────────────

func TestDeployFailureRollsBackOnceAndStaysInReworkUntilLinked(t *testing.T) {
	fixture, fake := newDeployFixture(t, "change-deploy-rollback", "run-deploy-rollback")
	fake.setDeployFn(func(request deploy.DeployRequest, _ *fakeDeployer) (deploy.DeploymentReceipt, error) {
		return failedDeploymentReceiptFor(request, deploy.FailureTargetError), deploy.ErrDeploymentFailed
	})
	result, err := fixture.deployWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleReconciling {
		t.Fatalf("state = %q, want RECONCILING rework (detail: %s)", result.State, result.Detail)
	}
	if state := fixture.state(t); state != LifecycleReconciling {
		t.Fatalf("durable state = %q, want RECONCILING", state)
	}
	if _, rollbacks, _, _ := fake.counts(); rollbacks != 1 {
		t.Fatalf("rollback calls = %d, want exactly one", rollbacks)
	}
	rollbackRecords := fixture.rollbackRecords(t)
	if len(rollbackRecords) != 1 || rollbackRecords[0].State != RollbackOperationVerified {
		t.Fatalf("rollback records = %+v, want one verified rollback", rollbackRecords)
	}
	deployRecords := fixture.deployReceipts(t)
	if len(deployRecords) != 1 || deployRecords[0].State != DeployOperationFailed {
		t.Fatalf("deploy records = %+v, want one failed deploy", deployRecords)
	}

	// A successful rollback without a linked revert or deploy block never
	// completes the change.
	if completed, err := fixture.acts.CompleteRollback(context.Background(), LifecycleRollbackCompletionInput{ChangeID: fixture.changeID}); err != nil {
		t.Fatalf("CompleteRollback: %v", err)
	} else if completed.Completed {
		t.Fatal("a rollback without a linked revert or deploy block completed the change")
	}
	if state := fixture.state(t); state != LifecycleReconciling {
		t.Fatalf("unlinked rollback state = %q, want RECONCILING", state)
	}

	const revertRevision = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	recorded, err := fixture.acts.RecordDeploymentRevert(context.Background(), LifecycleDeploymentRevertInput{
		ChangeID:       fixture.changeID,
		RevertRevision: revertRevision,
		Actor:          "operator@example.org",
		Reason:         "reverted the merged change on the base branch",
	})
	if err != nil {
		t.Fatalf("RecordDeploymentRevert: %v", err)
	}
	if !recorded.Completed {
		t.Fatalf("a linked revert did not complete the rollback: %+v", recorded)
	}
	if recorded.State != LifecycleRolledBack {
		t.Fatalf("state = %q, want ROLLED_BACK", recorded.State)
	}
	change := fixture.loadChange(t)
	if change.Lifecycle.Rollback == nil || change.Lifecycle.Rollback.Class != string(deploy.RollbackSafe) {
		t.Fatalf("change rollback record = %+v", change.Lifecycle.Rollback)
	}
	if change.Lifecycle.Rollback.OperationID != rollbackRecords[0].OperationID {
		t.Fatalf("change rollback operation = %q, want %q", change.Lifecycle.Rollback.OperationID, rollbackRecords[0].OperationID)
	}
}

func TestDeployFailedRollbackIsAnAlertedIncident(t *testing.T) {
	fixture, fake := newDeployFixture(t, "change-deploy-rollfail", "run-deploy-rollfail")
	fake.setDeployFn(func(request deploy.DeployRequest, _ *fakeDeployer) (deploy.DeploymentReceipt, error) {
		return failedDeploymentReceiptFor(request, deploy.FailureTargetError), deploy.ErrDeploymentFailed
	})
	fake.setRollbackFn(func(request deploy.RollbackRequest, _ *fakeDeployer) (deploy.RollbackReceipt, error) {
		return deploy.RollbackReceipt{
			Provider: deploy.ProviderHTTP, Target: request.Target, Environment: request.Target.Environment,
			OperationID: request.OperationID, FailedOperationID: request.FailedOperationID,
			FailedRevision: request.FailedRevision, FailedGeneration: request.FailedGeneration,
			Revision: request.Prior.Revision, PriorRevision: request.Prior.Revision,
			PriorGeneration: request.Prior.Generation, RollbackClass: request.RollbackClass,
			Status: deploy.StatusFailed, FailureClass: deploy.FailureRollbackFailed,
			CreatedAt: time.Now().UTC(), FinishedAt: time.Now().UTC(),
		}, deploy.ErrRollbackFailed
	})
	fake.setStatusFn(func(query deploy.StatusQuery, fake *fakeDeployer) (deploy.Observation, error) {
		if strings.HasPrefix(query.OperationID, "rollback-") {
			return deploy.Observation{
				OperationID: query.OperationID, State: deploy.OperationFailed,
				Revision: testSHA, Generation: 5, Health: deploy.HealthHealthy,
				ObservedAt: time.Now().UTC(),
			}, nil
		}
		return fake.defaultStatus(query)
	})
	result, err := fixture.deployWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleRollbackFailed {
		t.Fatalf("state = %q, want ROLLBACK_FAILED (detail: %s)", result.State, result.Detail)
	}
	rollbackRecords := fixture.rollbackRecords(t)
	if len(rollbackRecords) != 1 || rollbackRecords[0].State != RollbackOperationFailed {
		t.Fatalf("rollback records = %+v, want one failed rollback", rollbackRecords)
	}
	audit, err := ReadChangeAudit(fixture.root, fixture.changeID)
	if err != nil {
		t.Fatalf("ReadChangeAudit: %v", err)
	}
	alerted := false
	for _, entry := range audit {
		if entry.Action == AuditRollback && entry.Outcome == "FAILED" {
			alerted = true
		}
	}
	if !alerted {
		t.Fatal("a failed rollback wrote no alert audit entry")
	}
}

func TestDeployForwardOnlyMigrationEndsNeedsHuman(t *testing.T) {
	fixture, fake := newDeployFixtureWith(t, "change-deploy-forward", "run-deploy-forward", deploy.RollbackForwardOnly, nil)
	fake.setDeployFn(func(request deploy.DeployRequest, _ *fakeDeployer) (deploy.DeploymentReceipt, error) {
		return failedDeploymentReceiptFor(request, deploy.FailureTargetError), deploy.ErrDeploymentFailed
	})
	result, err := fixture.deployWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleNeedsHuman {
		t.Fatalf("state = %q, want NEEDS_HUMAN (detail: %s)", result.State, result.Detail)
	}
	if _, rollbacks, _, _ := fake.counts(); rollbacks != 0 {
		t.Fatalf("a forward-only migration dispatched %d rollbacks", rollbacks)
	}
	records := fixture.rollbackRecords(t)
	if len(records) != 1 || records[0].State != RollbackOperationRefused {
		t.Fatalf("rollback records = %+v, want one refused automatic rollback", records)
	}
	if !strings.Contains(records[0].MigrationOutcome, "forward-only") {
		t.Fatalf("migration outcome = %q, want the forward-only class", records[0].MigrationOutcome)
	}
}

// ── Idempotency, reconciliation and restart ─────────────────────────────────

func TestDeployDuplicateEventReturnsTheStoredReceipt(t *testing.T) {
	fixture, fake := newMergedDeployFixture(t, "change-deploy-duplicate", "run-deploy-duplicate")
	prepared := fixture.preparedDispatch(t)
	fixture.advanceToDeploying(t)
	first, err := fixture.acts.DeployMergedChange(context.Background(), LifecycleDeployInput{
		ChangeID: fixture.changeID, OperationID: prepared.OperationID,
	})
	if err != nil {
		t.Fatalf("first DeployMergedChange: %v", err)
	}
	if first.Outcome != DeployOutcomeDeployed {
		t.Fatalf("first outcome = %q (detail: %s)", first.Outcome, first.Reason)
	}
	second, err := fixture.acts.DeployMergedChange(context.Background(), LifecycleDeployInput{
		ChangeID: fixture.changeID, OperationID: prepared.OperationID,
	})
	if err != nil {
		t.Fatalf("duplicate DeployMergedChange: %v", err)
	}
	if second.OperationID != first.OperationID || second.Outcome != DeployOutcomeDeployed {
		t.Fatalf("duplicate result = %+v, want the stored verified receipt", second)
	}
	if calls, _, _, effects := fake.counts(); calls != 1 || effects != 1 {
		t.Fatalf("duplicate deploy dispatched %d times with %d effects", calls, effects)
	}
	records := fixture.deployReceipts(t)
	if len(records) != 1 || records[0].State != DeployOperationVerified {
		t.Fatalf("deploy records = %+v, want one verified receipt", records)
	}
}

func TestDeployTargetLockSerializesOneTarget(t *testing.T) {
	root := t.TempDir()
	var (
		wg     sync.WaitGroup
		active int32
		peak   int32
	)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock, err := acquireDeployTargetLock(context.Background(), root, "staging")
			if err != nil {
				t.Errorf("acquire deploy target lock: %v", err)
				return
			}
			defer unlock()
			current := atomic.AddInt32(&active, 1)
			for {
				observed := atomic.LoadInt32(&peak)
				if current <= observed || atomic.CompareAndSwapInt32(&peak, observed, current) {
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
			atomic.AddInt32(&active, -1)
		}()
	}
	wg.Wait()
	if peak != 1 {
		t.Fatalf("deploy target lock allowed %d concurrent holders", peak)
	}
}

func TestDeployLostResponseIsReconciledToVerified(t *testing.T) {
	fixture, fake := newDeployFixture(t, "change-deploy-lost", "run-deploy-lost")
	fake.setDeployFn(func(request deploy.DeployRequest, fake *fakeDeployer) (deploy.DeploymentReceipt, error) {
		receipt := fake.defaultDeploy(request)
		receipt.Status = deploy.StatusAmbiguous
		receipt.Completion = ""
		receipt.FailureClass = deploy.FailureAmbiguous
		return receipt, &deploy.AmbiguousError{
			OperationID: request.OperationID,
			Kind:        deploy.OperationDeploy,
			Cause:       errors.New("connection reset by peer"),
		}
	})
	result, err := fixture.deployWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleDeployed {
		t.Fatalf("state = %q, want DEPLOYED after reconciliation (detail: %s)", result.State, result.Detail)
	}
	if calls, _, _, effects := fake.counts(); calls != 1 || effects != 1 {
		t.Fatalf("lost response caused %d dispatches and %d effects, want one each", calls, effects)
	}
	if len(fixture.historyHas(t, LifecycleDeploying, LifecycleReconciling)) == 0 {
		t.Fatal("the ambiguous deploy never entered RECONCILING")
	}
	records := fixture.deployReceipts(t)
	if len(records) != 1 || records[0].State != DeployOperationVerified {
		t.Fatalf("deploy records = %+v, want one verified receipt", records)
	}
}

func TestDeployTimeoutIsBlockedNotSuccess(t *testing.T) {
	fixture, fake := newDeployFixture(t, "change-deploy-timeout", "run-deploy-timeout")
	fake.setStatusFn(func(query deploy.StatusQuery, fake *fakeDeployer) (deploy.Observation, error) {
		if query.OperationID != "" {
			return deploy.Observation{
				OperationID: query.OperationID, State: deploy.OperationPending,
				Revision: testSHA, Generation: 5, Health: deploy.HealthUnknown,
				ObservedAt: time.Now().UTC(),
			}, nil
		}
		return fake.defaultStatus(query)
	})
	result, err := fixture.deployWorkflowWith(t, func(in *LifecycleWorkflowInput) {
		in.DeployTimeout = time.Minute
		in.PollInterval = time.Minute
	})
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleBlocked {
		t.Fatalf("state = %q, want BLOCKED (detail: %s)", result.State, result.Detail)
	}
	if state := fixture.state(t); state == LifecycleDeployed {
		t.Fatal("a pending deployment completed as DEPLOYED")
	}
	block := fixture.deploymentBlock(t)
	if block.FailureClass != deploy.FailureStatusPending {
		t.Fatalf("block failure class = %q, want %q", block.FailureClass, deploy.FailureStatusPending)
	}
}

func TestDeployRestartResumesFromTheReceiptWithoutRedeploying(t *testing.T) {
	fixture, fake := newMergedDeployFixture(t, "change-deploy-restart", "run-deploy-restart")
	prepared := fixture.preparedDispatch(t)
	fixture.advanceToDeploying(t)
	fake.setDeployFn(func(request deploy.DeployRequest, fake *fakeDeployer) (deploy.DeploymentReceipt, error) {
		receipt := fake.defaultDeploy(request)
		receipt.Status = deploy.StatusAmbiguous
		receipt.Completion = ""
		return receipt, &deploy.AmbiguousError{
			OperationID: request.OperationID,
			Kind:        deploy.OperationDeploy,
			Cause:       errors.New("worker lost the response"),
		}
	})
	if _, err := fixture.acts.DeployMergedChange(context.Background(), LifecycleDeployInput{
		ChangeID: fixture.changeID, OperationID: prepared.OperationID,
	}); err != nil {
		t.Fatalf("first dispatch: %v", err)
	}
	// A different worker process builds a fresh activity set over the same
	// durable state.
	fixture.rebuildActs(t)
	restarted, err := fixture.acts.PrepareDeployment(context.Background(), LifecycleDeployPrepareInput{ChangeID: fixture.changeID})
	if err != nil {
		t.Fatalf("restart PrepareDeployment: %v", err)
	}
	if restarted.Outcome != DeployOutcomeReconcile {
		t.Fatalf("restart outcome = %q, want reconcile (detail: %s)", restarted.Outcome, restarted.Reason)
	}
	reconciled, err := fixture.acts.ReconcileDeployment(context.Background(), LifecycleDeployReconcileInput{
		ChangeID: fixture.changeID, OperationID: restarted.OperationID,
	})
	if err != nil {
		t.Fatalf("ReconcileDeployment: %v", err)
	}
	if reconciled.Outcome != DeployOutcomeDeployed {
		t.Fatalf("reconciled outcome = %q (detail: %s)", reconciled.Outcome, reconciled.Reason)
	}
	if calls, _, _, effects := fake.counts(); calls != 1 || effects != 1 {
		t.Fatalf("restart redeployed: calls=%d effects=%d, want one each", calls, effects)
	}
}

func TestDeployCredentialRefusalBlocksWithoutRollback(t *testing.T) {
	fixture, fake := newDeployFixture(t, "change-deploy-auth", "run-deploy-auth")
	const secret = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
	fake.setDeployFn(func(request deploy.DeployRequest, _ *fakeDeployer) (deploy.DeploymentReceipt, error) {
		receipt := failedDeploymentReceiptFor(request, deploy.FailureUnauthorized)
		receipt.Detail = "the target rejected credential " + secret
		return receipt, fmt.Errorf("%w: rejected %s", deploy.ErrUnauthorized, secret)
	})
	result, err := fixture.deployWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleBlocked {
		t.Fatalf("state = %q, want BLOCKED (detail: %s)", result.State, result.Detail)
	}
	if _, rollbacks, _, _ := fake.counts(); rollbacks != 0 {
		t.Fatalf("a refused credential triggered %d rollbacks", rollbacks)
	}
	block := fixture.deploymentBlock(t)
	if block.FailureClass != deploy.FailureUnauthorized {
		t.Fatalf("block class = %q, want unauthorized", block.FailureClass)
	}
	if strings.Contains(result.Detail, secret) || strings.Contains(block.Detail, secret) {
		t.Fatal("a deploy credential reached the workflow result or the durable block")
	}
	err = filepath.WalkDir(fixture.root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() {
			return walkErr
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if strings.Contains(string(data), secret) {
			t.Fatalf("deploy credential material was stored in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk durable deploy files: %v", err)
	}
}

func TestDeployConcurrentDuplicatesToOneTargetSerialize(t *testing.T) {
	fixture, fake := newMergedDeployFixture(t, "change-deploy-concurrent", "run-deploy-concurrent")
	prepared := fixture.preparedDispatch(t)
	fixture.advanceToDeploying(t)
	fake.setDeployDelay(20 * time.Millisecond)

	var wg sync.WaitGroup
	results := make([]LifecycleDeployOutput, 2)
	errs := make([]error, 2)
	for index := 0; index < 2; index++ {
		index := index
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[index], errs[index] = fixture.acts.DeployMergedChange(context.Background(), LifecycleDeployInput{
				ChangeID: fixture.changeID, OperationID: prepared.OperationID,
			})
		}()
	}
	wg.Wait()
	for index, err := range errs {
		if err != nil {
			t.Fatalf("concurrent deploy %d: %v", index, err)
		}
	}
	if fake.peakDeployConcurrency() != 1 {
		t.Fatalf("two deploys to one target ran concurrently (peak %d)", fake.peakDeployConcurrency())
	}
	if calls, _, _, effects := fake.counts(); calls != 1 || effects != 1 {
		t.Fatalf("concurrent duplicates dispatched %d times with %d effects", calls, effects)
	}
	records := fixture.deployReceipts(t)
	if len(records) != 1 {
		t.Fatalf("deploy receipts = %+v, want one", records)
	}
}

func TestDeployMappedNoTargetCompletesMergedNoDeploy(t *testing.T) {
	fixture, fake := newDeployFixture(t, "change-deploy-notarget", "run-deploy-notarget")
	fixture.writeTriage(t, func(triage *RiskTriageRecord) {
		triage.DeploymentTarget = ""
	})
	result, err := fixture.deployWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleMergedNoDeploy {
		t.Fatalf("state = %q, want MERGED_NO_DEPLOY (detail: %s)", result.State, result.Detail)
	}
	classification := fixture.classification(t)
	if classification.CompletionClass != deploy.CompletionMergedNoDeploy || classification.Target != "" {
		t.Fatalf("classification = %+v, want a merged-with-no-deploy completion", classification)
	}
	if calls, _, _, effects := fake.counts(); calls != 0 || effects != 0 {
		t.Fatalf("a mapping with no target dispatched %d deploys with %d effects", calls, effects)
	}
}

func TestDeployReconciledFailureRollbackFailureIsAnIncident(t *testing.T) {
	fixture, fake := newDeployFixture(t, "change-deploy-reconciled-fail", "run-deploy-reconciled-fail")
	fake.setDeployFn(func(request deploy.DeployRequest, fake *fakeDeployer) (deploy.DeploymentReceipt, error) {
		// The target applied the operation and reported it failed, but the
		// dispatch answer was lost. Reconciliation sees the failure.
		fake.mu.Lock()
		fake.operations[request.OperationID] = deploy.Observation{
			OperationID: request.OperationID, State: deploy.OperationFailed,
			Revision: request.Revision, Generation: request.Prior.Generation + 1,
			Health: deploy.HealthUnhealthy, ObservedAt: time.Now().UTC(),
		}
		fake.mu.Unlock()
		receipt := failedDeploymentReceiptFor(request, deploy.FailureAmbiguous)
		receipt.Status = deploy.StatusAmbiguous
		return receipt, &deploy.AmbiguousError{
			OperationID: request.OperationID, Kind: deploy.OperationDeploy,
			Cause: errors.New("response lost"),
		}
	})
	fake.setRollbackFn(func(request deploy.RollbackRequest, _ *fakeDeployer) (deploy.RollbackReceipt, error) {
		return deploy.RollbackReceipt{
			Provider: deploy.ProviderHTTP, Target: request.Target, Environment: request.Target.Environment,
			OperationID: request.OperationID, FailedOperationID: request.FailedOperationID,
			FailedRevision: request.FailedRevision, FailedGeneration: request.FailedGeneration,
			Revision: request.Prior.Revision, PriorRevision: request.Prior.Revision,
			PriorGeneration: request.Prior.Generation, RollbackClass: request.RollbackClass,
			Status: deploy.StatusFailed, FailureClass: deploy.FailureRollbackFailed,
		}, deploy.ErrRollbackFailed
	})
	fake.setStatusFn(func(query deploy.StatusQuery, fake *fakeDeployer) (deploy.Observation, error) {
		if strings.HasPrefix(query.OperationID, "rollback-") {
			return deploy.Observation{
				OperationID: query.OperationID, State: deploy.OperationFailed,
				Revision: testSHA, Generation: 5, Health: deploy.HealthHealthy,
				ObservedAt: time.Now().UTC(),
			}, nil
		}
		return fake.defaultStatus(query)
	})
	result, err := fixture.deployWorkflow(t)
	if err != nil {
		t.Fatalf("lifecycle workflow: %v", err)
	}
	if result.State != LifecycleRollbackFailed {
		t.Fatalf("state = %q, want ROLLBACK_FAILED (detail: %s)", result.State, result.Detail)
	}
}
