//go:build integration

package factory

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/converter"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/worker"
	"go.temporal.io/sdk/workflow"
	"google.golang.org/protobuf/proto"

	"github.com/mitkox/esf/internal/agentharness"
	"github.com/mitkox/esf/internal/factoryartifacts"
	"github.com/mitkox/esf/internal/repository"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/verification"
)

// ── A trivial workflow, to prove Temporal works at all ──────────────────────

// HelloWorkflow is the smallest possible durable workflow. It exists to prove
// that the gRPC endpoint is reachable, the namespace exists, and a workflow can
// actually execute — not merely that a container is running.
func HelloWorkflow(ctx workflow.Context, name string) (string, error) {
	ao := workflow.ActivityOptions{
		StartToCloseTimeout: 30 * time.Second,
		RetryPolicy:         nil,
	}
	ctx = workflow.WithActivityOptions(ctx, ao)
	var greeting string
	if err := workflow.ExecuteActivity(ctx, HelloActivity, name).Get(ctx, &greeting); err != nil {
		return "", err
	}
	return greeting, nil
}

// HelloActivity is the side effect of the trivial workflow.
func HelloActivity(_ context.Context, name string) (string, error) {
	return "hello " + name, nil
}

func temporalClientForTest(t *testing.T) client.Client {
	t.Helper()

	hostPort := envOr("TEMPORAL_HOST_PORT", "127.0.0.1:7233")
	namespace := envOr("TEMPORAL_NAMESPACE", "default")

	dc := converter.NewCodecDataConverter(converter.GetDefaultDataConverter(), testCodec(t, "new"))
	c, err := client.Dial(client.Options{
		DataConverter:    dc,
		FailureConverter: temporal.NewDefaultFailureConverter(temporal.DefaultFailureConverterOptions{DataConverter: dc, EncodeCommonAttributes: true}),
		HostPort:         hostPort,
		Namespace:        namespace,
		Logger:           newTemporalLogger(slog.New(slog.DiscardHandler)),
	})
	if err != nil {
		t.Fatalf("dial Temporal at %s: %v (is `make temporal-up` running?)", hostPort, err)
	}
	t.Cleanup(c.Close)
	return c
}

// TestTemporalHelloWorkflow proves a trivial workflow executes end to end.
func TestTemporalHelloWorkflow(t *testing.T) {
	c := temporalClientForTest(t)

	taskQueue := fmt.Sprintf("factory-hello-test-%d", time.Now().UnixNano())
	w := worker.New(c, taskQueue, worker.Options{})
	w.RegisterWorkflow(HelloWorkflow)
	w.RegisterActivity(HelloActivity)
	if err := w.Start(); err != nil {
		t.Fatalf("start worker: %v", err)
	}
	t.Cleanup(w.Stop)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	run, err := c.ExecuteWorkflow(ctx, client.StartWorkflowOptions{
		ID:        fmt.Sprintf("hello-test-%d", time.Now().UnixNano()),
		TaskQueue: taskQueue,
	}, HelloWorkflow, "factory")
	if err != nil {
		t.Fatalf("ExecuteWorkflow: %v", err)
	}

	var result string
	if err := run.Get(ctx, &result); err != nil {
		t.Fatalf("workflow failed: %v", err)
	}
	if result != "hello factory" {
		t.Fatalf("result = %q, want %q", result, "hello factory")
	}
}

// ── Full workflow against real Temporal ─────────────────────────────────────

// blockingProvider wraps the fake provider so the agent execution can be held
// open, which is what makes cancellation and timeout observable.
type blockingProvider struct {
	*sandbox.Fake
	blockAgent chan struct{}
	once       sync.Once
	destroyed  chan string
}

func newBlockingProvider() *blockingProvider {
	fake := sandbox.NewFake()
	bp := &blockingProvider{
		Fake:       fake,
		blockAgent: make(chan struct{}),
		destroyed:  make(chan string, 8),
	}
	fake.ExecuteFunc = func(cmd sandbox.Command) (sandbox.Execution, error) {
		if cmd.Description == GateIntegrityScriptDescription {
			return gateScriptExecute(cmd.Script), nil
		}
		line := strings.Join(cmd.Argv, " ")
		if strings.Contains(line, "agent run") {
			// Hold the agent open until the test releases it or cancellation
			// tears the workflow down.
			<-bp.blockAgent
		}
		switch {
		case strings.Contains(line, "rev-parse --abbrev-ref"):
			return sandbox.Execution{ExitCode: 0, Stdout: "main\n"}, nil
		case strings.Contains(line, "rev-parse"):
			return sandbox.Execution{ExitCode: 0, Stdout: "2222222222222222222222222222222222222222\n"}, nil
		case strings.Contains(line, "diff --cached"):
			return sandbox.Execution{ExitCode: 0, Stdout: "diff --git a/f b/f"}, nil
		default:
			return sandbox.Execution{ExitCode: 0}, nil
		}
	}
	return bp
}

func (b *blockingProvider) Destroy(_ context.Context, id string) error {
	select {
	case b.destroyed <- id:
	default:
	}
	return b.Fake.Destroy(context.Background(), id)
}

// release lets the agent finish.
func (b *blockingProvider) release() {
	b.once.Do(func() { close(b.blockAgent) })
}

func newIntegrationFixture(t *testing.T, provider sandbox.Provider, localPaths ...string) (client.Client, string, *artifacts.Local) {
	t.Helper()

	base := hardenedDefaults()
	base.Cube.TemplateID = "tpl-integration"
	base.Sandbox.BasePackages = []string{"git"}
	base.Repositories.LocalPaths = localPaths

	harness, err := agentharness.NewGeneric(agentharness.Spec{
		Name:       "integration-agent",
		Executable: "agent",
		Args:       []string{"run"},
		Timeout:    5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("NewGeneric: %v", err)
	}
	registry := agentharness.NewRegistry()
	if err := registry.Register(harness); err != nil {
		t.Fatalf("Register: %v", err)
	}

	store, err := artifacts.NewLocal(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocal: %v", err)
	}
	telemetry, err := NewTelemetry(context.Background(), ObservabilityConfig{})
	if err != nil {
		t.Fatalf("NewTelemetry: %v", err)
	}

	mandatory := true
	base.Verification = map[string]verification.Profile{
		"default": {
			Name:  "default",
			Steps: []verification.Step{{ID: "build", Argv: []string{"./build.sh"}, Mandatory: &mandatory}},
		},
	}

	acts, err := NewActivities(ActivitiesOptions{
		Provider:        provider,
		Repositories:    repository.New(base.Repositories.Allowed, repository.WithLocalPaths(base.Repositories.LocalPaths)),
		Harnesses:       registry,
		Profiles:        base.VerificationProfiles(),
		ArtifactFactory: store,
		Redactor:        NewRedactor(),
		Telemetry:       telemetry,
		Config:          base,
		Logger:          slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("NewActivities: %v", err)
	}

	c := temporalClientForTest(t)
	taskQueue := fmt.Sprintf("factory-integration-%d", time.Now().UnixNano())

	w := worker.New(c, taskQueue, worker.Options{})
	w.RegisterWorkflowWithOptions(SoftwareChangeWorkflow, workflowRegistrationOptions())
	w.RegisterActivity(acts)
	if err := w.Start(); err != nil {
		t.Fatalf("start worker: %v", err)
	}
	t.Cleanup(w.Stop)

	return c, taskQueue, store
}

func integrationFixtureRepo(t *testing.T) (string, string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("resolve fixture directory: %v", err)
	}
	run := func(args ...string) {
		cmd := execGit(t, dir, args...)
		if cmd != "" {
			t.Log(cmd)
		}
	}
	run("init", "-q")
	run("config", "user.email", "factory@test")
	run("config", "user.name", "Factory")
	if err := os.WriteFile(dir+"/greeting.py", []byte("hello\n"), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	run("add", "-A")
	run("commit", "-qm", "baseline")
	return dir, revParse(t, dir)
}

// TestWorkflowWithRealTemporal proves the full workflow dispatches and completes
// against a real Temporal server, and that the sandbox is destroyed.
func TestWorkflowWithRealTemporal(t *testing.T) {
	bp := newBlockingProvider()
	repoDir, sha := integrationFixtureRepo(t)
	c, taskQueue, store := newIntegrationFixture(t, bp, repoDir)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	req := RunRequest{
		RunID:               fmt.Sprintf("run-int-%d", time.Now().UnixNano()),
		LocalPath:           repoDir,
		RepositoryKind:      "local",
		Revision:            sha,
		Task:                "change the greeting",
		AgentHarness:        "integration-agent",
		VerificationProfile: "default",
		AgentTimeout:        2 * time.Minute,
	}

	run, err := c.ExecuteWorkflow(ctx, client.StartWorkflowOptions{
		ID:        WorkflowIDForRun(req.RunID),
		TaskQueue: taskQueue,
	}, SoftwareChangeWorkflow, req)
	if err != nil {
		t.Fatalf("ExecuteWorkflow: %v", err)
	}

	// Let the agent finish once the sandbox is created and the agent is running.
	go func() {
		time.Sleep(2 * time.Second)
		bp.release()
	}()

	var manifest RunManifest
	if err := run.Get(ctx, &manifest); err != nil {
		t.Fatalf("workflow failed: %v", err)
	}
	if manifest.FactoryResult != StateSucceeded {
		t.Fatalf("factory_result = %s (error: %s)", manifest.FactoryResult, manifest.Error)
	}
	if manifest.CleanupResult.Outcome != OutcomeSuccess {
		t.Fatalf("cleanup_result = %+v", manifest.CleanupResult)
	}
	if len(bp.Live()) != 0 {
		t.Fatalf("sandbox leaked: %v", bp.Live())
	}

	// Inspect server history directly: prompts must not be stored in plaintext.
	history := c.GetWorkflowHistory(ctx, run.GetID(), run.GetRunID(), false, enumspb.HISTORY_EVENT_FILTER_TYPE_ALL_EVENT)
	for history.HasNext() {
		event, err := history.Next()
		if err != nil {
			t.Fatal(err)
		}
		data, err := proto.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(req.Task)) {
			t.Fatal("task leaked into Temporal history")
		}
	}

	// The manifest must have been persisted to durable storage.
	if _, err := ReadManifest(store, req.RunID); err != nil {
		t.Fatalf("manifest was not persisted: %v", err)
	}
}

// TestWorkflowCancellationDestroysSandbox covers acceptance CASE D: a cancelled
// workflow must still destroy its sandbox.
func TestWorkflowCancellationDestroysSandbox(t *testing.T) {
	bp := newBlockingProvider()
	repoDir, sha := integrationFixtureRepo(t)
	c, taskQueue, _ := newIntegrationFixture(t, bp, repoDir)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	req := RunRequest{
		RunID:               fmt.Sprintf("run-cancel-%d", time.Now().UnixNano()),
		LocalPath:           repoDir,
		RepositoryKind:      "local",
		Revision:            sha,
		Task:                "change the greeting",
		AgentHarness:        "integration-agent",
		VerificationProfile: "default",
		AgentTimeout:        5 * time.Minute,
	}

	run, err := c.ExecuteWorkflow(ctx, client.StartWorkflowOptions{
		ID:        WorkflowIDForRun(req.RunID),
		TaskQueue: taskQueue,
	}, SoftwareChangeWorkflow, req)
	if err != nil {
		t.Fatalf("ExecuteWorkflow: %v", err)
	}

	// Cancel while the agent is holding the sandbox open.
	time.Sleep(2 * time.Second)
	if err := c.CancelWorkflow(ctx, WorkflowIDForRun(req.RunID), run.GetRunID()); err != nil {
		t.Fatalf("CancelWorkflow: %v", err)
	}

	// The workflow should finish (cancelled) rather than hang.
	_ = run.Get(ctx, &RunManifest{})

	// Cleanup must have run even though the workflow was cancelled.
	deadline := time.After(30 * time.Second)
	for {
		if len(bp.Live()) == 0 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("sandbox leaked after cancellation: %v", bp.Live())
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// TestWorkflowTimeoutCleansUp covers acceptance CASE C: when the agent exceeds
// its timeout the sandbox is still destroyed.
func TestWorkflowTimeoutCleansUp(t *testing.T) {
	bp := newBlockingProvider()
	// Make the agent exceed a very short timeout.
	bp.Fake.ExecuteFunc = func(cmd sandbox.Command) (sandbox.Execution, error) {
		if cmd.Description == GateIntegrityScriptDescription {
			return gateScriptExecute(cmd.Script), nil
		}
		line := strings.Join(cmd.Argv, " ")
		if strings.Contains(line, "agent run") {
			return sandbox.Execution{
				ExitCode:    -1,
				TimedOut:    true,
				StartedAt:   time.Now().UTC(),
				CompletedAt: time.Now().UTC(),
				Stderr:      "agent timed out",
			}, nil
		}
		switch {
		case strings.Contains(line, "rev-parse --abbrev-ref"):
			return sandbox.Execution{ExitCode: 0, Stdout: "main\n"}, nil
		case strings.Contains(line, "rev-parse"):
			return sandbox.Execution{ExitCode: 0, Stdout: "3333333333333333333333333333333333333333\n"}, nil
		default:
			return sandbox.Execution{ExitCode: 0}, nil
		}
	}

	repoDir, sha := integrationFixtureRepo(t)
	c, taskQueue, _ := newIntegrationFixture(t, bp, repoDir)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	req := RunRequest{
		RunID:               fmt.Sprintf("run-timeout-%d", time.Now().UnixNano()),
		LocalPath:           repoDir,
		RepositoryKind:      "local",
		Revision:            sha,
		Task:                "change the greeting",
		AgentHarness:        "integration-agent",
		VerificationProfile: "default",
		AgentTimeout:        time.Second,
	}

	run, err := c.ExecuteWorkflow(ctx, client.StartWorkflowOptions{
		ID:        WorkflowIDForRun(req.RunID),
		TaskQueue: taskQueue,
	}, SoftwareChangeWorkflow, req)
	if err != nil {
		t.Fatalf("ExecuteWorkflow: %v", err)
	}

	var manifest RunManifest
	if err := run.Get(ctx, &manifest); err != nil {
		t.Fatalf("workflow returned an error: %v", err)
	}
	if manifest.FactoryResult != StateAgentFailed {
		t.Fatalf("factory_result = %s, want AGENT_FAILED", manifest.FactoryResult)
	}
	if manifest.AgentResult != OutcomeTimedOut {
		t.Fatalf("agent_result = %s, want TIMED_OUT", manifest.AgentResult)
	}
	if manifest.CleanupResult.Outcome != OutcomeSuccess {
		t.Fatalf("cleanup_result = %+v, want SUCCESS", manifest.CleanupResult)
	}
	if len(bp.Live()) != 0 {
		t.Fatalf("sandbox leaked after timeout: %v", bp.Live())
	}
}

// execGit runs a git command in dir and returns its combined output.
func execGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// revParse returns the HEAD commit of dir.
func revParse(t *testing.T, dir string) string {
	t.Helper()
	return execGit(t, dir, "rev-parse", "HEAD")
}

// This opt-in test crosses the production three-minute heartbeat deadline.
func TestLongAgentHeartbeat(t *testing.T) {
	if os.Getenv("FACTORY_LONG_TESTS") != "1" {
		t.Skip("set FACTORY_LONG_TESTS=1 for the 190-second heartbeat check")
	}
	bp := newBlockingProvider()
	defer bp.release()
	dir, sha := integrationFixtureRepo(t)
	c, queue, _ := newIntegrationFixture(t, bp, dir)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	req := RunRequest{RunID: fmt.Sprintf("run-heartbeat-%d", time.Now().UnixNano()), LocalPath: dir, RepositoryKind: "local", Revision: sha, Task: "heartbeat check", AgentHarness: "integration-agent", VerificationProfile: "default", AgentTimeout: 4 * time.Minute}
	run, err := c.ExecuteWorkflow(ctx, client.StartWorkflowOptions{ID: WorkflowIDForRun(req.RunID), TaskQueue: queue}, SoftwareChangeWorkflow, req)
	if err != nil {
		t.Fatal(err)
	}
	// Wait for the activity to start before measuring the heartbeat interval.
	for {
		status, err := QueryRunStatus(ctx, c, run.GetID(), run.GetRunID())
		if err == nil && status.CurrentStep == "agent.run" {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	timer := time.AfterFunc(190*time.Second, bp.release)
	defer timer.Stop()
	var manifest RunManifest
	if err := run.Get(ctx, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.FactoryResult != StateSucceeded || !manifest.CleanupResult.Verified {
		t.Fatalf("long agent failed: %+v", manifest)
	}
	if len(bp.Live()) != 0 {
		t.Fatal("sandbox leaked")
	}
}

// TestOrderTemporal exercises the production registrations and both queues
// against the Temporal service. Identities and guest programs are fixtures.
func TestOrderTemporal(t *testing.T) {
	c := temporalClientForTest(t)
	runOrderIntegration(t, false, func(d *OrderDesk, r *Runtime, ref OrderRef) {
		q := fmt.Sprintf("order-test-%d", time.Now().UnixNano())
		exec := *d
		exec.journal.key = nil
		for i, a := range []*orderActivities{{desk: d}, {desk: &exec, runtime: r}} {
			queue := q
			if i == 1 {
				queue += "-execution"
			}
			w := worker.New(c, queue, worker.Options{})
			a.register(w, i == 0)
			if err := w.Start(); err != nil {
				t.Fatal(err)
			}
			defer w.Stop()
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		run, err := c.ExecuteWorkflow(ctx, client.StartWorkflowOptions{ID: orderFlowID(ref), TaskQueue: q}, OrderWorkflow, ref)
		if err != nil {
			t.Fatal(err)
		}
		if err = run.Get(ctx, nil); err != nil {
			t.Fatal(err)
		}
	})
}

// TestOrderV2TemporalLiveGate records the live Temporal gate for the V2
// coordinator. It is a skipped gate, not a pass: the deterministic evidence for
// U10 comes from the Temporal test suite. Enabling it requires an isolated
// cluster and the V2 queues from the deployment contract, and the result must
// be retained separately from the unit-suite result.
func TestOrderV2TemporalLiveGate(t *testing.T) {
	if os.Getenv("ESF_V2_TEMPORAL_LIVE") == "1" {
		t.Skip("recorded live gate: the operator must run the procedure in docs/order-deployment.md, retain the run, worker identities and queue evidence separately, and review it as its own result; this test never reports a live pass")
	}
	t.Skip("live V2 Temporal evidence is a separate operator gate: set ESF_V2_TEMPORAL_LIVE=1 only under an authorized isolated cluster")
}

// TestV2OrderTemporal is the deterministic real-Temporal V2 integration test.
// Without a reachable Temporal service it reports an explicit skip gate and
// never a live pass. With Temporal it starts real coordinator, execution and
// verification worker registrations on isolated queues and asserts poller
// registration, coordinator -> execution -> coordinator attempt routing,
// duplicate-start reconciliation, wake signalling and worker restart recovery
// through the production workflow and activities with fixture programs.
func TestV2OrderTemporal(t *testing.T) {
	hostPort := envOr("TEMPORAL_HOST_PORT", "127.0.0.1:7233")
	namespace := envOr("TEMPORAL_NAMESPACE", "default")
	dialCtx, dialCancel := context.WithTimeout(t.Context(), 3*time.Second)
	probe, dialErr := client.DialContext(dialCtx, client.Options{
		HostPort: hostPort, Namespace: namespace,
		Logger: newTemporalLogger(slog.New(slog.DiscardHandler)),
	})
	dialCancel()
	if dialErr != nil {
		t.Skipf("V2 Temporal gate: Temporal at %s is unreachable (%v); start the service and set TEMPORAL_HOST_PORT to run this gate. It is never reported as a live pass without a reachable service.", hostPort, dialErr)
	}
	probe.Close()

	nonce := time.Now().UnixNano()
	base := fmt.Sprintf("v2-temporal-%d", nonce)
	coordQueue, execQueue, verifyQueue := base, base+"-execution", base+"-verification"

	j := newV2ProductionJourney(t, fmt.Sprintf("temporal-request-%d", nonce), nil)
	// Hold the first attempt inside the fixture harness until duplicate-start,
	// wake and execution-worker restart behaviour have been observed.
	gate := make(chan struct{})
	var gateOnce sync.Once
	releaseGate := func() { gateOnce.Do(func() { close(gate) }) }
	t.Cleanup(releaseGate)
	originalPatch := j.attemptHarness.patch
	j.attemptHarness.patch = func(task string) []byte {
		<-gate
		return originalPatch(task)
	}

	coordCfg := j.f.cfg
	coordCfg.Temporal.HostPort = hostPort
	coordCfg.Temporal.Namespace = namespace
	coordCfg.Temporal.IdentityPrefix = base + "-coordinator"
	coordCfg.Orders.V2Queue = coordQueue
	coordCfg.Orders.V2ExecutionQueue = execQueue
	coordCfg.Orders.V2VerificationQueue = verifyQueue
	execCfg := v2ExecutionWorkerConfig(coordCfg)
	execCfg.Temporal.HostPort = hostPort
	execCfg.Temporal.Namespace = namespace
	execCfg.Temporal.IdentityPrefix = base + "-execution"
	execCfg.Orders.V2Queue = coordQueue
	execCfg.Orders.V2ExecutionQueue = execQueue
	execCfg.Orders.V2VerificationQueue = verifyQueue

	verifyFixture := v2VerificationFixtureFor(t)
	verifyRole := verifyFixture.role
	verifyRole.Queue = verifyQueue
	verifyRolePath := filepath.Join(verifyFixture.root, "temporal-verification.json")
	roleRaw, err := json.Marshal(verifyRole)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(verifyRolePath, roleRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	verifyCfg := verifyFixture.workerCfg
	verifyCfg.Temporal.HostPort = hostPort
	verifyCfg.Temporal.Namespace = namespace
	verifyCfg.Temporal.IdentityPrefix = base + "-verification"
	verifyCfg.Orders.V2Mode = V2Protected
	verifyCfg.Orders.V2Queue = coordQueue
	verifyCfg.Orders.V2ExecutionQueue = execQueue
	verifyCfg.Orders.V2VerificationQueue = verifyQueue
	verifyCfg.Orders.V2VerificationConfigFile = verifyRolePath

	baseCtx := t.Context()
	type workerHandle struct {
		name   string
		cancel context.CancelFunc
		done   chan error
	}
	var workers []*workerHandle
	startWorker := func(name string, run func(context.Context) error) *workerHandle {
		ctx, cancel := context.WithCancel(baseCtx)
		handle := &workerHandle{name: name, cancel: cancel, done: make(chan error, 1)}
		go func() { handle.done <- run(ctx) }()
		workers = append(workers, handle)
		return handle
	}
	stopWorker := func(t *testing.T, handle *workerHandle) {
		t.Helper()
		handle.cancel()
		select {
		case err := <-handle.done:
			if err != nil {
				t.Fatalf("%s worker stopped with error: %v", handle.name, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s worker did not stop", handle.name)
		}
	}
	// Coordinator uses the production registration with the fixture attempt
	// host injected (the same seam the unit worker wiring test uses).
	coordWorker := startWorker("coordinator", func(ctx context.Context) error {
		return runV2OrderWorker(ctx, coordCfg, V2RoleCoordinator, j.acts)
	})
	execWorker := startWorker("execution", func(ctx context.Context) error {
		return RunV2OrderWorker(ctx, execCfg, V2RoleExecution)
	})
	verifyWorker := startWorker("verification", func(ctx context.Context) error {
		return RunV2OrderWorker(ctx, verifyCfg, V2RoleVerification)
	})
	t.Cleanup(func() {
		releaseGate()
		for _, handle := range workers {
			handle.cancel()
		}
	})

	c, err := NewTemporalClient(coordCfg, nil)
	if err != nil {
		t.Fatalf("create Temporal client: %v", err)
	}
	t.Cleanup(c.Close)

	waitPollers := func(queue string, kind enumspb.TaskQueueType, handles ...*workerHandle) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for {
			for _, handle := range handles {
				select {
				case err := <-handle.done:
					t.Fatalf("%s worker stopped before registering on %s: %v", handle.name, queue, err)
				default:
				}
			}
			resp, descErr := c.DescribeTaskQueue(t.Context(), queue, kind)
			if descErr == nil && len(resp.GetPollers()) > 0 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("no %s poller registered on isolated queue %s: %v", kind, queue, descErr)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	waitPollers(coordQueue, enumspb.TASK_QUEUE_TYPE_WORKFLOW, coordWorker)
	waitPollers(coordQueue, enumspb.TASK_QUEUE_TYPE_ACTIVITY, coordWorker)
	waitPollers(execQueue, enumspb.TASK_QUEUE_TYPE_WORKFLOW, execWorker)
	waitPollers(verifyQueue, enumspb.TASK_QUEUE_TYPE_ACTIVITY, verifyWorker)

	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	first, err := StartV2Flow(ctx, coordCfg, j.orderID)
	if err != nil || !first.Started || first.Order != j.orderID || first.Run == "" {
		t.Fatalf("StartV2Flow: %+v %v", first, err)
	}
	// Wait until the execution worker has driven the child attempt workflow
	// through the coordinator control activity and the fixture guest exists.
	deadline := time.Now().Add(30 * time.Second)
	for j.attemptProv.liveCount() == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("coordinator/execution attempt routing did not start a fixture guest: workflow=%+v", first)
		}
		time.Sleep(50 * time.Millisecond)
	}
	duplicate, err := StartV2Flow(ctx, coordCfg, j.orderID)
	if err != nil || !duplicate.Reconciled || duplicate.Started || duplicate.Run != first.Run {
		t.Fatalf("duplicate StartV2Flow reconciliation: first=%+v duplicate=%+v err=%v", first, duplicate, err)
	}
	if err = WakeV2Flow(ctx, coordCfg, j.orderID); err != nil {
		t.Fatalf("WakeV2Flow: %v", err)
	}
	signaled := false
	signalDeadline := time.Now().Add(10 * time.Second)
	for !signaled && time.Now().Before(signalDeadline) {
		history := c.GetWorkflowHistory(ctx, V2OrderFlowID(j.orderID), first.Run, false, enumspb.HISTORY_EVENT_FILTER_TYPE_ALL_EVENT)
		for history.HasNext() {
			event, nextErr := history.Next()
			if nextErr != nil {
				break
			}
			if event.GetEventType() == enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_SIGNALED &&
				event.GetWorkflowExecutionSignaledEventAttributes().GetSignalName() == V2FlowSignalName {
				signaled = true
				break
			}
		}
		if !signaled {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if !signaled {
		t.Fatal("wake signal was not recorded on the running coordinator workflow")
	}

	// Worker restart recovery: stop the execution worker while the child
	// workflow is in flight, restart it on the same isolated queue, then let
	// the fixture attempt complete and settle.
	stopWorker(t, execWorker)
	execWorker2 := startWorker("execution-restarted", func(ctx context.Context) error {
		return RunV2OrderWorker(ctx, execCfg, V2RoleExecution)
	})
	waitPollers(execQueue, enumspb.TASK_QUEUE_TYPE_WORKFLOW, execWorker2)
	releaseGate()
	outputsDeadline := time.Now().Add(45 * time.Second)
	for {
		status, statusErr := j.f.desk.V2ExecutionStatusFor(j.orderID)
		if statusErr == nil && len(status.Outputs) == 2 && j.attemptProv.liveCount() == 0 {
			break
		}
		if time.Now().After(outputsDeadline) {
			t.Fatalf("attempts did not complete through restarted execution worker: status=%+v err=%v live=%d",
				status, statusErr, j.attemptProv.liveCount())
		}
		time.Sleep(100 * time.Millisecond)
	}
	// Stop the coordinator workflow cleanly after the attempt routing proof.
	_ = c.CancelWorkflow(ctx, V2OrderFlowID(j.orderID), first.Run)
	workflowDone := time.Now().Add(10 * time.Second)
	for time.Now().Before(workflowDone) {
		info, descErr := c.DescribeWorkflowExecution(ctx, V2OrderFlowID(j.orderID), first.Run)
		if descErr != nil || info.GetWorkflowExecutionInfo().GetStatus() != enumspb.WORKFLOW_EXECUTION_STATUS_RUNNING {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	stopWorker(t, coordWorker)
	stopWorker(t, execWorker2)
	stopWorker(t, verifyWorker)
	if j.attemptProv.liveCount() != 0 {
		t.Fatalf("temporal attempt routing leaked guests: %d", j.attemptProv.liveCount())
	}
}
