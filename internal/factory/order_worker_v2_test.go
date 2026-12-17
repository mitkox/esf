package factory

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/sandbox/cube"
	"github.com/mitkox/esf/internal/tomlx"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/workflow"
)

// v2WorkerStartupFixture builds a protected V2 installation whose execution
// pins, harness registry and Cube config are valid for worker startup without
// contacting Temporal or Cube. The returned desk is only used for policy reads
// and journal assertions.
func v2WorkerStartupFixture(t *testing.T) (Config, *V2Desk) {
	t.Helper()
	base, cfg := v2TestDesk(t)
	harness := HarnessConfig{
		Type: "generic", Executable: "/opt/esf/agents/order-agent",
		Args: []string{"run", "{{model}}"}, Model: "v2-worker-model",
		PromptMode: "stdin_file", Timeout: tomlx.FromStd(time.Minute),
	}
	observerPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	policy := base.Policy()
	policy.Runtime = OrderRuntime{
		Template: "v2-worker-template", TimeoutSeconds: 60, AllowOut: []string{"proxy.test:443"},
		Model: "v2-worker-model", Harness: "order-agent", HarnessDigest: digestOf(harness),
		AgentDigest: digestOfBytes([]byte("#!/bin/sh\necho v2-agent\n")),
		SampleProbe: OrderProgram{Path: "/opt/esf/sample-probe", Digest: digestOfBytes([]byte("v2-worker-sample"))},
		ObserverKey: observerPub, PolicyDigest: digestOfBytes([]byte("v2-worker-meter-policy")),
		SocketPath: filepath.Join(v2ShortSocketDir(t), "observer.sock"),
	}
	if err = os.WriteFile(cfg.Orders.PolicyFile, orderJSON(policy), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.Harnesses = map[string]HarnessConfig{"order-agent": harness}
	cfg.Cube = cube.Config{APIURL: "http://127.0.0.1:4000", TemplateID: "v2-worker-template"}
	cfg.Temporal.Namespace = "default"
	v2InstallStartupProfile(t, &cfg, base)
	return cfg, base
}

// v2ExecutionWorkerConfig is the minimal journal-free execution role
// configuration: Temporal and its V2 role settings only, with no policy,
// trust root, journal storage, profile, credentials or private sockets.
func v2ExecutionWorkerConfig(base Config) Config {
	c := base
	c.Orders.Mode = "disabled"
	c.Orders.PolicyFile = ""
	c.Orders.Root = ""
	c.Orders.AuditRoot = ""
	c.Orders.KeyFile = ""
	c.Orders.PublicKey = ""
	c.Orders.PermissionTokenFile = ""
	c.Orders.Repositories = nil
	c.Orders.V2ProfileFile = ""
	c.Orders.V2CommandSocket = ""
	c.Orders.V2AdmissionSocket = ""
	c.Orders.V2TrialSocket = ""
	c.Orders.V2TrialRelay = ""
	c.Orders.V2VerificationConfigFile = ""
	c.Orders.V2VerificationInputDir = ""
	c.Orders.V2VerificationOutputDir = ""
	c.Cube = cube.Config{}
	c.Harnesses = nil
	c.Models = nil
	c.Forge.Enabled = false
	c.ForgeConnector = ForgeConnectorConfig{}
	c.Evidence = EvidenceConfig{}
	c.Lifecycle = LifecycleConfig{}
	c.Identity = IdentityConfig{}
	c.Chat = ChatApprovalConfig{}
	c.Intake = IntakeConfig{}
	c.Deploy = nil
	return c
}

// v2RecordingRegistrar records registration names and order for one role.
type v2RecordingRegistrar struct {
	workflows  []string
	activities []string
}

func (r *v2RecordingRegistrar) RegisterWorkflowWithOptions(_ any, options workflow.RegisterOptions) {
	r.workflows = append(r.workflows, options.Name)
}

func (r *v2RecordingRegistrar) RegisterActivityWithOptions(_ any, options activity.RegisterOptions) {
	r.activities = append(r.activities, options.Name)
}

func TestV2WorkerRegistrationsByRole(t *testing.T) {
	_, base := v2WorkerStartupFixture(t)
	acts := &V2FlowActivities{Desk: base}
	coordinator := &v2RecordingRegistrar{}
	if err := acts.registerWorker(coordinator, V2RoleCoordinator); err != nil {
		t.Fatalf("coordinator registration: %v", err)
	}
	if len(coordinator.workflows) != 2 || coordinator.workflows[0] != V2OrderWorkflowName || coordinator.workflows[1] != V2AttemptWorkflowName {
		t.Fatalf("coordinator workflows = %v", coordinator.workflows)
	}
	wantActivities := []string{
		"V2FlowSnapshot", "V2FlowBegin", "V2FlowAdmit", "V2FlowRunAttempt",
		"V2FlowHold", "V2FlowRouteGate", "V2FlowSeal", "V2FlowQualifPrepare",
		"V2FlowQualifRecord", "V2FlowTrial", "V2FlowRecover", "V2FlowReconcileClaims",
		"V2FlowLifecycle",
	}
	if len(coordinator.activities) != len(wantActivities) {
		t.Fatalf("coordinator activities = %v", coordinator.activities)
	}
	for i, want := range wantActivities {
		if coordinator.activities[i] != want {
			t.Fatalf("coordinator activity %d = %q, want %q", i, coordinator.activities[i], want)
		}
	}
	execution := &v2RecordingRegistrar{}
	if err := acts.registerWorker(execution, V2RoleExecution); err != nil {
		t.Fatalf("execution registration: %v", err)
	}
	if len(execution.workflows) != 1 || execution.workflows[0] != V2AttemptWorkflowName || len(execution.activities) != 0 {
		t.Fatalf("execution registration = workflows %v activities %v", execution.workflows, execution.activities)
	}
	verification := &v2RecordingRegistrar{}
	(&V2VerificationActivities{}).registerWorker(verification)
	wantVerification := []string{"V2VerificationQualify", "V2VerificationTrial"}
	if !slices.Equal(verification.activities, wantVerification) || len(verification.workflows) != 0 {
		t.Fatalf("verification registration = workflows %v activities %v", verification.workflows, verification.activities)
	}
	legacyVerification := &v2RecordingRegistrar{}
	if err := acts.registerWorker(legacyVerification, V2RoleVerification); !errors.Is(err, ErrV2LifecycleUnavailable) {
		t.Fatalf("verification-only surface on coordinator activities = %v", err)
	}
	if err := acts.registerWorker(&v2RecordingRegistrar{}, "staging"); err == nil || !strings.Contains(err.Error(), "unknown V2 worker role") {
		t.Fatalf("unknown role registration = %v", err)
	}
}

// v2WorkerPollService starts a fake Temporal service and runs one V2 worker
// role against it, returning the service, cancel and completion channel.
func startV2WorkerRole(t *testing.T, cfg Config, role string) (*workerService, context.CancelFunc, <-chan error) {
	t.Helper()
	service := &workerService{}
	cfg.Temporal.HostPort = service.listen(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- RunV2OrderWorker(ctx, cfg, role) }()
	return service, cancel, done
}

func waitV2WorkerPolls(t *testing.T, service *workerService, done <-chan error, want ...string) []string {
	t.Helper()
	pending := map[string]bool{}
	for _, poll := range want {
		pending[poll] = true
	}
	var seen []string
	deadline := time.After(5 * time.Second)
	for len(pending) > 0 {
		select {
		case err := <-done:
			t.Fatalf("worker stopped before polling: %v", err)
		case poll := <-service.polls:
			seen = append(seen, poll)
			if _, ok := pending[poll]; ok {
				delete(pending, poll)
			}
		case <-deadline:
			t.Fatalf("worker did not register expected polls: %v", pending)
		}
	}
	return seen
}

func assertNoV2WorkerPolls(t *testing.T, service *workerService) {
	t.Helper()
	select {
	case poll := <-service.polls:
		t.Fatalf("poller registered before validation: %s", poll)
	default:
	}
}

func TestV2WorkerStartsOnRoleQueueAndDrainsPoller(t *testing.T) {
	for _, tc := range []struct {
		name  string
		role  string
		queue string
	}{
		{name: "coordinator", role: V2RoleCoordinator, queue: "orders-v2"},
		{name: "execution", role: V2RoleExecution, queue: "orders-v2-execution"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := v2WorkerStartupFixture(t)
			if tc.role == V2RoleExecution {
				cfg = v2ExecutionWorkerConfig(cfg)
			}
			service, cancel, done := startV2WorkerRole(t, cfg, tc.role)
			seen := waitV2WorkerPolls(t, service, done, "workflow/"+tc.queue, "activity/"+tc.queue)
			service.checkStopped(t, cancel, done)
			for len(service.polls) > 0 {
				seen = append(seen, <-service.polls)
			}
			for _, poll := range seen {
				// A Temporal worker may also poll its identity-based sticky
				// queue; the role must never poll another V2 role's queue.
				for _, other := range []string{"orders-v2", "orders-v2-execution", "orders-v2-verification"} {
					if other != tc.queue && strings.HasSuffix(poll, "/"+other) {
						t.Fatalf("role %s polled another queue: %s", tc.role, poll)
					}
				}
			}
		})
	}
}

func TestV2WorkerValidationFailsBeforePoller(t *testing.T) {
	valid, _ := v2WorkerStartupFixture(t)
	shortKey := filepath.Join(t.TempDir(), "short.key")
	if err := os.WriteFile(shortKey, []byte("short"), 0600); err != nil {
		t.Fatal(err)
	}
	badPolicy, _ := v2WorkerStartupFixture(t)
	desk, err := OpenV2OrderDesk(badPolicy, true)
	if err != nil {
		t.Fatal(err)
	}
	policy := desk.Policy()
	policy.Runtime.HarnessDigest = digestOf([]string{"wrong-harness-pin"})
	if err = os.WriteFile(badPolicy.Orders.PolicyFile, orderJSON(policy), 0600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		role   string
		mutate func(*Config)
		want   string
		env    map[string]string
	}{
		{name: "wrong role", role: "staging", mutate: func(*Config) {}, want: "unknown V2 worker role"},
		{name: "colliding queue", role: V2RoleCoordinator, mutate: func(c *Config) { c.Orders.V2ExecutionQueue = c.Orders.V2Queue }, want: "colliding V2 order queues"},
		{name: "missing credential", role: V2RoleCoordinator, mutate: func(c *Config) { c.Orders.KeyFile = "" }, want: "journal signing key"},
		{name: "short credential", role: V2RoleCoordinator, mutate: func(c *Config) { c.Orders.KeyFile = shortKey }, want: "signing key is unusable"},
		{name: "shared secret", role: V2RoleCoordinator, mutate: func(c *Config) { c.Orders.PermissionTokenFile = c.Orders.KeyFile }, want: "credential files must stay separate"},
		{name: "delivery capability", role: V2RoleCoordinator, mutate: func(c *Config) { c.Lifecycle.Enabled = true }, want: "delivery capabilities"},
		{name: "missing durable root", role: V2RoleCoordinator, mutate: func(c *Config) { c.Orders.Root = filepath.Join(t.TempDir(), "missing") }, want: "private canonical directories"},
		{name: "bad execution pin", role: V2RoleCoordinator, mutate: func(c *Config) { *c = badPolicy }, want: "harness pin"},
		{name: "mismatched expected mode", role: V2RoleCoordinator, mutate: func(*Config) {},
			env: map[string]string{"ESF_EXPECT_V2_MODE": V2Drain}, want: "unexpected V2 orders mode"},
		{name: "mismatched expected coordinator queue", role: V2RoleCoordinator, mutate: func(*Config) {},
			env: map[string]string{"ESF_EXPECT_V2_QUEUE": "other-v2"}, want: "unexpected V2 coordinator queue"},
		{name: "mismatched expected execution queue", role: V2RoleCoordinator, mutate: func(*Config) {},
			env: map[string]string{"ESF_EXPECT_V2_EXECUTION_QUEUE": "other-v2-execution"}, want: "unexpected V2 execution queue"},
		{name: "mismatched expected verification queue", role: V2RoleCoordinator, mutate: func(*Config) {},
			env: map[string]string{"ESF_EXPECT_V2_VERIFICATION_QUEUE": "other-v2-verification"}, want: "unexpected V2 verification queue"},
		{name: "mismatched expected project", role: V2RoleCoordinator, mutate: func(*Config) {},
			env: map[string]string{"ESF_EXPECT_ORDER_PROJECT": "other"}, want: "unexpected order project"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for key, value := range tc.env {
				t.Setenv(key, value)
			}
			cfg := valid
			tc.mutate(&cfg)
			service := &workerService{}
			cfg.Temporal.HostPort = service.listen(t)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			err := RunV2OrderWorker(ctx, cfg, tc.role)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("RunV2OrderWorker(%s) = %v, want %q", tc.role, err, tc.want)
			}
			assertNoV2WorkerPolls(t, service)
		})
	}
}

func TestV2WorkerVerificationFailsClosedBeforePoller(t *testing.T) {
	cfg, _ := v2WorkerStartupFixture(t)
	// Shared policy authority is rejected by verification validation.
	service := &workerService{}
	cfg.Temporal.HostPort = service.listen(t)
	shared := cfg
	shared.Orders.KeyFile = ""
	shared.Orders.PermissionTokenFile = ""
	shared.Harnesses = nil
	shared.Models = nil
	shared.ForgeConnector = ForgeConnectorConfig{}
	if err := RunV2OrderWorker(t.Context(), shared, V2RoleVerification); err == nil || !strings.Contains(err.Error(), "policy authority") {
		t.Fatalf("verification accepted shared policy authority: %v", err)
	}
	assertNoV2WorkerPolls(t, service)

	// A credential-free verification role passes the role validation that
	// exists today, then fails closed until its config/profile and activity
	// registration seam is supplied.
	free := shared
	free.Orders.KeyFile = ""
	free.Orders.PermissionTokenFile = ""
	free.Orders.PolicyFile = ""
	free.Orders.PublicKey = ""
	if err := RunV2OrderWorker(t.Context(), free, V2RoleVerification); err == nil ||
		!strings.Contains(err.Error(), "V2 verification") {
		t.Fatalf("verification did not fail closed: %v", err)
	}
	assertNoV2WorkerPolls(t, service)
}

func TestV2WorkerStartupFailureLeavesNoWorkflowOrGuest(t *testing.T) {
	cfg, _ := v2WorkerStartupFixture(t)
	// A protected coordinator without a reachable Cube configuration fails
	// before any Temporal client, workflow or guest is created.
	cfg.Cube = cube.Config{}
	service := &workerService{}
	cfg.Temporal.HostPort = service.listen(t)
	if err := RunV2OrderWorker(t.Context(), cfg, V2RoleCoordinator); err == nil || !strings.Contains(err.Error(), "Cube provider") {
		t.Fatalf("coordinator started without a Cube provider: %v", err)
	}
	assertNoV2WorkerPolls(t, service)
	desk, err := OpenV2OrderDesk(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	orders, total, err := desk.List(0, 10)
	if err != nil || total != 0 || len(orders) != 0 {
		t.Fatalf("startup failure created an order: %+v total=%d err=%v", orders, total, err)
	}
}

func TestRunOrderWorkerGroupRoutesByV2Mode(t *testing.T) {
	groupCfg, _ := v2WorkerStartupFixture(t)
	groupCfg.Orders.Mode = "disabled"
	service, cancel, done := (&v2WorkerGroupRunner{t: t, cfg: groupCfg, role: V2RoleCoordinator}).start()
	_ = waitV2WorkerPolls(t, service, done, "workflow/orders-v2", "activity/orders-v2")
	service.checkStopped(t, cancel, done)

	executionCfg := v2ExecutionWorkerConfig(groupCfg)
	execService, execCancel, execDone := (&v2WorkerGroupRunner{t: t, cfg: executionCfg, role: V2RoleExecution}).start()
	_ = waitV2WorkerPolls(t, execService, execDone, "workflow/orders-v2-execution", "activity/orders-v2-execution")
	execService.checkStopped(t, execCancel, execDone)

	// The verification role has no V1 counterpart and routes to the V2
	// runner, which validates credentials and fails closed before a poller.
	if err := RunOrderWorkerGroup(t.Context(), groupCfg, V2RoleVerification); err == nil || !strings.Contains(err.Error(), "V2 verification") {
		t.Fatalf("verification group role did not route to V2 validation: %v", err)
	}

	disabled := groupCfg
	disabled.Orders.V2Mode = V2Disabled
	if err := RunOrderWorkerGroup(t.Context(), disabled, V2RoleCoordinator); err == nil ||
		!strings.Contains(err.Error(), "need a protected, dedicated order worker") {
		t.Fatalf("disabled V2 did not keep the V1 path: %v", err)
	}
}

// v2WorkerGroupRunner runs RunOrderWorkerGroup against a fake Temporal service
// so the test observes its poll queue.
type v2WorkerGroupRunner struct {
	t    *testing.T
	cfg  Config
	role string
}

func (r *v2WorkerGroupRunner) start() (*workerService, context.CancelFunc, <-chan error) {
	r.t.Helper()
	service := &workerService{}
	r.cfg.Temporal.HostPort = service.listen(r.t)
	ctx, cancel := context.WithCancel(r.t.Context())
	done := make(chan error, 1)
	go func() { done <- RunOrderWorkerGroup(ctx, r.cfg, r.role) }()
	return service, cancel, done
}
