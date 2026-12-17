package factory

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/agentharness"
	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/repository"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/tomlx"
)

// TestV2OrderProductionWorkerRegistrations starts each shipped V2 worker role
// through RunV2OrderWorker against a real Temporal SDK worker connection (the
// fake gRPC service records the pollers). It proves the coordinator, execution
// and verification roles register only on their isolated queues.
func TestV2OrderProductionWorkerRegistrations(t *testing.T) {
	coordCfg, _ := v2WorkerStartupFixture(t)
	execCfg := v2ExecutionWorkerConfig(coordCfg)
	verifyFixture := v2VerificationFixtureFor(t)
	verifyCfg := verifyFixture.workerCfg
	verifyCfg.Orders.V2Queue = coordCfg.Orders.V2Queue
	verifyCfg.Orders.V2ExecutionQueue = coordCfg.Orders.V2ExecutionQueue
	verifyCfg.Orders.V2VerificationQueue = "orders-v2-verification"
	verifyCfg.Orders.V2Mode = coordCfg.Orders.V2Mode
	if coordCfg.Temporal.Namespace == "" {
		coordCfg.Temporal.Namespace = "default"
	}
	execCfg.Temporal.Namespace = coordCfg.Temporal.Namespace
	verifyCfg.Temporal.Namespace = coordCfg.Temporal.Namespace

	for _, tc := range []struct {
		name  string
		role  string
		queue string
		cfg   Config
		want  []string
	}{
		{name: "coordinator", role: V2RoleCoordinator, queue: "orders-v2", cfg: coordCfg,
			want: []string{"workflow/orders-v2", "activity/orders-v2"}},
		{name: "execution", role: V2RoleExecution, queue: "orders-v2-execution", cfg: execCfg,
			want: []string{"workflow/orders-v2-execution"}},
		{name: "verification", role: V2RoleVerification, queue: "orders-v2-verification", cfg: verifyCfg,
			want: []string{"activity/orders-v2-verification"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service := &workerService{}
			cfg := tc.cfg
			cfg.Temporal.HostPort = service.listen(t)
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- RunV2OrderWorker(ctx, cfg, tc.role) }()
			seen := map[string]bool{}
			deadline := time.After(8 * time.Second)
			for _, want := range tc.want {
				for !seen[want] {
					select {
					case err := <-done:
						cancel()
						t.Fatalf("%s worker stopped before polling: %v", tc.role, err)
					case poll := <-service.polls:
						seen[poll] = true
						if strings.HasSuffix(poll, "/orders-v2") || strings.HasSuffix(poll, "/orders-v2-execution") ||
							strings.HasSuffix(poll, "/orders-v2-verification") {
							if !strings.HasSuffix(poll, "/"+tc.queue) {
								cancel()
								t.Fatalf("%s worker polled a foreign queue: %s", tc.role, poll)
							}
						}
					case <-deadline:
						cancel()
						t.Fatalf("%s worker did not register %s (seen %v)", tc.role, want, seen)
					}
				}
			}
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("%s worker stopped with error: %v", tc.role, err)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%s worker did not stop", tc.role)
			}
			for len(service.polls) > 0 {
				poll := <-service.polls
				if strings.HasSuffix(poll, "/orders-v2") || strings.HasSuffix(poll, "/orders-v2-execution") ||
					strings.HasSuffix(poll, "/orders-v2-verification") {
					if !strings.HasSuffix(poll, "/"+tc.queue) {
						t.Fatalf("%s worker polled a foreign queue: %s", tc.role, poll)
					}
				}
			}
		})
	}
}

type v2ProductionJourney struct {
	t              *testing.T
	f              *v2ProfileDeskFixture
	obs            *v2PlanMeterObserver
	planner        *V2ProgramPlanner
	keys           chat.OrderPurposeKeys
	requestKey     ed25519.PrivateKey
	contributeKey  ed25519.PrivateKey
	readKey        ed25519.PrivateKey
	gateway        *V2Gateway
	gatewaySocket  string
	orderID        string
	route          V2DecisionRoute
	acts           *V2FlowActivities
	attemptProv    *v2WorkerTestProvider
	attemptHarness *v2WorkerTestHarness
	attemptPatches map[string][]byte
	vf             *v2VerificationFixture
}

func journeyGatewayKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, key
}

func journeyRepoDir(f *v2ProfileDeskFixture, key string) string {
	for _, repo := range f.repos {
		if repo.key == key {
			return repo.dir
		}
	}
	return ""
}

func journeySignIntake(t *testing.T, f *v2ProfileDeskFixture, key ed25519.PrivateKey, requestID, text string) chat.OrderIntake {
	t.Helper()
	in := chat.OrderIntake{
		Version: chat.OrderIntakeVersion, Purpose: chat.OrderPurposeRequest,
		Project: f.desk.Project(), TenantID: gatewayTenant, Person: "alice",
		TeamsUserID: "alice", AccountType: chat.AccountTypeUser,
		ConversationID: "conversation-1", Team: "core", Sponsor: "sponsor",
		RequestID: requestID, MessageID: "msg-" + requestID, Text: text, IssuedAt: f.clock,
	}
	if err := chat.SignOrderIntake(&in, key); err != nil {
		t.Fatalf("sign intake: %v", err)
	}
	return in
}

func journeyStartGatewaySocket(t *testing.T, gw *V2Gateway) string {
	t.Helper()
	dir := v2ShortSocketDir(t)
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "command.sock")
	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- gw.serve(ctx, socket, func() { close(ready) }) }()
	select {
	case <-ready:
	case err := <-done:
		cancel()
		t.Fatalf("gateway command socket failed before serving: %v", err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("gateway command socket did not become ready")
	}
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("gateway command socket: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("gateway command socket did not stop")
		}
	})
	return socket
}

func journeyWaitGatewayResponse(t *testing.T, resp V2GatewayResponse, err error) V2GatewayResponse {
	t.Helper()
	if err != nil {
		t.Fatalf("gateway call: %v", err)
	}
	if !resp.OK {
		t.Fatalf("gateway refused the request: %q", resp.Error)
	}
	return resp
}

func journeyDefaultChanges() map[string]map[string]string {
	return map[string]map[string]string{
		"api-export": {"src/app.go": "package app\n\nfunc Export() {}\n\n// verified\n"},
		"web-ui":     {"src/ui.js": "export const rows = [];\nexport const site = 'north';\n// verified\n"},
	}
}

func journeyTaskRepository(task string) string {
	switch task {
	case "web-ui":
		return "web"
	case "api-export":
		return "api"
	default:
		return "api"
	}
}

func newV2ProductionJourney(t *testing.T, requestID string, changes map[string]map[string]string) *v2ProductionJourney {
	t.Helper()
	if changes == nil {
		changes = journeyDefaultChanges()
	}
	f := v2ProfileDesk(t)
	trialFile := f.trialFile
	// Keep the profile fixture's low-risk docs policy while the production
	// scope, pins and instructions stay intact.
	riskPolicy := f.cfg.Policies["standard"]
	riskPolicy.DocsAllowlist = append(append([]string(nil), riskPolicy.DocsAllowlist...), "src/")
	f.cfg.Policies["standard"] = riskPolicy

	requestPub, requestKey := journeyGatewayKey(t)
	contributePub, contributeKey := journeyGatewayKey(t)
	readPub, readKey := journeyGatewayKey(t)
	keys := chat.OrderPurposeKeys{
		chat.OrderPurposeRequest: requestPub, chat.OrderPurposeContribute: contributePub,
		chat.OrderPurposeInspect: readPub,
	}
	policy := f.desk.Policy()
	policy.V2IntakeKeys = map[string][]byte{
		"request": requestPub, "contribute": contributePub, "inspect": readPub,
	}
	policy.WorkType = "docs"
	f.desk.policy = policy
	if err := os.WriteFile(f.cfg.Orders.PolicyFile, orderJSON(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	f.desk.cfg = f.cfg

	obs := f.preparePlanning(t, 17, 0)
	if err := os.Chmod(obs.runtime.SocketPath, 0o600); err != nil {
		t.Fatal(err)
	}
	v2BindProfileCutover(t, f, obs.key, 0)

	harness := HarnessConfig{
		Type: "generic", Executable: v2WorkerAgentPath,
		Args: []string{"run", "{{model}}"}, Model: v2WorkerModel,
		PromptMode: "stdin_file", Timeout: tomlx.FromStd(time.Minute),
	}
	rt := f.desk.policy.Runtime
	rt.Template = f.profile.Trial.Template
	rt.TimeoutSeconds = f.profile.Trial.TimeoutSeconds
	rt.AllowOut = append([]string(nil), f.profile.Trial.AllowOut...)
	rt.Model = v2WorkerModel
	rt.Harness = v2WorkerHarnessName
	rt.HarnessDigest = digestOf(harness)
	rt.AgentDigest = digestOfBytes([]byte(v2WorkerAgentBody))
	rt.SampleProbe = OrderProgram{Path: "/opt/esf/sample-probe", Digest: digestOfBytes([]byte("sample\n"))}
	f.desk.policy.Runtime = rt
	if err := os.WriteFile(f.cfg.Orders.PolicyFile, orderJSON(f.desk.policy), 0o600); err != nil {
		t.Fatal(err)
	}
	f.cfg.Harnesses = map[string]HarnessConfig{v2WorkerHarnessName: harness}
	f.desk.cfg = f.cfg

	attemptPatches := map[string][]byte{}
	for task, files := range changes {
		source := journeyRepoDir(f, journeyTaskRepository(task))
		if source == "" {
			t.Fatalf("journey change %q names an unknown repository", task)
		}
		attemptPatches[task] = v2PatchFiles(t, source, files)
	}

	provider, guarded := newV2PlanTestProvider(t, f.profile, v2TestProgram)
	planner, err := NewV2ProgramPlanner(f.desk, f.profile, guarded)
	if err != nil {
		t.Fatal(err)
	}
	gw, err := NewV2GatewayWithAuthority(f.desk, keys, f.access)
	if err != nil {
		t.Fatal(err)
	}
	socket := journeyStartGatewaySocket(t, gw)
	// The in-process test client has the same OS user; SO_PEERCRED accepts it
	// on Linux. The explicit fixture policy also keeps the test portable.
	restorePeer := setOrderGatewayPeerCheck(func(net.Conn) error { return nil })
	t.Cleanup(restorePeer)

	fixture := &v2ProductionJourney{
		t: t, f: f, obs: obs, planner: planner, keys: keys,
		requestKey: requestKey, contributeKey: contributeKey, readKey: readKey,
		gateway: gw, gatewaySocket: socket, attemptPatches: attemptPatches,
	}

	// Gateway intake: ordinary-language request from the requester principal,
	// then the exact replay of the signed bytes.
	intake := journeySignIntake(t, f, requestKey, requestID, discoveryRequestText)
	submitted, err := CallV2Gateway(t.Context(), socket, V2GatewayRequest{
		Version: V2GatewayVersion, Operation: V2GatewaySubmit, Intake: &intake,
	})
	if err != nil || !submitted.OK || submitted.Result == nil || submitted.Result.Order == "" {
		t.Fatalf("gateway submit: %+v %v", submitted, err)
	}
	fixture.orderID = submitted.Result.Order
	replay, err := SubmitV2Gateway(t.Context(), socket, intake)
	if err != nil || replay.Order != fixture.orderID || replay.Receipt != submitted.Result.Receipt {
		t.Fatalf("gateway submit replay: %+v %v", replay, err)
	}

	res, err := f.desk.PlanV2Order(t.Context(), fixture.orderID, planner, V2LifecycleOptions{
		Authority: f.access, RouteScope: true, At: f.clock,
	})
	if err != nil || !res.Routed || res.Stage != V2StageScopeReview || res.ScopeSeal == "" || res.Route == nil {
		t.Fatalf("production planning lifecycle: %+v %v", res, err)
	}
	fixture.route = *res.Route
	// Profile -> sealed envelope -> sealed scope with approved trial.md bytes.
	env, err := f.desk.V2Envelope()
	if err != nil || !env.Sealed() {
		t.Fatalf("envelope: %+v %v", env, err)
	}
	if _, err = f.desk.ValidateV2Planning(fixture.orderID); err != nil {
		t.Fatalf("validate planning envelope: %v", err)
	}
	discovery, err := f.desk.DiscoveryStatus(fixture.orderID)
	if err != nil || discovery.Result.Digest == "" || !discovery.Result.Sealed() ||
		discovery.Draft.Digest == "" || !discovery.Draft.Sealed() {
		t.Fatalf("sealed discovery/draft: %+v %v", discovery, err)
	}
	proposalStatus, err := f.desk.ProposalStatus(fixture.orderID)
	if err != nil || proposalStatus.Frozen.Digest == "" || !proposalStatus.Frozen.Sealed() ||
		proposalStatus.Envelope.Digest != env.Digest || !proposalStatus.Envelope.Sealed() {
		t.Fatalf("sealed proposal/envelope: %+v %v", proposalStatus, err)
	}
	scopeRecord, err := f.desk.CurrentOrderV2Scope(fixture.orderID)
	if err != nil {
		t.Fatal(err)
	}
	trialBytes := mustReadFile(t, trialFile)
	if scopeRecord.Seal.Digest != res.ScopeSeal || scopeRecord.TrialInstructionsDigest != digestOfBytes(trialBytes) ||
		scopeRecord.Scope.TrialInstructionsDigest != digestOfBytes(trialBytes) ||
		!slices.Contains(scopeRecord.Scope.Files, "trial.md") {
		t.Fatalf("sealed scope does not bind trial.md: %+v", scopeRecord)
	}
	pins := v2ProfileProgramPins()
	if scopeRecord.Scope.Programs.Builder != pins.Builder.Digest ||
		scopeRecord.Scope.Programs.Installer != pins.Installer.Digest ||
		scopeRecord.Scope.Programs.Verifier != pins.Verifier.Digest ||
		scopeRecord.Scope.Programs.Observer != pins.Observer.Digest ||
		scopeRecord.Scope.Programs.Sanitizer != pins.Sanitizer.Digest {
		t.Fatalf("scope pins differ from the profile: %+v", scopeRecord.Scope.Programs)
	}
	// Pre-grant planning: three pinned planning program runs in disposable
	// guests, each metered and settled from its signed final measurement.
	if budget, err := f.desk.Budget(); err != nil || !budget.Balanced() || budget.OpenMicros != 0 ||
		budget.SettledMicros != 3*17 || budget.Phases[V2PhasePlanning].SettledMicros != 3*17 {
		t.Fatalf("planning settlement = %+v %v", budget, err)
	}
	if len(provider.createdSpecs()) != 3 || provider.liveCount() != 0 || obs.callCount() != 3 {
		t.Fatalf("planning guests created=%d live=%d meter=%d",
			len(provider.createdSpecs()), provider.liveCount(), obs.callCount())
	}

	// Multi-principal scope approval through signed gateway actions.
	status, err := f.desk.V2DecisionStatusFor(fixture.orderID)
	if err != nil {
		t.Fatal(err)
	}
	var seats []V2Assignment
	for _, assignment := range status.Assignments {
		if assignment.Purpose == chat.V2DecisionScope && assignment.Retired == "" &&
			!assignment.Resolved && assignment.Blocked == "" {
			seats = append(seats, assignment)
		}
	}
	slices.SortFunc(seats, func(a, b V2Assignment) int { return strings.Compare(a.ID, b.ID) })
	if len(seats) < 2 {
		t.Fatalf("scope route has %d open seats, want at least two distinct principals: %+v", len(seats), seats)
	}
	owners := map[string]bool{}
	for _, seat := range seats {
		owners[seat.Owner] = true
	}
	if len(owners) < 2 {
		t.Fatalf("scope seats do not name distinct principals: %+v", seats)
	}
	fixture.acts = fixture.productionActivities()
	fixture.authorizeScope(t, seats)

	// Scope seal round-trips through qualification, trial launch and acceptance.
	scope, seal, _, err := f.desk.OrderV2ScopeForGrant(fixture.orderID)
	if err != nil || seal.Digest != scopeRecord.Seal.Digest ||
		scope.TrialInstructionsDigest != digestOfBytes(trialBytes) {
		t.Fatalf("grant scope round-trip: %+v seal=%+v err=%v", scope.TrialInstructionsDigest, seal, err)
	}
	return fixture
}

func (j *v2ProductionJourney) productionActivities() *V2FlowActivities {
	j.t.Helper()
	provider := newV2WorkerTestProvider(j.t)
	registry := agentharness.NewRegistry()
	harness := &v2WorkerTestHarness{
		model: v2WorkerModel,
		patch: func(task string) []byte { return j.attemptPatches[task] },
	}
	if err := registry.Register(harness); err != nil {
		j.t.Fatal(err)
	}
	host := V2AttemptHostDeps{
		Desk: j.f.desk, Config: j.f.cfg, Provider: provider,
		Repos:     repository.New(j.f.cfg.Repositories.Allowed, repository.WithLocalPaths(j.f.cfg.Repositories.LocalPaths)),
		Harnesses: registry, Guard: NewV2CreateGuard(),
		RequireFundingSettlement: true, SettleFunds: v2FlowFundSettlement(j.f.desk),
	}
	acts, err := v2FlowWorkerWiring(j.f.cfg, j.f.desk, host)
	if err != nil {
		j.t.Fatalf("production worker wiring: %v", err)
	}
	acts.Gates = j.f.access
	acts.Lifecycle = j.planner
	j.attemptProv = provider
	j.attemptHarness = harness
	return acts
}

func (j *v2ProductionJourney) authorizeScope(t *testing.T, seats []V2Assignment) V2Grant {
	t.Helper()
	answer := V2DecisionAnswer{Verdict: "authorize"}
	pickup := func(seat V2Assignment, requestID string) V2GatewayPickupResult {
		action := gatewayTestAction(t, j.f.desk, V2GatewayActionPurposePickup, seat.Owner, seat.Role, j.orderID,
			requestID, j.f.gatewayKey, func(a *V2GatewayAction) {
				a.Assignment = seat.ID
				a.Decision = &answer
			})
		resp, callErr := CallV2Gateway(t.Context(), j.gatewaySocket, V2GatewayRequest{
			Version: V2GatewayVersion, Operation: V2GatewayPickup, Action: &action,
		})
		resp = journeyWaitGatewayResponse(t, resp, callErr)
		if resp.Pickup == nil || resp.Pickup.Challenge.Signature == "" || resp.Pickup.Confirmed {
			t.Fatalf("scope pickup returned no challenge: %+v", resp)
		}
		return *resp.Pickup
	}
	confirm := func(seat V2Assignment, picked V2GatewayPickupResult) V2GatewayResponse {
		action := gatewayTestConfirmAction(t, j.f.desk, seat.Owner, seat.Role, j.orderID,
			picked.Challenge, &answer, nil, "authorize", j.f.gatewayKey)
		resp, callErr := CallV2Gateway(t.Context(), j.gatewaySocket, V2GatewayRequest{
			Version: V2GatewayVersion, Operation: V2GatewayConfirm, Action: &action,
		})
		return journeyWaitGatewayResponse(t, resp, callErr)
	}
	first := pickup(seats[0], "pickup-"+seats[0].ID)
	// The same principal cannot fill a second seat.
	cross := gatewayTestAction(t, j.f.desk, V2GatewayActionPurposePickup, seats[0].Owner, seats[0].Role,
		j.orderID, "pickup-cross-"+seats[0].ID, j.f.gatewayKey, func(a *V2GatewayAction) {
			a.Assignment = seats[1].ID
			a.Decision = &answer
		})
	crossResp, crossErr := CallV2Gateway(t.Context(), j.gatewaySocket, V2GatewayRequest{
		Version: V2GatewayVersion, Operation: V2GatewayPickup, Action: &cross,
	})
	if crossErr != nil {
		t.Fatalf("cross-seat pickup transport: %v", crossErr)
	}
	if crossResp.OK || crossResp.Error != "ineligible" {
		t.Fatalf("one principal filled a second seat: %+v", crossResp)
	}
	firstConfirmed := confirm(seats[0], first)
	if firstConfirmed.Confirmation == nil || firstConfirmed.Confirmation.Decision == nil {
		t.Fatalf("first scope confirmation: %+v", firstConfirmed)
	}
	if firstConfirmed.Confirmation.Decision.Grant != nil {
		t.Fatalf("first seat issued a quorum grant: %+v", firstConfirmed.Confirmation.Decision)
	}
	replay := confirm(seats[0], first)
	if replay.Confirmation == nil || replay.Confirmation.Decision == nil ||
		replay.Confirmation.Decision.Receipt.EventID != firstConfirmed.Confirmation.Decision.Receipt.EventID {
		t.Fatalf("scope confirmation replay diverged: %+v", replay)
	}
	second := pickup(seats[1], "pickup-"+seats[1].ID)
	secondConfirmed := confirm(seats[1], second)
	if secondConfirmed.Confirmation == nil || secondConfirmed.Confirmation.Decision == nil ||
		secondConfirmed.Confirmation.Decision.Grant == nil || !secondConfirmed.Confirmation.Decision.Complete ||
		secondConfirmed.Confirmation.Decision.Stage != V2StageApproved {
		t.Fatalf("two-principal scope authorization: %+v", secondConfirmed)
	}
	grant := *secondConfirmed.Confirmation.Decision.Grant
	trialBytes := mustReadFile(t, j.f.trialFile)
	if grant.OrderV2ScopeSeal == "" || grant.TrialInstructionsDigest != digestOfBytes(trialBytes) ||
		grant.ProfileDigest != j.f.profile.Digest() {
		t.Fatalf("grant does not bind sealed scope/profile/trial instructions: %+v", grant)
	}
	order, _, err := j.f.desk.Load(j.orderID)
	if err != nil || order.Stage != V2StageApproved {
		t.Fatalf("order stage after scope quorum = %q err=%v", order.Stage, err)
	}
	return grant
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (j *v2ProductionJourney) runAttempts(t *testing.T) {
	t.Helper()
	if _, err := j.acts.V2FlowBegin(t.Context(), V2FlowBeginRequest{Order: j.orderID, At: j.f.desk.Now()}); err != nil {
		t.Fatalf("begin running: %v", err)
	}
	order, _, err := j.f.desk.Load(j.orderID)
	if err != nil || order.Stage != V2StageRunning {
		t.Fatalf("stage after begin = %q err=%v", order.Stage, err)
	}
	admission, err := j.acts.V2FlowAdmit(t.Context(), V2FlowAdmitRequest{
		Order: j.orderID, Seed: "journey-attempts", At: j.f.desk.Now(),
	})
	if err != nil || admission.Reason != "" || len(admission.Attempts) != 2 {
		t.Fatalf("flow admission: %+v %v", admission, err)
	}
	for _, ref := range admission.Attempts {
		outcome, runErr := j.acts.V2FlowRunAttempt(t.Context(), V2FlowOutcomeRequest{Order: j.orderID, Attempt: ref.ID})
		if runErr != nil || outcome.Status != V2AttemptSucceeded || !outcome.Credited {
			t.Fatalf("attempt %s: %+v %v", ref.Task, outcome, runErr)
		}
	}
	status, err := j.f.desk.V2ExecutionStatusFor(j.orderID)
	if err != nil || len(status.Outputs) != 2 || status.Spend.AttemptSettled != 2*17 {
		t.Fatalf("attempt settlement: %+v %v", status, err)
	}
	if j.attemptProv.liveCount() != 0 {
		t.Fatalf("attempt guests left live: %d", j.attemptProv.liveCount())
	}
	budget, err := j.f.desk.Budget()
	if err != nil || !budget.Balanced() || budget.OpenMicros != 0 ||
		budget.SettledMicros != 3*17+2*17 || budget.Phases[V2PhaseAttempt].SettledMicros != 2*17 {
		t.Fatalf("journey budget after attempts: %+v %v", budget, err)
	}
}

func (j *v2ProductionJourney) prepareQualification(t *testing.T) *v2VerificationFixture {
	t.Helper()
	f := j.f
	order, _, err := f.desk.Load(j.orderID)
	if err != nil || order.Stage != V2StageRunning {
		t.Fatalf("qualification order stage: %q %v", order.Stage, err)
	}
	scope, seal, _, err := f.desk.OrderV2ScopeForGrant(j.orderID)
	if err != nil {
		t.Fatalf("scope for grant: %v", err)
	}
	status, err := f.desk.V2ExecutionStatusFor(j.orderID)
	if err != nil {
		t.Fatal(err)
	}
	attemptTree := map[string]string{}
	for _, output := range status.Outputs {
		attemptTree[output.Task] = output.OutputTree
	}
	if attemptTree["api-export"] == "" || attemptTree["web-ui"] == "" {
		t.Fatalf("attempt outputs missing: %+v", attemptTree)
	}
	root := v2TestDir(t)
	if root, err = filepath.EvalSymlinks(root); err != nil {
		t.Fatal(err)
	}
	inputDir := filepath.Join(root, "verify-input")
	outputDir := filepath.Join(root, "verify-output")
	for _, dir := range []string{inputDir, outputDir} {
		if err = os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	socketDir, err := os.MkdirTemp("/tmp", "esf-vfy-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	if err = os.Chmod(socketDir, 0o700); err != nil {
		t.Fatal(err)
	}
	admission := filepath.Join(socketDir, "admission.sock")
	f.cfg.Orders.V2VerificationInputDir = inputDir
	f.cfg.Orders.V2VerificationOutputDir = outputDir
	f.cfg.Orders.V2VerificationQueue = "orders-v2-verification"
	f.cfg.Orders.V2AdmissionSocket = admission
	f.cfg.Orders.V2TrialRelay = f.profile.Trial.AllowOut[0]
	f.desk.cfg = f.cfg
	role := OrderV2VerificationConfig{
		Schema: OrderV2VerificationConfigSchema, Version: OrderV2VerificationConfigVersion,
		Project: "proj", Queue: "orders-v2-verification",
		Template: f.profile.Trial.Template, TimeoutSeconds: f.profile.Trial.TimeoutSeconds,
		AllowOut:       append([]string(nil), f.profile.Trial.AllowOut...),
		ObserverSocket: j.obs.runtime.SocketPath, AdmissionSocket: admission,
		ProfileFile: f.profileFile, InputDir: inputDir, OutputDir: outputDir,
		Cube: OrderV2VerificationCube{APIURL: "http://127.0.0.1:4000"},
	}
	configFile := filepath.Join(root, "verification-config.json")
	raw, err := json.Marshal(role)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(configFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	workerCfg := Config{Orders: OrderConfig{
		V2Mode: V2Protected, V2Queue: "orders-v2", V2ExecutionQueue: "orders-v2-execution",
		V2VerificationQueue: "orders-v2-verification", V2VerificationConfigFile: configFile,
		V2ProfileFile: f.profileFile, V2VerificationInputDir: inputDir, V2VerificationOutputDir: outputDir,
	}}
	vf := &v2VerificationFixture{
		t: t, profile: f, desk: f.desk, order: order, scope: scope, scopeSeal: seal,
		observer: j.obs, cfg: f.cfg, root: root, inputDir: inputDir, outputDir: outputDir,
		configFile: configFile, role: role, workerCfg: workerCfg, admission: admission,
		attemptRepo: map[string]string{}, attemptTree: attemptTree,
	}
	vf.startAdmission()
	j.vf = vf
	return vf
}

func (j *v2ProductionJourney) qualify(t *testing.T) V2CandidateRef {
	t.Helper()
	f := j.f
	vf := j.prepareQualification(t)
	// Complete qualification input is derived from the journal and blobs.
	derived, err := f.desk.BuildOrderV2QualifyInput(j.orderID)
	if err != nil {
		t.Fatalf("derive qualification input: %v", err)
	}
	trialBytes := mustReadFile(t, f.trialFile)
	if derived.OrderID != j.orderID || derived.ScopeSeal.Digest != vf.scopeSeal.Digest ||
		len(derived.TrialInstructions) == 0 || string(derived.TrialInstructions) != string(trialBytes) ||
		len(derived.Attempts) != 2 || len(derived.Repositories) == 0 ||
		derived.Pins.Builder.Digest != f.profile.Programs.Builder.Digest ||
		derived.Pins.Installer.Digest != f.profile.Programs.Installer.Digest ||
		derived.Pins.Verifier.Digest != f.profile.Programs.Verifier.Digest ||
		derived.Pins.Observer.Digest != f.profile.Programs.Observer.Digest ||
		derived.Pins.Sanitizer.Digest != f.profile.Programs.Sanitizer.Digest {
		t.Fatalf("derived qualification input is incomplete: scope=%s attempts=%d repos=%d pins=%+v",
			derived.ScopeSeal.Digest, len(derived.Attempts), len(derived.Repositories), derived.Pins)
	}
	prepared, err := j.acts.V2FlowQualifPrepare(t.Context(), V2FlowSealRequest{
		Order: j.orderID, Seed: "journey-qualify",
	})
	if err != nil || !prepared.Configured || prepared.JobID == "" || prepared.ManifestDigest == "" ||
		prepared.Request.Schema != OrderV2VerificationRequestSchema || prepared.Request.Order != j.orderID ||
		prepared.Request.JobID != prepared.JobID || prepared.Request.ManifestDigest != prepared.ManifestDigest ||
		len(prepared.Request.Blobs) == 0 ||
		prepared.Request.Pins.Builder.Digest != f.profile.Programs.Builder.Digest ||
		prepared.Request.Pins.Verifier.Digest != f.profile.Programs.Verifier.Digest ||
		prepared.Request.Pins.Observer.Digest != f.profile.Programs.Observer.Digest {
		t.Fatalf("qualification prepare: %+v %v", prepared, err)
	}
	// The coordinator materializes the digest-addressed immutable input job and
	// the verification request carries only opaque IDs, digests, limits and
	// pins, never the trial instruction bytes or private attempt content.
	jobPath := filepath.Join(vf.inputDir, "jobs", prepared.JobID+".json")
	jobRaw, err := os.ReadFile(jobPath)
	if err != nil || len(jobRaw) == 0 || string(jobRaw) == string(trialBytes) || strings.Contains(string(jobRaw), string(trialBytes)) {
		t.Fatalf("verification input job materialization: %v", err)
	}
	if info, err := os.Stat(jobPath); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("verification input job is not owner-only: %v %v", info, err)
	}
	worker, provider := vf.workerActivities(nil)
	verified, err := worker.V2VerificationQualify(t.Context(), prepared.Request)
	if err != nil || verified.ResultDigest == "" || verified.JobID != prepared.JobID {
		t.Fatalf("verification worker qualify: %+v %v", verified, err)
	}
	resultMarker := filepath.Join(vf.outputDir, "results", prepared.JobID+".json")
	if info, err := os.Stat(resultMarker); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("verification output result marker: %v", err)
	}
	if len(provider.Live()) != 0 {
		t.Fatalf("verification guests leaked: %v", provider.Live())
	}
	recorded, err := j.acts.V2FlowQualifRecord(t.Context(), V2FlowQualifRecordRequest{
		Schema: orderV2VerificationPreparedSchema, Order: j.orderID,
		JobID: prepared.JobID, ManifestDigest: prepared.ManifestDigest, ResultDigest: verified.ResultDigest,
	})
	if err != nil || !recorded.Ready || recorded.Candidate == "" {
		t.Fatalf("qualification record: %+v %v", recorded, err)
	}
	order, _, err := f.desk.Load(j.orderID)
	if err != nil || order.Stage != V2StageVerified {
		t.Fatalf("stage after qualification = %q err=%v", order.Stage, err)
	}
	current, ok, err := order.CurrentCandidate()
	if err != nil || !ok || current.Digest != recorded.Candidate || current.Generation != order.Generation {
		t.Fatalf("published candidate: %+v %v %v", current, ok, err)
	}
	vf.order = order
	return current
}

func (j *v2ProductionJourney) finishAcceptance(t *testing.T) (*v2U8Fixture, V2CandidateRef, evidence.OrderV2Bundle, evidence.OrderV2Verdict) {
	t.Helper()
	candidate := j.qualify(t)
	u := &v2U8Fixture{t: t, f: j.vf, acts: j.acts}
	if out := u.lifecycle(); out.Stage != V2StageVerified || !out.TrialsPending {
		t.Fatalf("route trials: %+v", out)
	}
	begin := u.completeTrial("journey")
	if begin.Session == "" || begin.Reviewer == "" || begin.JobID == "" {
		t.Fatalf("async trial begin: %+v", begin)
	}
	if out := u.lifecycle(); out.Stage != V2StageReview || !out.Changed {
		t.Fatalf("enter package review: %+v", out)
	}
	operatorSeat := u.packageSeat("operator")
	reviewerSeat := u.packageSeat("reviewer")
	if operatorSeat.Owner == reviewerSeat.Owner {
		t.Fatalf("package seats share one principal: %+v", u.status().Assignments)
	}
	if out, err := u.votePackage("operator", V2PackageAnswer{Verdict: "accept"}); err != nil ||
		out.Outcome != "" || out.Complete || len(out.Pending) != 1 {
		t.Fatalf("first package seat: %+v %v", out, err)
	}
	accepted, err := u.votePackage("reviewer", V2PackageAnswer{
		Verdict: "accept", Answers: map[string]bool{"review-check": true},
	})
	if err != nil || accepted.Outcome != evidence.OrderV2OutcomeAccepted || !accepted.Complete ||
		accepted.Stage != V2StageAccepted || accepted.Counted != 2 ||
		accepted.Disposition.Outcome != evidence.OrderV2OutcomeAccepted ||
		accepted.Disposition.CandidateDigest != candidate.Digest || len(accepted.Disposition.TrialRefs) != 1 {
		t.Fatalf("package acceptance: %+v %v", accepted, err)
	}
	order := u.order()
	if order.Stage != V2StageAccepted {
		t.Fatalf("accepted order stage = %q", order.Stage)
	}
	// A closed candidate cannot receive another package invitation.
	closedEv := v2ProfileEvent(t, v2ClosureIssue, reviewerSeat.Owner, j.f.desk.Project(), "issue-after-accept", j.f.desk.Now(), nil)
	if _, _, err = j.f.desk.V2IssuePackage(t.Context(), j.f.access, j.orderID, closedEv, reviewerSeat.ID, reviewerSeat.Owner, V2PackageAnswer{Verdict: "accept"}); err == nil {
		t.Fatal("closed accepted candidate accepted a late package invitation")
	}
	bundle, verdict, err := u.exportVerify(candidate.Digest, candidate.Generation)
	if err != nil || !verdict.Trusted || !verdict.Complete || !verdict.MachineReady ||
		verdict.Outcome != evidence.OrderV2OutcomeAccepted || !verdict.Current ||
		bundle.Disposition.Digest == "" || len(bundle.Trials) != 1 {
		t.Fatalf("accepted export verify: %+v trials=%d %v", verdict, len(bundle.Trials), err)
	}
	var sealedScope evidence.OrderV2Scope
	if err = evidence.VerifyOrderSeal(bundle.Scope, evidence.OrderKindScopeV2,
		[]ed25519.PublicKey{j.f.desk.journal.pub}, &sealedScope); err != nil {
		t.Fatalf("accepted export scope seal: %v", err)
	}
	trialBytes := mustReadFile(t, j.f.trialFile)
	if sealedScope.TrialInstructionsDigest != digestOfBytes(trialBytes) {
		t.Fatalf("export trial instructions digest = %q, want %q", sealedScope.TrialInstructionsDigest, digestOfBytes(trialBytes))
	}
	// Export evidence carries no publication, merge, deployment or release
	// authority; the recorded disposition is human acceptance only.
	var disposition evidence.OrderV2Disposition
	if err = evidence.VerifyOrderSeal(bundle.Disposition, evidence.OrderKindDispositionV2,
		[]ed25519.PublicKey{j.f.desk.journal.pub}, &disposition); err != nil ||
		disposition.Outcome != evidence.OrderV2OutcomeAccepted || disposition.CandidateDigest != candidate.Digest {
		t.Fatalf("accepted disposition seal: %+v %v", disposition, err)
	}
	return u, candidate, bundle, verdict
}

// TestV2OrderProductionJourney drives one representative order from a local
// gateway-signed request through profile/envelope/scope/trial.md builders,
// pre-grant planning accounting, multi-principal scope approval, metered
// attempts, complete qualification input derivation and the journal-free
// verification worker, asynchronous trial with the pinned guest runtime,
// package acceptance, worker restart/recovery and offline evidence verification.
func TestV2OrderProductionJourney(t *testing.T) {
	j := newV2ProductionJourney(t, "production-journey", nil)
	// All modelling here uses the production builders; there is no hand-built
	// envelope, signed scope, trial.md or qualification input.
	j.runAttempts(t)
	u, candidate, bundle, _ := j.finishAcceptance(t)

	// Worker restart/recovery: reopen the coordinator journal from disk and
	// verify the accepted record and offline evidence survive a process restart.
	fresh, err := OpenV2OrderDesk(j.f.cfg, true)
	if err != nil {
		t.Fatalf("reopen coordinator desk: %v", err)
	}
	fresh.now = func() time.Time { return j.f.desk.Now() }
	order, _, err := fresh.Load(j.orderID)
	if err != nil || order.Stage != V2StageAccepted {
		t.Fatalf("reloaded accepted order: %+v %v", order.Stage, err)
	}
	current, ok, err := order.CurrentCandidate()
	if err != nil || !ok || current.Digest != candidate.Digest || current.Generation != candidate.Generation {
		t.Fatalf("reloaded candidate: %+v %v %v", current, ok, err)
	}
	if budget, err := fresh.Budget(); err != nil || !budget.Balanced() || budget.OpenMicros != 0 {
		t.Fatalf("reloaded budget: %+v %v", budget, err)
	}
	reopenedActs := &V2FlowActivities{
		Desk:   fresh,
		Guests: func(context.Context) ([]sandbox.Info, error) { return nil, nil },
	}
	if recovery, err := reopenedActs.V2FlowRecover(t.Context(), V2FlowRef{Order: j.orderID}); err != nil ||
		!recovery.Configured || !recovery.Healthy || recovery.OwnedGuests != 0 {
		t.Fatalf("healthy recovery after restart: %+v %v", recovery, err)
	}
	failedInventory := &V2FlowActivities{
		Desk: fresh,
		Guests: func(context.Context) ([]sandbox.Info, error) {
			return nil, errors.New("authenticated provider inventory unavailable")
		},
	}
	recovery, err := failedInventory.V2FlowRecover(t.Context(), V2FlowRef{Order: j.orderID})
	if err != nil || !recovery.Configured || recovery.Healthy ||
		!slices.Contains(recovery.Alerts, V2AlertGuestUnknown) {
		t.Fatalf("unavailable provider inventory did not block recovery: %+v %v", recovery, err)
	}
	// The failed probe must not mutate the accepted order or reopen admission.
	if reloaded, _, err := fresh.Load(j.orderID); err != nil || reloaded.Stage != V2StageAccepted || reloaded.Hold != "" {
		t.Fatalf("failed recovery probe mutated the order: %+v %v", reloaded.Stage, err)
	}
	reopenedBundle, err := fresh.V2ExportEvidence(j.orderID, candidate.Digest)
	if err != nil {
		t.Fatalf("export after restart: %v", err)
	}
	verdict, err := VerifyV2OrderEvidence(reopenedBundle, V2EvidenceTrust{
		PublicKeys: []ed25519.PublicKey{fresh.journal.pub}, AsOf: time.Now().UTC(),
		ActiveCandidate: candidate.Digest, ActiveGeneration: candidate.Generation,
	})
	if err != nil || !verdict.Trusted || !verdict.Complete || !verdict.MachineReady || !verdict.Current ||
		verdict.Outcome != evidence.OrderV2OutcomeAccepted {
		t.Fatalf("offline verification after restart: %+v %v", verdict, err)
	}
	if len(bundle.Candidate.Digest) == 0 || u.order().Stage != V2StageAccepted {
		t.Fatal("accepted journey record inconsistent")
	}
}

// TestV2OrderProductionReturnAndReplacement covers a returned candidate and
// its corrected replacement through the deployed qualification, trial and
// package review path: the returned disposition retains its correction, the
// replacement carries it through fresh authorization, qualification and a fresh
// trial, the old candidate cannot be accepted, and both exports verify offline
// with the replacement as the current head.
func TestV2OrderProductionReturnAndReplacement(t *testing.T) {
	j := newV2ProductionJourney(t, "production-return", nil)
	j.runAttempts(t)
	oldCandidate := j.qualify(t)
	u := &v2U8Fixture{t: t, f: j.vf, acts: j.acts}
	if out := u.lifecycle(); out.Stage != V2StageVerified || !out.TrialsPending {
		t.Fatalf("route initial trials: %+v", out)
	}
	u.completeTrial("return-initial")
	if out := u.lifecycle(); out.Stage != V2StageReview || !out.Changed {
		t.Fatalf("enter initial package review: %+v", out)
	}
	oldOrder := u.order()
	oldScope, err := j.f.desk.CurrentOrderV2Scope(j.orderID)
	if err != nil {
		t.Fatal(err)
	}
	oldBundle, oldVerdict, err := u.exportVerify(oldCandidate.Digest, oldCandidate.Generation)
	if err != nil || !oldVerdict.Trusted || oldVerdict.Outcome != "" {
		t.Fatalf("old open candidate export: %+v %v", oldVerdict, err)
	}
	_ = oldBundle
	operatorSeat := u.packageSeat("operator")
	returned, err := u.votePackage("operator", V2PackageAnswer{
		Verdict: "return", Criterion: "replay-check", Correction: "quote embedded commas and header dates",
	})
	if err != nil || returned.Outcome != evidence.OrderV2OutcomeReturned || returned.Correction == nil ||
		returned.Stage != V2StageReturned || len(returned.Disposition.Corrections) != 1 {
		t.Fatalf("return disposition: %+v %v", returned, err)
	}
	correctionID := returned.Correction.ID
	active, err := j.f.desk.V2ActiveCorrections(j.orderID)
	if err != nil || len(active) != 1 || active[0].ID != correctionID {
		t.Fatalf("durable return correction: %+v %v", active, err)
	}
	replaced := u.lifecycle()
	if replaced.Stage != V2StageScopeReview || !replaced.Changed {
		t.Fatalf("return replacement scope: %+v", replaced)
	}
	reworkOrder := u.order()
	if reworkOrder.Generation != oldOrder.Generation+1 {
		t.Fatalf("rework generation = %d, want %d", reworkOrder.Generation, oldOrder.Generation+1)
	}
	newScope, err := j.f.desk.CurrentOrderV2Scope(j.orderID)
	if err != nil || newScope.Seal.Digest == oldScope.Seal.Digest || newScope.Seal.Digest == "" {
		t.Fatalf("replacement did not re-seal scope: %+v %v", newScope, err)
	}
	grant := u.authorizeOpenScope()
	if grant.Generation != reworkOrder.Generation || grant.OrderV2ScopeSeal != newScope.Seal.Digest {
		t.Fatalf("replacement grant does not bind the new scope generation: %+v", grant)
	}
	u.beginRunning()
	if out := u.lifecycle(); out.Stage != V2StageRunning || !out.Changed {
		t.Fatalf("carry unaffected work: %+v", out)
	}
	attempt := u.admit("return-rework", "api-export")
	if attempt.Task != "api-export" || attempt.Generation != reworkOrder.Generation {
		t.Fatalf("rework attempt = %+v", attempt)
	}
	u.runAttempt(attempt, map[string]string{
		"src/app.go": "package app\n\nfunc Export() {}\n\n// verified\n",
	})
	replacement := u.qualify("return-rework")
	if replacement.Digest == oldCandidate.Digest || replacement.Generation != reworkOrder.Generation {
		t.Fatalf("replacement candidate = %+v", replacement)
	}
	newBundle, err := j.f.desk.V2ExportEvidence(j.orderID, replacement.Digest)
	if err != nil {
		t.Fatalf("export replacement candidate: %v", err)
	}
	var replacementDoc evidence.OrderV2Candidate
	if err = evidence.VerifyOrderSeal(newBundle.Candidate, evidence.OrderKindCandidateV2,
		[]ed25519.PublicKey{j.f.desk.journal.pub}, &replacementDoc); err != nil {
		t.Fatalf("decode replacement candidate: %v", err)
	}
	if replacementDoc.Generation != reworkOrder.Generation || !slices.Contains(replacementDoc.Corrections, correctionID) {
		t.Fatalf("replacement candidate = %+v, want generation %d correction %s",
			replacementDoc, reworkOrder.Generation, correctionID)
	}
	// The old package invitation can never accept the returned candidate.
	if _, _, err := j.f.desk.V2IssuePackage(t.Context(), j.f.access, j.orderID,
		v2ProfileEvent(t, v2ClosureIssue, operatorSeat.Owner, j.f.desk.Project(), "issue-old-after-return", j.f.desk.Now(), nil),
		operatorSeat.ID, operatorSeat.Owner, V2PackageAnswer{Verdict: "accept"}); err == nil {
		t.Fatal("old package assignment was reissued after replacement")
	}
	oldBundle, err = j.f.desk.V2ExportEvidence(j.orderID, oldCandidate.Digest)
	if err != nil {
		t.Fatalf("export returned candidate: %v", err)
	}
	oldVerdict, err = VerifyV2OrderEvidence(oldBundle, V2EvidenceTrust{
		PublicKeys: []ed25519.PublicKey{j.f.desk.journal.pub}, AsOf: time.Now().UTC(),
		ActiveCandidate: replacement.Digest, ActiveGeneration: replacement.Generation,
	})
	if err != nil || !oldVerdict.Trusted || oldVerdict.Current ||
		oldVerdict.Outcome != evidence.OrderV2OutcomeReturned {
		t.Fatalf("returned candidate relative to replacement: %+v %v", oldVerdict, err)
	}
	// The replacement must pass fresh qualification and a fresh trial.
	if out := u.lifecycle(); out.Stage != V2StageVerified || !out.TrialsPending {
		t.Fatalf("route replacement trials: %+v", out)
	}
	if _, err := u.votePackage("operator", V2PackageAnswer{Verdict: "accept"}); err != nil {
		t.Fatalf("first replacement package seat: %v", err)
	}
	if _, err := u.votePackage("reviewer", V2PackageAnswer{
		Verdict: "accept", Answers: map[string]bool{"review-check": true},
	}); err == nil {
		t.Fatal("replacement accepted without a fresh trial receipt")
	}
	u.completeTrial("return-rework")
	if out := u.lifecycle(); out.Stage != V2StageReview {
		t.Fatalf("replacement review: %+v", out)
	}
	accepted, err := u.votePackage("reviewer", V2PackageAnswer{
		Verdict: "accept", Answers: map[string]bool{"review-check": true},
	})
	if err != nil || accepted.Outcome != evidence.OrderV2OutcomeAccepted || accepted.Stage != V2StageAccepted {
		t.Fatalf("replacement acceptance: %+v %v", accepted, err)
	}
	bundle, verdict, err := u.exportVerify(replacement.Digest, replacement.Generation)
	if err != nil || !verdict.Trusted || !verdict.Complete || !verdict.MachineReady ||
		verdict.Outcome != evidence.OrderV2OutcomeAccepted || !verdict.Current || len(bundle.History) != 1 {
		t.Fatalf("replacement export verdict: %+v history=%d %v", verdict, len(bundle.History), err)
	}
	var returnedDisposition evidence.OrderV2Disposition
	if err = evidence.VerifyOrderSeal(bundle.History[0], evidence.OrderKindDispositionV2,
		[]ed25519.PublicKey{j.f.desk.journal.pub}, &returnedDisposition); err != nil {
		t.Fatalf("decode returned disposition: %v", err)
	}
	if returnedDisposition.Outcome != evidence.OrderV2OutcomeReturned ||
		!slices.ContainsFunc(returnedDisposition.Corrections, func(c evidence.OrderV2Correction) bool {
			return c.ID == correctionID
		}) {
		t.Fatalf("returned export lost the correction chain: %+v", returnedDisposition)
	}
}
