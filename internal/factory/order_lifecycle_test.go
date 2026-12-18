package factory

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/spec"
)

// ── fixture lifecycle program ───────────────────────────────────────────────

type v2FixtureLifecyclePlanner struct {
	mu           sync.Mutex
	discoverFunc func(context.Context, V2DiscoveryInput, []*V2DiscoverySource) (V2DiscoveryProposal, error)
	draftFunc    func(context.Context, V2DiscoveryResult) (V2DiscoveryDraft, error)
	proposeFunc  func(context.Context, string, V2PlannerContext) (spec.V2Proposal, error)
	calls        map[string]int
}

func newV2FixtureLifecyclePlanner() *v2FixtureLifecyclePlanner {
	return &v2FixtureLifecyclePlanner{calls: map[string]int{}}
}

func (p *v2FixtureLifecyclePlanner) count(mode string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls[mode]++
}

func (p *v2FixtureLifecyclePlanner) callCount(mode string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls[mode]
}

func (p *v2FixtureLifecyclePlanner) Discover(ctx context.Context, in V2DiscoveryInput, sources []*V2DiscoverySource) (V2DiscoveryProposal, error) {
	p.count("discover")
	if p.discoverFunc != nil {
		return p.discoverFunc(ctx, in, sources)
	}
	return v2FixtureDiscovery(sources), nil
}

func (p *v2FixtureLifecyclePlanner) Draft(ctx context.Context, result V2DiscoveryResult) (V2DiscoveryDraft, error) {
	p.count("draft")
	if p.draftFunc != nil {
		return p.draftFunc(ctx, result)
	}
	return v2FixtureDraft(result), nil
}

func (p *v2FixtureLifecyclePlanner) Propose(ctx context.Context, orderID string, in V2PlannerContext) (spec.V2Proposal, error) {
	p.count("propose")
	if p.proposeFunc != nil {
		return p.proposeFunc(ctx, orderID, in)
	}
	return v2FixtureProposal(in), nil
}

func v2FixtureDiscovery(sources []*V2DiscoverySource) V2DiscoveryProposal {
	var out V2DiscoveryProposal
	for i, view := range sources {
		files := view.Files()
		if len(files) == 0 {
			continue
		}
		out.Citations = append(out.Citations, V2DiscoveryCitationDraft{
			Repository: view.Repository, Path: files[0].Path, StartLine: 1, EndLine: 1,
		})
		out.Findings = append(out.Findings, V2DiscoveryFinding{
			ID: "finding-" + strings.ReplaceAll(view.Repository, "_", "-"), Summary: "affects " + view.Repository,
			Repositories: []string{view.Repository}, Citations: []int{len(out.Citations) - 1},
		})
		_ = i
	}
	return out
}

func v2FixtureCitationIndex(result V2DiscoveryResult, repository string) int {
	for i, citation := range result.Citations {
		if citation.Repository == repository {
			return i
		}
	}
	return -1
}

func v2FixtureDraft(result V2DiscoveryResult) V2DiscoveryDraft {
	draft := V2DiscoveryDraft{
		Schema: V2DiscoveryDraftSchema, Order: result.Order,
		DiscoveryDigest: result.Digest, InputDigest: result.InputDigest,
	}
	for _, repo := range slices.Sorted(maps.Keys(v2FixtureRepoSet(result))) {
		index := v2FixtureCitationIndex(result, repo)
		if index < 0 {
			continue
		}
		draft.Tasks = append(draft.Tasks, V2DiscoveryDraftTask{
			ID: "task-" + repo, Repository: repo, Summary: "Change " + repo, Citations: []int{index},
		})
	}
	if len(draft.Tasks) == 0 {
		draft.Tasks = append(draft.Tasks, V2DiscoveryDraftTask{ID: "task-api", Repository: "api", Summary: "Change api"})
	}
	return draft
}

func v2FixtureRepoSet(result V2DiscoveryResult) map[string]bool {
	out := map[string]bool{}
	for _, source := range result.Sources {
		out[source.Repository] = true
	}
	for _, citation := range result.Citations {
		out[citation.Repository] = true
	}
	return out
}

func v2FixtureProposal(in V2PlannerContext) spec.V2Proposal {
	proposal := spec.V2Proposal{}
	for _, src := range in.Sources {
		if src.ID == "request" {
			proposal.Dispositions = append(proposal.Dispositions, spec.V2Disposition{Source: src.ID, Kind: "requirement"})
		} else {
			proposal.Dispositions = append(proposal.Dispositions, spec.V2Disposition{Source: src.ID, Kind: "context", Reason: "background context"})
		}
	}
	citation := func(repo string) []int {
		for i, c := range in.Citations {
			if c.Repository == repo {
				return []int{i}
			}
		}
		return nil
	}
	proposal.Tasks = []spec.V2Task{
		{
			ID: "api-export", Kind: "code", Owner: "alice", Repository: "api",
			Summary: "Export rows in the API", Citations: citation("api"),
			Reads: []string{"src/app.go"}, Writes: []string{"src/app.go"}, Risk: "low",
		},
		{
			ID: "web-ui", Kind: "code", Owner: "alice", Repository: "web",
			Summary: "Add the selected site to the UI", Citations: citation("web"),
			Reads: []string{"src/ui.js"}, Writes: []string{"src/ui.js"}, Risk: "low",
		},
	}
	proposal.Examples = []spec.V2Example{
		{
			ID: "replay-check", Sources: []string{"request"},
			Requirement: "Restart replay preserves rows", Given: "a recorded backlog", When: "the service restarts",
			Then: "each row appears once", Expected: "A,B", Unit: "rows",
			Check: spec.V2CheckRequest{Family: "replay", Parameters: map[string]string{"window_seconds": "300"}},
			Tasks: []string{"api-export"},
		},
		{
			ID: "site-check", Sources: []string{"request"},
			Requirement: "Export contains only the selected site", Given: "site north", When: "the export is built",
			Then: "rows are from north", Expected: "north", Unit: "site",
			Check: spec.V2CheckRequest{Family: "site-selection", Parameters: map[string]string{"site": "north"}},
			Tasks: []string{"web-ui"},
		},
		{
			ID: "review-check", Sources: []string{"request"},
			Requirement: "Owner reviews a sample export", Given: "a sample export", When: "the owner reads it",
			Then: "rows and dates match", Expected: "approved", Unit: "sample",
			Check: spec.V2CheckRequest{Family: "review"},
			Tasks: []string{"api-export"},
		},
	}
	return proposal
}

// ── fake planning provider and signed meter observer ────────────────────────

type v2PlanTestProgramFunc func(req V2PlanningProgramRequest, guest *v2PlanTestGuest) (any, error)

type v2PlanTestProvider struct {
	t          *testing.T
	pin        OrderProgram
	program    v2PlanTestProgramFunc
	mu         sync.Mutex
	next       int
	live       map[string]*v2PlanTestGuest
	created    []sandbox.Spec
	destroyErr error
	listErr    error
	leaveLive  bool
}

func newV2PlanTestProvider(t *testing.T, profile OrderV2Profile, program v2PlanTestProgramFunc) (*v2PlanTestProvider, V2GuardedProvider) {
	t.Helper()
	raw := &v2PlanTestProvider{
		t: t, pin: profile.Programs.Planning.program(), program: program,
		live: map[string]*v2PlanTestGuest{},
	}
	guarded, err := NewV2GuardedProvider(raw, NewV2CreateGuard())
	if err != nil {
		t.Fatal(err)
	}
	return raw, guarded
}

func (p *v2PlanTestProvider) Name() string                       { return "v2-plan-test" }
func (p *v2PlanTestProvider) Capabilities() sandbox.Capabilities { return sandbox.Capabilities{} }
func (p *v2PlanTestProvider) Ping(context.Context) error         { return nil }

func (p *v2PlanTestProvider) Create(_ context.Context, spec sandbox.Spec) (sandbox.Sandbox, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.next++
	id := fmt.Sprintf("cube-plan-%d", p.next)
	guest := &v2PlanTestGuest{
		id: id, template: spec.Template, spec: spec, provider: p,
		files: map[string][]byte{},
	}
	p.live[id] = guest
	p.created = append(p.created, spec)
	return guest, nil
}

func (p *v2PlanTestProvider) Reattach(context.Context, string) (sandbox.Sandbox, error) {
	return nil, errors.New("unsupported")
}

func (p *v2PlanTestProvider) Destroy(_ context.Context, id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.destroyErr != nil {
		return p.destroyErr
	}
	if !p.leaveLive {
		delete(p.live, id)
	}
	return nil
}

func (p *v2PlanTestProvider) List(context.Context) ([]sandbox.Info, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.listErr != nil {
		return nil, p.listErr
	}
	var out []sandbox.Info
	for id, guest := range p.live {
		out = append(out, sandbox.Info{ID: id, Template: guest.template, Metadata: guest.spec.Metadata})
	}
	slices.SortFunc(out, func(a, b sandbox.Info) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

func (p *v2PlanTestProvider) createdSpecs() []sandbox.Spec {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.created)
}

func (p *v2PlanTestProvider) liveCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.live)
}

type v2PlanTestGuest struct {
	id       string
	template string
	spec     sandbox.Spec
	provider *v2PlanTestProvider
	mu       sync.Mutex
	files    map[string][]byte
}

func (g *v2PlanTestGuest) ID() string       { return g.id }
func (g *v2PlanTestGuest) Template() string { return g.template }
func (g *v2PlanTestGuest) Destroy(context.Context) error {
	return g.provider.Destroy(context.Background(), g.id)
}

func (g *v2PlanTestGuest) WriteFile(_ context.Context, path string, data []byte) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.files[path] = slices.Clone(data)
	return nil
}

func (g *v2PlanTestGuest) ReadFile(_ context.Context, path string) ([]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	data, ok := g.files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return slices.Clone(data), nil
}

func (g *v2PlanTestGuest) Execute(ctx context.Context, cmd sandbox.Command) (sandbox.Execution, error) {
	if len(cmd.Argv) == 0 {
		return sandbox.Execution{ExitCode: 1}, nil
	}
	if cmd.Argv[0] == "sha256sum" {
		if len(cmd.Argv) == 3 && cmd.Argv[1] == "--" && cmd.Argv[2] == g.provider.pin.Path {
			return sandbox.Execution{Stdout: strings.TrimPrefix(g.provider.pin.Digest, "sha256:") + "  " + g.provider.pin.Path}, nil
		}
		return sandbox.Execution{ExitCode: 1}, nil
	}
	if cmd.Argv[0] != g.provider.pin.Path {
		return sandbox.Execution{ExitCode: 1}, nil
	}
	data, err := g.ReadFile(ctx, cmd.StdinPath)
	if err != nil {
		return sandbox.Execution{ExitCode: 1, Stderr: err.Error()}, nil
	}
	var req V2PlanningProgramRequest
	if err := decodeOrder(data, &req); err != nil {
		return sandbox.Execution{ExitCode: 1, Stderr: err.Error()}, nil
	}
	value, err := g.provider.program(req, g)
	if err != nil {
		return sandbox.Execution{ExitCode: 1, Stderr: err.Error()}, nil
	}
	var out []byte
	switch v := value.(type) {
	case string:
		out = []byte(v)
	case []byte:
		out = v
	default:
		out, err = json.Marshal(v)
		if err != nil {
			return sandbox.Execution{ExitCode: 1}, nil
		}
	}
	return sandbox.Execution{Stdout: string(out)}, nil
}

func v2TestProgram(req V2PlanningProgramRequest, guest *v2PlanTestGuest) (any, error) {
	switch req.Mode {
	case v2PlanningProgramModeDiscover:
		guest.mu.Lock()
		sourceFiles := 0
		for name := range guest.files {
			if strings.HasPrefix(name, v2PlanningProgramSourceRoot+"/") {
				sourceFiles++
			}
		}
		guest.mu.Unlock()
		if sourceFiles == 0 {
			return nil, errors.New("no source projection was materialized")
		}
		seen := map[string]bool{}
		var out V2DiscoveryProposal
		for _, entry := range req.Sources {
			if seen[entry.Repository] {
				continue
			}
			seen[entry.Repository] = true
			out.Citations = append(out.Citations, V2DiscoveryCitationDraft{
				Repository: entry.Repository, Path: entry.Path, StartLine: 1, EndLine: 1,
			})
			out.Findings = append(out.Findings, V2DiscoveryFinding{
				ID: "finding-" + entry.Repository, Summary: "affects " + entry.Repository,
				Repositories: []string{entry.Repository}, Citations: []int{len(out.Citations) - 1},
			})
		}
		return out, nil
	case v2PlanningProgramModeDraft:
		if req.Discovery == nil {
			return nil, errors.New("missing discovery result")
		}
		return v2FixtureDraft(*req.Discovery), nil
	case v2PlanningProgramModePropose:
		if req.Context == nil {
			return nil, errors.New("missing planner context")
		}
		return v2FixtureProposal(*req.Context), nil
	}
	return nil, errors.New("unknown planning mode")
}

type v2PlanMeterObserver struct {
	mu       sync.Mutex
	spent    int64
	calls    int
	cubeIDs  []string
	runtime  OrderRuntime
	key      ed25519.PrivateKey
	stop     chan struct{}
	listener net.Listener
	wg       sync.WaitGroup
}

func startV2PlanMeterObserver(t *testing.T, spent int64) *v2PlanMeterObserver {
	t.Helper()
	dir, err := os.MkdirTemp("", "esf-plan-meter-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "meter.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	obs := &v2PlanMeterObserver{
		spent: spent, key: key, listener: listener, stop: make(chan struct{}),
		runtime: OrderRuntime{
			SocketPath: socket, ObserverKey: pub,
			PolicyDigest:   "sha256:" + strings.Repeat("a", 64),
			TimeoutSeconds: 10, Model: "v2-planning-model",
		},
	}
	go obs.serve()
	t.Cleanup(func() {
		_ = listener.Close()
		<-obs.stop
		obs.wg.Wait()
	})
	return obs
}

func (o *v2PlanMeterObserver) serve() {
	defer close(o.stop)
	for {
		conn, err := o.listener.Accept()
		if err != nil {
			return
		}
		o.wg.Add(1)
		go func() {
			defer o.wg.Done()
			defer conn.Close()
			o.handle(conn)
		}()
	}
}

func (o *v2PlanMeterObserver) handle(conn net.Conn) {
	reader := bufio.NewReaderSize(conn, 16<<10)
	encoder := json.NewEncoder(conn)
	for phase := 0; phase < 2; phase++ {
		line, err := reader.ReadBytes('\n')
		if err != nil {
			return
		}
		var req meterRequest
		if json.Unmarshal(line, &req) != nil {
			return
		}
		report := meterReport{
			Request: req, At: time.Now().UTC(), ReservedMicros: req.LimitMicros,
			Cost: "reserved", Integrity: "armed", Behavior: "armed",
		}
		if phase == 1 {
			report.SpentMicros = o.spent
			report.Cost = "reconciled"
			report.Integrity = "pass"
			report.Behavior = "pass"
		}
		raw, err := json.Marshal(report)
		if err != nil {
			return
		}
		proof := meterProof{Report: report, Signature: ed25519.Sign(o.key, raw)}
		if encoder.Encode(proof) != nil {
			return
		}
		if phase == 0 {
			o.mu.Lock()
			o.calls++
			o.cubeIDs = append(o.cubeIDs, req.CubeID)
			o.mu.Unlock()
		}
	}
}

func (o *v2PlanMeterObserver) callCount() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.calls
}

func v2BindProfileCutover(t *testing.T, f *v2ProfileDeskFixture, observerKey ed25519.PrivateKey, opening int64) {
	t.Helper()
	cutover := V2Cutover{Project: "proj", At: f.clock, OpeningMicros: opening}
	if err := cutover.Sign(observerKey); err != nil {
		t.Fatal(err)
	}
	if _, err := f.desk.BindCutover(cutover); err != nil {
		t.Fatalf("bind cutover: %v", err)
	}
}

// preparePlanning wires the signed observer meter and an opening balance.
func (f *v2ProfileDeskFixture) preparePlanning(t *testing.T, spent int64, opening int64) *v2PlanMeterObserver {
	t.Helper()
	obs := startV2PlanMeterObserver(t, spent)
	f.desk.policy.Runtime = obs.runtime
	if err := os.WriteFile(f.cfg.Orders.PolicyFile, orderJSON(f.desk.policy), 0600); err != nil {
		t.Fatal(err)
	}
	if opening > 0 {
		v2BindProfileCutover(t, f, obs.key, opening)
	}
	return obs
}

func (f *v2ProfileDeskFixture) createOrderRequest(t *testing.T, id string) V2Order {
	t.Helper()
	request := V2Request{
		Text: discoveryRequestText, Author: "alice", Team: "core", Role: "requester",
		Sponsor: "sponsor", Tenant: gatewayTenant, Conversation: "conversation-1",
		RequestID: id, At: discoveryAt,
	}
	ev := v2ProfileEvent(t, "create", "alice", "proj", id, discoveryAt, request)
	order, _, err := f.desk.Create(ev)
	if err != nil {
		t.Fatalf("create V2 order: %v", err)
	}
	return order
}

func (f *v2ProfileDeskFixture) decideAs(t *testing.T, orderID, assignmentID, person string, answer V2DecisionAnswer, eventID string) (V2DecisionOutcome, chat.V2DecisionEvent, error) {
	t.Helper()
	ev := v2ProfileEvent(t, v2DecisionIssue, person, f.desk.Project(), eventID, f.clock, nil)
	challenge, _, _, err := f.desk.V2Issue(t.Context(), f.access, orderID, ev, assignmentID, person, answer)
	if err != nil {
		return V2DecisionOutcome{}, chat.V2DecisionEvent{}, fmt.Errorf("issue: %w", err)
	}
	event := chat.V2DecisionEvent{
		Challenge: challenge, Verdict: answer.Verdict, ConfirmedAt: f.clock.UTC(),
		TenantID: challenge.Binding.TenantID, ConversationID: challenge.Binding.ConversationID,
		UserID: challenge.Binding.UserID, MessageID: "msg-" + challenge.Nonce, AccountType: "User",
	}
	payload, err := chat.V2DecisionEventPayload(event)
	if err != nil {
		t.Fatal(err)
	}
	event.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(f.gatewayKey, payload))
	out, err := f.desk.V2Decide(t.Context(), f.access, orderID, V2DecisionResponse{Event: event, Answer: answer})
	if err != nil {
		return out, event, fmt.Errorf("decide: %w", err)
	}
	return out, event, err
}

func (f *v2ProfileDeskFixture) authorizeScope(t *testing.T, orderID string, route *V2DecisionRoute) (V2DecisionOutcome, V2Grant, chat.V2DecisionEvent, V2DecisionAnswer) {
	t.Helper()
	var out V2DecisionOutcome
	if route == nil {
		t.Fatal("scope route is missing")
	}
	for _, assignment := range route.Assignments {
		if assignment.Blocked != "" || assignment.Retired != "" {
			continue
		}
		answer := V2DecisionAnswer{Verdict: "authorize"}
		res, event, err := f.decideAs(t, orderID, assignment.ID, assignment.Owner, answer, "issue-"+assignment.ID)
		if err != nil {
			t.Fatalf("issue/decide scope %s: %v", assignment.Role, err)
		}
		out = res
		if res.Grant != nil {
			return res, *res.Grant, event, answer
		}
	}
	t.Fatalf("scope authorization did not issue a grant: %+v", out)
	return out, V2Grant{}, chat.V2DecisionEvent{}, V2DecisionAnswer{}
}

// ── tests ───────────────────────────────────────────────────────────────────

func TestV2LifecycleProductionPathAdvancesToAuthorizedScope(t *testing.T) {
	f := v2ProfileDesk(t)
	obs := f.preparePlanning(t, 17, 0)
	v2BindProfileCutover(t, f, obs.key, 0)
	provider, guarded := newV2PlanTestProvider(t, f.profile, v2TestProgram)
	planner, err := NewV2ProgramPlanner(f.desk, f.profile, guarded)
	if err != nil {
		t.Fatal(err)
	}
	order := f.createOrderRequest(t, "request-lifecycle")

	res, err := f.desk.PlanV2Order(t.Context(), order.ID, planner, V2LifecycleOptions{
		Authority: f.access, RouteScope: true, At: f.clock,
	})
	if err != nil {
		t.Fatalf("PlanV2Order: %v", err)
	}
	if res.Stage != V2StageScopeReview || res.Action != "scope_routed" || !res.Routed || res.ScopeSeal == "" {
		t.Fatalf("unexpected lifecycle result: %+v", res)
	}
	// Discovery and draft are sealed in the journal; the proposal is frozen.
	orderNow, _, err := f.desk.Load(order.ID)
	if err != nil {
		t.Fatal(err)
	}
	if orderNow.Stage != V2StageScopeReview {
		t.Fatalf("stage = %s, want ScopeReview", orderNow.Stage)
	}
	discovery, err := f.desk.DiscoveryStatus(order.ID)
	if err != nil || !discovery.Result.Sealed() || !discovery.Draft.Sealed() {
		t.Fatalf("discovery or draft not sealed: %+v %v", discovery, err)
	}
	if len(discovery.Usage) == 0 {
		t.Fatalf("discovery result did not record signed planning usage: %+v", discovery.Usage)
	}
	for _, entry := range discovery.Usage {
		if entry.Status != "settled" || entry.UsageDigest == "" || entry.SettledMicros != 17 {
			t.Fatalf("discovery usage not bound to signed measurement: %+v", entry)
		}
	}
	proposal, err := f.desk.ProposalStatus(order.ID)
	if err != nil || !proposal.Frozen.Sealed() || !proposal.Draft.Sealed() {
		t.Fatalf("frozen proposal not sealed: %+v %v", proposal, err)
	}
	if proposal.OrderV2ScopeSeal == "" || proposal.OrderV2ScopeBlob == "" || len(proposal.Usage) == 0 {
		t.Fatalf("proposal missing scope linkage or usage: %+v", proposal)
	}
	record, err := f.desk.CurrentOrderV2Scope(order.ID)
	if err != nil {
		t.Fatalf("current scope: %v", err)
	}
	if record.Seal.Digest != res.ScopeSeal || record.Revision != 1 {
		t.Fatalf("scope record = %+v, result seal %s", record, res.ScopeSeal)
	}
	pins := v2ProfileProgramPins()
	if record.Scope.Programs.Builder != pins.Builder.Digest || record.Scope.Programs.Installer != pins.Installer.Digest ||
		record.Scope.Programs.Verifier != pins.Verifier.Digest || record.Scope.Programs.Observer != pins.Observer.Digest ||
		record.Scope.Programs.Sanitizer != pins.Sanitizer.Digest {
		t.Fatalf("scope program pins differ from profile: %+v", record.Scope.Programs)
	}
	if len(record.Scope.Trials) != 1 || record.Scope.Trials[0].Reviewer != "bob" {
		t.Fatalf("scope trial assignments = %+v", record.Scope.Trials)
	}
	if record.Scope.TrialInstructionsDigest != f.profile.Trial.Instructions.Digest ||
		record.Scope.TrialInstructionsDigest != record.TrialInstructionsDigest {
		t.Fatalf("scope trial digest = %q, record = %q", record.Scope.TrialInstructionsDigest, record.TrialInstructionsDigest)
	}
	if !slices.Contains(record.Scope.Files, "package.bin") || !slices.Contains(record.Scope.Files, "trial.md") {
		t.Fatalf("scope files = %v", record.Scope.Files)
	}
	if !slices.Equal(record.Scope.Phases, []string{"builder", "target", "verifier"}) {
		t.Fatalf("scope phases = %v", record.Scope.Phases)
	}
	// The owner sees the exact sealed scope subject and only eligible owners
	// were routed.
	presentation, err := f.desk.V2Presentation(order.ID, res.Route.SubjectDigest)
	if err != nil {
		t.Fatal(err)
	}
	if presentation.OrderV2ScopeSeal != record.Seal.Digest || presentation.OrderV2ScopeBlob != record.Blob ||
		presentation.TrialInstructionsDigest != record.TrialInstructionsDigest ||
		presentation.Detail["order_v2_scope_seal"] != record.Seal.Digest ||
		presentation.Detail["trial_instructions_digest"] != record.TrialInstructionsDigest {
		t.Fatalf("presentation does not bind the sealed scope: %+v", presentation)
	}
	for _, assignment := range res.Route.Assignments {
		if assignment.OrderV2ScopeSeal != record.Seal.Digest || assignment.TrialInstructionsDigest != record.TrialInstructionsDigest {
			t.Fatalf("assignment does not bind the sealed scope: %+v", assignment)
		}
		if assignment.Owner == "alice" || assignment.Owner == "sponsor" {
			t.Fatalf("requester or sponsor was routed as an owner: %+v", assignment)
		}
	}
	// Authorize the exact built subject once; a replay recovers the same grant.
	outcome, grant, event, answer := f.authorizeScope(t, order.ID, res.Route)
	if outcome.Stage != V2StageApproved || grant.OrderV2ScopeSeal != record.Seal.Digest ||
		grant.OrderV2ScopeBlob != record.Blob || grant.TrialInstructionsDigest != record.TrialInstructionsDigest ||
		grant.ProfileDigest != f.profile.Digest() || grant.ScopeDigest != proposal.Frozen.Digest {
		t.Fatalf("unexpected grant: %+v", grant)
	}
	again, err := f.desk.V2Decide(t.Context(), f.access, order.ID, V2DecisionResponse{Event: event, Answer: answer})
	if err != nil || again.Grant == nil || again.Grant.ID != grant.ID {
		t.Fatalf("lost reply did not recover the same grant: %+v %v", again, err)
	}
	status, err := f.desk.V2DecisionStatusFor(order.ID)
	if err != nil || len(status.Grants) != 1 || len(status.RetiredGrants) != 0 {
		t.Fatalf("decision grants = %+v, retired %+v, err %v", status.Grants, status.RetiredGrants, err)
	}
	// Qualification, trial launch and package acceptance all resolve the same
	// signed scope seal the owner authorized.
	scope, seal, resolved, err := f.desk.OrderV2ScopeForGrant(order.ID)
	if err != nil {
		t.Fatalf("scope for grant: %v", err)
	}
	if seal.Digest != record.Seal.Digest || resolved.Blob != record.Blob ||
		digestOf(scope) != digestOf(record.Scope) {
		t.Fatalf("grant scope does not resolve the sealed scope")
	}
	// Signed planning usage was recorded with the results and fully settled.
	budget, err := f.desk.Budget()
	if err != nil || !budget.Balanced() {
		t.Fatalf("budget: %+v %v", budget, err)
	}
	if budget.SettledMicros != 3*17 || budget.OpenMicros != 0 || budget.Phases[V2PhasePlanning].SettledMicros != 3*17 {
		t.Fatalf("planning settlement is wrong: %+v", budget)
	}
	if obs.callCount() != 3 {
		t.Fatalf("metered planning calls = %d, want 3", obs.callCount())
	}
	specs := provider.createdSpecs()
	if len(specs) != 3 || provider.liveCount() != 0 {
		t.Fatalf("planning guests created=%d live=%d", len(specs), provider.liveCount())
	}
	for _, spec := range specs {
		if spec.Template != f.profile.Trial.Template || spec.Metadata[v2MetadataPurpose] != V2PhasePlanning ||
			spec.Metadata[v2MetadataOrigin] != v2OriginV2 || spec.Network.AllowInternet == nil || *spec.Network.AllowInternet {
			t.Fatalf("planning guest spec is not a bounded planning guest: %+v", spec)
		}
	}
	// A second advance is idempotent and does not create or charge again.
	res2, err := f.desk.PlanV2Order(t.Context(), order.ID, planner, V2LifecycleOptions{
		Authority: f.access, RouteScope: true, At: f.clock,
	})
	if err != nil || res2.Stage != V2StageApproved {
		t.Fatalf("second advance: %+v %v", res2, err)
	}
	if len(provider.createdSpecs()) != 3 || obs.callCount() != 3 {
		t.Fatalf("second advance repeated planning work: guests=%d meter=%d", len(provider.createdSpecs()), obs.callCount())
	}
	if budget2, _ := f.desk.Budget(); budget2.SettledMicros != 3*17 {
		t.Fatalf("second advance double-charged: %+v", budget2)
	}
}

func TestV2LifecycleRestartRecoversWithoutDoubleCharge(t *testing.T) {
	f := v2ProfileDesk(t)
	obs := f.preparePlanning(t, 19, 0)
	v2BindProfileCutover(t, f, obs.key, 0)
	provider, guarded := newV2PlanTestProvider(t, f.profile, v2TestProgram)
	planner, err := NewV2ProgramPlanner(f.desk, f.profile, guarded)
	if err != nil {
		t.Fatal(err)
	}
	order := f.createOrderRequest(t, "request-restart")
	// Stop before scope routing so the restart path advances from ScopeReview.
	if _, err = f.desk.PlanV2Order(t.Context(), order.ID, planner, V2LifecycleOptions{At: f.clock}); err != nil {
		t.Fatalf("initial plan: %v", err)
	}
	before, _ := f.desk.Budget()
	createdBefore := len(provider.createdSpecs())
	// Restart the desk on the same durable roots with a fresh provider and
	// meter: no guest or charge may be repeated.
	restarted := f.reopen()
	obs2 := startV2PlanMeterObserver(t, 19)
	provider2, guarded2 := newV2PlanTestProvider(t, f.profile, v2TestProgram)
	planner2, err := NewV2ProgramPlanner(restarted, f.profile, guarded2)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := restarted.PlanV2Order(t.Context(), order.ID, planner2, V2LifecycleOptions{At: f.clock}); err != nil {
		t.Fatalf("restart plan: %+v %v", res, err)
	}
	if len(provider2.createdSpecs()) != 0 || obs2.callCount() != 0 {
		t.Fatalf("restart repeated discovery/proposal guests=%d meter=%d", len(provider2.createdSpecs()), obs2.callCount())
	}
	after, _ := restarted.Budget()
	if after.SettledMicros != before.SettledMicros || after.OpenMicros != before.OpenMicros || after.SettledMicros != 3*19 {
		t.Fatalf("restart changed spend: before=%+v after=%+v", before, after)
	}
	_ = createdBefore
	_ = obs
}

func TestV2LifecycleShadowPlanningAndDrainRefusal(t *testing.T) {
	f := v2ProfileDesk(t)
	shadowCfg := f.cfg
	shadowCfg.Orders.V2Mode = V2Shadow
	f.cfg = shadowCfg
	shadow := f.reopen()
	obs := f.preparePlanning(t, 13, 0)
	v2BindProfileCutover(t, f, obs.key, 0)
	provider, guarded := newV2PlanTestProvider(t, f.profile, v2TestProgram)
	planner, err := NewV2ProgramPlanner(shadow, f.profile, guarded)
	if err != nil {
		t.Fatal(err)
	}
	order := f.createOrderRequest(t, "request-shadow")
	res, err := shadow.PlanV2Order(t.Context(), order.ID, planner, V2LifecycleOptions{At: f.clock})
	if err != nil || res.Stage != V2StageScopeReview || res.Action != "scope_ready" {
		t.Fatalf("shadow planning: %+v %v", res, err)
	}
	for _, spec := range provider.createdSpecs() {
		if spec.Metadata[v2MetadataPurpose] != V2PhasePlanning {
			t.Fatalf("shadow created a protected guest: %+v", spec)
		}
	}
	// Shadow refuses protected qualification/trial while planning worked.
	caps, err := shadow.ActivationCapabilities()
	if err != nil || caps.Allows(V2CapabilityProtectedAttempt) || !caps.Allows(V2CapabilityPlanning) {
		t.Fatalf("shadow capabilities = %+v, %v", caps, err)
	}
	// Drain refuses new planning work before any reservation or guest.
	drainCfg := f.cfg
	drainCfg.Orders.V2Mode = V2Drain
	drain, err := OpenV2OrderDesk(drainCfg, true)
	if err != nil {
		t.Fatal(err)
	}
	drain.now = func() time.Time { return f.clock }
	// Existing orders remain readable; a fresh planning attempt is refused.
	if _, err = drain.PlanV2Order(t.Context(), order.ID, planner, V2LifecycleOptions{At: f.clock}); !errors.Is(err, ErrV2ActivationRefused) {
		t.Fatalf("drain planning = %v, want activation refusal", err)
	}
}

func TestV2LifecycleMissingInputAndCutoverBlock(t *testing.T) {
	f := v2ProfileDesk(t)
	planner := newV2FixtureLifecyclePlanner()
	// No cutover: discovery must fail closed before any guest or charge.
	obs := startV2PlanMeterObserver(t, 11)
	f.desk.policy.Runtime = obs.runtime
	if err := os.WriteFile(f.cfg.Orders.PolicyFile, orderJSON(f.desk.policy), 0600); err != nil {
		t.Fatal(err)
	}
	provider, guarded := newV2PlanTestProvider(t, f.profile, v2TestProgram)
	programPlanner, err := NewV2ProgramPlanner(f.desk, f.profile, guarded)
	if err != nil {
		t.Fatal(err)
	}
	order := f.createOrderRequest(t, "request-cutover")
	if _, err = f.desk.PlanV2Order(t.Context(), order.ID, programPlanner, V2LifecycleOptions{At: f.clock}); err == nil || !strings.Contains(err.Error(), "opening balance") {
		t.Fatalf("planning without cutover = %v", err)
	}
	if len(provider.createdSpecs()) != 0 || provider.liveCount() != 0 || obs.callCount() != 0 {
		t.Fatalf("missing cutover created a guest or metered: %d %d %d", len(provider.createdSpecs()), provider.liveCount(), obs.callCount())
	}
	budget, _ := f.desk.Budget()
	if budget.SettledMicros != 0 || budget.OpenMicros != 0 {
		t.Fatalf("missing cutover booked spend: %+v", budget)
	}

	// A missing request is held with visible missing input and routes only
	// eligible owners.
	empty := v2ProfileEvent(t, "create", "alice", "proj", "request-empty", discoveryAt, map[string]string{"text": ""})
	emptyOrder, _, err := f.desk.Create(empty)
	if err != nil {
		t.Fatal(err)
	}
	held, err := f.desk.PlanV2Order(t.Context(), emptyOrder.ID, planner, V2LifecycleOptions{At: f.clock})
	if err != nil {
		t.Fatalf("missing input hold: %v", err)
	}
	if held.Action != "held" || !slices.Equal(held.Missing, []string{"request"}) || held.Stage != V2StageIntake {
		t.Fatalf("missing input result = %+v", held)
	}
	if len(held.EligibleOwners) == 0 || !slices.Equal(held.EligibleOwners, held.RoutedOwners) {
		t.Fatalf("eligible owners = %+v routed = %+v", held.EligibleOwners, held.RoutedOwners)
	}
	for _, owner := range held.EligibleOwners {
		if owner == "alice" || owner == "sponsor" {
			t.Fatalf("ineligible owner routed: %v", held.EligibleOwners)
		}
	}
	state, _, err := f.desk.Load(emptyOrder.ID)
	if err != nil || state.Hold == "" {
		t.Fatalf("held order not visible in journal: %+v %v", state, err)
	}
	if _, err = f.desk.PlanV2Order(t.Context(), emptyOrder.ID, planner, V2LifecycleOptions{At: f.clock}); err != nil {
		t.Fatalf("held plan replay: %v", err)
	}
}

func TestV2LifecycleUnresolvedQuestionsRouteOwnerAndReviseReplans(t *testing.T) {
	f := v2ProfileDesk(t)
	obs := f.preparePlanning(t, 15, 0)
	v2BindProfileCutover(t, f, obs.key, 0)
	planner := newV2FixtureLifecyclePlanner()
	basePropose := planner.proposeFunc
	_ = basePropose
	questionPlanner := newV2FixtureLifecyclePlanner()
	questionPlanner.proposeFunc = func(ctx context.Context, orderID string, in V2PlannerContext) (spec.V2Proposal, error) {
		proposal := v2FixtureProposal(in)
		proposal.Questions = []spec.V2Question{{
			ID: "event-key", Description: "How does a legacy row get its replay key?",
			Sources: []string{"request"}, Choices: []string{"site-device-sequence", "refuse-legacy"},
		}}
		return proposal, nil
	}
	order := f.createOrderRequest(t, "request-questions")
	held, err := f.desk.PlanV2Order(t.Context(), order.ID, questionPlanner, V2LifecycleOptions{At: f.clock})
	if err != nil {
		t.Fatalf("plan with unresolved question: %v", err)
	}
	if held.Action != "held" || held.Hold != "lifecycle:unresolved-questions" ||
		!slices.Contains(held.Unresolved, "event-key") || len(held.Blockers) == 0 {
		t.Fatalf("unresolved question did not hold: %+v", held)
	}
	for _, owner := range held.EligibleOwners {
		if owner == "alice" || owner == "sponsor" {
			t.Fatalf("ineligible owner routed for question: %v", held.EligibleOwners)
		}
	}
	// An ineligible principal cannot resolve the hold.
	bad := v2ProfileEvent(t, "resolve", "alice", "proj", "resolve-bad", discoveryAt.Add(time.Minute), nil)
	if _, err = f.desk.ResolveV2Lifecycle(t.Context(), order.ID, bad, map[string]string{"event-key": "site-device-sequence"}); err == nil {
		t.Fatal("ineligible principal resolved the lifecycle hold")
	}
	owner := held.EligibleOwners[0]
	resolve := v2ProfileEvent(t, "resolve", owner, "proj", "resolve-question", discoveryAt.Add(2*time.Minute), nil)
	if _, err = f.desk.ResolveV2Lifecycle(t.Context(), order.ID, resolve, map[string]string{"event-key": "site-device-sequence"}); err != nil {
		t.Fatalf("eligible owner resolution: %v", err)
	}
	res, err := f.desk.PlanV2Order(t.Context(), order.ID, questionPlanner, V2LifecycleOptions{At: f.clock})
	if err != nil {
		t.Fatalf("plan after resolution: %v", err)
	}
	if res.Stage != V2StageScopeReview || res.ScopeSeal == "" {
		t.Fatalf("resolution did not reach sealed scope: %+v", res)
	}
	_ = planner
	_ = obs

	// Revision from an unresolved question goes back to planning without a
	// second grant. Route and revise one scope, then the planner creates a
	// revised proposal and a new sealed scope revision.
	f2 := v2ProfileDesk(t)
	obs2 := f2.preparePlanning(t, 15, 0)
	v2BindProfileCutover(t, f2, obs2.key, 0)
	variant := 0
	revPlanner := newV2FixtureLifecyclePlanner()
	revPlanner.proposeFunc = func(ctx context.Context, orderID string, in V2PlannerContext) (spec.V2Proposal, error) {
		proposal := v2FixtureProposal(in)
		if variant > 0 {
			proposal.Tasks = append(proposal.Tasks, spec.V2Task{
				ID: "web-docs", Kind: "code", Owner: "alice", Repository: "web",
				Summary: "Document the exported rows", Citations: proposal.Tasks[1].Citations,
				Reads: []string{"docs/ui.md"}, Writes: []string{"src/ui.js"}, Risk: "low",
				Depends: []string{"web-ui"},
			})
			proposal.Examples = append(proposal.Examples, spec.V2Example{
				ID: "docs-check", Sources: []string{"request"},
				Requirement: "Docs mention exported rows", Given: "the UI docs", When: "the export ships",
				Then: "docs describe rows", Expected: "north", Unit: "site",
				Check: spec.V2CheckRequest{Family: "site-selection", Parameters: map[string]string{"site": "north"}},
				Tasks: []string{"web-docs"},
			})
		}
		return proposal, nil
	}
	order2 := f2.createOrderRequest(t, "request-revise")
	first, err := f2.desk.PlanV2Order(t.Context(), order2.ID, revPlanner, V2LifecycleOptions{Authority: f2.access, RouteScope: true, At: f2.clock})
	if err != nil {
		t.Fatalf("initial revised plan: %v", err)
	}
	firstRecord, err := f2.desk.CurrentOrderV2Scope(order2.ID)
	if err != nil {
		t.Fatal(err)
	}
	// One reviewer asks to revise: the order returns to planning and no grant
	// is created.
	assignment := first.Route.Assignments[0]
	out, _, err := f2.decideAs(t, order2.ID, assignment.ID, assignment.Owner, V2DecisionAnswer{Verdict: "revise", Reason: "add docs"}, "issue-revise")
	if err != nil || out.Stage != V2StageDraft || out.Grant != nil {
		t.Fatalf("revise outcome = %+v %v", out, err)
	}
	status, _ := f2.desk.V2DecisionStatusFor(order2.ID)
	if len(status.Grants) != 0 {
		t.Fatalf("revise created a grant: %+v", status.Grants)
	}
	variant = 1
	second, err := f2.desk.PlanV2Order(t.Context(), order2.ID, revPlanner, V2LifecycleOptions{Authority: f2.access, RouteScope: true, At: f2.clock.Add(time.Minute)})
	if err != nil || second.Stage != V2StageScopeReview || second.ScopeSeal == "" || second.ScopeSeal == firstRecord.Seal.Digest {
		t.Fatalf("revised plan = %+v %v", second, err)
	}
	secondRecord, err := f2.desk.CurrentOrderV2Scope(order2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if secondRecord.Revision != 2 || len(secondRecord.Scope.Tasks) != 3 {
		t.Fatalf("revised scope = rev %d tasks %d", secondRecord.Revision, len(secondRecord.Scope.Tasks))
	}
	if len(firstRecord.Scope.Tasks) != 2 {
		t.Fatalf("first scope tasks = %d", len(firstRecord.Scope.Tasks))
	}
	secondRoute := second.Route
	if secondRoute == nil {
		t.Fatalf("revised plan did not route a scope: %+v", second)
	}
	_, grant, _, _ := f2.authorizeScope(t, order2.ID, secondRoute)
	if grant.OrderV2ScopeSeal != secondRecord.Seal.Digest || grant.ID == "" {
		t.Fatalf("revised grant = %+v", grant)
	}
	status, _ = f2.desk.V2DecisionStatusFor(order2.ID)
	if len(status.Grants) != 1 || len(status.RetiredGrants) != 0 {
		t.Fatalf("grants after revision = %+v retired %+v", status.Grants, status.RetiredGrants)
	}
	_ = obs2
}
