package factory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/spec"
)

type testAccess struct {
	mu                                      sync.Mutex
	revoke, minimum, revokeProof, denyProof string
	readErr                                 bool
	onProof                                 func()
}

func (a *testAccess) confirmProof(_ context.Context, req orderProofRequest) (string, error) {
	if a.onProof != nil {
		a.onProof()
	}
	if a.denyProof == req.User {
		return "", errors.New("proof attachment is not accessible")
	}
	if a.revokeProof == req.User {
		return "", errors.New("proof access revoked")
	}
	return digestOf(req), nil
}

func (a *testAccess) ReadPermission(_ context.Context, q forge.PermissionQuery) (forge.PermissionFact, error) {
	if a.readErr {
		return forge.PermissionFact{}, errors.New("permission service unavailable")
	}
	a.mu.Lock()
	a.minimum = q.MinimumPermission
	a.mu.Unlock()
	return forge.PermissionFact{Provider: forge.ProviderGitHub, Actor: q.Actor, Repository: q.Repository, AccountType: "User", Verified: true, Permission: "write", MeetsRequirement: a.revoke != q.Actor}, nil
}

func reviewDesk(t *testing.T) (*OrderDesk, ed25519.PrivateKey) {
	t.Helper()
	d := testOrderDesk(t)
	d.cfg.Policies = riskTestConfig().Policies
	d.policy.RiskPolicy = "standard"
	d.policy.WorkType = "feature"
	pub, key, _ := ed25519.GenerateKey(nil)
	d.policy.Approvals = OrderApprovals{GatewayKey: pub, Tenant: "11111111-1234-4321-8123-123456789012", Conversation: "room", Start: map[string]int{"owner": 2}, Final: map[string]int{"review": 1}, People: map[string]OrderPerson{
		"author": {GitHub: "requester", Teams: "requester", Roles: []string{"owner"}},
		"alias":  {GitHub: "REQUESTER", Teams: "other", Roles: []string{"owner"}},
		"bob":    {GitHub: "bob", Teams: "bob"},
		"r1":     {GitHub: "first", Teams: "a", Roles: []string{"owner", "review"}},
		"r2":     {GitHub: "second", Teams: "b", Roles: []string{"owner", "review"}},
	}}
	d.policy.Repositories = map[string]OrderRepository{"api": {Slug: "acme/api"}}
	d.policy.Limits = OrderLimits{LifetimeSeconds: 3600}
	importPower(t, d)
	return d, key
}
func TestOrderApprovalPermissionFloor(t *testing.T) {
	for _, tc := range []struct{ risk, connector, minimum string }{
		{"admin", "maintain", "admin"}, {"maintain", "admin", "admin"}, {"read", "triage", "write"},
	} {
		d, _ := reviewDesk(t)
		p := riskTestPolicy()
		p.RequiredPermission = tc.risk
		d.cfg.Policies["standard"] = p
		d.cfg.ForgeConnector.GitHub.RepositoryPermission = tc.connector
		var s WorkOrder
		if _, err := d.journal.load("meter", &s); err != nil {
			t.Fatal(err)
		}
		a := &testAccess{}
		_, err := d.permission(t.Context(), a, s, "r1", "owner")
		if a.minimum != tc.minimum || (err == nil) != (tc.minimum == "write") {
			t.Errorf("risk %s, connector %s requested %s and write-only readback returned %v", tc.risk, tc.connector, a.minimum, err)
		}
	}
}
func confirmOrder(t *testing.T, c chat.OrderChallenge, verdict string, key ed25519.PrivateKey) chat.OrderEvent {
	t.Helper()
	return confirmOrderAt(t, c, verdict, key, time.Now().UTC())
}

func confirmOrderAt(t *testing.T, c chat.OrderChallenge, verdict string, key ed25519.PrivateKey, at time.Time) chat.OrderEvent {
	t.Helper()
	e := chat.OrderEvent{Challenge: c, Verdict: verdict, ConfirmedAt: at, TenantID: c.Binding.TenantID, ConversationID: c.Binding.ConversationID, UserID: c.Binding.UserID, MessageID: "msg-" + c.Nonce, AccountType: "User"}
	b, err := chat.OrderEventPayload(e)
	if err != nil {
		t.Fatal(err)
	}
	e.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, b))
	return e
}
func TestOrderApprovalScope(t *testing.T) {
	d, _ := reviewDesk(t)
	var s WorkOrder
	if _, err := d.journal.load("meter", &s); err != nil {
		t.Fatal(err)
	}
	access := &testAccess{}
	for _, name := range []string{"author", "alias", "bob", "absent"} {
		if _, err := d.permission(t.Context(), access, s, name, "owner"); err == nil {
			t.Errorf("%s may self approve", name)
		}
	}
	if _, err := d.permission(t.Context(), access, s, "r1", "owner"); err != nil {
		t.Fatal(err)
	}
	access.revoke = "first"
	if _, err := d.permission(t.Context(), access, s, "r1", "owner"); err == nil {
		t.Fatal("lost access accepted")
	}
}

// ── V2 decision routing (U7) ────────────────────────────────────────────────

type v2DecisionFixture struct {
	desk    *V2Desk
	gateway ed25519.PrivateKey
	access  *testAccess
	clock   *time.Time
	order   V2Order
	env     spec.V2Envelope
	frozen  spec.V2Frozen
	steps   int
}

func (f *v2DecisionFixture) now() time.Time { return *f.clock }

func (f *v2DecisionFixture) advance(d time.Duration) { *f.clock = f.clock.Add(d) }

func (f *v2DecisionFixture) event(t *testing.T, action, id string) V2Event {
	t.Helper()
	return f.eventBy(t, action, id, "gateway")
}

func (f *v2DecisionFixture) eventBy(t *testing.T, action, id, principal string) V2Event {
	t.Helper()
	ev, err := NewV2Event(action, principal, f.desk.Project(), f.now(), map[string]string{"step": id})
	if err != nil {
		t.Fatal(err)
	}
	if err = ev.WithEventID(id); err != nil {
		t.Fatal(err)
	}
	return ev
}

func (f *v2DecisionFixture) reload(t *testing.T) {
	t.Helper()
	order, _, err := f.desk.Load(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	f.order = order
}

func (f *v2DecisionFixture) status(t *testing.T) V2DecisionStatus {
	t.Helper()
	status, err := f.desk.V2DecisionStatusFor(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	return status
}

func (f *v2DecisionFixture) route(t *testing.T, id string, target V2DecisionTarget) (V2DecisionRoute, error) {
	t.Helper()
	return f.desk.V2Route(t.Context(), f.access, f.order.ID, f.event(t, v2DecisionRoutes, id), target)
}

func (f *v2DecisionFixture) scopeRoute(t *testing.T, id string) V2DecisionRoute {
	t.Helper()
	route, err := f.route(t, id, V2DecisionTarget{Purpose: chat.V2DecisionScope})
	if err != nil {
		t.Fatalf("route scope: %v", err)
	}
	return route
}

func (f *v2DecisionFixture) checkpointRoute(t *testing.T, id, sample string) (V2DecisionRoute, error) {
	t.Helper()
	return f.route(t, id, V2DecisionTarget{Purpose: chat.V2DecisionCheckpoint, Checkpoint: v2CheckpointSubject(sample)})
}

func (f *v2DecisionFixture) sign(t *testing.T, c chat.V2DecisionChallenge, verdict string) chat.V2DecisionEvent {
	t.Helper()
	event := chat.V2DecisionEvent{
		Challenge: c, Verdict: verdict, ConfirmedAt: f.now().UTC(),
		TenantID: c.Binding.TenantID, ConversationID: c.Binding.ConversationID,
		UserID: c.Binding.UserID, MessageID: "msg-" + c.Nonce, AccountType: "User",
	}
	payload, err := chat.V2DecisionEventPayload(event)
	if err != nil {
		t.Fatal(err)
	}
	event.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(f.gateway, payload))
	return event
}

func (f *v2DecisionFixture) issue(t *testing.T, id, assignment, person string, answer V2DecisionAnswer) chat.V2DecisionChallenge {
	t.Helper()
	challenge, _, _, err := f.desk.V2Issue(t.Context(), f.access, f.order.ID, f.eventBy(t, v2DecisionIssue, id, person), assignment, person, answer)
	if err != nil {
		t.Fatalf("issue for %s: %v", person, err)
	}
	return challenge
}

func (f *v2DecisionFixture) decide(t *testing.T, challenge chat.V2DecisionChallenge, answer V2DecisionAnswer) (V2DecisionOutcome, error) {
	t.Helper()
	return f.desk.V2Decide(t.Context(), f.access, f.order.ID, V2DecisionResponse{Event: f.sign(t, challenge, answer.Verdict), Answer: answer})
}

func (f *v2DecisionFixture) authorizeScope(t *testing.T, route V2DecisionRoute) (V2Grant, V2Dispatch, chat.V2DecisionEvent, V2DecisionAnswer) {
	t.Helper()
	var grant V2Grant
	var dispatch V2Dispatch
	var lastEvent chat.V2DecisionEvent
	answer := V2DecisionAnswer{Verdict: "authorize"}
	for i, assignment := range route.Assignments {
		f.steps++
		challenge := f.issue(t, fmt.Sprintf("authorize-issue-%d-%s", f.steps, assignment.Role), assignment.ID, assignment.Owner, answer)
		event := f.sign(t, challenge, answer.Verdict)
		out, err := f.desk.V2Decide(t.Context(), f.access, f.order.ID, V2DecisionResponse{Event: event, Answer: answer})
		if err != nil {
			t.Fatalf("authorize %s seat %d: %v", assignment.Role, i, err)
		}
		lastEvent = event
		if out.Grant != nil {
			grant = *out.Grant
			dispatch = *out.Dispatch
		}
	}
	if grant.ID == "" || dispatch.Start == "" {
		t.Fatal("scope approval did not produce one grant and one start request")
	}
	f.reload(t)
	return grant, dispatch, lastEvent, answer
}

func (f *v2DecisionFixture) startRunning(t *testing.T) {
	t.Helper()
	ev := f.event(t, "start", "start-execution")
	if _, err := f.desk.Update(f.order.ID, ev, func(o *V2Order) (string, error) {
		return "running", o.Transition(V2StageRunning, "execution started", ev)
	}); err != nil {
		t.Fatal(err)
	}
	f.reload(t)
}

func v2CheckpointSubject(sample string) V2CheckpointSubject {
	return V2CheckpointSubject{
		Checkpoint: "sample-gate",
		Sample:     "sha256:" + strings.Repeat(sample, 64),
		Producer:   "sha256:" + strings.Repeat("b", 64),
		Fixture:    "sha256:" + strings.Repeat("c", 64),
	}
}

func v2RouteAssignment(t *testing.T, route V2DecisionRoute, role string) V2Assignment {
	t.Helper()
	for _, assignment := range route.Assignments {
		if assignment.Role == role {
			return assignment
		}
	}
	t.Fatalf("route has no %s assignment", role)
	return V2Assignment{}
}

func v2DecisionFixtureFor(t *testing.T) *v2DecisionFixture {
	t.Helper()
	base := v2ProposalScenarioFor(t)
	desk := base.desk
	clock := discoveryAt
	desk.now = func() time.Time { return clock }
	desk.cfg.Policies = riskTestConfig().Policies
	desk.policy.RiskPolicy, desk.policy.WorkType = "standard", "feature"
	desk.policy.MaxRisk = RiskTierHumanApproval
	gatewayPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	decisionPub, decisionKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	desk.policy.Approvals = OrderApprovals{
		GatewayKey: gatewayPub, DecisionKey: decisionPub,
		Tenant: "11111111-1234-4321-8123-123456789012", Conversation: "conversation-1",
		People: map[string]OrderPerson{
			"alice":    {GitHub: "requester", Teams: "requester", Roles: []string{"requester"}},
			"sponsor":  {GitHub: "sponsor", Teams: "sponsor", Roles: []string{"owner"}},
			"alias":    {GitHub: "REQUESTER", Teams: "other-teams", Roles: []string{"operator", "reviewer"}},
			"rev1":     {GitHub: "first", Teams: "first", Roles: []string{"reviewer", "owner"}},
			"rev2":     {GitHub: "second", Teams: "second", Roles: []string{"reviewer", "owner"}},
			"operator": {GitHub: "operator", Teams: "operator", Roles: []string{"operator", "owner"}},
			"zopalt":   {GitHub: "zopalt", Teams: "zopalt", Roles: []string{"operator"}},
		},
	}
	amend, err := NewV2Event("amend", "gateway", desk.Project(), clock, map[string]string{"field": "sponsor"})
	if err != nil {
		t.Fatal(err)
	}
	if err = amend.WithEventID("amend-request"); err != nil {
		t.Fatal(err)
	}
	if _, err = desk.Update(base.order.ID, amend, func(o *V2Order) (string, error) {
		request, ok, requestErr := o.Request()
		if requestErr != nil {
			return "", requestErr
		}
		if !ok {
			return "", errors.New("V2 order has no attributed request")
		}
		request.Sponsor, request.Conversation = "sponsor", "conversation-1"
		return "amended", o.PutUnit("create", request)
	}); err != nil {
		t.Fatal(err)
	}
	env := base.env
	env.People = map[string]spec.V2Person{
		"alice":    {Roles: []string{"implementer", "reviewer"}},
		"bob":      {Roles: []string{"implementer"}},
		"rev1":     {Roles: []string{"reviewer"}},
		"rev2":     {Roles: []string{"reviewer"}},
		"operator": {Roles: []string{"operator"}},
		"zopalt":   {Roles: []string{"operator"}},
	}
	env.Roles = map[string]int{"operator": 1, "reviewer": 1}
	base.env = env
	base.resolver = newV2CatalogCheckResolver(env, desk.policy.Catalog.Checks)
	base.proposal.Risks = []string{"legacy readings without identifiers need the owner's chosen event key"}
	base.propose(t)
	frozen, _, err := desk.FreezeProposal(t.Context(), base.order.ID, discoveryNewEvent(t, desk, "freeze", "freeze-1"), map[string]string{"event-key": "site-device-sequence"}, base.resolver)
	if err != nil {
		t.Fatal(err)
	}
	desk.policy.Teams["ops"] = forge.TeamPolicy{Owner: "operator", Requester: "alice", Sponsor: "sponsor", MaxAgeSeconds: 3600}
	order, _, err := desk.Load(base.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	return &v2DecisionFixture{
		desk: desk, gateway: decisionKey, access: &testAccess{}, clock: &clock,
		order: order, env: env, frozen: frozen,
	}
}

func TestV2DecisionScopeAuthorizesOnce(t *testing.T) {
	f := v2DecisionFixtureFor(t)
	route := f.scopeRoute(t, "route-scope")
	if route.SubjectDigest == "" || len(route.Assignments) != 2 || len(route.Blocked) != 0 || len(route.Deliveries) != 2 {
		t.Fatalf("unexpected scope route: %+v", route)
	}
	owners := map[string]string{}
	for _, assignment := range route.Assignments {
		owners[assignment.Role] = assignment.Owner
	}
	if owners["operator"] != "operator" || owners["reviewer"] != "rev1" {
		t.Fatalf("requester-excluding owners are wrong: %v", owners)
	}
	packet, err := f.desk.V2Presentation(f.order.ID, route.SubjectDigest)
	if err != nil {
		t.Fatal(err)
	}
	if packet.Requested != discoveryRequestText || len(packet.Proposed) != 3 || len(packet.Checkpoints) != 1 ||
		packet.Detail["scope"] != f.frozen.Digest || packet.Limits.LifetimeSeconds != 3600 ||
		packet.Budget.TotalMicros == 0 || packet.EstimatedCost.Total() == 0 || packet.MaxRisk != "human-approval" {
		t.Fatalf("scope packet is not owner-readable: %+v", packet)
	}
	grant, dispatch, event, answer := f.authorizeScope(t, route)
	if grant.ScopeDigest != f.frozen.Digest || len(grant.Principals) != 2 || grant.Expires.IsZero() || grant.Start == "" {
		t.Fatalf("unexpected grant: %+v", grant)
	}
	if f.order.Stage != V2StageApproved || dispatch.Status != "pending" {
		t.Fatalf("scope did not start work once: %s %+v", f.order.Stage, dispatch)
	}
	// A lost dispatch reply retries the same signed event and recovers exactly
	// one grant and one recoverable start request.
	again, err := f.desk.V2Decide(t.Context(), f.access, f.order.ID, V2DecisionResponse{Event: event, Answer: answer})
	if err != nil {
		t.Fatal(err)
	}
	if again.Grant == nil || again.Grant.ID != grant.ID || again.Dispatch == nil || again.Dispatch.Start != dispatch.Start {
		t.Fatalf("lost dispatch reply was not recoverable: %+v", again)
	}
	status := f.status(t)
	if len(status.Grants) != 1 || len(status.Dispatch) != 1 {
		t.Fatalf("retry issued a second grant or start request: %+v", status)
	}
}

func TestV2DecisionScopeRefusals(t *testing.T) {
	f := v2DecisionFixtureFor(t)
	if _, err := f.desk.V2Route(t.Context(), nil, f.order.ID, f.event(t, v2DecisionRoutes, "route-nil"), V2DecisionTarget{Purpose: chat.V2DecisionScope}); !errors.Is(err, errV2DecisionUnavailable) {
		t.Fatalf("unavailable authority routed: %v", err)
	}
	route := f.scopeRoute(t, "route-scope")
	operator := v2RouteAssignment(t, route, "operator")
	reviewer := v2RouteAssignment(t, route, "reviewer")
	authorize := V2DecisionAnswer{Verdict: "authorize"}
	for _, person := range []string{"alice", "alias", "sponsor"} {
		if _, _, _, err := f.desk.V2Issue(t.Context(), f.access, f.order.ID, f.eventBy(t, v2DecisionIssue, "issue-"+person, person), operator.ID, person, authorize); !errors.Is(err, errV2DecisionIneligible) {
			t.Errorf("requester or sponsor alias %q issued a decision: %v", person, err)
		}
	}
	f.access.revoke = "first"
	if _, _, _, err := f.desk.V2Issue(t.Context(), f.access, f.order.ID, f.eventBy(t, v2DecisionIssue, "issue-revoked", reviewer.Owner), reviewer.ID, reviewer.Owner, authorize); err == nil {
		t.Fatal("issued a decision without current repository permission")
	}
	f.access.revoke = ""
	f.access.denyProof = "rev1"
	if _, _, _, err := f.desk.V2Issue(t.Context(), f.access, f.order.ID, f.eventBy(t, v2DecisionIssue, "issue-no-proof", reviewer.Owner), reviewer.ID, reviewer.Owner, authorize); err == nil {
		t.Fatal("issued a decision without proof access")
	}
	f.access.denyProof = ""
	f.access.readErr = true
	if _, _, _, err := f.desk.V2Issue(t.Context(), f.access, f.order.ID, f.eventBy(t, v2DecisionIssue, "issue-no-service", operator.Owner), operator.ID, operator.Owner, authorize); !errors.Is(err, errV2DecisionUnavailable) {
		t.Fatalf("permission service failure did not deny: %v", err)
	}
	f.access.readErr = false
	f.desk.cfg.Orders.V2Mode = V2Shadow
	shadow := f.issue(t, "issue-shadow", operator.ID, operator.Owner, authorize)
	if _, err := f.decide(t, shadow, authorize); err == nil {
		t.Fatal("a shadow proposal authorized work")
	}
	f.desk.cfg.Orders.V2Mode = V2Protected
	decline := V2DecisionAnswer{Verdict: "decline"}
	challenge := f.issue(t, "issue-decline", reviewer.ID, reviewer.Owner, decline)
	out, err := f.decide(t, challenge, decline)
	if err != nil {
		t.Fatal(err)
	}
	if out.Stage != V2StageRejected || len(out.Pending) != 0 {
		t.Fatalf("decline did not close the request: %+v", out)
	}
	f.reload(t)
	status := f.status(t)
	if len(status.Grants) != 0 || len(status.Dispatch) != 0 || f.order.Stage != V2StageRejected {
		t.Fatalf("a declined proposal started work: %+v", status)
	}
	// A revision request returns the request to planning instead of closing it.
	reviseFixture := v2DecisionFixtureFor(t)
	reviseRoute := reviseFixture.scopeRoute(t, "route-scope")
	reviseReviewer := v2RouteAssignment(t, reviseRoute, "reviewer")
	reviseAnswer := V2DecisionAnswer{Verdict: "revise", Reason: "Add the time zone column first."}
	reviseChallenge := reviseFixture.issue(t, "issue-revise", reviseReviewer.ID, reviseReviewer.Owner, reviseAnswer)
	reviseOut, reviseErr := reviseFixture.decide(t, reviseChallenge, reviseAnswer)
	if reviseErr != nil || reviseOut.Stage != V2StageDraft {
		t.Fatalf("a revision request did not return to planning: %+v %v", reviseOut, reviseErr)
	}
	if reviseStatus := reviseFixture.status(t); len(reviseStatus.Grants) != 0 || len(reviseStatus.Dispatch) != 0 {
		t.Fatalf("a revision request started work: %+v", reviseStatus)
	}
}

func TestV2DecisionCheckpointRouting(t *testing.T) {
	f := v2DecisionFixtureFor(t)
	route := f.scopeRoute(t, "route-scope")
	f.authorizeScope(t, route)
	f.startRunning(t)
	checkpoint, err := f.checkpointRoute(t, "route-sample-1", "1")
	if err != nil {
		t.Fatal(err)
	}
	f.reload(t)
	assignment := v2RouteAssignment(t, checkpoint, "operator")
	if assignment.Owner != "operator" || assignment.SubjectDigest != checkpoint.SubjectDigest || len(assignment.Manual) != 1 || assignment.Manual[0] != "sample" {
		t.Fatalf("unexpected checkpoint assignment: %+v", assignment)
	}
	if f.order.Stage != V2StageHeld || !strings.HasPrefix(f.order.Hold, "decision:") {
		t.Fatalf("checkpoint did not pause integration: %s %q", f.order.Stage, f.order.Hold)
	}
	// The assigned owner is revoked; an eligible alternate takes over on the
	// unchanged subject and the old delivery is retired.
	f.access.revoke = "operator"
	delivery, _, err := f.desk.V2Reassign(t.Context(), f.access, f.order.ID, f.event(t, v2DecisionReissue, "reassign-revoked"), assignment.ID, "", "revoked")
	if err != nil {
		t.Fatal(err)
	}
	if delivery.Recipient != "zopalt" || delivery.ID == assignment.Delivery {
		t.Fatalf("revoked owner was not replaced: %+v", delivery)
	}
	status := f.status(t)
	var reopened V2Assignment
	for _, stored := range status.Assignments {
		if stored.ID == assignment.ID {
			reopened = stored
		}
	}
	if reopened.SubjectDigest != checkpoint.SubjectDigest || reopened.Owner != "zopalt" {
		t.Fatalf("replacement changed the subject: %+v", reopened)
	}
	for _, retired := range status.Deliveries {
		if retired.ID == assignment.Delivery && retired.Retired == "" {
			t.Fatal("reassignment did not retire the old delivery")
		}
	}
	approve := V2DecisionAnswer{Verdict: "approve", Answers: map[string]bool{"sample": true}}
	challenge := f.issue(t, "issue-sample-1", assignment.ID, "zopalt", approve)
	out, err := f.decide(t, challenge, approve)
	if err != nil {
		t.Fatal(err)
	}
	f.reload(t)
	if out.Stage != V2StageRunning || f.order.Hold != "" || !out.Complete {
		t.Fatalf("an eligible alternate did not decide the sample: %+v %q", out, f.order.Hold)
	}
	// An expired challenge for a later sample cannot advance work.
	checkpoint, err = f.checkpointRoute(t, "route-sample-2", "2")
	if err != nil {
		t.Fatal(err)
	}
	assignment = v2RouteAssignment(t, checkpoint, "operator")
	if assignment.Owner != "zopalt" {
		t.Fatalf("revoked owner was not replaced on a new sample: %+v", assignment)
	}
	expired := f.issue(t, "issue-sample-2", assignment.ID, assignment.Owner, approve)
	f.advance(2 * time.Hour)
	if _, err = f.decide(t, expired, approve); !errors.Is(err, chat.ErrExpiredCard) {
		t.Fatalf("expired challenge decided a sample: %v", err)
	}
	if f.order.Stage != V2StageRunning {
		t.Fatalf("expired decision changed the stage: %s", f.order.Stage)
	}
}

func TestV2DecisionSampleCorrections(t *testing.T) {
	f := v2DecisionFixtureFor(t)
	f.authorizeScope(t, f.scopeRoute(t, "route-scope"))
	f.startRunning(t)
	checkpoint, err := f.checkpointRoute(t, "route-sample-1", "1")
	if err != nil {
		t.Fatal(err)
	}
	f.reload(t)
	assignment := v2RouteAssignment(t, checkpoint, "operator")
	approve := V2DecisionAnswer{Verdict: "approve", Answers: map[string]bool{"sample": true}}
	old := f.issue(t, "issue-old-approval", assignment.ID, assignment.Owner, approve)
	correct := V2DecisionAnswer{Verdict: "correct", Correction: "The time column is misquoted; preserve the exact quoted value."}
	challenge := f.issue(t, "issue-correct", assignment.ID, assignment.Owner, correct)
	out, err := f.decide(t, challenge, correct)
	if err != nil {
		t.Fatal(err)
	}
	f.reload(t)
	if out.Correction == nil || !out.Correction.Pending || out.Stage != V2StageHeld || !strings.HasPrefix(f.order.Hold, "checkpoint-correction:") {
		t.Fatalf("a correction did not keep integration paused: %+v", out)
	}
	if _, err = f.decide(t, old, approve); err == nil {
		t.Fatal("an approval for the previous sample was accepted after a correction")
	}
	if _, err = f.checkpointRoute(t, "route-stale-sample", "1"); !errors.Is(err, errV2DecisionSample) {
		t.Fatalf("an uncorrected sample was presented again: %v", err)
	}
	// A repaired sample needs a fresh invitation and releases integration.
	checkpoint, err = f.checkpointRoute(t, "route-sample-2", "2")
	if err != nil {
		t.Fatal(err)
	}
	assignment = v2RouteAssignment(t, checkpoint, "operator")
	challenge = f.issue(t, "issue-sample-2", assignment.ID, assignment.Owner, approve)
	if out, err = f.decide(t, challenge, approve); err != nil || out.Stage != V2StageRunning {
		t.Fatalf("repaired sample was not approved: %+v %v", out, err)
	}
	status := f.status(t)
	if len(status.Corrections) != 1 || status.Corrections[0].Pending {
		t.Fatalf("approved repair did not settle the correction: %+v", status.Corrections)
	}
	// A request for an extra column is beyond the grant and needs a revised scope.
	checkpoint, err = f.checkpointRoute(t, "route-sample-3", "3")
	if err != nil {
		t.Fatal(err)
	}
	assignment = v2RouteAssignment(t, checkpoint, "operator")
	extra := V2DecisionAnswer{Verdict: "correct", Correction: "Add a time zone column to the export.", ScopeChange: true}
	challenge = f.issue(t, "issue-extra-column", assignment.ID, assignment.Owner, extra)
	if out, err = f.decide(t, challenge, extra); err != nil {
		t.Fatal(err)
	}
	if out.Stage != V2StageDraft || out.Correction == nil || !out.Correction.ScopeChange {
		t.Fatalf("a beyond-grant correction did not return to planning: %+v", out)
	}
	status = f.status(t)
	if len(status.Corrections) != 2 || !status.Corrections[1].ScopeChange {
		t.Fatalf("scope-change correction was not retained: %+v", status.Corrections)
	}
}

func TestV2DecisionSimultaneousAndCrossTeam(t *testing.T) {
	f := v2DecisionFixtureFor(t)
	f.authorizeScope(t, f.scopeRoute(t, "route-scope"))
	f.startRunning(t)
	blocked, err := f.route(t, "route-unowned", V2DecisionTarget{Purpose: chat.V2DecisionDispute, Dispute: V2DisputeSubject{
		Question: "Which day owns a 00:30 local reading?", Options: []string{"local", "utc"},
		Consequence: "Rows move between dates.", Recommendation: "Use the site's UTC offset.", Team: "remote",
	}})
	if !errors.Is(err, errV2DecisionUnrouted) || len(blocked.Blocked) == 0 {
		t.Fatalf("missing cross-team ownership did not block: %v %+v", err, blocked)
	}
	if f.order.Stage != V2StageRunning {
		t.Fatalf("a routing block paused integration: %s", f.order.Stage)
	}
	dispute := func(question string) V2DisputeSubject {
		return V2DisputeSubject{
			Question: question, Options: []string{"local", "utc"}, Affected: []string{"date filtering"},
			Consequence: "Rows move between dates.", Recommendation: "Use the site's UTC offset.", Team: "ops",
		}
	}
	first, err := f.route(t, "route-dispute-a", V2DecisionTarget{Purpose: chat.V2DecisionDispute, Dispute: dispute("A 00:30 local reading belongs to which day?")})
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.route(t, "route-dispute-b", V2DecisionTarget{Purpose: chat.V2DecisionDispute, Dispute: dispute("Should a 23:30 UTC reading appear on the local date?")})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.status(t).Opens) != 2 {
		t.Fatal("simultaneous questions were not both pending")
	}
	uphold := V2DecisionAnswer{Verdict: "uphold"}
	assignment := v2RouteAssignment(t, first, "operator")
	challenge := f.issue(t, "issue-dispute-a", assignment.ID, assignment.Owner, uphold)
	out, err := f.decide(t, challenge, uphold)
	if err != nil {
		t.Fatal(err)
	}
	if out.Stage != V2StageHeld || len(f.status(t).Opens) != 1 {
		t.Fatalf("answering one question released the other: %+v", out)
	}
	assignment = v2RouteAssignment(t, second, "operator")
	challenge = f.issue(t, "issue-dispute-b", assignment.ID, assignment.Owner, uphold)
	if out, err = f.decide(t, challenge, uphold); err != nil || out.Stage != V2StageRunning {
		t.Fatalf("last independent dispute did not resume work: %+v %v", out, err)
	}
	third, err := f.route(t, "route-dispute-c", V2DecisionTarget{Purpose: chat.V2DecisionDispute, Dispute: dispute("Should the export use UTC dates instead?")})
	if err != nil {
		t.Fatal(err)
	}
	assignment = v2RouteAssignment(t, third, "operator")
	change := V2DecisionAnswer{Verdict: "change"}
	challenge = f.issue(t, "issue-dispute-c", assignment.ID, assignment.Owner, change)
	if out, err = f.decide(t, challenge, change); err != nil || out.Stage != V2StageDraft {
		t.Fatalf("a changed meaning did not need new scope: %+v %v", out, err)
	}
}

func TestV2DecisionQuorumRechecksEveryVoter(t *testing.T) {
	f := v2DecisionFixtureFor(t)
	route := f.scopeRoute(t, "route-scope")
	operator := v2RouteAssignment(t, route, "operator")
	reviewer := v2RouteAssignment(t, route, "reviewer")
	authorize := V2DecisionAnswer{Verdict: "authorize"}
	challenge := f.issue(t, "issue-operator", operator.ID, operator.Owner, authorize)
	if _, err := f.decide(t, challenge, authorize); err != nil {
		t.Fatal(err)
	}
	// Revoke the first voter while the last voter is confirmed.
	f.access.revoke = "operator"
	challenge = f.issue(t, "issue-reviewer", reviewer.ID, reviewer.Owner, authorize)
	out, err := f.decide(t, challenge, authorize)
	if err != nil {
		t.Fatal(err)
	}
	if out.Complete || out.Grant != nil || f.order.Stage != V2StageScopeReview {
		t.Fatalf("quorum committed with a revoked voter: %+v", out)
	}
	retiredRevoked := false
	for _, retired := range out.Retired {
		if retired.Reviewer == "operator" && retired.Reason == "revoked" {
			retiredRevoked = true
		}
	}
	if !retiredRevoked {
		t.Fatalf("revoked vote was not retired: %+v", out.Retired)
	}
	f.access.revoke = ""
	// Expire the current authorization between the eligibility check and the
	// journal write; the stale decision must not commit.
	challenge = f.issue(t, "issue-operator-expiring", operator.ID, operator.Owner, authorize)
	advanced := false
	f.access.onProof = func() {
		if !advanced {
			advanced = true
			f.advance(2 * time.Hour)
		}
	}
	if _, err = f.decide(t, challenge, authorize); !errors.Is(err, errV2DecisionExpired) {
		t.Fatalf("expired authorization committed: %v", err)
	}
	f.access.onProof = nil
	if f.order.Stage != V2StageScopeReview || len(f.status(t).Grants) != 0 {
		t.Fatalf("expired authorization changed the order: %s", f.order.Stage)
	}
}

func TestV2DecisionScopeRevisionNeedsFreshAuthorization(t *testing.T) {
	f := v2DecisionFixtureFor(t)
	route := f.scopeRoute(t, "route-scope")
	operator := v2RouteAssignment(t, route, "operator")
	stale := f.issue(t, "issue-abandoned", operator.ID, operator.Owner, V2DecisionAnswer{Verdict: "authorize"})
	oldGrant, _, oldEvent, oldAnswer := f.authorizeScope(t, route)
	oldSubject := route.SubjectDigest
	amend := f.event(t, "amend", "amend-promise")
	if _, err := f.desk.Update(f.order.ID, amend, func(o *V2Order) (string, error) {
		return "draft", o.Transition(V2StageDraft, "owner changed the promise", amend)
	}); err != nil {
		t.Fatal(err)
	}
	state, err := f.desk.ProposalStatus(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	proposal := state.Proposal
	proposal.Tasks = append(proposal.Tasks, spec.V2Task{
		ID: "client-timezone", Kind: "code", Owner: "bob", Repository: "client",
		Summary: "Add the reading's time zone column", Citations: []int{0},
		Reads: []string{"web/src/export.js"}, Writes: []string{"web/src/timezone.jsx"},
		Risk: "low", Consumers: []string{"client export"},
	})
	proposal.Examples = append(proposal.Examples, spec.V2Example{
		ID: "timezone", Sources: []string{"request"}, Requirement: "The export states the reading's time zone",
		Given: "a reading recorded at 00:30 local time", When: "the CSV is opened",
		Then: "a time zone column states the local offset", Expected: "0", Unit: "duplicate event identity",
		Check: spec.V2CheckRequest{Family: "restart-identities", Parameters: map[string]string{"window_seconds": "300"}},
		Tasks: []string{"client-timezone"},
	})
	resolver := newV2CatalogCheckResolver(state.Envelope, f.desk.policy.Catalog.Checks)
	if _, _, err = f.desk.CompileProposal(t.Context(), f.order.ID, f.event(t, "propose", "propose-promise"), state.Envelope, proposal, resolver); err != nil {
		t.Fatal(err)
	}
	if f.frozen, _, err = f.desk.FreezeProposal(t.Context(), f.order.ID, f.event(t, "freeze", "freeze-promise"), map[string]string{"event-key": "site-device-sequence"}, resolver); err != nil {
		t.Fatal(err)
	}
	f.reload(t)
	if f.order.Stage != V2StageScopeReview || f.frozen.Digest == oldGrant.ScopeDigest {
		t.Fatalf("the revised promise did not need a fresh authorization: %s", f.order.Stage)
	}
	// An old answer or a retired-voter answer cannot satisfy the revision.
	if _, err = f.desk.V2Decide(t.Context(), f.access, f.order.ID, V2DecisionResponse{Event: f.sign(t, stale, "authorize"), Answer: V2DecisionAnswer{Verdict: "authorize"}}); err == nil {
		t.Fatal("an invitation from the previous revision decided the new revision")
	}
	historic, err := f.desk.V2Decide(t.Context(), f.access, f.order.ID, V2DecisionResponse{Event: oldEvent, Answer: oldAnswer})
	if err != nil || historic.Grant == nil || historic.Grant.SubjectDigest != oldSubject {
		t.Fatalf("repeat of an old answer changed the revision: %+v %v", historic, err)
	}
	f.access.revoke = "operator"
	revised := f.scopeRoute(t, "route-scope-revision")
	if revised.SubjectDigest == oldSubject {
		t.Fatal("the revised scope reused the old subject")
	}
	owners := map[string]string{}
	for _, assignment := range revised.Assignments {
		owners[assignment.Role] = assignment.Owner
	}
	if owners["operator"] != "zopalt" {
		t.Fatalf("revoked owner was not replaced under the revision: %v", owners)
	}
	grant, _, _, _ := f.authorizeScope(t, revised)
	if grant.ScopeDigest != f.frozen.Digest || grant.ID == oldGrant.ID {
		t.Fatalf("the revision did not get its own authorization: %+v", grant)
	}
	if status := f.status(t); len(status.Grants) != 2 {
		t.Fatalf("wrong historical grant count: %+v", status.Grants)
	}
}

func TestV2DecisionInboxRedeliveryAndReassignment(t *testing.T) {
	f := v2DecisionFixtureFor(t)
	route := f.scopeRoute(t, "route-scope")
	operator := v2RouteAssignment(t, route, "operator")
	inbox, err := f.desk.V2Inbox(f.order.ID, operator.Owner)
	if err != nil || len(inbox) != 1 {
		t.Fatalf("inbox: %v %+v", err, inbox)
	}
	first := inbox[0]
	again, err := f.desk.V2Inbox(f.order.ID, operator.Owner)
	if err != nil || len(again) != 1 || again[0].ID != first.ID {
		t.Fatalf("redelivery changed the delivery ID: %+v", again)
	}
	ack := f.eventBy(t, v2DecisionAck, "ack-1", operator.Owner)
	delivery, _, err := f.desk.V2Acknowledge(f.order.ID, ack, first.ID)
	if err != nil || delivery.ID != first.ID || delivery.Acknowledged.IsZero() {
		t.Fatalf("acknowledgement: %v %+v", err, delivery)
	}
	delivery, _, err = f.desk.V2Acknowledge(f.order.ID, ack, first.ID)
	if err != nil || delivery.ID != first.ID {
		t.Fatalf("repeated acknowledgement: %v %+v", err, delivery)
	}
	if inbox, err = f.desk.V2Inbox(f.order.ID, operator.Owner); err != nil || len(inbox) != 0 {
		t.Fatalf("acknowledged invitation remained pending: %+v", inbox)
	}
	// A reassignment retires the old delivery and reissues for the unchanged
	// subject so the new recipient sees exactly one action.
	reassigned, _, err := f.desk.V2Reassign(t.Context(), f.access, f.order.ID, f.event(t, v2DecisionReissue, "reassign-1"), operator.ID, "zopalt", "rebalance")
	if err != nil {
		t.Fatal(err)
	}
	if reassigned.Recipient != "zopalt" || reassigned.ID == first.ID || reassigned.SubjectDigest != operator.SubjectDigest {
		t.Fatalf("reassignment: %+v", reassigned)
	}
	zopalt, err := f.desk.V2Inbox(f.order.ID, "zopalt")
	if err != nil || len(zopalt) != 1 || zopalt[0].ID != reassigned.ID {
		t.Fatalf("alternate inbox: %v %+v", err, zopalt)
	}
	if inbox, err = f.desk.V2Inbox(f.order.ID, operator.Owner); err != nil || len(inbox) != 0 {
		t.Fatalf("retired delivery remained in the old inbox: %+v", inbox)
	}
}

func TestV2DecisionDisputeUpheldResumesImpactWork(t *testing.T) {
	f := v2ImpactFixtureFor(t, v2ImpactExtraMappings)
	carol := f.contribute(t, "fb-decision-boundary", "carol", "A 00:30 reading belongs to the local date, not the UTC date.")
	claim := V2FeedbackClaim{
		Contributions: []string{carol.ID}, Kind: "interpretation", Requirement: "date-boundary",
		Options:  []string{"site-local date", "UTC date"},
		Boundary: &V2FeedbackBoundary{At: time.Date(2026, 12, 13, 22, 30, 0, 0, time.UTC), OffsetMinutes: 120},
		Example:  "a reading at 00:30 site time on 14 December",
	}
	out := f.reconcile(t, "reconcile-decision-boundary", claim, V2FeedbackAdvice{
		Recommendation: "Keep site-local dates and record UTC only as an implementation detail.",
		Recipient:      "operator",
	})
	if out.Stage != V2StageHeld || out.Hold == "" {
		t.Fatalf("the dispute did not pause affected work: %+v", out)
	}
	route, err := f.desk.V2AskOwner(t.Context(), f.access, f.order.ID, f.event(t, "decision_route", "ask-decision-boundary"), out.Report)
	if err != nil {
		t.Fatal(err)
	}
	assignment := v2RouteAssignment(t, route, "operator")
	uphold := V2DecisionAnswer{Verdict: "uphold", Reason: "The approved promise stands."}
	challenge := f.issue(t, "issue-decision-boundary", assignment.ID, assignment.Owner, uphold)
	decided, err := f.decide(t, challenge, uphold)
	if err != nil {
		t.Fatal(err)
	}
	f.reload(t)
	// The owner's decision settles the linked impact report and the mirrored
	// hold in the same transition; no separate V2ResolveFeedback call is needed.
	if decided.Stage != V2StageRunning || f.order.Stage != V2StageRunning || f.order.Hold != "" {
		t.Fatalf("an upheld dispute did not resume independent work on its own: %+v stage=%s hold=%q", decided, f.order.Stage, f.order.Hold)
	}
	record := f.impactState(t).Reports[out.Report]
	if record.Resolved != "uphold" || record.Resolution == "" {
		t.Fatalf("the upheld report was not recorded: %+v", record)
	}
	for _, correction := range f.decisionState(t).Corrections {
		if correction.ID == record.Marker && correction.Pending {
			t.Fatalf("the mirrored impact hold survived the decision: %+v", correction)
		}
	}
	deliveries := len(f.decisionState(t).Deliveries)
	replay, err := f.desk.V2Decide(t.Context(), f.access, f.order.ID, V2DecisionResponse{Event: f.sign(t, challenge, "uphold"), Answer: uphold})
	if err != nil || replay.Stage != V2StageRunning {
		t.Fatalf("lost-reply replay: %+v %v", replay, err)
	}
	if got := len(f.decisionState(t).Deliveries); got != deliveries {
		t.Fatalf("replaying the uphold repeated its effects: %d deliveries -> %d", deliveries, got)
	}
}

func TestV2DecisionUpheldDisputeWaitsForSecondSubject(t *testing.T) {
	f := v2ImpactFixtureFor(t, v2ImpactExtraMappings)
	carol := f.contribute(t, "fb-second-subject", "carol", "A 00:30 reading belongs to the local date, not the UTC date.")
	claim := V2FeedbackClaim{
		Contributions: []string{carol.ID}, Kind: "interpretation", Requirement: "date-boundary",
		Options:  []string{"site-local date", "UTC date"},
		Boundary: &V2FeedbackBoundary{At: time.Date(2026, 12, 13, 22, 30, 0, 0, time.UTC), OffsetMinutes: 120},
		Example:  "a reading at 00:30 site time on 14 December",
	}
	out := f.reconcile(t, "reconcile-second-subject", claim, V2FeedbackAdvice{
		Recommendation: "Keep site-local dates and record UTC only as an implementation detail.",
		Recipient:      "operator",
	})
	if out.Stage != V2StageHeld || out.Hold == "" {
		t.Fatalf("the dispute did not pause affected work: %+v", out)
	}
	impactRoute, err := f.desk.V2AskOwner(t.Context(), f.access, f.order.ID, f.event(t, "decision_route", "ask-second-subject"), out.Report)
	if err != nil {
		t.Fatal(err)
	}
	// A second owner question stays open while the impact dispute is upheld.
	if _, err = f.route(t, "route-second-subject", V2DecisionTarget{Purpose: chat.V2DecisionDispute, Dispute: V2DisputeSubject{
		Question: "Should a 23:30 UTC reading appear on the local date?", Options: []string{"local", "utc"},
		Affected: []string{"date filtering"}, Consequence: "Rows move between dates.",
		Recommendation: "Use the site's UTC offset.", Team: "ops",
	}}); err != nil {
		t.Fatal(err)
	}
	assignment := v2RouteAssignment(t, impactRoute, "operator")
	uphold := V2DecisionAnswer{Verdict: "uphold", Reason: "The approved promise stands."}
	challenge := f.issue(t, "issue-first-of-two", assignment.ID, assignment.Owner, uphold)
	decided, err := f.decide(t, challenge, uphold)
	if err != nil {
		t.Fatal(err)
	}
	f.reload(t)
	if decided.Stage != V2StageHeld || f.order.Stage != V2StageHeld || f.order.Hold == "" {
		t.Fatalf("an upheld dispute resumed while another subject stayed open: %+v stage=%s hold=%q", decided, f.order.Stage, f.order.Hold)
	}
	if !strings.HasPrefix(f.order.Hold, "decision:") {
		t.Fatalf("the remaining blocker was not surfaced: %q", f.order.Hold)
	}
	if report := f.impactState(t).Reports[out.Report]; report.Resolved != "uphold" {
		t.Fatalf("the upheld report was not recorded: %+v", report)
	}
	// A confirmation replay still reports acceptance blocked behind the second
	// subject rather than claiming a resumed order.
	resolved, err := f.desk.V2ResolveFeedback(f.order.ID, f.event(t, v2ImpactResolve, "resolve-second-subject"), V2FeedbackResolution{
		Report: out.Report, Verdict: "uphold", Reason: "The approved promise stands.",
	})
	if err != nil {
		t.Fatal(err)
	}
	if resolved.Resumed || resolved.Stage != V2StageHeld || resolved.Hold == "" {
		t.Fatalf("acceptance was reported clear while a second subject remained open: %+v", resolved)
	}
	// Settling the second subject resumes the recorded stage.
	second := f.decisionState(t)
	secondAssignment := V2Assignment{}
	for _, stored := range second.Assignments {
		if stored.SubjectDigest != impactRoute.SubjectDigest && stored.Purpose == chat.V2DecisionDispute && stored.Retired == "" && !stored.Resolved {
			secondAssignment = stored
		}
	}
	if secondAssignment.ID == "" {
		t.Fatal("the second dispute assignment was not found")
	}
	secondAnswer := V2DecisionAnswer{Verdict: "uphold"}
	secondChallenge := f.issue(t, "issue-second-uphold", secondAssignment.ID, secondAssignment.Owner, secondAnswer)
	if _, err = f.decide(t, secondChallenge, secondAnswer); err != nil {
		t.Fatal(err)
	}
	f.reload(t)
	if f.order.Stage != V2StageRunning || f.order.Hold != "" {
		t.Fatalf("the last open subject did not resume the recorded stage: %s %q", f.order.Stage, f.order.Hold)
	}
}

// v2BarrierAccess makes two concurrent confirmations reach their authority
// checks before either writes, then shares one proof authority per goroutine.
type v2BarrierAccess struct {
	*testAccess
	arrivals *int32
	release  chan struct{}
}

func (a *v2BarrierAccess) confirmProof(ctx context.Context, req orderProofRequest) (string, error) {
	if atomic.AddInt32(a.arrivals, 1) <= 2 {
		if atomic.LoadInt32(a.arrivals) == 2 {
			select {
			case <-a.release:
			default:
				close(a.release)
			}
		}
		select {
		case <-a.release:
		case <-time.After(10 * time.Second):
			return "", errors.New("concurrent confirmation barrier timed out")
		}
	}
	return a.testAccess.confirmProof(ctx, req)
}

func TestV2DecisionConcurrentConfirmationRetriesLockedHead(t *testing.T) {
	f := v2DecisionFixtureFor(t)
	route := f.scopeRoute(t, "route-scope")
	operator := v2RouteAssignment(t, route, "operator")
	reviewer := v2RouteAssignment(t, route, "reviewer")
	answer := V2DecisionAnswer{Verdict: "authorize"}
	events := []chat.V2DecisionEvent{
		f.sign(t, f.issue(t, "issue-concurrent-operator", operator.ID, operator.Owner, answer), answer.Verdict),
		f.sign(t, f.issue(t, "issue-concurrent-reviewer", reviewer.ID, reviewer.Owner, answer), answer.Verdict),
	}
	var arrivals int32
	release := make(chan struct{})
	ctx := t.Context()
	results := make([]V2DecisionOutcome, len(events))
	errs := make([]error, len(events))
	var wg sync.WaitGroup
	for i, event := range events {
		wg.Add(1)
		go func(i int, event chat.V2DecisionEvent) {
			defer wg.Done()
			access := &v2BarrierAccess{testAccess: &testAccess{}, arrivals: &arrivals, release: release}
			results[i], errs[i] = f.desk.V2Decide(ctx, access, f.order.ID, V2DecisionResponse{Event: event, Answer: answer})
		}(i, event)
	}
	wg.Wait()
	for i := range errs {
		if errs[i] != nil {
			t.Fatalf("concurrent confirmation %d was denied instead of retried: %v", i, errs[i])
		}
	}
	f.reload(t)
	if f.order.Stage != V2StageApproved {
		t.Fatalf("concurrent confirmations did not settle the scope: %s", f.order.Stage)
	}
	status := f.status(t)
	if len(status.Grants) != 1 {
		t.Fatalf("concurrent confirmations issued %d grants, want 1", len(status.Grants))
	}
	granted := 0
	for _, out := range results {
		if out.Grant != nil {
			granted++
		}
	}
	if granted != 1 {
		t.Fatalf("grant was reported by %d confirmations, want 1", granted)
	}
	// Both confirmations passed the initial precheck at the barrier, so at
	// least one of them had to reload and revalidate before its vote counted.
	if atomic.LoadInt32(&arrivals) <= 2 {
		t.Fatalf("the concurrent confirmations did not exercise the reload path: %d authority checks", arrivals)
	}
}

func TestOrderPolicyRefusesMalformedDecisionKey(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  []byte
	}{
		{"unset", nil},
		{"pinned", bytes.Repeat([]byte{7}, ed25519.PublicKeySize)},
		{"short", []byte("malformed")},
		{"long", bytes.Repeat([]byte{7}, ed25519.PublicKeySize+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, _, _ := grantFixture(t)
			s, _ := orderReviewState(t, d)
			d.policy.Approvals.DecisionKey = tc.key
			s.Policy = digestOf(d.policy)
			err := d.freeze(&s)
			wantValid := len(tc.key) == 0 || len(tc.key) == ed25519.PublicKeySize
			if (err == nil) != wantValid {
				t.Fatalf("freeze with DecisionKey of length %d: %v", len(tc.key), err)
			}
		})
	}
}

func TestV2DecisionGatewayKeyRefusesMalformedDecisionKey(t *testing.T) {
	desk, _ := v2TestDesk(t)
	gatewayPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	decisionPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	desk.policy.Approvals = OrderApprovals{GatewayKey: gatewayPub}
	got, err := desk.v2DecisionGatewayKey()
	if err != nil || !bytes.Equal(got, gatewayPub) {
		t.Fatalf("unset DecisionKey did not use GatewayKey: match=%v err=%v", bytes.Equal(got, gatewayPub), err)
	}
	desk.policy.Approvals.DecisionKey = decisionPub
	got, err = desk.v2DecisionGatewayKey()
	if err != nil || !bytes.Equal(got, decisionPub) {
		t.Fatalf("pinned DecisionKey was not selected: match=%v err=%v", bytes.Equal(got, decisionPub), err)
	}
	for _, key := range [][]byte{[]byte("short"), make([]byte, ed25519.PublicKeySize-1), make([]byte, ed25519.PublicKeySize+1)} {
		desk.policy.Approvals.DecisionKey = key
		got, err = desk.v2DecisionGatewayKey()
		if err == nil {
			t.Fatalf("malformed DecisionKey of length %d fell back to GatewayKey: %x", len(key), got)
		}
		if got != nil {
			t.Fatalf("malformed DecisionKey of length %d returned a key", len(key))
		}
	}
}
