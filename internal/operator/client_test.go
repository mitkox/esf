package operator

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/factory"
)

// fakeCoordinator is an in-process coordinator command-socket peer. It
// verifies every signed gateway artifact against the same pinned public keys
// the real coordinator uses and returns minimal bounded responses.
type fakeCoordinator struct {
	t           *testing.T
	listener    net.Listener
	keys        chat.OrderPurposeKeys
	decisionPub ed25519.PublicKey
	issuerKey   ed25519.PrivateKey
	issuerPub   ed25519.PublicKey

	mu          sync.Mutex
	closed      bool
	failures    []string
	people      []string
	actions     []factory.V2GatewayAction
	challenges  map[string]chat.V2DecisionChallenge
	forcedError map[string]string
}

func newFakeCoordinator(t *testing.T, socket string, keys chat.OrderPurposeKeys, decisionPub ed25519.PublicKey) *fakeCoordinator {
	t.Helper()
	issuerPub, issuerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeCoordinator{
		t: t, listener: listener, keys: keys, decisionPub: decisionPub,
		issuerKey: issuerKey, issuerPub: issuerPub,
		challenges: map[string]chat.V2DecisionChallenge{}, forcedError: map[string]string{},
	}
	go f.serve()
	t.Cleanup(func() {
		f.mu.Lock()
		f.closed = true
		f.mu.Unlock()
		_ = listener.Close()
		for _, failure := range f.snapshotFailures() {
			t.Errorf("fake coordinator: %s", failure)
		}
	})
	return f
}

func (f *fakeCoordinator) fail(format string, args ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failures = append(f.failures, strings.TrimSpace(fmt.Sprintf(format, args...)))
}

func (f *fakeCoordinator) snapshotFailures() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.failures...)
}

func (f *fakeCoordinator) peopleSeen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.people...)
}

func (f *fakeCoordinator) actionsSeen() []factory.V2GatewayAction {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]factory.V2GatewayAction(nil), f.actions...)
}

func (f *fakeCoordinator) setForcedError(operation, class string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forcedError[operation] = class
}

func (f *fakeCoordinator) serve() {
	for {
		conn, err := f.listener.Accept()
		if err != nil {
			return
		}
		go f.handleConn(conn)
	}
}

func (f *fakeCoordinator) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return
	}
	size := binary.BigEndian.Uint32(head[:])
	if size == 0 || size > 2<<20 {
		return
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(conn, raw); err != nil {
		return
	}
	var request factory.V2GatewayRequest
	if err := json.Unmarshal(raw, &request); err != nil {
		return
	}
	response := f.handle(request)
	out, err := json.Marshal(response)
	if err != nil {
		return
	}
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(out)))
	_, _ = conn.Write(length[:])
	_, _ = conn.Write(out)
}

func (f *fakeCoordinator) handle(request factory.V2GatewayRequest) factory.V2GatewayResponse {
	response := factory.V2GatewayResponse{Version: factory.V2GatewayVersion}
	if request.Version != factory.V2GatewayVersion {
		response.Error = "malformed"
		return response
	}
	f.mu.Lock()
	forced := f.forcedError[request.Operation]
	f.mu.Unlock()
	if forced != "" {
		response.Error = forced
		return response
	}
	now := time.Now().UTC()
	switch request.Operation {
	case factory.V2GatewaySubmit, factory.V2GatewayContribute:
		if request.Intake == nil {
			response.Error = "malformed"
			return response
		}
		if err := chat.VerifyOrderIntake(*request.Intake, f.keys, "power", testGatewayTenant, now, chat.DefaultReplayWindow); err != nil {
			f.fail("intake verification failed: %v", err)
			response.Error = "invalid-signature"
			return response
		}
		wantPurpose := chat.OrderPurposeRequest
		if request.Operation == factory.V2GatewayContribute {
			wantPurpose = chat.OrderPurposeContribute
		}
		if request.Intake.Purpose != wantPurpose {
			f.fail("intake purpose %s for operation %s", request.Intake.Purpose, request.Operation)
			response.Error = "wrong-purpose"
			return response
		}
		f.mu.Lock()
		f.people = append(f.people, request.Intake.Person)
		f.mu.Unlock()
		response.OK = true
		response.Result = &factory.V2GatewayResult{
			Order: "v2-test", Stage: factory.V2StageIntake, Receipt: factory.V2Receipt{
				EventID: "e2-" + request.Operation, EventDigest: request.Intake.Digest,
				Action: request.Operation, Outcome: map[bool]string{true: "created", false: "recorded"}[request.Operation == factory.V2GatewaySubmit],
			},
			Outcome: map[bool]string{true: "created", false: "recorded"}[request.Operation == factory.V2GatewaySubmit],
		}
		return response
	}
	if request.Action == nil {
		response.Error = "malformed"
		return response
	}
	action := *request.Action
	expected := map[string]factory.V2GatewayActionPurpose{
		factory.V2GatewayActionInspect: factory.V2GatewayActionPurposeInspect,
		factory.V2GatewayInbox:         factory.V2GatewayActionPurposeInbox,
		factory.V2GatewayAck:           factory.V2GatewayActionPurposeAck,
		factory.V2GatewayPickup:        factory.V2GatewayActionPurposePickup,
		factory.V2GatewayConfirm:       factory.V2GatewayActionPurposeConfirm,
		factory.V2GatewayPackageRoute:  factory.V2GatewayActionPurposePackageRoute,
		factory.V2GatewayPackageStatus: factory.V2GatewayActionPurposePackageStatus,
		factory.V2GatewayFeedback:      factory.V2GatewayActionPurposeFeedback,
		factory.V2GatewayFeedbackAsk:   factory.V2GatewayActionPurposeFeedbackAsk,
		factory.V2GatewayResolve:       factory.V2GatewayActionPurposeResolve,
		factory.V2GatewayExport:        factory.V2GatewayActionPurposeExport,
	}[request.Operation]
	if expected == "" || action.Purpose != expected {
		response.Error = "wrong-purpose"
		return response
	}
	if err := factory.VerifyV2GatewayAction(action, f.keys, f.decisionPub, "power", testGatewayTenant, now, chat.DefaultReplayWindow); err != nil {
		f.fail("action %s verification failed: %v", request.Operation, err)
		response.Error = "invalid-signature"
		return response
	}
	f.mu.Lock()
	f.actions = append(f.actions, action)
	f.people = append(f.people, action.Person)
	f.mu.Unlock()
	response.OK = true
	switch request.Operation {
	case factory.V2GatewayActionInspect:
		view := factory.V2GatewayView{
			Version: factory.V2GatewayVersion, Project: "power", Order: action.Order,
			Person: action.Person, Role: action.Role, Head: "sha256:" + strings.Repeat("a", 64),
		}
		response.View = &view
	case factory.V2GatewayInbox:
		response.Inbox = []factory.V2Delivery{{ID: "d2-test", Assignment: "a2-test", Recipient: action.Person, SubjectDigest: "sha256:" + strings.Repeat("b", 64)}}
	case factory.V2GatewayAck:
		delivery := factory.V2Delivery{ID: action.Delivery, Recipient: action.Person, Acknowledged: now}
		receipt := factory.V2Receipt{EventID: "e2-ack-" + action.Delivery, Outcome: "acknowledged"}
		response.Delivery, response.Receipt = &delivery, &receipt
	case factory.V2GatewayPickup:
		digest := "sha256:" + strings.Repeat("c", 64)
		binding := chat.V2DecisionBinding{
			Version: chat.OrderDecisionV2Version, Project: "power", OrderID: action.Order,
			Purpose: chat.V2DecisionScope, Assignment: action.Assignment,
			Reviewer: action.Person, Role: action.Role, TenantID: testGatewayTenant,
			ConversationID: "conv", UserID: action.TeamsUserID,
			PolicyDigest: digest, ScopeRevision: 1, ScopeDigest: digest, Generation: 1,
			SubjectDigest: digest, AnswerDigest: digest, DetailDigest: digest,
		}
		challenge, err := chat.NewV2DecisionChallenge(binding, now, now.Add(chat.DefaultCardExpiry), f.issuerKey)
		if err != nil {
			f.fail("challenge issue failed: %v", err)
			response.OK, response.Error = false, "malformed"
			return response
		}
		f.mu.Lock()
		f.challenges[challenge.Nonce] = challenge
		f.mu.Unlock()
		assignment := factory.V2Assignment{ID: action.Assignment, Owner: action.Person, Role: action.Role, Purpose: chat.V2DecisionScope, ScopeRevision: 1, Generation: 1, SubjectDigest: digest}
		response.Pickup = &factory.V2GatewayPickupResult{
			Order: action.Order, Assignment: assignment,
			Presentation: factory.V2DecisionPresentation{SubjectDigest: digest, Requested: "Add a CSV export of readings."},
			Challenge:    challenge, Delivery: factory.V2Delivery{ID: "d2-test", Recipient: action.Person, SubjectDigest: digest},
			Decision: action.Decision, Package: action.Package,
			RequiresConfirmation: true, Confirmed: false,
		}
	case factory.V2GatewayConfirm:
		if action.Event == nil {
			f.fail("confirm action has no decision event")
			response.OK, response.Error = false, "malformed"
			return response
		}
		f.mu.Lock()
		expectedChallenge, ok := f.challenges[action.Event.Challenge.Nonce]
		f.mu.Unlock()
		if !ok {
			f.fail("confirm event names an unknown nonce")
			response.OK, response.Error = false, "stale"
			return response
		}
		if err := chat.VerifyV2DecisionEvent(*action.Event, expectedChallenge, f.issuerPub, f.decisionPub, now, chat.DefaultReplayWindow); err != nil {
			f.fail("gateway decision event did not verify with pinned decision key: %v", err)
			response.OK, response.Error = false, "invalid-signature"
			return response
		}
		if action.Person != expectedChallenge.Binding.Reviewer || action.RequestID != expectedChallenge.Nonce {
			f.fail("confirm action principal or nonce mismatch")
			response.OK, response.Error = false, "wrong-person"
			return response
		}
		if action.Decision == nil || action.Decision.Verdict != action.Event.Verdict || action.Event.Verdict != "authorize" {
			f.fail("confirmed answer does not match the signed verdict")
			response.OK, response.Error = false, "malformed"
			return response
		}
		outcome := factory.V2DecisionOutcome{
			Purpose: chat.V2DecisionScope, Verdict: "authorize", Stage: factory.V2StageScopeReview,
			Counted: 1, Receipt: factory.V2Receipt{EventID: "e2-confirm", Outcome: "pending quorum"},
		}
		response.Confirmation = &factory.V2GatewayConfirmation{
			Order: action.Order, Purpose: chat.V2DecisionScope,
			Assignment: expectedChallenge.Binding.Assignment, Decision: &outcome,
		}
	case factory.V2GatewayPackageRoute:
		route := factory.V2PackageRoute{SubjectDigest: "sha256:" + strings.Repeat("d", 64)}
		response.PackageRoute = &route
	case factory.V2GatewayPackageStatus:
		status := factory.V2PackageStatus{Order: action.Order, Candidate: "sha256:" + strings.Repeat("e", 64)}
		response.PackageStatus = &status
	case factory.V2GatewayFeedback:
		outcome := factory.V2FeedbackOutcome{Order: action.Order, Class: factory.V2FeedbackUnknownImpact, Hold: "impact:r2-test"}
		response.FeedbackOutcome = &outcome
	case factory.V2GatewayFeedbackAsk:
		route := factory.V2DecisionRoute{SubjectDigest: "sha256:" + strings.Repeat("f", 64)}
		response.DecisionRoute = &route
	case factory.V2GatewayResolve:
		outcome := factory.V2FeedbackOutcome{Order: action.Order, Resolved: "change"}
		response.FeedbackOutcome = &outcome
	case factory.V2GatewayExport:
		response.Bundle = &evidence.OrderV2Bundle{}
	default:
		response.OK, response.Error = false, "unknown-operation"
	}
	return response
}

func newActionTestSetup(t *testing.T) (*gatewayTestSetup, *Gateway, *fakeCoordinator, *Client, func(uid uint32)) {
	t.Helper()
	s := newGatewayTestSetup(t)
	s.writeRegistry(t, func(r *OperatorRegistry) {
		r.Principals = []OperatorPrincipal{
			{UID: 1001, Person: "ana", Project: "power", Roles: []string{"reviewer", "reader"}, TeamsUserID: "teams-ana"},
			{UID: 1002, Person: "tom", Project: "power", Roles: []string{"reader"}, TeamsUserID: "teams-tom"},
		}
	})
	cfg := s.load(t, func(c *Config) {
		c.TenantID = testGatewayTenant
		c.Team = "core"
		c.ConversationID = "conv"
	})
	keys := chat.OrderPurposeKeys{
		chat.OrderPurposeRequest:    s.intakePriv.Public().(ed25519.PublicKey),
		chat.OrderPurposeContribute: s.intakePriv.Public().(ed25519.PublicKey),
		chat.OrderPurposeInspect:    s.readPriv.Public().(ed25519.PublicKey),
	}
	coordSocket := cfg.CoordinatorSocket
	coord := newFakeCoordinator(t, coordSocket, keys, s.decisionPriv.Public().(ed25519.PublicKey))
	var peerMu sync.Mutex
	var current PeerIdentity
	gateway, err := NewGatewayWithPeerResolver(cfg, func(net.Conn) (PeerIdentity, error) {
		peerMu.Lock()
		defer peerMu.Unlock()
		if current.UID == 0 {
			return PeerIdentity{}, errPeerUnregistered
		}
		return current, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_, stop := startTestGateway(t, gateway)
	t.Cleanup(stop)
	setPeer := func(uid uint32) {
		peerMu.Lock()
		current = operatorPeer(uid)
		peerMu.Unlock()
	}
	client, err := NewClient(cfg.Socket)
	if err != nil {
		t.Fatal(err)
	}
	return s, gateway, coord, client, setPeer
}

func TestOperatorClientActionsSignWithPinnedKeysAndDistinctPrincipals(t *testing.T) {
	s, _, coord, client, setPeer := newActionTestSetup(t)
	ctx := context.Background()

	setPeer(1001)
	result, err := client.Submit(ctx, "Add a CSV export of readings for the selected site.", "req-cli-op")
	if err != nil || result.Order != "v2-test" || result.Outcome != "created" {
		t.Fatalf("submit through gateway: %+v %v", result, err)
	}
	setPeer(1002)
	if _, err = client.Contribute(ctx, "v2-test", "A restart duplicates readings.", "contrib-cli-op", 0, "", "", 0); err != nil {
		t.Fatalf("contribute through gateway: %v", err)
	}
	setPeer(1001)
	if _, err = client.Inspect(ctx, "v2-test"); err != nil {
		t.Fatalf("inspect as ana: %v", err)
	}
	setPeer(1002)
	if _, err = client.Inspect(ctx, "v2-test"); err != nil {
		t.Fatalf("inspect as tom: %v", err)
	}
	actions := coord.actionsSeen()
	if len(actions) < 2 || actions[0].Person != "ana" || actions[0].Role != "reviewer" ||
		actions[1].Person != "tom" || actions[1].Role != "reader" ||
		actions[0].TeamsUserID != "teams-ana" || actions[0].Team != "core" ||
		actions[0].Project != "power" || actions[0].TenantID != testGatewayTenant {
		t.Fatalf("gateway did not derive distinct principals/fields: %+v", actions)
	}
	people := coord.peopleSeen()
	if len(people) < 4 || people[0] != "ana" || people[1] != "tom" {
		t.Fatalf("intake/action principals not distinct: %v", people)
	}

	// Inbox, ack, pickup and explicit confirmation are signed with the pinned
	// decision or read purpose keys.
	setPeer(1001)
	inbox, err := client.Inbox(ctx, "v2-test")
	if err != nil || len(inbox) != 1 || inbox[0].Recipient != "ana" {
		t.Fatalf("inbox: %+v %v", inbox, err)
	}
	if _, _, err = client.Ack(ctx, "v2-test", inbox[0].ID); err != nil {
		t.Fatalf("ack: %v", err)
	}
	answer := factory.V2DecisionAnswer{Verdict: "authorize"}
	picked, err := client.Pickup(ctx, "v2-test", "a2-test", &answer, nil, "pickup-op")
	if err != nil || !picked.RequiresConfirmation || picked.Confirmed || picked.Challenge.Signature == "" {
		t.Fatalf("pickup: %+v %v", picked, err)
	}
	if _, err = client.Confirm(ctx, "v2-test", picked.Challenge, &answer, nil, ""); err == nil {
		t.Fatal("confirmation without explicit verdict was accepted")
	} else {
		var refusal *OperatorRefusalError
		if !errors.As(err, &refusal) || refusal.Class != "malformed" {
			t.Fatalf("missing explicit verdict class = %v", err)
		}
	}
	confirmation, err := client.Confirm(ctx, "v2-test", picked.Challenge, &answer, nil, "authorize")
	if err != nil || confirmation.Decision == nil || confirmation.Decision.Counted != 1 || confirmation.Package != nil {
		t.Fatalf("explicit confirm: %+v %v", confirmation, err)
	}
	// The same pickup + answer re-confirms the exact deterministic signed event.
	again, err := client.Confirm(ctx, "v2-test", picked.Challenge, &answer, nil, "authorize")
	if err != nil || again.Decision == nil || again.Decision.Receipt.EventID != confirmation.Decision.Receipt.EventID {
		t.Fatalf("confirm replay: %+v %v", again, err)
	}
	// Package route/status/feedback/resolve/export use the same signed path.
	if _, err = client.PackageRoute(ctx, "v2-test", "route-op"); err != nil {
		t.Fatal(err)
	}
	if _, err = client.PackageStatus(ctx, "v2-test"); err != nil {
		t.Fatal(err)
	}
	if _, err = client.Feedback(ctx, "v2-test", factory.V2FeedbackClaim{Contributions: []string{"c1"}}, nil, "fb-op"); err != nil {
		t.Fatal(err)
	}
	if _, err = client.AskOwner(ctx, "v2-test", "r2-test", "ask-op"); err != nil {
		t.Fatal(err)
	}
	if _, err = client.Resolve(ctx, "v2-test", factory.V2FeedbackResolution{Report: "r2-test", Verdict: "change", Reason: "change"}, "resolve-op"); err != nil {
		t.Fatal(err)
	}
	if _, err = client.Export(ctx, "v2-test", ""); err != nil {
		t.Fatal(err)
	}
	// No private key or bearer escaped into the signed action frames.
	for _, action := range coord.actionsSeen() {
		raw, _ := json.Marshal(action)
		encoded := base64.StdEncoding.EncodeToString(s.decisionPriv)
		if strings.Contains(string(raw), encoded) || strings.Contains(string(raw), s.bearer) {
			t.Fatalf("private material escaped in gateway action: %s", raw)
		}
		if strings.Contains(string(raw), "person") || strings.Contains(string(raw), "role") {
			// Signed action carries the gateway-derived person/role; that is
			// expected. This branch documents the derived fields are present.
			continue
		}
	}

	// Coordinator refusal classes pass through unchanged for CLI exit mapping.
	coord.setForcedError(factory.V2GatewayPackageStatus, "ineligible")
	if _, err = client.PackageStatus(ctx, "v2-test"); err == nil {
		t.Fatal("forced coordinator refusal was accepted")
	} else {
		var refusal *OperatorRefusalError
		if !errors.As(err, &refusal) || refusal.Class != "ineligible" {
			t.Fatalf("refusal class = %v", err)
		}
	}
	if failures := coord.snapshotFailures(); len(failures) != 0 {
		t.Fatalf("fake coordinator verification failures: %v", failures)
	}
}

func TestOperatorClientActionIdentityAndConfigFailures(t *testing.T) {
	if _, err := NewClient("relative/socket"); err == nil {
		t.Fatal("relative operator socket was accepted")
	}
	if _, err := NewClient("/tmp/../tmp/op.sock"); err == nil {
		t.Fatal("non-canonical operator socket was accepted")
	}
	// Request JSON never carries client-supplied identity or role fields.
	raw, err := json.Marshal(ActionRequest{Action: OperatorActionInspect, Order: "v2-test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"person"`, `"role"`, `"project"`, `"teams_user_id"`, `"team"`} {
		if strings.Contains(string(raw), key) {
			t.Fatalf("CLI action request carried %s: %s", key, raw)
		}
	}
	_, _, _, client, setPeer := newActionTestSetup(t)
	setPeer(9999)
	if _, err = client.Inspect(context.Background(), "v2-test"); err == nil {
		t.Fatal("unregistered peer authenticated an action")
	} else {
		var refusal *OperatorRefusalError
		if !errors.As(err, &refusal) || refusal.Class != "unregistered" {
			t.Fatalf("unregistered peer class = %v", err)
		}
	}
	if _, err = client.Act(context.Background(), ActionRequest{}); err == nil {
		t.Fatal("empty action was accepted")
	}
}
