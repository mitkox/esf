package factory

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/spec"
)

func gatewayActionTestKeys(t *testing.T) (chat.OrderPurposeKeys, ed25519.PrivateKey) {
	t.Helper()
	reqPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	conPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	readPub, readKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return chat.OrderPurposeKeys{
		chat.OrderPurposeRequest:    reqPub,
		chat.OrderPurposeContribute: conPub,
		chat.OrderPurposeInspect:    readPub,
	}, readKey
}

func gatewayTestAction(t *testing.T, desk *V2Desk, purpose V2GatewayActionPurpose, person, role, order, requestID string, key ed25519.PrivateKey, mutate func(*V2GatewayAction)) V2GatewayAction {
	t.Helper()
	registered, ok := desk.policy.Approvals.People[person]
	if !ok {
		t.Fatalf("test person %q is not in the policy registry", person)
	}
	now := desk.Now()
	action := V2GatewayAction{
		Version: V2GatewayActionVersion, Purpose: purpose,
		Project: desk.Project(), TenantID: desk.policy.Approvals.Tenant,
		ConversationID: "conversation-1", Person: person, TeamsUserID: registered.Teams,
		Role: role, Team: "core", Order: order, RequestID: requestID,
		IssuedAt: now, ExpiresAt: now.Add(chat.DefaultReplayWindow),
	}
	if mutate != nil {
		mutate(&action)
	}
	if action.IssuedAt.IsZero() {
		action.IssuedAt = now
		action.ExpiresAt = now.Add(chat.DefaultReplayWindow)
	}
	if err := SignV2GatewayAction(&action, key); err != nil {
		t.Fatal(err)
	}
	return action
}

func gatewayTestEvent(t *testing.T, challenge chat.V2DecisionChallenge, verdict string, key ed25519.PrivateKey) chat.V2DecisionEvent {
	t.Helper()
	event := chat.V2DecisionEvent{
		Challenge: challenge, TenantID: challenge.Binding.TenantID,
		ConversationID: challenge.Binding.ConversationID, UserID: challenge.Binding.UserID,
		AccountType: chat.AccountTypeUser, Verdict: verdict,
		MessageID: "local-" + challenge.Nonce, ConfirmedAt: challenge.IssuedAt.UTC(),
	}
	payload, err := chat.V2DecisionEventPayload(event)
	if err != nil {
		t.Fatal(err)
	}
	event.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, payload))
	return event
}

func gatewayTestConfirmAction(t *testing.T, desk *V2Desk, person, role, order string, challenge chat.V2DecisionChallenge, decision *V2DecisionAnswer, pkg *V2PackageAnswer, verdict string, key ed25519.PrivateKey) V2GatewayAction {
	t.Helper()
	event := gatewayTestEvent(t, challenge, verdict, key)
	action := gatewayTestAction(t, desk, V2GatewayActionPurposeConfirm, person, role, order, challenge.Nonce, key, func(a *V2GatewayAction) {
		a.Event = &event
		a.Decision, a.Package = decision, pkg
		a.IssuedAt = challenge.IssuedAt.UTC()
		a.ExpiresAt = challenge.Deadline.UTC()
	})
	return action
}

func configureTwoSeatReviewerScope(t *testing.T, f *v2DecisionFixture, people ...string) {
	t.Helper()
	if len(people) == 0 {
		people = []string{"rev1", "rev2"}
	}
	event := f.event(t, "scope_mapping", "configure-two-seats")
	if _, err := f.desk.Update(f.order.ID, event, func(order *V2Order) (string, error) {
		var stored V2ProposalState
		if err := order.Unit(v2ProposalUnit, &stored); err != nil {
			return "", err
		}
		stored.Frozen.Roles = map[string][]string{"reviewer": append([]string(nil), people...)}
		stored.Frozen.Seal()
		stored.Envelope.Roles = map[string]int{"reviewer": len(people)}
		stored.Envelope.Seal()
		return "configured", order.PutUnit(v2ProposalUnit, stored)
	}); err != nil {
		t.Fatal(err)
	}
	f.reload(t)
}

func decisionVotes(t *testing.T, desk *V2Desk, orderID string) map[string][]V2DecisionVote {
	t.Helper()
	mem, err := desk.v2DecisionLoad(orderID)
	if err != nil {
		t.Fatal(err)
	}
	votes := map[string][]V2DecisionVote{}
	for id, list := range mem.state.Votes {
		votes[id] = append([]V2DecisionVote(nil), list...)
	}
	return votes
}

func totalDecisionVotes(votes map[string][]V2DecisionVote) int {
	total := 0
	for _, list := range votes {
		total += len(list)
	}
	return total
}

func dispatchGatewayAction(t *testing.T, gw *V2Gateway, operation string, action V2GatewayAction) V2GatewayResponse {
	t.Helper()
	response := gw.dispatch(V2GatewayRequest{Version: V2GatewayVersion, Operation: operation, Action: &action})
	return response
}

func TestV2GatewayActionScopeQuorumTwoPrincipals(t *testing.T) {
	f := v2DecisionFixtureFor(t)
	configureTwoSeatReviewerScope(t, f)
	route := f.scopeRoute(t, "route-scope-two")
	if len(route.Assignments) != 2 || len(route.Deliveries) != 2 {
		t.Fatalf("two-seat scope route = %+v", route)
	}
	keys, readKey := gatewayActionTestKeys(t)
	gw, err := NewV2GatewayWithAuthority(f.desk, keys, f.access)
	if err != nil {
		t.Fatal(err)
	}
	assignments := map[string]V2Assignment{}
	for _, assignment := range route.Assignments {
		assignments[assignment.Owner] = assignment
	}
	answer := V2DecisionAnswer{Verdict: "authorize"}

	// Inbox and acknowledgement authenticate as each distinct local principal.
	inboxAction := gatewayTestAction(t, f.desk, V2GatewayActionPurposeInbox, "rev1", "reviewer", f.order.ID, "inbox-rev1", readKey, nil)
	inbox := dispatchGatewayAction(t, gw, V2GatewayInbox, inboxAction)
	if !inbox.OK || len(inbox.Inbox) != 1 || inbox.Inbox[0].Recipient != "rev1" {
		t.Fatalf("inbox for rev1: %+v", inbox)
	}
	ackAction := gatewayTestAction(t, f.desk, V2GatewayActionPurposeAck, "rev1", "reviewer", f.order.ID, "ack-rev1", f.gateway, func(a *V2GatewayAction) {
		a.Delivery = inbox.Inbox[0].ID
	})
	firstAck := dispatchGatewayAction(t, gw, V2GatewayAck, ackAction)
	if !firstAck.OK || firstAck.Delivery == nil || firstAck.Delivery.Acknowledged.IsZero() || firstAck.Receipt == nil {
		t.Fatalf("first ack: %+v", firstAck)
	}
	replayedAck := dispatchGatewayAction(t, gw, V2GatewayAck, ackAction)
	if !replayedAck.OK || replayedAck.Receipt == nil || replayedAck.Receipt.EventID != firstAck.Receipt.EventID {
		t.Fatalf("replayed ack was not idempotent: %+v vs %+v", replayedAck, firstAck)
	}

	pickup := func(person, requestID string) V2GatewayPickupResult {
		t.Helper()
		before := totalDecisionVotes(decisionVotes(t, f.desk, f.order.ID))
		action := gatewayTestAction(t, f.desk, V2GatewayActionPurposePickup, person, "reviewer", f.order.ID, requestID, f.gateway, func(a *V2GatewayAction) {
			a.Assignment = assignments[person].ID
			a.Decision = &answer
		})
		response := dispatchGatewayAction(t, gw, V2GatewayPickup, action)
		if !response.OK || response.Pickup == nil {
			t.Fatalf("pickup for %s: %+v", person, response)
		}
		if response.Pickup.Challenge.Signature == "" || response.Pickup.RequiresConfirmation != true || response.Pickup.Confirmed {
			t.Fatalf("pickup for %s did not return a fresh challenge: %+v", person, response.Pickup)
		}
		if response.Pickup.Presentation.Requested == "" || response.Pickup.Presentation.SubjectDigest == "" {
			t.Fatalf("pickup for %s omitted the exact presentation: %+v", person, response.Pickup.Presentation)
		}
		if votes := decisionVotes(t, f.desk, f.order.ID); totalDecisionVotes(votes) != before {
			t.Fatalf("pickup for %s recorded a vote: %+v", person, votes)
		}
		return *response.Pickup
	}
	confirm := func(person string, picked V2GatewayPickupResult, requestSuffix string) V2GatewayResponse {
		t.Helper()
		action := gatewayTestConfirmAction(t, f.desk, person, "reviewer", f.order.ID, picked.Challenge, &answer, nil, "authorize", f.gateway)
		return dispatchGatewayAction(t, gw, V2GatewayConfirm, action)
	}

	rev1Pickup := pickup("rev1", "pickup-rev1")
	first := confirm("rev1", rev1Pickup, "confirm-rev1")
	if !first.OK || first.Confirmation == nil || first.Confirmation.Decision == nil ||
		first.Confirmation.Decision.Complete || first.Confirmation.Decision.Counted != 1 {
		t.Fatalf("first seat confirmation: %+v", first)
	}
	firstReplay := confirm("rev1", rev1Pickup, "confirm-rev1")
	if !firstReplay.OK || firstReplay.Confirmation == nil || firstReplay.Confirmation.Decision == nil ||
		firstReplay.Confirmation.Decision.Receipt.EventID != first.Confirmation.Decision.Receipt.EventID {
		t.Fatalf("replayed confirmation diverged: %+v", firstReplay)
	}
	if votes := decisionVotes(t, f.desk, f.order.ID); totalDecisionVotes(votes) != 1 || len(votes[assignments["rev1"].ID]) != 1 {
		t.Fatalf("replay recorded a second vote: %+v", votes)
	}
	// The same person cannot fill the second seat: rev1's pickup of the rev2
	// assignment is refused as ineligible and records no vote.
	badAction := gatewayTestAction(t, f.desk, V2GatewayActionPurposePickup, "rev1", "reviewer", f.order.ID, "pickup-rev1-second", f.gateway, func(a *V2GatewayAction) {
		a.Assignment = assignments["rev2"].ID
		a.Decision = &answer
	})
	bad := dispatchGatewayAction(t, gw, V2GatewayPickup, badAction)
	if bad.OK || bad.Error != "ineligible" {
		t.Fatalf("same person filled a second seat: %+v", bad)
	}

	rev2Pickup := pickup("rev2", "pickup-rev2")
	second := confirm("rev2", rev2Pickup, "confirm-rev2")
	if !second.OK || second.Confirmation == nil || second.Confirmation.Decision == nil ||
		!second.Confirmation.Decision.Complete || second.Confirmation.Decision.Counted != 2 ||
		second.Confirmation.Decision.Grant == nil || second.Confirmation.Decision.Stage != V2StageApproved {
		t.Fatalf("two-principal scope authorization: %+v", second)
	}
	f.reload(t)
	if f.order.Stage != V2StageApproved {
		t.Fatalf("order stage after two-principal authorization = %s", f.order.Stage)
	}
}

func TestV2GatewayActionScopeAliasCollapseCannotFillTwoSeats(t *testing.T) {
	f := v2DecisionFixtureFor(t)
	f.desk.policy.Approvals.People["alias"] = OrderPerson{GitHub: "FIRST", Teams: "first", Roles: []string{"reviewer"}}
	event := f.event(t, "scope_mapping", "alias-two-seats")
	if _, err := f.desk.Update(f.order.ID, event, func(order *V2Order) (string, error) {
		var stored V2ProposalState
		if err := order.Unit(v2ProposalUnit, &stored); err != nil {
			return "", err
		}
		stored.Frozen.Roles = map[string][]string{"reviewer": {"rev1", "alias"}}
		stored.Frozen.Seal()
		stored.Envelope.Roles = map[string]int{"reviewer": 2}
		stored.Envelope.People["alias"] = specPerson("reviewer")
		stored.Envelope.Seal()
		return "configured", order.PutUnit(v2ProposalUnit, stored)
	}); err != nil {
		t.Fatal(err)
	}
	f.reload(t)
	route := f.scopeRoute(t, "route-alias")
	if len(route.Assignments) != 2 {
		t.Fatalf("alias route = %+v", route)
	}
	keys, _ := gatewayActionTestKeys(t)
	gw, err := NewV2GatewayWithAuthority(f.desk, keys, f.access)
	if err != nil {
		t.Fatal(err)
	}
	assignments := map[string]V2Assignment{}
	for _, assignment := range route.Assignments {
		assignments[assignment.Owner] = assignment
	}
	answer := V2DecisionAnswer{Verdict: "authorize"}
	pickup := func(person, requestID string) V2GatewayPickupResult {
		action := gatewayTestAction(t, f.desk, V2GatewayActionPurposePickup, person, "reviewer", f.order.ID, requestID, f.gateway, func(a *V2GatewayAction) {
			a.Assignment = assignments[person].ID
			a.Decision = &answer
		})
		response := dispatchGatewayAction(t, gw, V2GatewayPickup, action)
		if !response.OK || response.Pickup == nil {
			t.Fatalf("pickup %s: %+v", person, response)
		}
		return *response.Pickup
	}
	rev1 := pickup("rev1", "alias-pickup-rev1")
	first := dispatchGatewayAction(t, gw, V2GatewayConfirm, gatewayTestConfirmAction(t, f.desk, "rev1", "reviewer", f.order.ID, rev1.Challenge, &answer, nil, "authorize", f.gateway))
	if !first.OK || first.Confirmation.Decision.Complete {
		t.Fatalf("first alias seat: %+v", first)
	}
	aliasAction := gatewayTestAction(t, f.desk, V2GatewayActionPurposePickup, "alias", "reviewer", f.order.ID, "alias-pickup-alias", f.gateway, func(a *V2GatewayAction) {
		a.Assignment = assignments["alias"].ID
		a.Decision = &answer
	})
	second := dispatchGatewayAction(t, gw, V2GatewayPickup, aliasAction)
	if second.OK || second.Error != "ineligible" {
		t.Fatalf("alias-collapsed principal filled both seats: %+v", second)
	}
	// The first vote stays recorded, but no second principal or grant exists.
	votes := decisionVotes(t, f.desk, f.order.ID)
	if len(votes[assignments["rev1"].ID]) != 1 {
		t.Fatalf("first vote lost: %+v", votes)
	}
	if len(votes[assignments["alias"].ID]) != 0 {
		t.Fatalf("alias collapse recorded a second seat vote: %+v", votes)
	}
	pending := f.status(t)
	if len(pending.Grants) != 0 {
		t.Fatalf("alias collapse issued a grant: %+v", pending)
	}
}

func specPerson(role string) spec.V2Person { return spec.V2Person{Roles: []string{role}} }

func TestV2GatewayActionEligibleAlternateTakeover(t *testing.T) {
	f := v2DecisionFixtureFor(t)
	event := f.event(t, "scope_mapping", "configure-alternate")
	if _, err := f.desk.Update(f.order.ID, event, func(order *V2Order) (string, error) {
		var stored V2ProposalState
		if err := order.Unit(v2ProposalUnit, &stored); err != nil {
			return "", err
		}
		stored.Frozen.Roles = map[string][]string{"reviewer": {"rev1"}}
		stored.Frozen.Seal()
		stored.Envelope.Roles = map[string]int{"reviewer": 1}
		stored.Envelope.Seal()
		return "configured", order.PutUnit(v2ProposalUnit, stored)
	}); err != nil {
		t.Fatal(err)
	}
	f.reload(t)
	route := f.scopeRoute(t, "route-alternate")
	if len(route.Assignments) != 1 || route.Assignments[0].Owner != "rev1" ||
		!slices.Contains(route.Assignments[0].Alternates, "rev2") {
		t.Fatalf("alternate route = %+v", route)
	}
	assignment := route.Assignments[0]
	keys, _ := gatewayActionTestKeys(t)
	gw, err := NewV2GatewayWithAuthority(f.desk, keys, f.access)
	if err != nil {
		t.Fatal(err)
	}
	answer := V2DecisionAnswer{Verdict: "authorize"}
	incumbent := gatewayTestAction(t, f.desk, V2GatewayActionPurposePickup, "rev1", "reviewer", f.order.ID, "alt-pickup-rev1", f.gateway, func(a *V2GatewayAction) {
		a.Assignment = assignment.ID
		a.Decision = &answer
	})
	before, err := f.desk.V2DecisionStatusFor(f.order.ID)
	if err != nil {
		t.Fatal(err)
	}
	first := dispatchGatewayAction(t, gw, V2GatewayPickup, incumbent)
	if !first.OK || first.Pickup == nil || first.Pickup.Challenge.Binding.Reviewer != "rev1" ||
		len(before.Deliveries) == 0 || len(before.Grants) != 0 {
		t.Fatalf("incumbent pickup: %+v %+v", first, before)
	}
	alternate := gatewayTestAction(t, f.desk, V2GatewayActionPurposePickup, "rev2", "reviewer", f.order.ID, "alt-pickup-rev2", f.gateway, func(a *V2GatewayAction) {
		a.Assignment = assignment.ID
		a.Decision = &answer
	})
	takeover := dispatchGatewayAction(t, gw, V2GatewayPickup, alternate)
	if !takeover.OK || takeover.Pickup == nil || takeover.Pickup.Challenge.Binding.Reviewer != "rev2" ||
		takeover.Pickup.Assignment.Owner != "rev2" || takeover.Pickup.Challenge.Signature == "" ||
		takeover.Pickup.Assignment.ID != assignment.ID {
		t.Fatalf("alternate takeover pickup: %+v", takeover)
	}
	if totalDecisionVotes(decisionVotes(t, f.desk, f.order.ID)) != 0 {
		t.Fatal("takeover pickup recorded a vote")
	}
	// The retired incumbent challenge cannot vote after the alternate took over.
	retired := dispatchGatewayAction(t, gw, V2GatewayConfirm,
		gatewayTestConfirmAction(t, f.desk, "rev1", "reviewer", f.order.ID, first.Pickup.Challenge, &answer, nil, "authorize", f.gateway))
	if retired.OK || (retired.Error != "stale" && retired.Error != "ineligible") {
		t.Fatalf("retired incumbent confirmation: %+v", retired)
	}
	if votes := decisionVotes(t, f.desk, f.order.ID); totalDecisionVotes(votes) != 0 {
		t.Fatalf("retired incumbent recorded a vote: %+v", votes)
	}
	confirmed := dispatchGatewayAction(t, gw, V2GatewayConfirm,
		gatewayTestConfirmAction(t, f.desk, "rev2", "reviewer", f.order.ID, takeover.Pickup.Challenge, &answer, nil, "authorize", f.gateway))
	if !confirmed.OK || confirmed.Confirmation == nil || confirmed.Confirmation.Decision == nil ||
		!confirmed.Confirmation.Decision.Complete || confirmed.Confirmation.Decision.Counted != 1 ||
		confirmed.Confirmation.Decision.Grant == nil ||
		confirmed.Confirmation.Decision.Stage != V2StageApproved {
		t.Fatalf("alternate confirmation: %+v", confirmed)
	}
	if votes := decisionVotes(t, f.desk, f.order.ID); totalDecisionVotes(votes) != 1 {
		t.Fatalf("alternate confirmation votes = %+v", votes)
	}
}

func TestV2GatewayActionRefusalClassesAndNoVote(t *testing.T) {
	setup := func(t *testing.T) (*v2DecisionFixture, *V2Gateway, V2GatewayPickupResult, V2Assignment, chat.OrderPurposeKeys, ed25519.PrivateKey) {
		t.Helper()
		f := v2DecisionFixtureFor(t)
		configureTwoSeatReviewerScope(t, f)
		route := f.scopeRoute(t, "route-refusals")
		keys, readKey := gatewayActionTestKeys(t)
		gw, err := NewV2GatewayWithAuthority(f.desk, keys, f.access)
		if err != nil {
			t.Fatal(err)
		}
		var assignment V2Assignment
		for _, candidate := range route.Assignments {
			if candidate.Owner == "rev1" {
				assignment = candidate
			}
		}
		answer := V2DecisionAnswer{Verdict: "authorize"}
		pickupAction := gatewayTestAction(t, f.desk, V2GatewayActionPurposePickup, "rev1", "reviewer", f.order.ID, "refusal-pickup", f.gateway, func(a *V2GatewayAction) {
			a.Assignment = assignment.ID
			a.Decision = &answer
		})
		picked := dispatchGatewayAction(t, gw, V2GatewayPickup, pickupAction)
		if !picked.OK || picked.Pickup == nil {
			t.Fatalf("pickup: %+v", picked)
		}
		return f, gw, *picked.Pickup, assignment, keys, readKey
	}
	answer := V2DecisionAnswer{Verdict: "authorize"}
	assertNoVote := func(t *testing.T, f *v2DecisionFixture, assignment V2Assignment) {
		t.Helper()
		if votes := decisionVotes(t, f.desk, f.order.ID); len(votes[assignment.ID]) != 0 {
			t.Fatalf("refused action recorded a vote: %+v", votes)
		}
	}
	t.Run("wrong key", func(t *testing.T) {
		f, gw, picked, assignment, _, readKey := setup(t)
		action := gatewayTestConfirmAction(t, f.desk, "rev1", "reviewer", f.order.ID, picked.Challenge, &answer, nil, "authorize", readKey)
		response := dispatchGatewayAction(t, gw, V2GatewayConfirm, action)
		if response.OK || response.Error != "wrong-key" {
			t.Fatalf("wrong key response = %+v", response)
		}
		assertNoVote(t, f, assignment)
	})
	t.Run("wrong purpose", func(t *testing.T) {
		f, gw, picked, assignment, _, _ := setup(t)
		action := gatewayTestConfirmAction(t, f.desk, "rev1", "reviewer", f.order.ID, picked.Challenge, &answer, nil, "authorize", f.gateway)
		response := dispatchGatewayAction(t, gw, V2GatewayInbox, action)
		if response.OK || response.Error != "wrong-purpose" {
			t.Fatalf("wrong purpose response = %+v", response)
		}
		assertNoVote(t, f, assignment)
	})
	t.Run("wrong person", func(t *testing.T) {
		f, gw, picked, assignment, _, _ := setup(t)
		action := gatewayTestConfirmAction(t, f.desk, "rev2", "reviewer", f.order.ID, picked.Challenge, &answer, nil, "authorize", f.gateway)
		response := dispatchGatewayAction(t, gw, V2GatewayConfirm, action)
		if response.OK || response.Error != "wrong-person" {
			t.Fatalf("wrong person response = %+v", response)
		}
		assertNoVote(t, f, assignment)
	})
	t.Run("revoked role", func(t *testing.T) {
		f, gw, picked, assignment, _, _ := setup(t)
		f.desk.policy.Approvals.People["rev1"] = OrderPerson{GitHub: "first", Teams: "first", Roles: []string{"owner"}}
		action := gatewayTestConfirmAction(t, f.desk, "rev1", "reviewer", f.order.ID, picked.Challenge, &answer, nil, "authorize", f.gateway)
		response := dispatchGatewayAction(t, gw, V2GatewayConfirm, action)
		if response.OK || response.Error != "ineligible" {
			t.Fatalf("revoked role response = %+v", response)
		}
		assertNoVote(t, f, assignment)
	})
	t.Run("policy changed", func(t *testing.T) {
		f, gw, picked, assignment, _, _ := setup(t)
		f.desk.policy.Limits.LifetimeSeconds = 7200
		action := gatewayTestConfirmAction(t, f.desk, "rev1", "reviewer", f.order.ID, picked.Challenge, &answer, nil, "authorize", f.gateway)
		response := dispatchGatewayAction(t, gw, V2GatewayConfirm, action)
		if response.OK || response.Error != "stale" {
			t.Fatalf("policy change response = %+v", response)
		}
		assertNoVote(t, f, assignment)
	})
	t.Run("stale action", func(t *testing.T) {
		f, gw, picked, assignment, _, _ := setup(t)
		action := gatewayTestConfirmAction(t, f.desk, "rev1", "reviewer", f.order.ID, picked.Challenge, &answer, nil, "authorize", f.gateway)
		// Re-sign with an old timestamp outside the replay window.
		event := action.Event
		action.IssuedAt = f.desk.Now().Add(-2 * chat.DefaultReplayWindow)
		action.ExpiresAt = f.desk.Now().Add(-chat.DefaultReplayWindow)
		action.Event = event
		if err := SignV2GatewayAction(&action, f.gateway); err != nil {
			t.Fatal(err)
		}
		response := dispatchGatewayAction(t, gw, V2GatewayConfirm, action)
		if response.OK || response.Error != "stale" {
			t.Fatalf("stale action response = %+v", response)
		}
		assertNoVote(t, f, assignment)
	})
	t.Run("expired challenge", func(t *testing.T) {
		f, gw, picked, assignment, _, _ := setup(t)
		action := gatewayTestConfirmAction(t, f.desk, "rev1", "reviewer", f.order.ID, picked.Challenge, &answer, nil, "authorize", f.gateway)
		gw.replayWindow = chat.MaxReplayWindow
		*f.clock = picked.Challenge.Deadline
		response := dispatchGatewayAction(t, gw, V2GatewayConfirm, action)
		if response.OK || response.Error != "expired" {
			t.Fatalf("expired response = %+v", response)
		}
		assertNoVote(t, f, assignment)
	})
}

func packageGatewayTestAction(t *testing.T, desk *V2Desk, purpose V2GatewayActionPurpose, person, role, order, requestID string, key ed25519.PrivateKey, mutate func(*V2GatewayAction)) V2GatewayAction {
	t.Helper()
	registered := desk.policy.Approvals.People[person]
	now := desk.Now()
	action := V2GatewayAction{
		Version: V2GatewayActionVersion, Purpose: purpose,
		Project: desk.Project(), TenantID: desk.policy.Approvals.Tenant,
		ConversationID: "conversation-1", Person: person, TeamsUserID: registered.Teams,
		Role: role, Team: "core", Order: order, RequestID: requestID,
		IssuedAt: now, ExpiresAt: now.Add(chat.DefaultReplayWindow),
	}
	if mutate != nil {
		mutate(&action)
	}
	if err := SignV2GatewayAction(&action, key); err != nil {
		t.Fatal(err)
	}
	return action
}

func TestV2GatewayActionPackageRouteStatusAndQuorum(t *testing.T) {
	f := newV2CloseFixture(t, 2, trialV2Assignments())
	keys, readKey := gatewayActionTestKeys(t)
	gw, err := NewV2GatewayWithAuthority(f.desk, keys, f.access)
	if err != nil {
		t.Fatal(err)
	}
	routeAction := packageGatewayTestAction(t, f.desk, V2GatewayActionPurposePackageRoute, "ana", "reviewer", f.orderID, "gateway-route", f.gateway, nil)
	routeResponse := dispatchGatewayAction(t, gw, V2GatewayPackageRoute, routeAction)
	if !routeResponse.OK || routeResponse.PackageRoute == nil || len(routeResponse.PackageRoute.Assignments) != 2 || len(routeResponse.PackageRoute.Deliveries) != 2 {
		t.Fatalf("package route response = %+v", routeResponse)
	}
	route := *routeResponse.PackageRoute
	statusAction := packageGatewayTestAction(t, f.desk, V2GatewayActionPurposePackageStatus, "ana", "reviewer", f.orderID, "gateway-status", readKey, nil)
	statusResponse := dispatchGatewayAction(t, gw, V2GatewayPackageStatus, statusAction)
	if !statusResponse.OK || statusResponse.PackageStatus == nil || statusResponse.PackageStatus.Candidate != f.qual.Bundle.Candidate.Digest {
		t.Fatalf("package status response = %+v", statusResponse)
	}
	assignments := map[string]V2Assignment{}
	for _, assignment := range route.Assignments {
		assignments[assignment.Owner] = assignment
	}
	accept := V2PackageAnswer{Verdict: "accept", Answers: map[string]bool{"review": true}}
	pickup := func(person, requestID string) V2GatewayPickupResult {
		t.Helper()
		before := totalDecisionVotes(decisionVotes(t, f.desk, f.orderID))
		action := packageGatewayTestAction(t, f.desk, V2GatewayActionPurposePickup, person, "reviewer", f.orderID, requestID, f.gateway, func(a *V2GatewayAction) {
			a.Assignment = assignments[person].ID
			a.Package = &accept
		})
		response := dispatchGatewayAction(t, gw, V2GatewayPickup, action)
		if !response.OK || response.Pickup == nil {
			t.Fatalf("package pickup %s: %+v", person, response)
		}
		if votes := decisionVotes(t, f.desk, f.orderID); totalDecisionVotes(votes) != before {
			t.Fatalf("package pickup recorded a vote: %+v", votes)
		}
		return *response.Pickup
	}
	confirm := func(person string, picked V2GatewayPickupResult) V2GatewayResponse {
		t.Helper()
		action := packageGatewayTestAction(t, f.desk, V2GatewayActionPurposeConfirm, person, "reviewer", f.orderID, picked.Challenge.Nonce, f.gateway, func(a *V2GatewayAction) {
			event := gatewayTestEvent(t, picked.Challenge, "accept", f.gateway)
			a.Event = &event
			a.Package = &accept
			a.IssuedAt = picked.Challenge.IssuedAt.UTC()
			a.ExpiresAt = picked.Challenge.Deadline.UTC()
		})
		return dispatchGatewayAction(t, gw, V2GatewayConfirm, action)
	}
	ana := pickup("ana", "package-pickup-ana")
	first := confirm("ana", ana)
	if !first.OK || first.Confirmation == nil || first.Confirmation.Package == nil ||
		first.Confirmation.Package.Complete || first.Confirmation.Package.Outcome != "" || len(first.Confirmation.Package.Pending) != 1 {
		t.Fatalf("first package seat: %+v", first)
	}
	bo := pickup("bo", "package-pickup-bo")
	blocked := confirm("bo", bo)
	if blocked.OK || blocked.Error != "evidence-incomplete" {
		t.Fatalf("acceptance without a trial receipt was not refused: %+v", blocked)
	}
	beforeLaunch, err := f.desk.V2PackageStatusFor(f.orderID)
	if err != nil || beforeLaunch.Outcome != "" || beforeLaunch.Stage == V2StageAccepted {
		t.Fatalf("trial-less acceptance changed decisions: %+v %v", beforeLaunch, err)
	}
	f.mustLaunch("trial-ana", "trial-one")
	accepted := confirm("bo", bo)
	if !accepted.OK || accepted.Confirmation == nil || accepted.Confirmation.Package == nil ||
		accepted.Confirmation.Package.Outcome != evidence.OrderV2OutcomeAccepted ||
		!accepted.Confirmation.Package.Complete || accepted.Confirmation.Package.Counted != 2 ||
		accepted.Confirmation.Package.Stage != V2StageAccepted {
		t.Fatalf("two-principal package acceptance: %+v", accepted)
	}
	replay := confirm("bo", bo)
	if !replay.OK || replay.Confirmation == nil || replay.Confirmation.Package == nil ||
		replay.Confirmation.Package.Outcome != evidence.OrderV2OutcomeAccepted ||
		replay.Confirmation.Package.Seal.Digest != accepted.Confirmation.Package.Seal.Digest {
		t.Fatalf("package acceptance replay: %+v", replay)
	}
	order, _, err := f.desk.Load(f.orderID)
	if err != nil || order.Stage != V2StageAccepted {
		t.Fatalf("stage after package acceptance: %q %v", order.Stage, err)
	}
}

func TestV2GatewayActionPackageAliasCollapseAndExport(t *testing.T) {
	f := newV2CloseFixture(t, 2, trialV2Assignments())
	f.mustLaunch("trial-ana", "trial-one")
	f.desk.policy.Approvals.People["bo"] = OrderPerson{GitHub: "ana-gh", Teams: "team-ana", Roles: []string{"reviewer"}}
	keys, readKey := gatewayActionTestKeys(t)
	gw, err := NewV2GatewayWithAuthority(f.desk, keys, f.access)
	if err != nil {
		t.Fatal(err)
	}
	routeAction := packageGatewayTestAction(t, f.desk, V2GatewayActionPurposePackageRoute, "ana", "reviewer", f.orderID, "alias-route", f.gateway, nil)
	routeResponse := dispatchGatewayAction(t, gw, V2GatewayPackageRoute, routeAction)
	if !routeResponse.OK || routeResponse.PackageRoute == nil {
		t.Fatalf("alias package route: %+v", routeResponse)
	}
	route := *routeResponse.PackageRoute
	assignments := map[string]V2Assignment{}
	for _, assignment := range route.Assignments {
		assignments[assignment.Owner] = assignment
	}
	accept := V2PackageAnswer{Verdict: "accept", Answers: map[string]bool{"review": true}}
	vote := func(person, requestID string) V2GatewayResponse {
		t.Helper()
		pickupAction := packageGatewayTestAction(t, f.desk, V2GatewayActionPurposePickup, person, "reviewer", f.orderID, requestID+"-pickup", f.gateway, func(a *V2GatewayAction) {
			a.Assignment = assignments[person].ID
			a.Package = &accept
		})
		picked := dispatchGatewayAction(t, gw, V2GatewayPickup, pickupAction)
		if !picked.OK || picked.Pickup == nil {
			return picked
		}
		confirmAction := packageGatewayTestAction(t, f.desk, V2GatewayActionPurposeConfirm, person, "reviewer", f.orderID, picked.Pickup.Challenge.Nonce, f.gateway, func(a *V2GatewayAction) {
			event := gatewayTestEvent(t, picked.Pickup.Challenge, "accept", f.gateway)
			a.Event = &event
			a.Package = &accept
			a.IssuedAt = picked.Pickup.Challenge.IssuedAt.UTC()
			a.ExpiresAt = picked.Pickup.Challenge.Deadline.UTC()
		})
		return dispatchGatewayAction(t, gw, V2GatewayConfirm, confirmAction)
	}
	if first := vote("ana", "alias-ana"); !first.OK || first.Confirmation.Package == nil || first.Confirmation.Package.Complete {
		t.Fatalf("first alias-collapsed seat: %+v", first)
	}
	collapsed := vote("bo", "alias-bo")
	if collapsed.OK || collapsed.Error != "ineligible" {
		t.Fatalf("alias-collapsed acceptance was not refused: %+v", collapsed)
	}
	order, _, err := f.desk.Load(f.orderID)
	if err != nil || order.Stage == V2StageAccepted {
		t.Fatalf("alias-collapsed package was accepted: %+v %v", order.Stage, err)
	}
	// Export through the authenticated read action; offline verification stays
	// local. A revoked read role is refused.
	exportAction := packageGatewayTestAction(t, f.desk, V2GatewayActionPurposeExport, "ana", "reviewer", f.orderID, "gateway-export", readKey, nil)
	exported := dispatchGatewayAction(t, gw, V2GatewayExport, exportAction)
	if !exported.OK || exported.Bundle == nil || exported.Bundle.Candidate.Digest != f.qual.Bundle.Candidate.Digest {
		t.Fatalf("authenticated export: %+v", exported)
	}
	verdict, err := VerifyV2OrderEvidence(*exported.Bundle, V2EvidenceTrust{
		PublicKeys: []ed25519.PublicKey{f.desk.journal.pub}, AsOf: f.desk.Now(),
	})
	if err != nil || !verdict.Trusted || !verdict.Integrity {
		t.Fatalf("offline verification of exported bundle: %+v %v", verdict, err)
	}
	f.desk.policy.Approvals.People["ana"] = OrderPerson{GitHub: "ana-gh", Teams: "team-ana", Roles: []string{"owner"}}
	revoked := dispatchGatewayAction(t, gw, V2GatewayExport, exportAction)
	if revoked.OK || revoked.Error != "ineligible" {
		t.Fatalf("export with revoked read role: %+v", revoked)
	}
}

func TestV2GatewayActionFeedbackAndOwnerResolution(t *testing.T) {
	f := v2ImpactFixtureFor(t, nil)
	keys, readKey := gatewayActionTestKeys(t)
	gw, err := NewV2GatewayWithAuthority(f.desk, keys, f.access)
	if err != nil {
		t.Fatal(err)
	}
	_ = readKey
	contribution := f.contribute(t, "gateway-fb-1", "alice", "Replaying a backlog duplicates a row after a restart.")
	claim := V2FeedbackClaim{
		Contributions: []string{contribution.ID}, Kind: "defect", Requirement: "restart",
		Check: "restart-identities", Example: "two readings for one site-device-sequence",
	}
	feedbackAction := packageGatewayTestAction(t, f.desk, V2GatewayActionPurposeFeedback, "operator", "reader", f.order.ID, "gateway-feedback", f.gateway, func(a *V2GatewayAction) {
		a.Claim = &claim
	})
	outcome := dispatchGatewayAction(t, gw, V2GatewayFeedback, feedbackAction)
	if !outcome.OK || outcome.FeedbackOutcome == nil || outcome.FeedbackOutcome.Correction == nil {
		t.Fatalf("gateway feedback outcome: %+v", outcome)
	}
	replay := dispatchGatewayAction(t, gw, V2GatewayFeedback, feedbackAction)
	if !replay.OK || replay.FeedbackOutcome == nil || replay.FeedbackOutcome.Correction == nil ||
		replay.FeedbackOutcome.Correction.ID != outcome.FeedbackOutcome.Correction.ID {
		t.Fatalf("feedback replay changed the correction: %+v", replay)
	}
	// Unknown/unreviewable input is held with a visible outcome, not dropped.
	unknownContribution := f.contribute(t, "gateway-fb-unknown", "carol", "The same duplicate appears on another path.")
	unknownAction := packageGatewayTestAction(t, f.desk, V2GatewayActionPurposeFeedback, "operator", "reader", f.order.ID, "gateway-feedback-unknown", f.gateway, func(a *V2GatewayAction) {
		claim := V2FeedbackClaim{
			Contributions: []string{unknownContribution.ID}, Kind: "defect",
			Requirement: "date-boundary", Paths: []string{"internal/ingest/unmapped.go"},
		}
		a.Claim = &claim
	})
	unknown := dispatchGatewayAction(t, gw, V2GatewayFeedback, unknownAction)
	if !unknown.OK || unknown.FeedbackOutcome == nil || unknown.FeedbackOutcome.Class != V2FeedbackUnknownImpact || unknown.FeedbackOutcome.Hold == "" {
		t.Fatalf("unknown feedback was not held visibly: %+v", unknown.FeedbackOutcome)
	}
	// Invalid claims are refused before any transition.
	badAction := packageGatewayTestAction(t, f.desk, V2GatewayActionPurposeFeedback, "operator", "reader", f.order.ID, "gateway-feedback-bad", f.gateway, func(a *V2GatewayAction) {
		claim := V2FeedbackClaim{Kind: "defect"}
		a.Claim = &claim
	})
	if bad := dispatchGatewayAction(t, gw, V2GatewayFeedback, badAction); bad.OK {
		t.Fatalf("invalid feedback claim was accepted: %+v", bad)
	}
	// A non-owner cannot resolve a report; an unknown report is refused.
	resolution := V2FeedbackResolution{Report: outcome.FeedbackOutcome.Report, Verdict: "change", Reason: "change behavior"}
	nonOwner := packageGatewayTestAction(t, f.desk, V2GatewayActionPurposeResolve, "alice", "reviewer", f.order.ID, "gateway-resolve-alice", f.gateway, func(a *V2GatewayAction) {
		a.Resolution = &resolution
	})
	if response := dispatchGatewayAction(t, gw, V2GatewayResolve, nonOwner); response.OK || response.Error != "ineligible" {
		t.Fatalf("non-owner resolution: %+v", response)
	}
	unknownReport := packageGatewayTestAction(t, f.desk, V2GatewayActionPurposeResolve, "operator", "reviewer", f.order.ID, "gateway-resolve-unknown", f.gateway, func(a *V2GatewayAction) {
		missing := V2FeedbackResolution{Report: "r2-missing", Verdict: "change", Reason: "no report"}
		a.Resolution = &missing
	})
	if response := dispatchGatewayAction(t, gw, V2GatewayResolve, unknownReport); response.OK {
		t.Fatalf("unknown report resolution: %+v", response)
	}
}

func TestV2GatewayActionSocketRejectsBadSignaturePurposeAndPeer(t *testing.T) {
	f := newGatewayFixture(t)
	keys, readKey := gatewayActionTestKeys(t)
	gw, err := NewV2Gateway(f.desk, keys)
	if err != nil {
		t.Fatal(err)
	}
	// Policy must pin the decision key used by the gateway action signature.
	decisionPub, decisionKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f.desk.policy.Approvals.DecisionKey = decisionPub
	_ = decisionKey
	_ = readKey
	dir, err := os.MkdirTemp("", "v2-op-actions")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "gateway.sock")
	restore := setOrderGatewayPeerCheck(func(net.Conn) error { return nil })
	defer restore()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- gw.serve(ctx, socket, nil) }()
	waitForGatewaySocket(t, socket)
	defer func() {
		cancel()
		<-done
	}()
	order := f.createOrder(t, "req-action-socket")

	// Unauthenticated (unsigned) action is refused before mutation.
	unsigned := V2GatewayAction{
		Version: V2GatewayActionVersion, Purpose: V2GatewayActionPurposePickup,
		Project: f.desk.Project(), TenantID: f.desk.policy.Approvals.Tenant,
		Person: "owner", TeamsUserID: "teams-owner", Order: order.Order, RequestID: "unsigned",
		IssuedAt: f.now, ExpiresAt: f.now.Add(chat.DefaultReplayWindow),
	}
	response, err := CallV2Gateway(ctx, socket, V2GatewayRequest{Version: V2GatewayVersion, Operation: V2GatewayPickup, Action: &unsigned})
	if err != nil || response.OK || response.Error != "invalid-signature" {
		t.Fatalf("unsigned action response = %+v %v", response, err)
	}
	// Wrong-purpose operation binding is refused distinctly.
	action := gatewayTestAction(t, f.desk, V2GatewayActionPurposePickup, "owner", "reviewer", order.Order, "wrong-op", decisionKey, nil)
	// replace signature key with pinned decision key after policy pin
	if err = SignV2GatewayAction(&action, decisionKey); err != nil {
		t.Fatal(err)
	}
	response, err = CallV2Gateway(ctx, socket, V2GatewayRequest{Version: V2GatewayVersion, Operation: V2GatewayInbox, Action: &action})
	if err != nil || response.OK || response.Error != "wrong-purpose" {
		t.Fatalf("wrong-purpose action response = %+v %v", response, err)
	}
	// A write action signed by the read key is refused with the wrong-key class.
	wrongKeyAction := gatewayTestAction(t, f.desk, V2GatewayActionPurposeAck, "owner", "reviewer", order.Order, "wrong-key", readKey, nil)
	response, err = CallV2Gateway(ctx, socket, V2GatewayRequest{Version: V2GatewayVersion, Operation: V2GatewayAck, Action: &wrongKeyAction})
	if err != nil || response.OK || response.Error != "wrong-key" {
		t.Fatalf("wrong-key action response = %+v %v", response, err)
	}
	// A wrong peer is refused before any frame is read.
	restoreDeny := setOrderGatewayPeerCheck(func(net.Conn) error { return errV2GatewayPeer })
	if _, err = CallV2Gateway(ctx, socket, V2GatewayRequest{Version: V2GatewayVersion, Operation: V2GatewayAck, Action: &wrongKeyAction}); err == nil {
		t.Fatal("unrelated peer was accepted by the coordinator action socket")
	}
	restoreDeny()
}
