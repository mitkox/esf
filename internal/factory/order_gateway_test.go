package factory

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/forge"
)

const gatewayTenant = "11111111-1234-4321-8123-123456789012"

type gatewayFixture struct {
	desk          *V2Desk
	gateway       *V2Gateway
	keys          chat.OrderPurposeKeys
	requestKey    ed25519.PrivateKey
	contributeKey ed25519.PrivateKey
	readKey       ed25519.PrivateKey
	teamKey       ed25519.PrivateKey
	now           time.Time
}

func newGatewayFixture(t *testing.T) *gatewayFixture {
	t.Helper()
	desk, _ := v2TestDesk(t)
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	desk.now = func() time.Time { return now }
	requestPub, requestKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	contributePub, contributeKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	readPub, readKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	teamPub, teamKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	core := desk.policy.Teams["core"]
	core.PublicKey = teamPub
	desk.policy.Teams["core"] = core
	desk.policy.Approvals = OrderApprovals{
		Tenant: gatewayTenant,
		People: map[string]OrderPerson{
			"requester": {Teams: "teams-requester", GitHub: "requester-gh", Roles: []string{"requester"}},
			"owner":     {Teams: "teams-owner", GitHub: "owner-gh", Roles: []string{"owner"}},
			"sponsor":   {Teams: "teams-sponsor", GitHub: "sponsor-gh", Roles: []string{"sponsor"}},
		},
	}
	keys := chat.OrderPurposeKeys{
		chat.OrderPurposeRequest: requestPub, chat.OrderPurposeContribute: contributePub, chat.OrderPurposeInspect: readPub,
	}
	gateway, err := NewV2Gateway(desk, keys)
	if err != nil {
		t.Fatal(err)
	}
	gateway.now = func() time.Time { return now }
	return &gatewayFixture{
		desk: desk, gateway: gateway, keys: keys, requestKey: requestKey,
		contributeKey: contributeKey, readKey: readKey, teamKey: teamKey, now: now,
	}
}

func (f *gatewayFixture) signIntake(t *testing.T, in *chat.OrderIntake, key ed25519.PrivateKey) {
	t.Helper()
	if err := chat.SignOrderIntake(in, key); err != nil {
		t.Fatal(err)
	}
}

func (f *gatewayFixture) requestEnvelope(t *testing.T, requestID, text string) chat.OrderIntake {
	t.Helper()
	in := chat.OrderIntake{
		Version: chat.OrderIntakeVersion, Purpose: chat.OrderPurposeRequest, Project: f.desk.Project(),
		TenantID: gatewayTenant, Person: "requester", TeamsUserID: "teams-requester",
		AccountType: chat.AccountTypeUser, ConversationID: "conv", Team: "core", Sponsor: "sponsor",
		RequestID: requestID, MessageID: "msg-" + requestID, Text: text, IssuedAt: f.now,
	}
	f.signIntake(t, &in, f.requestKey)
	return in
}

func (f *gatewayFixture) contributionEnvelope(t *testing.T, order string, revision uint64, person, requestID, text string) chat.OrderIntake {
	t.Helper()
	in := chat.OrderIntake{
		Version: chat.OrderIntakeVersion, Purpose: chat.OrderPurposeContribute, Project: f.desk.Project(),
		TenantID: gatewayTenant, Person: person, TeamsUserID: "teams-" + person,
		AccountType: chat.AccountTypeUser, ConversationID: "conv", Team: "core", Sponsor: "sponsor",
		Order: order, Revision: revision, RequestID: requestID, MessageID: "msg-" + requestID,
		Text: text, IssuedAt: f.now,
	}
	f.signIntake(t, &in, f.contributeKey)
	return in
}

func (f *gatewayFixture) candidateEnvelope(t *testing.T, order string, revision uint64, person, requestID, text, digest string, generation uint64) chat.OrderIntake {
	t.Helper()
	in := f.contributionEnvelope(t, order, revision, person, requestID, text)
	in.CandidateDigest = digest
	in.Generation = generation
	f.signIntake(t, &in, f.contributeKey)
	return in
}

func (f *gatewayFixture) createOrder(t *testing.T, requestID string) V2GatewayResult {
	t.Helper()
	result, err := f.gateway.Submit(f.requestEnvelope(t, requestID, "Add a CSV export of readings for the selected site and date range."))
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func (f *gatewayFixture) load(t *testing.T, orderID string) V2Order {
	t.Helper()
	order, _, err := f.desk.Load(orderID)
	if err != nil {
		t.Fatal(err)
	}
	return order
}

func (f *gatewayFixture) update(t *testing.T, orderID, eventID, action string, fn func(*V2Order, V2Event)) V2Receipt {
	t.Helper()
	ev, err := NewV2Event(action, "requester", f.desk.Project(), f.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = ev.WithEventID(eventID); err != nil {
		t.Fatal(err)
	}
	receipt, err := f.desk.Update(orderID, ev, func(order *V2Order) (string, error) {
		fn(order, ev)
		return action, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return receipt
}

func (f *gatewayFixture) publishCandidate(t *testing.T, orderID string, generation uint64, digest, disposition string) {
	t.Helper()
	ev, err := NewV2Event("candidate", "requester", f.desk.Project(), f.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = ev.WithEventID(fmt.Sprintf("cand-%d-%c", generation, digest[len(digest)-1])); err != nil {
		t.Fatal(err)
	}
	if _, err = f.desk.PublishCandidate(orderID, ev, V2CandidateRef{Digest: digest, Generation: generation, Disposition: disposition}); err != nil {
		t.Fatal(err)
	}
}

func (f *gatewayFixture) assertion(t *testing.T, order V2Order, role string) chat.OrderReadAssertion {
	t.Helper()
	_, head, err := f.desk.journal.head(order.ID)
	if err != nil {
		t.Fatal(err)
	}
	assertion := chat.OrderReadAssertion{
		Version: chat.OrderReadVersion, Purpose: chat.OrderPurposeInspect, Project: f.desk.Project(),
		TenantID: gatewayTenant, Person: "requester", TeamsUserID: "teams-requester",
		ConversationID: "conv", Team: "core", Role: role, Order: order.ID,
		Revision: order.Revision, Generation: order.Generation, Head: head,
		IssuedAt: f.now, ExpiresAt: f.now.Add(5 * time.Minute),
	}
	if err = chat.SignOrderReadAssertion(&assertion, f.readKey); err != nil {
		t.Fatal(err)
	}
	return assertion
}

func gatewayTestDigest(character string) string {
	return "sha256:" + strings.Repeat(character, 64)
}

func TestV2GatewayRequestCreatesOrderFromPlainPrompt(t *testing.T) {
	// AE1: the unsplit prompt alone creates the order and reports the team
	// input still required before authorization.
	f := newGatewayFixture(t)
	text := "Add a CSV export of readings for the selected site and date range. Replaying a device backlog after a restart must neither lose nor duplicate readings."
	result, err := f.gateway.Submit(f.requestEnvelope(t, "req-1", text))
	if err != nil {
		t.Fatal(err)
	}
	if result.Order == "" || result.Stage != V2StageIntake || result.Outcome != "created" {
		t.Fatalf("unexpected create result: %+v", result)
	}
	if len(result.Missing) != 1 || result.Missing[0] != "core" {
		t.Fatalf("pending team input not reported: %+v", result.Missing)
	}
	order := f.load(t, result.Order)
	request, ok, err := order.Request()
	if err != nil || !ok {
		t.Fatalf("request not recorded: %v", err)
	}
	if request.Text != text || request.Author != "requester" || request.Team != "core" || request.Role != "requester" || request.IntakeDigest == "" {
		t.Fatalf("request attribution is wrong: %+v", request)
	}
	// A lost response is retried with the same signed bytes and must not
	// allocate a second order or a second request record.
	retried, err := f.gateway.Submit(f.requestEnvelope(t, "req-1", text))
	if err != nil {
		t.Fatal(err)
	}
	if retried.Order != result.Order || retried.Receipt != result.Receipt {
		t.Fatalf("retry diverged: %+v vs %+v", retried, result)
	}
	if _, total, err := f.desk.List(0, 10); err != nil || total != 1 {
		t.Fatalf("orders = %d, %v", total, err)
	}
	// The same stable request ID with different content is a conflict, not a
	// second request.
	changed := f.requestEnvelope(t, "req-1", "Add a CSV export with a different shape.")
	if _, err = f.gateway.Submit(changed); !errors.Is(err, errV2Conflict) {
		t.Fatalf("different bytes under the same request ID: %v", err)
	}
	if _, total, err := f.desk.List(0, 10); err != nil || total != 1 {
		t.Fatalf("orders after conflict = %d, %v", total, err)
	}
}

func TestV2GatewayRequestRefusesSelectors(t *testing.T) {
	f := newGatewayFixture(t)
	for name, text := range map[string]string{
		"task list":      "- Add the service endpoint\n- Add the client panel",
		"numbered tasks": "1. Trace the site filter\n2. Add the export",
		"file path":      "Update internal/factory/order.go to add the export.",
		"agent prompt":   "You are a coding agent. Implement the CSV export.",
		"command":        "Run `go test ./...` and fix the failures.",
		"link":           "See https://example.com/spec for the format.",
		"execution tool": "Use pytest to confirm the export.",
		"too many lines": strings.Repeat("Add the export.\n", 100),
	} {
		t.Run(name, func(t *testing.T) {
			envelope := f.requestEnvelope(t, "refuse-"+name, text)
			if _, err := f.gateway.Submit(envelope); !errors.Is(err, errV2GatewayOrdinary) {
				t.Fatalf("want ordinary-language refusal, got %v", err)
			}
		})
	}
	if _, total, err := f.desk.List(0, 10); err != nil || total != 0 {
		t.Fatalf("refused requests created %d orders, %v", total, err)
	}
}

func TestV2GatewayRefusesUnverifiedEnvelopes(t *testing.T) {
	f := newGatewayFixture(t)
	base := f.requestEnvelope(t, "req-refuse", "Add a CSV export of readings.")
	for name, tc := range map[string]struct {
		mutate func(*chat.OrderIntake)
		key    ed25519.PrivateKey
		resign bool
		want   error
	}{
		"spoofed person": {func(in *chat.OrderIntake) { in.Person = "mallory"; in.TeamsUserID = "teams-mallory" }, f.requestKey, true, errV2GatewayUnregistered},
		"spoofed team":   {func(in *chat.OrderIntake) { in.Team = "platform" }, f.requestKey, true, errV2GatewayUnregistered},
		"wrong sponsor":  {func(in *chat.OrderIntake) { in.Sponsor = "requester" }, f.requestKey, true, errV2GatewayUnregistered},
		"wrong tenant":   {func(in *chat.OrderIntake) { in.TenantID = "22222222-2222-2222-2222-222222222222" }, f.requestKey, true, chat.ErrWrongTenant},
		"wrong project":  {func(in *chat.OrderIntake) { in.Project = "other" }, f.requestKey, true, chat.ErrWrongProject},
		"bad signature":  {func(in *chat.OrderIntake) { in.Text = "Add a different feature." }, f.requestKey, false, chat.ErrInvalidSignature},
		"oversized text": {func(in *chat.OrderIntake) { in.Text = strings.Repeat("a", chat.MaxOrderIntakeText+1) }, f.requestKey, true, chat.ErrMalformedAction},
		"unknown purpose": {
			func(in *chat.OrderIntake) { in.Purpose = "authorize" }, f.requestKey, true, chat.ErrWrongPurpose,
		},
	} {
		t.Run(name, func(t *testing.T) {
			in := base
			tc.mutate(&in)
			if tc.resign {
				f.signIntake(t, &in, tc.key)
			}
			if _, err := f.gateway.Submit(in); !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
		})
	}
	// A read assertion cannot be replayed as a command even when it is a
	// correctly signed inspect-purpose envelope.
	readOnly := base
	readOnly.Purpose = chat.OrderPurposeInspect
	f.signIntake(t, &readOnly, f.readKey)
	if _, err := f.gateway.Submit(readOnly); !errors.Is(err, chat.ErrReadOnlyAssertion) {
		t.Fatalf("read assertion accepted as a command: %v", err)
	}
	// An envelope signed for another purpose is refused by the wrong operation.
	order := f.createOrder(t, "req-purpose-order")
	contribution := f.contributionEnvelope(t, order.Order, 0, "owner", "c-purpose", "Add a CSV export of readings.")
	if _, err := f.gateway.Submit(contribution); !errors.Is(err, errV2GatewayWrongOperation) {
		t.Fatalf("contribution accepted as a request: %v", err)
	}
	if _, err := f.gateway.Contribute(f.requestEnvelope(t, "req-purpose", "Add a CSV export of readings.")); !errors.Is(err, errV2GatewayWrongOperation) {
		t.Fatalf("request accepted as a contribution: %v", err)
	}
	if _, total, err := f.desk.List(0, 10); err != nil || total != 1 {
		t.Fatalf("refusals changed the order set: %d, %v", total, err)
	}
}

func TestV2GatewayRetryAndDistinctAuthors(t *testing.T) {
	// AE2: two people reporting the same defect through different messages stay
	// two attributed records, while a transport retry stays one.
	f := newGatewayFixture(t)
	order := f.createOrder(t, "req-1")
	first := f.contributionEnvelope(t, order.Order, 0, "owner", "c-1", "Duplicated rows appear after a restart.")
	recorded, err := f.gateway.Contribute(first)
	if err != nil {
		t.Fatal(err)
	}
	if recorded.Outcome != "recorded" || recorded.Order != order.Order {
		t.Fatalf("unexpected contribution result: %+v", recorded)
	}
	retried, err := f.gateway.Contribute(first)
	if err != nil {
		t.Fatal(err)
	}
	if retried.Receipt != recorded.Receipt {
		t.Fatalf("retry did not recover the recorded receipt: %+v vs %+v", retried.Receipt, recorded.Receipt)
	}
	second := f.contributionEnvelope(t, order.Order, 0, "requester", "c-2", "Duplicated rows appear after a restart.")
	other, err := f.gateway.Contribute(second)
	if err != nil {
		t.Fatal(err)
	}
	loaded := f.load(t, order.Order)
	if len(loaded.Inputs) != 2 {
		t.Fatalf("contributions = %d, want 2", len(loaded.Inputs))
	}
	a, ok := loaded.Contribution(recorded.Receipt.EventID)
	if !ok || a.Author != "owner" || a.Team != "core" || a.Role != "owner" {
		t.Fatalf("first author attribution lost: %+v", a)
	}
	b, ok := loaded.Contribution(other.Receipt.EventID)
	if !ok || b.Author != "requester" || a.ID == b.ID {
		t.Fatalf("second author not distinct: %+v", b)
	}
	if a.Text != b.Text {
		t.Fatalf("similar wording was not preserved: %q vs %q", a.Text, b.Text)
	}
}

func TestV2GatewayContributionsPreserveGrantAndCandidateHistory(t *testing.T) {
	// AE9 intake side: a lost reply is one record, a stale trial comment shows
	// the prior disposition and leaves the replacement untouched.
	f := newGatewayFixture(t)
	order := f.createOrder(t, "req-1")
	grantExpiry := f.now.Add(24 * time.Hour)
	f.update(t, order.Order, "grant-1", "grant", func(o *V2Order, _ V2Event) {
		o.Expires = grantExpiry
		o.PolicyDigest = gatewayTestDigest("a")
	})
	f.publishCandidate(t, order.Order, 1, gatewayTestDigest("1"), "returned")
	f.publishCandidate(t, order.Order, 2, gatewayTestDigest("2"), "")
	f.update(t, order.Order, "trial-1", "trial", func(o *V2Order, ev V2Event) {
		if err := o.Transition(V2StageTrial, "trial started", ev); err != nil {
			t.Fatal(err)
		}
	})
	before := f.load(t, order.Order)
	if before.Stage != V2StageTrial || before.Generation != 2 || len(before.History) != 1 {
		t.Fatalf("unexpected trial state: stage=%s generation=%d history=%d", before.Stage, before.Generation, len(before.History))
	}
	general, err := f.gateway.Contribute(f.contributionEnvelope(t, order.Order, before.Revision, "owner", "c-trial", "The export header should stay lowercase."))
	if err != nil {
		t.Fatal(err)
	}
	if general.Closed || general.StaleCandidate {
		t.Fatalf("general trial contribution was displaced: %+v", general)
	}
	after := f.load(t, order.Order)
	if !after.Expires.Equal(grantExpiry) || after.PolicyDigest != gatewayTestDigest("a") {
		t.Fatalf("active grant changed: expires=%v policy=%q", after.Expires, after.PolicyDigest)
	}
	history, err := after.CandidateHistory()
	if err != nil || len(history) != 2 || history[0].Disposition != "returned" || history[1].Generation != 2 {
		t.Fatalf("candidate history lost: %+v, %v", history, err)
	}
	if after.Hold != "" {
		t.Fatalf("contribution placed a hold: %q", after.Hold)
	}
	contributions := len(after.Inputs)
	// A comment from the returned candidate shows the prior disposition and
	// does not hold or retarget the replacement.
	stale, err := f.gateway.Contribute(f.candidateEnvelope(t, order.Order, before.Revision, "owner", "c-stale", "Reorder the rows in this package.", gatewayTestDigest("1"), 1))
	if err != nil {
		t.Fatal(err)
	}
	if !stale.StaleCandidate || stale.Historical != "returned" || stale.Closed {
		t.Fatalf("stale trial comment result: %+v", stale)
	}
	if current := f.load(t, order.Order); len(current.Inputs) != contributions || current.Hold != "" || current.Generation != 2 {
		t.Fatalf("stale comment held or retargeted the replacement: %+v", current)
	}
	// A deliberate submission against the displayed generation reaches the
	// replacement, and another general comment still reaches the team.
	deliberate, err := f.gateway.Contribute(f.candidateEnvelope(t, order.Order, before.Revision, "owner", "c-new", "Reorder the rows in this package.", gatewayTestDigest("2"), 2))
	if err != nil || deliberate.StaleCandidate {
		t.Fatalf("replacement comment refused: %+v %v", deliberate, err)
	}
	general, err = f.gateway.Contribute(f.contributionEnvelope(t, order.Order, before.Revision, "requester", "c-general", "Please keep the selected date range."))
	if err != nil || general.StaleCandidate {
		t.Fatalf("general contribution refused during trial: %+v %v", general, err)
	}
	final := f.load(t, order.Order)
	if len(final.Inputs) != contributions+2 {
		t.Fatalf("final contributions = %d, want %d", len(final.Inputs), contributions+2)
	}
}

func TestV2GatewayClosedOrderReturnsRecordedOutcome(t *testing.T) {
	for _, stage := range []string{V2StageAccepted, V2StageRejected, V2StageCancelled} {
		t.Run(stage, func(t *testing.T) {
			f := newGatewayFixture(t)
			order := f.createOrder(t, "req-1")
			f.update(t, order.Order, "close-1", "close", func(o *V2Order, ev V2Event) {
				if err := o.Transition(stage, "recorded disposition", ev); err != nil {
					t.Fatal(err)
				}
			})
			envelope := f.contributionEnvelope(t, order.Order, 0, "owner", "late-1", "This arriving comment is late.")
			result, err := f.gateway.Contribute(envelope)
			if err != nil {
				t.Fatal(err)
			}
			if !result.Closed || result.Stage != stage || result.Outcome != "closed" {
				t.Fatalf("closed order result: %+v", result)
			}
			if loaded := f.load(t, order.Order); len(loaded.Inputs) != 0 || loaded.Stage != stage {
				t.Fatalf("late feedback altered the closed order: %+v", loaded)
			}
			retried, err := f.gateway.Contribute(envelope)
			if err != nil {
				t.Fatal(err)
			}
			if retried.Closed != result.Closed || retried.Stage != result.Stage || retried.Outcome != result.Outcome {
				t.Fatalf("closed retry diverged: %+v vs %+v", retried, result)
			}
		})
	}
	// A returned order is not closed: it is waiting for the replacement and
	// still accepts feedback.
	f := newGatewayFixture(t)
	order := f.createOrder(t, "req-returned")
	f.update(t, order.Order, "return-1", "return", func(o *V2Order, ev V2Event) {
		if err := o.Transition(V2StageReturned, "returned for correction", ev); err != nil {
			t.Fatal(err)
		}
	})
	result, err := f.gateway.Contribute(f.contributionEnvelope(t, order.Order, 0, "owner", "after-return", "Keep the CSV quoting rule."))
	if err != nil || result.Closed {
		t.Fatalf("returned order refused feedback: %+v %v", result, err)
	}
}

func TestV2GatewayContributionsAcrossStagesPreserveState(t *testing.T) {
	for _, stage := range []string{
		V2StageDraft, V2StageScopeReview, V2StageApproved, V2StageRunning,
		V2StageHeld, V2StageVerified, V2StageTrial, V2StageReview, V2StageReturned,
	} {
		t.Run(stage, func(t *testing.T) {
			f := newGatewayFixture(t)
			order := f.createOrder(t, "req-stage")
			grantExpiry := f.now.Add(48 * time.Hour)
			f.update(t, order.Order, "grant-1", "grant", func(o *V2Order, _ V2Event) {
				o.Expires = grantExpiry
			})
			f.publishCandidate(t, order.Order, 1, gatewayTestDigest("3"), "")
			f.update(t, order.Order, "stage-1", "stage", func(o *V2Order, ev V2Event) {
				if err := o.Transition(stage, "test stage", ev); err != nil {
					t.Fatal(err)
				}
			})
			result, err := f.gateway.Contribute(f.contributionEnvelope(t, order.Order, 0, "owner", "c-stage", "Keep the selected date range."))
			if err != nil || result.Closed {
				t.Fatalf("contribution during %s: %+v %v", stage, result, err)
			}
			loaded := f.load(t, order.Order)
			if loaded.Stage != stage || !loaded.Expires.Equal(grantExpiry) {
				t.Fatalf("contribution changed stage or grant: stage=%s expires=%v", loaded.Stage, loaded.Expires)
			}
			if len(loaded.History) != 1 {
				t.Fatalf("contribution rewrote order history: %+v", loaded.History)
			}
			if current, ok, err := loaded.CurrentCandidate(); err != nil || !ok || current.Digest != gatewayTestDigest("3") {
				t.Fatalf("contribution lost candidate history: %+v %v %v", current, ok, err)
			}
		})
	}
}

func TestV2GatewayTeamImportKeepsTeamAuthorship(t *testing.T) {
	f := newGatewayFixture(t)
	order := f.createOrder(t, "req-1")
	input := forge.TeamInput{
		Order: order.Order, Project: f.desk.Project(), Team: "core", Source: "contract",
		Owner: "owner", Requester: "requester", Sponsor: "sponsor", Classification: "private",
		Revision: 1, SignedAt: f.now,
		Statements: []forge.Statement{{ID: "reading", Text: "Store one reading per event.", Mandatory: true}},
	}
	if err := input.Sign(f.teamKey); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	result, err := f.gateway.SubmitTeam(order.Order, raw)
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != "team-recorded" || len(result.Missing) != 0 {
		t.Fatalf("unexpected team import result: %+v", result)
	}
	loaded := f.load(t, order.Order)
	if len(loaded.Inputs) != 1 {
		t.Fatalf("team contributions = %d, want 1", len(loaded.Inputs))
	}
	contribution := loaded.Inputs[result.Receipt.EventID]
	if contribution.Author != "team:core" || contribution.Team != "core" || contribution.Role != "team" {
		t.Fatalf("team statement invented a personal author: %+v", contribution)
	}
	if !strings.Contains(contribution.Text, input.Statements[0].Text) {
		t.Fatalf("team statement text lost: %q", contribution.Text)
	}
	request, ok, err := loaded.Request()
	if err != nil || !ok || request.Author != "requester" {
		t.Fatalf("original request attribution changed: %+v %v", request, err)
	}
	// The same signed export retried after a lost response is one record.
	retried, err := f.gateway.SubmitTeam(order.Order, raw)
	if err != nil {
		t.Fatal(err)
	}
	if retried.Receipt != result.Receipt {
		t.Fatalf("team retry diverged: %+v vs %+v", retried.Receipt, result.Receipt)
	}
	if len(f.load(t, order.Order).Inputs) != 1 {
		t.Fatal("team retry created a second contribution")
	}
	// Different bytes under the same signed revision are refused, not merged.
	input.Statements[0].Text = "Store every reading."
	tampered, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.gateway.SubmitTeam(order.Order, tampered); err == nil {
		t.Fatal("tampered team export was accepted")
	}
}

func TestV2GatewayInspectIsRoleFilteredAndReloads(t *testing.T) {
	f := newGatewayFixture(t)
	order := f.createOrder(t, "req-1")
	f.publishCandidate(t, order.Order, 1, gatewayTestDigest("1"), "")
	loaded := f.load(t, order.Order)
	reader, err := f.gateway.Inspect(f.assertion(t, loaded, "reader"))
	if err != nil {
		t.Fatal(err)
	}
	if reader.Reload || reader.Order != loaded.ID || reader.Stage != loaded.Stage || reader.Head == "" {
		t.Fatalf("unexpected reader view: %+v", reader)
	}
	if reader.Candidate != nil {
		t.Fatalf("reader received trial-only candidate state: %+v", reader.Candidate)
	}
	contributor, err := f.gateway.Inspect(f.assertion(t, loaded, "contributor"))
	if err != nil {
		t.Fatal(err)
	}
	if contributor.Candidate == nil || contributor.Candidate.Digest != gatewayTestDigest("1") {
		t.Fatalf("contributor lost candidate context: %+v", contributor.Candidate)
	}
	// An assertion for an older head asks the reader to reload rather than
	// presenting a stale projection as current.
	stale := f.assertion(t, loaded, "reader")
	stale.Head = gatewayTestDigest("f")
	if err = chat.SignOrderReadAssertion(&stale, f.readKey); err != nil {
		t.Fatal(err)
	}
	reload, err := f.gateway.Inspect(stale)
	if err != nil {
		t.Fatal(err)
	}
	if !reload.Reload {
		t.Fatalf("stale head was not flagged for reload: %+v", reload)
	}
	// A read assertion cannot be stretched into another role, tenant or key.
	for name, tc := range map[string]struct {
		mutate func(*chat.OrderReadAssertion)
		key    ed25519.PrivateKey
		want   error
	}{
		"other tenant": {func(a *chat.OrderReadAssertion) { a.TenantID = "22222222-2222-2222-2222-222222222222" }, f.readKey, chat.ErrWrongTenant},
		"command key":  {func(*chat.OrderReadAssertion) {}, f.requestKey, chat.ErrInvalidSignature},
		"claimed role": {func(a *chat.OrderReadAssertion) { a.Role = "owner" }, f.readKey, errV2GatewayUnregistered},
	} {
		t.Run(name, func(t *testing.T) {
			assertion := f.assertion(t, loaded, "reader")
			tc.mutate(&assertion)
			if err := chat.SignOrderReadAssertion(&assertion, tc.key); err != nil {
				t.Fatal(err)
			}
			if _, err := f.gateway.Inspect(assertion); !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
		})
	}
}

func TestV2GatewaySocketExchange(t *testing.T) {
	f := newGatewayFixture(t)
	dir, err := os.MkdirTemp("", "v2gateway")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "gateway.sock")
	restore := setOrderGatewayPeerCheck(func(net.Conn) error { return nil })
	defer restore()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.gateway.Serve(ctx, socket) }()
	waitForGatewaySocket(t, socket)

	request := f.requestEnvelope(t, "req-socket", "Add a CSV export of readings for the selected site.")
	result, err := SubmitV2Gateway(ctx, socket, request)
	if err != nil {
		t.Fatal(err)
	}
	if result.Order == "" {
		t.Fatalf("socket create returned no order: %+v", result)
	}
	contribution := f.contributionEnvelope(t, result.Order, 0, "owner", "c-socket", "Duplicated rows appear after a restart.")
	recorded, err := ContributeV2Gateway(ctx, socket, contribution)
	if err != nil || recorded.Outcome != "recorded" {
		t.Fatalf("socket contribution: %+v %v", recorded, err)
	}
	loaded := f.load(t, result.Order)
	view, err := InspectV2Gateway(ctx, socket, f.assertion(t, loaded, "contributor"))
	if err != nil || view.Order != result.Order || view.Contributions != 1 {
		t.Fatalf("socket inspect: %+v %v", view, err)
	}
	// A purpose mismatch is classified without exposing which byte failed.
	mismatch, err := CallV2Gateway(ctx, socket, V2GatewayRequest{Version: V2GatewayVersion, Operation: V2GatewaySubmit, Intake: &contribution})
	if err != nil || mismatch.OK || mismatch.Error != "wrong-purpose" {
		t.Fatalf("purpose mismatch response: %+v %v", mismatch, err)
	}
	readOnly := f.requestEnvelope(t, "req-readonly", "Add a CSV export of readings.")
	readOnly.Purpose = chat.OrderPurposeInspect
	f.signIntake(t, &readOnly, f.readKey)
	refused, err := CallV2Gateway(ctx, socket, V2GatewayRequest{Version: V2GatewayVersion, Operation: V2GatewaySubmit, Intake: &readOnly})
	if err != nil || refused.OK || refused.Error != "read-only-assertion" {
		t.Fatalf("read assertion response: %+v %v", refused, err)
	}
	// Oversized frames are refused before any content is read.
	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Write([]byte{0x00, 0x30, 0x00, 0x00}); err != nil {
		t.Fatal(err)
	}
	var oversized V2GatewayResponse
	if err = readV2GatewayFrame(conn, &oversized); err != nil || oversized.Error != "malformed" {
		t.Fatalf("oversized frame response: %+v %v", oversized, err)
	}
	conn.Close()
	// A refused peer is closed before any frame is read.
	restoreDeny := setOrderGatewayPeerCheck(func(net.Conn) error { return errV2GatewayPeer })
	if _, err = SubmitV2Gateway(ctx, socket, f.requestEnvelope(t, "req-denied", "Add a CSV export of readings.")); err == nil {
		t.Fatal("unsafe peer was accepted")
	}
	restoreDeny()
	cancel()
	if serveErr := <-done; serveErr != nil {
		t.Fatalf("gateway serve error: %v", serveErr)
	}
	if _, err = os.Stat(socket); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("gateway socket was not removed: %v", err)
	}
}

func waitForGatewaySocket(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("gateway socket was not created")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestV2GatewayConcurrentContributions(t *testing.T) {
	f := newGatewayFixture(t)
	order := f.createOrder(t, "req-1")
	type contribution struct {
		person, teams, requestID string
	}
	inputs := []contribution{
		{"owner", "teams-owner", "c-owner-1"},
		{"requester", "teams-requester", "c-requester-1"},
		{"sponsor", "teams-sponsor", "c-sponsor-1"},
		{"owner", "teams-owner", "c-owner-2"},
		{"requester", "teams-requester", "c-requester-2"},
	}
	envelopes := make([]chat.OrderIntake, 0, len(inputs))
	for _, input := range inputs {
		envelopes = append(envelopes, f.contributionEnvelope(t, order.Order, 0, input.person, input.requestID, "Duplicated rows appear after a restart."))
	}
	var pending sync.WaitGroup
	errs := make(chan error, len(inputs))
	for _, envelope := range envelopes {
		pending.Add(1)
		go func(envelope chat.OrderIntake) {
			defer pending.Done()
			if _, err := f.gateway.Contribute(envelope); err != nil {
				errs <- err
			}
		}(envelope)
	}
	pending.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent contribution failed: %v", err)
	}
	if loaded := f.load(t, order.Order); len(loaded.Inputs) != len(inputs) {
		t.Fatalf("concurrent contributions = %d, want %d", len(loaded.Inputs), len(inputs))
	}
}

func TestV2GatewayDrainServesRecordedRequestRetry(t *testing.T) {
	f := newGatewayFixture(t)
	in := f.requestEnvelope(t, "req-drain", "Add a CSV export of readings for the selected site and date range.")
	created, err := f.gateway.Submit(in)
	if err != nil {
		t.Fatal(err)
	}
	f.desk.cfg.Orders.V2Mode = V2Drain
	retried, err := f.gateway.Submit(in)
	if err != nil {
		t.Fatalf("drain refused a recorded request retry: %v", err)
	}
	if retried.Order != created.Order || retried.Receipt != created.Receipt || retried.Outcome != created.Outcome || retried.Stage != created.Stage || retried.Revision != created.Revision {
		t.Fatalf("drain retry diverged: %+v vs %+v", retried, created)
	}
	changed := in
	changed.Text = "Add a different CSV export."
	f.signIntake(t, &changed, f.requestKey)
	if _, err = f.gateway.Submit(changed); !errors.Is(err, errV2Conflict) {
		t.Fatalf("differing bytes under a recorded request ID during drain: %v", err)
	}
	if _, err = f.gateway.Submit(f.requestEnvelope(t, "req-new-drain", "Add an audit log export of readings.")); !errors.Is(err, errV2GatewayDrain) {
		t.Fatalf("genuinely new request during drain: %v", err)
	}
	if _, total, err := f.desk.List(0, 10); err != nil || total != 1 {
		t.Fatalf("drain changed the order set: %d, %v", total, err)
	}
}

// ── U2 coordinator private command socket ───────────────────────────────────

func v2CommandSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "esf-cmd-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(real, 0700); err != nil {
		t.Fatal(err)
	}
	return real
}

func TestV2CommandSocketConfigValidation(t *testing.T) {
	cfg, _ := v2WorkerStartupFixture(t)
	dir := v2CommandSocketDir(t)
	cfg.Orders.V2CommandSocket = filepath.Join(dir, "command.sock")
	if err := cfg.ValidateV2Activation(); err != nil {
		t.Fatalf("valid V2 command socket rejected by activation: %v", err)
	}
	if err := cfg.ValidateV2Worker(V2RoleCoordinator); err != nil {
		t.Fatalf("valid V2 command socket rejected by worker validation: %v", err)
	}
	// Empty keeps the existing coordinator startup behavior.
	empty := cfg
	empty.Orders.V2CommandSocket = ""
	if err := empty.ValidateV2Worker(V2RoleCoordinator); err != nil {
		t.Fatalf("empty command socket rejected: %v", err)
	}
	publicDir := v2CommandSocketDir(t)
	if err := os.Chmod(publicDir, 0755); err != nil {
		t.Fatal(err)
	}
	linkRoot := v2CommandSocketDir(t)
	linkDir := filepath.Join(linkRoot, "link")
	if err := os.Symlink(dir, linkDir); err != nil {
		t.Fatal(err)
	}
	existingDir := v2CommandSocketDir(t)
	existing := filepath.Join(existingDir, "command.sock")
	if err := os.WriteFile(existing, []byte("stale"), 0600); err != nil {
		t.Fatal(err)
	}
	for name, socket := range map[string]string{
		"relative":       "relative/command.sock",
		"non-canonical":  dir + "/./command.sock",
		"public dir":     filepath.Join(publicDir, "command.sock"),
		"symlink dir":    filepath.Join(linkDir, "command.sock"),
		"missing dir":    filepath.Join(dir, "missing", "command.sock"),
		"existing path":  existing,
		"trailing slash": filepath.Join(dir, "command.sock") + "/",
	} {
		bad := cfg
		bad.Orders.V2CommandSocket = socket
		if err := bad.ValidateV2Activation(); err == nil || !strings.Contains(err.Error(), "V2 command socket") {
			t.Fatalf("%s: command socket validation = %v", name, err)
		}
		if err := bad.ValidateV2Worker(V2RoleCoordinator); err == nil || !strings.Contains(err.Error(), "V2 command socket") {
			t.Fatalf("%s: worker validation = %v", name, err)
		}
	}
}

func TestV2CoordinatorCommandSocketValidationFailsBeforePoller(t *testing.T) {
	cfg, _ := v2WorkerStartupFixture(t)
	cfg.Orders.V2CommandSocket = "/relative/command.sock"
	service := &workerService{}
	cfg.Temporal.HostPort = service.listen(t)
	err := RunV2OrderWorker(t.Context(), cfg, V2RoleCoordinator)
	if err == nil || !strings.Contains(err.Error(), "V2 command socket") {
		t.Fatalf("RunV2OrderWorker with invalid command socket = %v", err)
	}
	select {
	case poll := <-service.polls:
		t.Fatalf("poller registered before command socket validation: %s", poll)
	default:
	}
}

func TestV2CoordinatorWorkerServesCommandSocket(t *testing.T) {
	cfg, _ := v2WorkerStartupFixture(t)
	desk, err := OpenV2OrderDesk(cfg, true)
	if err != nil {
		t.Fatalf("open V2 desk: %v", err)
	}
	project := desk.Project()
	requestPub, requestKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	contributePub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	readPub, readKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	proofPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	policy := desk.Policy()
	policy.Approvals = OrderApprovals{
		Tenant: gatewayTenant, ProofKey: proofPub, ProofKeyMode: ProofKeyModeDedicated,
		People: map[string]OrderPerson{
			"owner":     {Teams: "teams-owner", GitHub: "owner-gh", Roles: []string{"owner"}},
			"requester": {Teams: "teams-requester", GitHub: "requester-gh", Roles: []string{"requester"}},
			"sponsor":   {Teams: "teams-sponsor", GitHub: "sponsor-gh", Roles: []string{"sponsor"}},
		},
	}
	policy.V2IntakeKeys = map[string][]byte{
		string(chat.OrderPurposeRequest):    requestPub,
		string(chat.OrderPurposeContribute): contributePub,
		string(chat.OrderPurposeInspect):    readPub,
	}
	if err = os.WriteFile(cfg.Orders.PolicyFile, orderJSON(policy), 0600); err != nil {
		t.Fatal(err)
	}
	dir := v2CommandSocketDir(t)
	socket := filepath.Join(dir, "command.sock")
	cfg.Orders.V2CommandSocket = socket
	service := &workerService{}
	cfg.Temporal.HostPort = service.listen(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- RunV2OrderWorker(ctx, cfg, V2RoleCoordinator) }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, statErr := os.Stat(socket); statErr == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("coordinator stopped before command socket: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("gateway socket was not created")
		}
		time.Sleep(5 * time.Millisecond)
	}
	pollDeadline := time.After(5 * time.Second)
	polled := false
	for !polled {
		select {
		case poll := <-service.polls:
			if strings.Contains(poll, "orders-v2-execution") || strings.Contains(poll, "orders-v2-verification") {
				t.Fatalf("coordinator polled another role queue: %s", poll)
			}
			if strings.HasSuffix(poll, "/orders-v2") {
				polled = true
			}
		case err := <-done:
			t.Fatalf("coordinator stopped before polling: %v", err)
		case <-pollDeadline:
			cancel()
			t.Fatal("coordinator did not register a poller")
		}
	}

	now := time.Now().UTC()
	intake := chat.OrderIntake{
		Version: chat.OrderIntakeVersion, Purpose: chat.OrderPurposeRequest, Project: project,
		TenantID: gatewayTenant, Person: "requester", TeamsUserID: "teams-requester",
		AccountType: chat.AccountTypeUser, ConversationID: "conv", Team: "core", Sponsor: "sponsor",
		RequestID: "req-command-socket", MessageID: "msg-command-socket",
		Text: "Add a CSV export of readings for the selected site and date range.", IssuedAt: now,
	}
	if err = chat.SignOrderIntake(&intake, requestKey); err != nil {
		t.Fatal(err)
	}
	result, err := SubmitV2Gateway(ctx, socket, intake)
	if err != nil {
		t.Fatalf("command socket submit: %v", err)
	}
	if result.Order == "" || result.Stage != V2StageIntake || result.Outcome != "created" {
		t.Fatalf("command socket submit result = %+v", result)
	}
	order, _, err := desk.Load(result.Order)
	if err != nil {
		t.Fatalf("command socket order not recorded: %v", err)
	}
	_, head, err := desk.journal.head(result.Order)
	if err != nil {
		t.Fatal(err)
	}
	assertion := chat.OrderReadAssertion{
		Version: chat.OrderReadVersion, Purpose: chat.OrderPurposeInspect, Project: project,
		TenantID: gatewayTenant, Person: "requester", TeamsUserID: "teams-requester",
		ConversationID: "conv", Team: "core", Role: "reader", Order: result.Order,
		Revision: order.Revision, Generation: order.Generation, Head: head,
		IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}
	if err = chat.SignOrderReadAssertion(&assertion, readKey); err != nil {
		t.Fatal(err)
	}
	view, err := InspectV2Gateway(ctx, socket, assertion)
	if err != nil {
		t.Fatalf("command socket inspect: %v", err)
	}
	if view.Order != result.Order || view.Head != head || view.Person != "requester" || view.Role != "reader" {
		t.Fatalf("command socket inspect view = %+v", view)
	}

	// A peer outside the service credential check is refused before any frame.
	restore := setOrderGatewayPeerCheck(func(net.Conn) error { return errV2GatewayPeer })
	denied := intake
	denied.RequestID = "req-denied-peer"
	denied.MessageID = "msg-denied-peer"
	if err = chat.SignOrderIntake(&denied, requestKey); err != nil {
		t.Fatal(err)
	}
	if _, err = SubmitV2Gateway(ctx, socket, denied); err == nil {
		t.Fatal("unrelated peer was accepted by the coordinator command socket")
	}
	restore()
	// An unsigned assertion is refused: the command socket authenticates
	// gateway signatures, never human sessions.
	unsigned := assertion
	unsigned.Signature = ""
	response, err := CallV2Gateway(ctx, socket, V2GatewayRequest{
		Version: V2GatewayVersion, Operation: V2GatewayInspect, Read: &unsigned,
	})
	if err != nil || response.OK || response.Error == "" {
		t.Fatalf("unsigned command socket inspect = %+v, %v", response, err)
	}
	if _, total, listErr := desk.List(0, 10); listErr != nil || total != 1 {
		t.Fatalf("command socket created an extra order: total=%d err=%v", total, listErr)
	}

	// Shutdown removes the socket and drains the worker.
	service.checkStopped(t, cancel, done)
	if _, err = os.Stat(socket); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("command socket was not removed on shutdown: %v", err)
	}
}
