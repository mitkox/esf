package chat

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/identity"
	"github.com/mitkox/esf/internal/tomlx"
)

type capturedRequest struct {
	Method        string
	Path          string
	Authorization string
	ContentType   string
	Body          []byte
}

type teamsFixture struct {
	t        *testing.T
	dir      string
	cfg      TeamsConfig
	adapter  *Teams
	now      time.Time
	server   *httptest.Server
	mu       sync.Mutex
	captured []capturedRequest
	status   int
	response string
}

func newTeamsFixture(t *testing.T) *teamsFixture {
	t.Helper()
	f := &teamsFixture{
		t:        t,
		now:      fixedIssuedAt.Add(time.Minute),
		status:   http.StatusOK,
		response: `{"id":"activity-1"}`,
		dir:      t.TempDir(),
	}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, maxActionBodyBytes+1))
		f.mu.Lock()
		f.captured = append(f.captured, capturedRequest{
			Method:        r.Method,
			Path:          r.URL.Path,
			Authorization: r.Header.Get("Authorization"),
			ContentType:   r.Header.Get("Content-Type"),
			Body:          body,
		})
		status, response := f.status, f.response
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, response)
	}))
	t.Cleanup(f.server.Close)

	f.cfg = TeamsConfig{
		Enabled:               true,
		TenantID:              testTenant,
		AppID:                 testAppID,
		Endpoint:              f.server.URL,
		CredentialFile:        writeTestFile(t, f.dir, "bot-credential", testBotToken+"\n", 0o600),
		InboundCredentialFile: writeTestFile(t, f.dir, "ingress-credential", testIngressToken+"\n", 0o600),
		SigningKeyFile:        writeTestFile(t, f.dir, "signing-key", testSigningSecret+"\n", 0o600),
		LinksFile:             writeTestFile(t, f.dir, "links.json", linkFileJSON(UserLink{TenantID: testTenant, UserID: testUserID, UserPrincipalName: "octocat@example.test", GitHubLogin: testGitHubLogin}), 0o600),
		ReplayWindow:          tomlx.FromStd(DefaultReplayWindow),
		CardExpiry:            tomlx.FromStd(DefaultCardExpiry),
		NonceStoreDir:         f.dir + "/nonces",
	}
	adapter, err := NewTeams(f.cfg)
	if err != nil {
		t.Fatalf("new teams adapter: %v", err)
	}
	adapter.now = func() time.Time { return f.now }
	f.adapter = adapter
	return f
}

// rebuild replaces the adapter with one built from a mutated copy of the
// fixture configuration.
func (f *teamsFixture) rebuild(mutate func(*TeamsConfig)) {
	f.t.Helper()
	cfg := f.cfg
	mutate(&cfg)
	adapter, err := NewTeams(cfg)
	if err != nil {
		f.t.Fatalf("rebuild teams adapter: %v", err)
	}
	adapter.now = func() time.Time { return f.now }
	f.cfg = cfg
	f.adapter = adapter
}

func (f *teamsFixture) requests() []capturedRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]capturedRequest(nil), f.captured...)
}

// signedAction builds one card action signed with the fixture key.
func (f *teamsFixture) signedAction(mutate func(*CardAction)) CardAction {
	f.t.Helper()
	action := CardAction{
		Version:   ActionVersion,
		Binding:   fixedBinding(),
		Decision:  DecisionApprove,
		Nonce:     fixedNonce,
		IssuedAt:  f.now.Add(-time.Minute),
		ExpiresAt: f.now.Add(55 * time.Minute),
	}
	if mutate != nil {
		mutate(&action)
	}
	signature, err := SignAction([]byte(testSigningSecret), action)
	if err != nil {
		f.t.Fatalf("sign card action: %v", err)
	}
	action.Signature = signature
	return action
}

func inboundEnvelope(action CardAction) inboundActionEnvelope {
	return inboundActionEnvelope{
		Type:     "card_action",
		TenantID: testTenant,
		From: inboundActor{
			ID:                testUserID,
			Name:              "Octo Cat",
			UserPrincipalName: "octocat@example.test",
			AccountType:       "User",
		},
		Conversation: inboundConversation{ID: "conversation-1"},
		MessageID:    "message-1",
		Action:       inboundAction{Verb: string(action.Decision), Data: action},
	}
}

func (f *teamsFixture) request(action CardAction, mutate func(*inboundActionEnvelope)) *http.Request {
	f.t.Helper()
	envelope := inboundEnvelope(action)
	if mutate != nil {
		mutate(&envelope)
	}
	body, err := json.Marshal(envelope)
	if err != nil {
		f.t.Fatalf("encode envelope: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/chat/teams/action", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+testIngressToken)
	return req
}

func (f *teamsFixture) rawRequest(body []byte) *http.Request {
	f.t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/chat/teams/action", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+testIngressToken)
	return req
}

func (f *teamsFixture) verify(action CardAction, expected Binding, mutate func(*inboundActionEnvelope)) (VerifiedDecision, error) {
	f.t.Helper()
	return f.adapter.VerifyAction(f.request(action, mutate), expected)
}

// ── Send ────────────────────────────────────────────────────────────────────

type decodedCardEnvelope struct {
	Type        string `json:"type"`
	Attachments []struct {
		ContentType string `json:"contentType"`
		Content     struct {
			Schema  string `json:"$schema"`
			Type    string `json:"type"`
			Version string `json:"version"`
			Body    []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"body"`
			Actions []struct {
				Type  string     `json:"type"`
				Title string     `json:"title"`
				Data  CardAction `json:"data"`
			} `json:"actions"`
		} `json:"content"`
	} `json:"attachments"`
}

func TestTeamsSendApprovalRequestPublishesSignedCard(t *testing.T) {
	f := newTeamsFixture(t)
	request := ApprovalRequest{
		Binding:        fixedBinding(),
		ConversationID: "conversation-1",
		Summary:        "Change change-001 is ready for human approval",
	}
	sent, err := f.adapter.SendApprovalRequest(context.Background(), request)
	if err != nil {
		t.Fatalf("send approval request: %v", err)
	}
	if sent.Channel != ChannelTeams {
		t.Fatalf("sent channel = %q, want %q", sent.Channel, ChannelTeams)
	}
	if sent.ConversationID != "conversation-1" {
		t.Fatalf("sent conversation = %q", sent.ConversationID)
	}
	if sent.MessageID != "activity-1" {
		t.Fatalf("sent message id = %q, want activity-1", sent.MessageID)
	}
	if sent.Nonce == "" || !validNonce(sent.Nonce) {
		t.Fatalf("sent nonce = %q, want a generated nonce", sent.Nonce)
	}
	if !sent.IssuedAt.Equal(f.now) {
		t.Fatalf("sent issued at = %v, want %v", sent.IssuedAt, f.now)
	}
	if !sent.ExpiresAt.Equal(f.now.Add(DefaultCardExpiry)) {
		t.Fatalf("sent expires at = %v, want %v", sent.ExpiresAt, f.now.Add(DefaultCardExpiry))
	}

	requests := f.requests()
	if len(requests) != 1 {
		t.Fatalf("provider received %d requests, want 1", len(requests))
	}
	got := requests[0]
	if got.Method != http.MethodPost {
		t.Fatalf("method = %s, want POST", got.Method)
	}
	if got.Path != "/v3/conversations/conversation-1/activities" {
		t.Fatalf("path = %q", got.Path)
	}
	if got.Authorization != "Bearer "+testBotToken {
		t.Fatalf("authorization = %q, want the configured bot credential", got.Authorization)
	}
	if !strings.HasPrefix(got.ContentType, "application/json") {
		t.Fatalf("content type = %q", got.ContentType)
	}
	for _, secret := range []string{testBotToken, testSigningSecret, testIngressToken} {
		if strings.Contains(string(got.Body), secret) {
			t.Fatalf("card body leaked secret material %q", secret)
		}
	}

	var card decodedCardEnvelope
	if err := json.Unmarshal(got.Body, &card); err != nil {
		t.Fatalf("decode card: %v\nbody: %s", err, got.Body)
	}
	if card.Type != "message" || len(card.Attachments) != 1 {
		t.Fatalf("card envelope = %+v", card)
	}
	attachment := card.Attachments[0]
	if attachment.ContentType != "application/vnd.microsoft.card.adaptive" {
		t.Fatalf("attachment content type = %q", attachment.ContentType)
	}
	if attachment.Content.Type != "AdaptiveCard" || attachment.Content.Version == "" {
		t.Fatalf("adaptive card content = %+v", attachment.Content)
	}
	if len(attachment.Content.Actions) != 2 {
		t.Fatalf("card actions = %d, want approve and reject", len(attachment.Content.Actions))
	}
	wanted := map[Decision]string{DecisionApprove: "Approve", DecisionReject: "Reject"}
	for _, action := range attachment.Content.Actions {
		if action.Type != "Action.Submit" {
			t.Fatalf("action type = %q, want Action.Submit", action.Type)
		}
		if action.Title != wanted[action.Data.Decision] {
			t.Fatalf("action title = %q for decision %q", action.Title, action.Data.Decision)
		}
		if action.Data.Binding != fixedBinding() {
			t.Fatalf("action binding = %+v, want %+v", action.Data.Binding, fixedBinding())
		}
		if action.Data.Nonce != sent.Nonce {
			t.Fatalf("action nonce = %q, want %q", action.Data.Nonce, sent.Nonce)
		}
		if !VerifyActionSignature([]byte(testSigningSecret), action.Data, action.Data.Signature) {
			t.Fatalf("action %q signature does not verify", action.Data.Decision)
		}
	}
}

func TestTeamsSendRefusesIncompleteBindingBeforeDispatch(t *testing.T) {
	f := newTeamsFixture(t)
	binding := fixedBinding()
	binding.ArtifactDigest = ""
	_, err := f.adapter.SendApprovalRequest(context.Background(), ApprovalRequest{Binding: binding, ConversationID: "conversation-1"})
	if err == nil {
		t.Fatal("incomplete binding must be refused")
	}
	if got := len(f.requests()); got != 0 {
		t.Fatalf("provider received %d requests for a refused binding", got)
	}
	if _, err := f.adapter.SendApprovalRequest(context.Background(), ApprovalRequest{Binding: fixedBinding(), ConversationID: " "}); err == nil {
		t.Fatal("blank conversation id must be refused")
	}
}

func TestTeamsSendCallerNonceAndExpiry(t *testing.T) {
	f := newTeamsFixture(t)
	expiry := f.now.Add(30 * time.Minute)
	sent, err := f.adapter.SendApprovalRequest(context.Background(), ApprovalRequest{
		Binding:        fixedBinding(),
		ConversationID: "conversation-1",
		Nonce:          "caller-nonce-0123456789",
		ExpiresAt:      expiry,
	})
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if sent.Nonce != "caller-nonce-0123456789" {
		t.Fatalf("sent nonce = %q", sent.Nonce)
	}
	if !sent.ExpiresAt.Equal(expiry) {
		t.Fatalf("sent expiry = %v, want %v", sent.ExpiresAt, expiry)
	}
	if _, err := f.adapter.SendApprovalRequest(context.Background(), ApprovalRequest{
		Binding:        fixedBinding(),
		ConversationID: "conversation-1",
		ExpiresAt:      f.now.Add(2 * DefaultCardExpiry),
	}); err == nil {
		t.Fatal("expiry beyond the configured card expiry must be refused")
	}
	if _, err := f.adapter.SendApprovalRequest(context.Background(), ApprovalRequest{
		Binding:        fixedBinding(),
		ConversationID: "conversation-1",
		ExpiresAt:      f.now.Add(-time.Minute),
	}); err == nil {
		t.Fatal("past expiry must be refused")
	}
}

func TestTeamsSendProviderFailureRedactsCredentials(t *testing.T) {
	f := newTeamsFixture(t)
	f.status = http.StatusInternalServerError
	f.response = `{"error":"echo ` + testBotToken + ` and ` + testSigningSecret + `"}`
	_, err := f.adapter.SendApprovalRequest(context.Background(), ApprovalRequest{Binding: fixedBinding(), ConversationID: "conversation-1"})
	if err == nil {
		t.Fatal("provider failure must be returned")
	}
	var statusError *HTTPStatusError
	if !errors.As(err, &statusError) || statusError.StatusCode != http.StatusInternalServerError {
		t.Fatalf("error = %v, want HTTPStatusError with 500", err)
	}
	for _, secret := range []string{testBotToken, testSigningSecret, testIngressToken} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("send error leaked secret material: %v", err)
		}
	}
}

func TestTeamsSendRetryableStatusIsClassifiable(t *testing.T) {
	f := newTeamsFixture(t)
	f.status = http.StatusTooManyRequests
	f.response = `{"error":"slow down"}`
	_, err := f.adapter.SendApprovalRequest(context.Background(), ApprovalRequest{Binding: fixedBinding(), ConversationID: "conversation-1"})
	var statusError *HTTPStatusError
	if !errors.As(err, &statusError) || statusError.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("error = %v, want HTTPStatusError with 429", err)
	}
}

func TestTeamsSendRefusesRedirect(t *testing.T) {
	f := newTeamsFixture(t)
	var redirected atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	redirect := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusTemporaryRedirect))
	defer redirect.Close()
	f.rebuild(func(cfg *TeamsConfig) { cfg.Endpoint = redirect.URL })

	if _, err := f.adapter.SendApprovalRequest(context.Background(), ApprovalRequest{Binding: fixedBinding(), ConversationID: "conversation-1"}); err == nil {
		t.Fatal("a provider redirect must not be followed")
	}
	if redirected.Load() {
		t.Fatal("the credential-bearing request reached the redirect target")
	}
}

func TestTeamsSendCapabilityDisabled(t *testing.T) {
	f := newTeamsFixture(t)
	f.rebuild(func(cfg *TeamsConfig) {
		cfg.Capabilities = &CapabilitiesConfig{SendApprovalRequest: false, ReadDecision: true, VerifyCardAction: true}
		cfg.Endpoint = ""
		cfg.CredentialFile = ""
	})
	if _, err := f.adapter.SendApprovalRequest(context.Background(), ApprovalRequest{Binding: fixedBinding(), ConversationID: "conversation-1"}); !errors.Is(err, ErrCapabilityUnavailable) {
		t.Fatalf("send with capability disabled: want ErrCapabilityUnavailable, got %v", err)
	}
}

// ── Verify ──────────────────────────────────────────────────────────────────

func TestTeamsVerifyAcceptsLinkedHumanApproval(t *testing.T) {
	f := newTeamsFixture(t)
	action := f.signedAction(nil)
	decision, err := f.verify(action, fixedBinding(), nil)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if decision.Channel != ChannelTeams {
		t.Fatalf("channel = %q", decision.Channel)
	}
	if decision.Decision != DecisionApprove {
		t.Fatalf("decision = %q", decision.Decision)
	}
	if decision.Binding != fixedBinding() {
		t.Fatalf("binding = %+v", decision.Binding)
	}
	if decision.Nonce != fixedNonce {
		t.Fatalf("nonce = %q", decision.Nonce)
	}
	wantActor := identity.Actor{ID: testGitHubLogin, Source: identity.SourceForge, Verified: true}
	if decision.Actor != wantActor {
		t.Fatalf("actor = %+v, want %+v", decision.Actor, wantActor)
	}
	if !decision.Actor.HumanApprovalEligible() {
		t.Fatal("verified linked actor must be human-approval eligible")
	}
	if decision.AccountType != AccountTypeUser {
		t.Fatalf("account type = %q, want %q", decision.AccountType, AccountTypeUser)
	}
	if decision.RepositoryPermissionVerified {
		t.Fatal("the chat adapter must not claim it verified forge repository permission")
	}
	if decision.TeamsTenantID != testTenant || decision.TeamsUserID != testUserID {
		t.Fatalf("Teams identity = %+v", decision)
	}
	if decision.ConversationID != "conversation-1" || decision.MessageID != "message-1" {
		t.Fatalf("conversation facts = %+v", decision)
	}
	if !decision.VerifiedAt.Equal(f.now) {
		t.Fatalf("verified at = %v, want %v", decision.VerifiedAt, f.now)
	}
}

func TestTeamsVerifyAcceptsRejectFromLinkedHuman(t *testing.T) {
	f := newTeamsFixture(t)
	action := f.signedAction(func(a *CardAction) { a.Decision = DecisionReject })
	decision, err := f.verify(action, fixedBinding(), nil)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if decision.Decision != DecisionReject {
		t.Fatalf("decision = %q, want reject", decision.Decision)
	}
}

func TestTeamsVerifyRefusesUnsafeActions(t *testing.T) {
	cases := []struct {
		name  string
		build func(f *teamsFixture) *http.Request
		want  error
	}{
		{
			name: "wrong tenant",
			build: func(f *teamsFixture) *http.Request {
				return f.request(f.signedAction(nil), func(env *inboundActionEnvelope) {
					env.TenantID = testOtherTenant
				})
			},
			want: ErrWrongTenant,
		},
		{
			name: "empty tenant",
			build: func(f *teamsFixture) *http.Request {
				return f.request(f.signedAction(nil), func(env *inboundActionEnvelope) { env.TenantID = "" })
			},
			want: ErrWrongTenant,
		},
		{
			name: "unlinked user",
			build: func(f *teamsFixture) *http.Request {
				return f.request(f.signedAction(nil), func(env *inboundActionEnvelope) {
					env.From.ID = testOtherUserID
				})
			},
			want: ErrUnlinkedUser,
		},
		{
			name: "empty user",
			build: func(f *teamsFixture) *http.Request {
				return f.request(f.signedAction(nil), func(env *inboundActionEnvelope) { env.From.ID = "" })
			},
			want: ErrUnlinkedUser,
		},
		{
			name: "bot account",
			build: func(f *teamsFixture) *http.Request {
				return f.request(f.signedAction(nil), func(env *inboundActionEnvelope) {
					env.From.AccountType = "Bot"
				})
			},
			want: ErrNonHumanActor,
		},
		{
			name: "missing account type",
			build: func(f *teamsFixture) *http.Request {
				return f.request(f.signedAction(nil), func(env *inboundActionEnvelope) {
					env.From.AccountType = ""
				})
			},
			want: ErrNonHumanActor,
		},
		{
			name: "missing transport credential",
			build: func(f *teamsFixture) *http.Request {
				req := f.request(f.signedAction(nil), nil)
				req.Header.Del("Authorization")
				return req
			},
			want: ErrUnverifiedTransport,
		},
		{
			name: "wrong transport credential",
			build: func(f *teamsFixture) *http.Request {
				req := f.request(f.signedAction(nil), nil)
				req.Header.Set("Authorization", "Bearer "+strings.Repeat("x", 40))
				return req
			},
			want: ErrUnverifiedTransport,
		},
		{
			name: "bare chat message",
			build: func(f *teamsFixture) *http.Request {
				return f.rawRequest([]byte(`{"type":"message","text":"approve change-001"}`))
			},
			want: ErrBareMessage,
		},
		{
			name: "card action without signature",
			build: func(f *teamsFixture) *http.Request {
				action := f.signedAction(nil)
				action.Signature = ""
				return f.request(action, nil)
			},
			want: ErrMalformedAction,
		},
		{
			name: "tampered artifact after signing",
			build: func(f *teamsFixture) *http.Request {
				action := f.signedAction(nil)
				action.Binding.ArtifactDigest = "sha256:tampered"
				return f.request(action, nil)
			},
			want: ErrInvalidSignature,
		},
		{
			name: "tampered nonce after signing",
			build: func(f *teamsFixture) *http.Request {
				action := f.signedAction(nil)
				action.Nonce = "replaced-nonce"
				return f.request(action, nil)
			},
			want: ErrInvalidSignature,
		},
		{
			name: "action signed by another key",
			build: func(f *teamsFixture) *http.Request {
				action := CardAction{
					Version:   ActionVersion,
					Binding:   fixedBinding(),
					Decision:  DecisionApprove,
					Nonce:     fixedNonce,
					IssuedAt:  f.now.Add(-time.Minute),
					ExpiresAt: f.now.Add(55 * time.Minute),
				}
				signature, err := SignAction([]byte("some-other-signing-key-0123456789abcdef"), action)
				if err != nil {
					t.Fatalf("sign with other key: %v", err)
				}
				action.Signature = signature
				return f.request(action, nil)
			},
			want: ErrInvalidSignature,
		},
		{
			name: "stale issued at",
			build: func(f *teamsFixture) *http.Request {
				action := f.signedAction(func(a *CardAction) {
					a.IssuedAt = f.now.Add(-10 * time.Minute)
					a.ExpiresAt = f.now.Add(50 * time.Minute)
				})
				return f.request(action, nil)
			},
			want: ErrStaleAction,
		},
		{
			name: "future issued at",
			build: func(f *teamsFixture) *http.Request {
				action := f.signedAction(func(a *CardAction) {
					a.IssuedAt = f.now.Add(10 * time.Minute)
					a.ExpiresAt = f.now.Add(70 * time.Minute)
				})
				return f.request(action, nil)
			},
			want: ErrStaleAction,
		},
		{
			name: "expired card",
			build: func(f *teamsFixture) *http.Request {
				action := f.signedAction(func(a *CardAction) {
					a.IssuedAt = f.now.Add(-30 * time.Minute)
					a.ExpiresAt = f.now.Add(-time.Minute)
				})
				return f.request(action, nil)
			},
			want: ErrExpiredCard,
		},
		{
			name: "expiry beyond configured card lifetime",
			build: func(f *teamsFixture) *http.Request {
				action := f.signedAction(func(a *CardAction) {
					a.IssuedAt = f.now.Add(-time.Minute)
					a.ExpiresAt = f.now.Add(2 * DefaultCardExpiry)
				})
				return f.request(action, nil)
			},
			want: ErrMalformedAction,
		},
		{
			name: "unsupported action version",
			build: func(f *teamsFixture) *http.Request {
				return f.request(f.signedAction(func(a *CardAction) { a.Version = 2 }), nil)
			},
			want: ErrMalformedAction,
		},
		{
			name: "invalid decision",
			build: func(f *teamsFixture) *http.Request {
				return f.request(f.signedAction(func(a *CardAction) { a.Decision = "maybe" }), nil)
			},
			want: ErrMalformedAction,
		},
		{
			name: "decision verb mismatch",
			build: func(f *teamsFixture) *http.Request {
				return f.request(f.signedAction(nil), func(env *inboundActionEnvelope) {
					env.Action.Verb = string(DecisionReject)
				})
			},
			want: ErrMalformedAction,
		},
		{
			name: "change id mismatch",
			build: func(f *teamsFixture) *http.Request {
				return f.request(f.signedAction(func(a *CardAction) { a.Binding.ChangeID = "change-002" }), nil)
			},
			want: ErrBindingMismatch,
		},
		{
			name: "artifact digest mismatch",
			build: func(f *teamsFixture) *http.Request {
				return f.request(f.signedAction(func(a *CardAction) { a.Binding.ArtifactDigest = "sha256:other" }), nil)
			},
			want: ErrBindingMismatch,
		},
		{
			name: "approved head mismatch",
			build: func(f *teamsFixture) *http.Request {
				return f.request(f.signedAction(func(a *CardAction) { a.Binding.ApprovedHead = "deadbeef" }), nil)
			},
			want: ErrBindingMismatch,
		},
		{
			name: "spec hash mismatch",
			build: func(f *teamsFixture) *http.Request {
				return f.request(f.signedAction(func(a *CardAction) { a.Binding.SpecHash = "sha256:other-spec" }), nil)
			},
			want: ErrBindingMismatch,
		},
		{
			name: "policy digest mismatch",
			build: func(f *teamsFixture) *http.Request {
				return f.request(f.signedAction(func(a *CardAction) { a.Binding.PolicyDigest = "sha256:other-policy" }), nil)
			},
			want: ErrBindingMismatch,
		},
		{
			name: "deployment target mismatch",
			build: func(f *teamsFixture) *http.Request {
				return f.request(f.signedAction(func(a *CardAction) { a.Binding.DeploymentTarget = "staging" }), nil)
			},
			want: ErrBindingMismatch,
		},
		{
			name: "unknown envelope field",
			build: func(f *teamsFixture) *http.Request {
				action := f.signedAction(nil)
				envelope := inboundEnvelope(action)
				body, err := json.Marshal(envelope)
				if err != nil {
					t.Fatalf("encode envelope: %v", err)
				}
				var raw map[string]any
				if err := json.Unmarshal(body, &raw); err != nil {
					t.Fatalf("decode envelope: %v", err)
				}
				raw["unexpected"] = true
				body, err = json.Marshal(raw)
				if err != nil {
					t.Fatalf("encode envelope: %v", err)
				}
				return f.rawRequest(body)
			},
			want: ErrMalformedAction,
		},
		{
			name: "oversized body",
			build: func(f *teamsFixture) *http.Request {
				return f.rawRequest(bytes.Repeat([]byte("a"), maxActionBodyBytes+1))
			},
			want: ErrMalformedAction,
		},
		{
			name: "wrong method",
			build: func(f *teamsFixture) *http.Request {
				req := f.request(f.signedAction(nil), nil)
				req.Method = http.MethodGet
				return req
			},
			want: ErrMalformedAction,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newTeamsFixture(t)
			req := tc.build(f)
			_, err := f.adapter.VerifyAction(req, fixedBinding())
			if !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
			for _, secret := range []string{testBotToken, testIngressToken, testSigningSecret} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("refusal leaked secret material: %v", err)
				}
			}
		})
	}
}

func TestTeamsVerifyReplayIsRefused(t *testing.T) {
	f := newTeamsFixture(t)
	action := f.signedAction(nil)
	if _, err := f.verify(action, fixedBinding(), nil); err != nil {
		t.Fatalf("first decision: %v", err)
	}
	if _, err := f.verify(action, fixedBinding(), nil); !errors.Is(err, ErrActionReplay) {
		t.Fatalf("replayed decision: want ErrActionReplay, got %v", err)
	}
	// A different decision on the same card nonce is still the same consumed
	// action, not a second decision.
	reject := f.signedAction(func(a *CardAction) { a.Decision = DecisionReject })
	if _, err := f.verify(reject, fixedBinding(), nil); !errors.Is(err, ErrActionReplay) {
		t.Fatalf("second decision on one card: want ErrActionReplay, got %v", err)
	}
}

func TestTeamsVerifyReplayIsRefusedAfterAdapterRestart(t *testing.T) {
	f := newTeamsFixture(t)
	action := f.signedAction(nil)
	if _, err := f.verify(action, fixedBinding(), nil); err != nil {
		t.Fatalf("first decision: %v", err)
	}
	restarted, err := NewTeams(f.cfg)
	if err != nil {
		t.Fatalf("restart adapter: %v", err)
	}
	restarted.now = func() time.Time { return f.now }
	if _, err := restarted.VerifyAction(f.request(action, nil), fixedBinding()); !errors.Is(err, ErrActionReplay) {
		t.Fatalf("replay after restart: want ErrActionReplay, got %v", err)
	}
}

func TestTeamsVerifyWrongTenantAndExpiryDoNotConsumeNonce(t *testing.T) {
	f := newTeamsFixture(t)
	action := f.signedAction(nil)
	if _, err := f.verify(action, fixedBinding(), func(env *inboundActionEnvelope) {
		env.TenantID = testOtherTenant
	}); !errors.Is(err, ErrWrongTenant) {
		t.Fatalf("wrong tenant: want ErrWrongTenant, got %v", err)
	}
	if _, err := f.verify(action, fixedBinding(), nil); err != nil {
		t.Fatalf("the correct decision after a tenant refusal must still work: %v", err)
	}
}

func TestTeamsVerifyRequiresExpectedBinding(t *testing.T) {
	f := newTeamsFixture(t)
	if _, err := f.verify(f.signedAction(nil), Binding{}, nil); err == nil {
		t.Fatal("a zero expected binding must be refused")
	}
}

func TestTeamsVerifyCapabilityDisabled(t *testing.T) {
	f := newTeamsFixture(t)
	f.rebuild(func(cfg *TeamsConfig) {
		cfg.Capabilities = &CapabilitiesConfig{SendApprovalRequest: true, ReadDecision: false, VerifyCardAction: false}
		cfg.InboundCredentialFile = ""
		cfg.LinksFile = ""
		cfg.NonceStoreDir = ""
	})
	if _, err := f.verify(f.signedAction(nil), fixedBinding(), nil); !errors.Is(err, ErrCapabilityUnavailable) {
		t.Fatalf("verify with capability disabled: want ErrCapabilityUnavailable, got %v", err)
	}
}

func TestTeamsCapabilitiesAndName(t *testing.T) {
	f := newTeamsFixture(t)
	if f.adapter.Name() != ChannelTeams {
		t.Fatalf("name = %q", f.adapter.Name())
	}
	caps := f.adapter.Capabilities()
	if !caps.SendApprovalRequest || !caps.ReadDecision || !caps.VerifyCardAction {
		t.Fatalf("capabilities = %+v, want all enabled", caps)
	}
	var _ ChatApproval = f.adapter
}

func TestTeamsVerifyMissingContentTypeIsRefused(t *testing.T) {
	f := newTeamsFixture(t)
	req := f.request(f.signedAction(nil), nil)
	req.Header.Del("Content-Type")
	if _, err := f.adapter.VerifyAction(req, fixedBinding()); err == nil {
		t.Fatal("a request without a JSON content type must be refused")
	}
}

func TestTeamsVerifyExpiredCardDoesNotConsumeNonce(t *testing.T) {
	f := newTeamsFixture(t)
	expired := f.signedAction(func(a *CardAction) {
		a.IssuedAt = f.now.Add(-30 * time.Minute)
		a.ExpiresAt = f.now.Add(-time.Minute)
	})
	if _, err := f.verify(expired, fixedBinding(), nil); !errors.Is(err, ErrExpiredCard) {
		t.Fatalf("expired card: want ErrExpiredCard, got %v", err)
	}
	valid := f.signedAction(nil)
	if _, err := f.verify(valid, fixedBinding(), nil); err != nil {
		t.Fatalf("the valid decision after an expiry refusal must still work: %v", err)
	}
}

func TestNewTeamsDisabledIsInert(t *testing.T) {
	adapter, err := NewTeams(TeamsConfig{Enabled: false})
	if err != nil {
		t.Fatalf("a disabled section must not fail construction: %v", err)
	}
	if caps := adapter.Capabilities(); caps.SendApprovalRequest || caps.ReadDecision || caps.VerifyCardAction {
		t.Fatalf("disabled adapter capabilities = %+v, want none", caps)
	}
	if _, err := adapter.SendApprovalRequest(context.Background(), ApprovalRequest{Binding: fixedBinding(), ConversationID: "conversation-1"}); !errors.Is(err, ErrCapabilityUnavailable) {
		t.Fatalf("disabled send: want ErrCapabilityUnavailable, got %v", err)
	}
	if _, err := adapter.VerifyAction(httptest.NewRequest(http.MethodPost, "/", nil), fixedBinding()); !errors.Is(err, ErrCapabilityUnavailable) {
		t.Fatalf("disabled verify: want ErrCapabilityUnavailable, got %v", err)
	}
}
