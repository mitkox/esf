package main

// Tests for the Teams decision ingress command. The Teams adapter is the real
// one: tests build it from temporary owner-only key, credential and link files
// and sign their own card actions, so every refusal is produced by the same
// verification path production runs.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/tomlx"
)

// fakeTeamsRecorder is the lifecycle seam stand-in. It records what the command
// asked the lifecycle to do; the activity itself has its own tests.
type fakeTeamsRecorder struct {
	calls []factory.LifecycleChatDecisionInput
	out   factory.LifecycleChatDecisionOutput
	err   error
}

func (f *fakeTeamsRecorder) RecordChatDecision(_ context.Context, in factory.LifecycleChatDecisionInput) (factory.LifecycleChatDecisionOutput, error) {
	f.calls = append(f.calls, in)
	if f.err != nil {
		return factory.LifecycleChatDecisionOutput{}, f.err
	}
	if f.out.Configured || f.out.Recorded || f.out.Refused || f.out.Reason != "" {
		return f.out, nil
	}
	return factory.LifecycleChatDecisionOutput{Configured: true, Recorded: true, ApprovalID: "approval-teams-1"}, nil
}

// teamsIngressFixture is one configured Teams adapter plus the exact binding its
// cards judge.
type teamsIngressFixture struct {
	teamsConfig  chat.TeamsConfig
	adapter      *chat.Teams
	key          []byte
	inboundToken string
	tenantID     string
	userID       string
	githubLogin  string
	nonceDir     string
	binding      chat.Binding
}

func newTeamsIngressFixture(t *testing.T) *teamsIngressFixture {
	t.Helper()
	dir := t.TempDir()
	key := []byte(strings.Repeat("k", 48))
	inbound := strings.Repeat("i", 48)
	keyPath := writeIngressFile(t, dir, "teams.key", string(key))
	inboundPath := writeIngressFile(t, dir, "teams.inbound", inbound)
	links := `{"version":1,"links":[{"tenant_id":"` + ingressTestTenant + `","user_id":"teams-user-1","github_login":"carol"}]}`
	linksPath := writeIngressFile(t, dir, "teams.links", links)
	nonceDir := filepath.Join(dir, "nonces")
	teamsConfig := chat.TeamsConfig{
		Enabled:               true,
		TenantID:              ingressTestTenant,
		AppID:                 ingressTestAppID,
		SigningKeyFile:        keyPath,
		InboundCredentialFile: inboundPath,
		LinksFile:             linksPath,
		NonceStoreDir:         nonceDir,
		ReplayWindow:          tomlx.FromStd(chat.DefaultReplayWindow),
		CardExpiry:            tomlx.FromStd(chat.DefaultCardExpiry),
		Capabilities: &chat.CapabilitiesConfig{
			ReadDecision:     true,
			VerifyCardAction: true,
		},
	}
	adapter, err := chat.NewTeams(teamsConfig)
	if err != nil {
		t.Fatalf("chat.NewTeams: %v", err)
	}
	return &teamsIngressFixture{
		teamsConfig:  teamsConfig,
		adapter:      adapter,
		key:          key,
		inboundToken: inbound,
		tenantID:     ingressTestTenant,
		userID:       "teams-user-1",
		githubLogin:  "carol",
		nonceDir:     nonceDir,
		binding: chat.Binding{
			ChangeID:         "change-teams",
			ArtifactDigest:   ingressDigest("a"),
			ApprovedHead:     ingressTestHead,
			SpecHash:         ingressDigest("b"),
			PolicyDigest:     ingressDigest("c"),
			DeploymentTarget: "staging",
		},
	}
}

// ingressBinding projects the fixture's card binding onto the ingress binding
// the command loads from the durable stores.
func (f *teamsIngressFixture) ingressBinding() factory.LifecycleIngressBinding {
	return factory.LifecycleIngressBinding{
		ChangeID:          f.binding.ChangeID,
		Provider:          forge.ProviderGitHub,
		Repository:        "acme/service",
		BaseBranch:        "main",
		HeadSHA:           f.binding.ApprovedHead,
		ArtifactDigest:    f.binding.ArtifactDigest,
		SpecDigest:        f.binding.SpecHash,
		PolicyDigest:      f.binding.PolicyDigest,
		DeploymentTarget:  f.binding.DeploymentTarget,
		Published:         true,
		PullRequestNumber: 41,
		TeamsNonce:        "nonce-teams",
		TeamsExpiresAt:    time.Now().UTC().Add(time.Hour),
	}
}

// signedAction builds one signed card action bound to the fixture binding.
func (f *teamsIngressFixture) signedAction(t *testing.T, decision chat.Decision, mutate func(*chat.CardAction)) chat.CardAction {
	t.Helper()
	now := time.Now().UTC()
	action := chat.CardAction{
		Version:   chat.ActionVersion,
		Binding:   f.binding,
		Decision:  decision,
		Nonce:     "nonce-" + strings.Repeat("9", 24),
		IssuedAt:  now.Add(-time.Minute),
		ExpiresAt: now.Add(30 * time.Minute),
	}
	if mutate != nil {
		mutate(&action)
	}
	signature, err := chat.SignAction(f.key, action)
	if err != nil {
		t.Fatalf("sign card action: %v", err)
	}
	action.Signature = signature
	return action
}

// cardActionMap renders the signed action as JSON fields so a test can strip a
// signed field and prove it is refused.
func cardActionMap(t *testing.T, action chat.CardAction) map[string]any {
	t.Helper()
	data, err := json.Marshal(action)
	if err != nil {
		t.Fatalf("encode card action: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("decode card action: %v", err)
	}
	return decoded
}

// envelope builds the trusted-ingress card-action document.
func (f *teamsIngressFixture) envelope(t *testing.T, decision chat.Decision, mutate func(*chat.CardAction)) map[string]any {
	t.Helper()
	action := f.signedAction(t, decision, mutate)
	return map[string]any{
		"type":         "card_action",
		"tenant_id":    f.tenantID,
		"from":         map[string]any{"id": f.userID, "name": "Carol", "account_type": chat.AccountTypeUser},
		"conversation": map[string]any{"id": "conversation-1"},
		"message_id":   "message-1",
		"action": map[string]any{
			"verb": string(decision),
			"data": cardActionMap(t, action),
		},
	}
}

// defaultHeaders are the headers the trusted Teams ingress forwards.
func (f *teamsIngressFixture) defaultHeaders() map[string]string {
	return map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Bearer " + f.inboundToken,
	}
}

// requestInput renders the full request envelope the command accepts.
func (f *teamsIngressFixture) requestInput(t *testing.T, envelope map[string]any, headers map[string]string) []byte {
	t.Helper()
	body, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("encode card-action envelope: %v", err)
	}
	request := map[string]any{
		"method":  "POST",
		"path":    "/api/teams/action",
		"headers": headers,
		"body":    json.RawMessage(body),
	}
	data, err := json.Marshal(request)
	if err != nil {
		t.Fatalf("encode request envelope: %v", err)
	}
	return data
}

// request renders a valid request for one decision.
func (f *teamsIngressFixture) request(t *testing.T, decision chat.Decision, mutate func(*chat.CardAction)) []byte {
	t.Helper()
	return f.requestInput(t, f.envelope(t, decision, mutate), f.defaultHeaders())
}

// runTeamsVerify drives the command's verification boundary directly.
func runTeamsVerify(t *testing.T, fixture *teamsIngressFixture, raw []byte, expected chat.Binding, recorder teamsDecisionRecorder) (factory.LifecycleChatDecisionOutput, chat.VerifiedDecision, error) {
	t.Helper()
	return verifyTeamsDecision(context.Background(), raw, fixture.adapter, expected, recorder)
}

func TestTeamsDecisionRecordsVerifiedCard(t *testing.T) {
	fixture := newTeamsIngressFixture(t)
	recorder := &fakeTeamsRecorder{}
	recorded, decision, err := runTeamsVerify(t, fixture, fixture.request(t, chat.DecisionApprove, nil), fixture.binding, recorder)
	if err != nil {
		t.Fatalf("verifyTeamsDecision: %v", err)
	}
	if !recorded.Recorded || recorded.ApprovalID != "approval-teams-1" {
		t.Fatalf("recorded output = %+v", recorded)
	}
	if decision.Decision != chat.DecisionApprove || decision.Actor.ID != fixture.githubLogin {
		t.Fatalf("verified decision = %+v", decision)
	}
	if len(recorder.calls) != 1 {
		t.Fatalf("lifecycle calls = %d, want 1", len(recorder.calls))
	}
	call := recorder.calls[0]
	if call.ChangeID != fixture.binding.ChangeID || call.Decision.Binding != fixture.binding {
		t.Fatalf("lifecycle input = %+v", call)
	}
	if call.Decision.AccountType != chat.AccountTypeUser || !call.Decision.Actor.Verified {
		t.Fatalf("verified decision facts were not forwarded: %+v", call.Decision)
	}
}

func TestTeamsDecisionRefusals(t *testing.T) {
	tests := []struct {
		name     string
		build    func(t *testing.T, fixture *teamsIngressFixture) []byte
		expected func(fixture *teamsIngressFixture) chat.Binding
		want     error
		noCall   bool
	}{
		{
			name: "unverified transport",
			build: func(t *testing.T, fixture *teamsIngressFixture) []byte {
				headers := map[string]string{"Content-Type": "application/json"}
				return fixture.requestInput(t, fixture.envelope(t, chat.DecisionApprove, nil), headers)
			},
			expected: func(fixture *teamsIngressFixture) chat.Binding { return fixture.binding },
			want:     chat.ErrUnverifiedTransport,
			noCall:   true,
		},
		{
			name: "wrong inbound credential",
			build: func(t *testing.T, fixture *teamsIngressFixture) []byte {
				headers := map[string]string{
					"Content-Type":  "application/json",
					"Authorization": "Bearer " + strings.Repeat("x", 48),
				}
				return fixture.requestInput(t, fixture.envelope(t, chat.DecisionApprove, nil), headers)
			},
			expected: func(fixture *teamsIngressFixture) chat.Binding { return fixture.binding },
			want:     chat.ErrUnverifiedTransport,
			noCall:   true,
		},
		{
			name: "unverified tenant",
			build: func(t *testing.T, fixture *teamsIngressFixture) []byte {
				envelope := fixture.envelope(t, chat.DecisionApprove, nil)
				envelope["tenant_id"] = ingressTestOtherTenant
				return fixture.requestInput(t, envelope, fixture.defaultHeaders())
			},
			expected: func(fixture *teamsIngressFixture) chat.Binding { return fixture.binding },
			want:     chat.ErrWrongTenant,
			noCall:   true,
		},
		{
			name: "unlinked user",
			build: func(t *testing.T, fixture *teamsIngressFixture) []byte {
				envelope := fixture.envelope(t, chat.DecisionApprove, nil)
				envelope["from"] = map[string]any{"id": "stranger", "name": "Stranger", "account_type": chat.AccountTypeUser}
				return fixture.requestInput(t, envelope, fixture.defaultHeaders())
			},
			expected: func(fixture *teamsIngressFixture) chat.Binding { return fixture.binding },
			want:     chat.ErrUnlinkedUser,
			noCall:   true,
		},
		{
			name: "bot account",
			build: func(t *testing.T, fixture *teamsIngressFixture) []byte {
				envelope := fixture.envelope(t, chat.DecisionApprove, nil)
				envelope["from"] = map[string]any{"id": fixture.userID, "name": "Bot", "account_type": "Bot"}
				return fixture.requestInput(t, envelope, fixture.defaultHeaders())
			},
			expected: func(fixture *teamsIngressFixture) chat.Binding { return fixture.binding },
			want:     chat.ErrNonHumanActor,
			noCall:   true,
		},
		{
			name: "bare message",
			build: func(t *testing.T, fixture *teamsIngressFixture) []byte {
				return fixture.requestInput(t, map[string]any{"type": "message", "text": "ship it"}, fixture.defaultHeaders())
			},
			expected: func(fixture *teamsIngressFixture) chat.Binding { return fixture.binding },
			want:     chat.ErrBareMessage,
			noCall:   true,
		},
		{
			name: "expired card",
			build: func(t *testing.T, fixture *teamsIngressFixture) []byte {
				return fixture.request(t, chat.DecisionApprove, func(action *chat.CardAction) {
					now := time.Now().UTC()
					action.IssuedAt = now.Add(-2 * time.Hour)
					action.ExpiresAt = now.Add(-time.Hour)
				})
			},
			expected: func(fixture *teamsIngressFixture) chat.Binding { return fixture.binding },
			want:     chat.ErrExpiredCard,
			noCall:   true,
		},
		{
			name: "stale card",
			build: func(t *testing.T, fixture *teamsIngressFixture) []byte {
				return fixture.request(t, chat.DecisionApprove, func(action *chat.CardAction) {
					now := time.Now().UTC()
					action.IssuedAt = now.Add(-10 * time.Minute)
					action.ExpiresAt = now.Add(20 * time.Minute)
				})
			},
			expected: func(fixture *teamsIngressFixture) chat.Binding { return fixture.binding },
			want:     chat.ErrStaleAction,
			noCall:   true,
		},
		{
			name: "binding mismatch",
			build: func(t *testing.T, fixture *teamsIngressFixture) []byte {
				return fixture.request(t, chat.DecisionApprove, nil)
			},
			expected: func(fixture *teamsIngressFixture) chat.Binding {
				mismatched := fixture.binding
				mismatched.ArtifactDigest = ingressDigest("d")
				return mismatched
			},
			want:   chat.ErrBindingMismatch,
			noCall: true,
		},
		{
			name: "unsigned action",
			build: func(t *testing.T, fixture *teamsIngressFixture) []byte {
				envelope := fixture.envelope(t, chat.DecisionApprove, nil)
				data := envelope["action"].(map[string]any)["data"].(map[string]any)
				delete(data, "signature")
				return fixture.requestInput(t, envelope, fixture.defaultHeaders())
			},
			expected: func(fixture *teamsIngressFixture) chat.Binding { return fixture.binding },
			want:     chat.ErrMalformedAction,
			noCall:   true,
		},
		{
			name: "verb does not match signed decision",
			build: func(t *testing.T, fixture *teamsIngressFixture) []byte {
				envelope := fixture.envelope(t, chat.DecisionApprove, nil)
				envelope["action"].(map[string]any)["verb"] = string(chat.DecisionReject)
				return fixture.requestInput(t, envelope, fixture.defaultHeaders())
			},
			expected: func(fixture *teamsIngressFixture) chat.Binding { return fixture.binding },
			want:     chat.ErrMalformedAction,
			noCall:   true,
		},
		{
			name: "wrong content type",
			build: func(t *testing.T, fixture *teamsIngressFixture) []byte {
				headers := fixture.defaultHeaders()
				headers["Content-Type"] = "text/plain"
				return fixture.requestInput(t, fixture.envelope(t, chat.DecisionApprove, nil), headers)
			},
			expected: func(fixture *teamsIngressFixture) chat.Binding { return fixture.binding },
			want:     chat.ErrMalformedAction,
			noCall:   true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newTeamsIngressFixture(t)
			recorder := &fakeTeamsRecorder{}
			_, _, err := runTeamsVerify(t, fixture, tc.build(t, fixture), tc.expected(fixture), recorder)
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
			if tc.noCall && len(recorder.calls) != 0 {
				t.Fatalf("a refused decision reached the lifecycle: %+v", recorder.calls)
			}
			for _, secret := range []string{string(fixture.key), fixture.inboundToken} {
				if strings.Contains(err.Error(), secret) {
					t.Fatal("a refusal error printed key material")
				}
			}
		})
	}
}

func TestTeamsDecisionRefusesReplayedAction(t *testing.T) {
	fixture := newTeamsIngressFixture(t)
	recorder := &fakeTeamsRecorder{}
	raw := fixture.request(t, chat.DecisionApprove, nil)
	if _, _, err := runTeamsVerify(t, fixture, raw, fixture.binding, recorder); err != nil {
		t.Fatalf("first use: %v", err)
	}
	_, _, err := runTeamsVerify(t, fixture, raw, fixture.binding, recorder)
	if !errors.Is(err, chat.ErrActionReplay) {
		t.Fatalf("second use error = %v, want ErrActionReplay", err)
	}
	if len(recorder.calls) != 1 {
		t.Fatalf("lifecycle calls = %d, want exactly one from the first use", len(recorder.calls))
	}
}

// useFakeTeamsIngress replaces the lifecycle recorder and binding loader so the
// command's production wiring can be exercised without Temporal or a fixture
// change store.
func useFakeTeamsIngress(t *testing.T, recorder *fakeTeamsRecorder, binding factory.LifecycleIngressBinding) {
	t.Helper()
	originalRecorder := newTeamsDecisionRecorderFor
	originalLoader := loadIngressBinding
	newTeamsDecisionRecorderFor = func(context.Context, factory.Config, bool) (teamsDecisionRecorder, func(), error) {
		return recorder, func() {}, nil
	}
	loadIngressBinding = func(string, string) (factory.LifecycleIngressBinding, error) {
		return binding, nil
	}
	t.Cleanup(func() {
		newTeamsDecisionRecorderFor = originalRecorder
		loadIngressBinding = originalLoader
	})
}

// teamsExecCLIConfig is the valid configuration `factory teams decision` loads.
func teamsExecCLIConfig(t *testing.T, fixture *teamsIngressFixture) factory.Config {
	t.Helper()
	cfg := ingressCLIConfig(t)
	cfg.Chat.Teams = factory.TeamsApprovalConfig{
		TeamsConfig:    fixture.teamsConfig,
		ConversationID: "conversation-1",
	}
	return cfg
}

func TestTeamsDecisionRequiresPrivateRequestFile(t *testing.T) {
	fixture := newTeamsIngressFixture(t)
	cfg := teamsExecCLIConfig(t, fixture)
	recorder := &fakeTeamsRecorder{}
	useFakeTeamsIngress(t, recorder, fixture.ingressBinding())
	path := writeIngressFile(t, t.TempDir(), "teams-request.json", string(fixture.request(t, chat.DecisionApprove, nil)))
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{path + ".link", path} {
		if file == path {
			if err := os.Chmod(path, 0o640); err != nil {
				t.Fatal(err)
			}
		}
		opts := teamsDecisionOptions{ChangeID: fixture.binding.ChangeID, RequestFile: file}
		if err := executeTeamsDecision(context.Background(), cfg, opts, &bytes.Buffer{}); err == nil || len(recorder.calls) != 0 {
			t.Errorf("accepted unsafe request file %q", file)
		}
	}
}

func TestTeamsDecisionCommandRecordsCard(t *testing.T) {
	fixture := newTeamsIngressFixture(t)
	cfg := teamsExecCLIConfig(t, fixture)
	recorder := &fakeTeamsRecorder{}
	useFakeTeamsIngress(t, recorder, fixture.ingressBinding())

	requestPath := writeIngressFile(t, t.TempDir(), "teams-request.json",
		string(fixture.request(t, chat.DecisionApprove, nil)))
	var out bytes.Buffer
	err := executeTeamsDecision(context.Background(), cfg, teamsDecisionOptions{
		ChangeID:    fixture.binding.ChangeID,
		RequestFile: requestPath,
		Signal:      false,
	}, &out)
	if err != nil {
		t.Fatalf("executeTeamsDecision: %v\n%s", err, out.String())
	}
	for _, want := range []string{"recorded", fixture.binding.ChangeID, "approve", fixture.githubLogin, "approval-teams-1"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output does not contain %q:\n%s", want, out.String())
		}
	}
	for _, secret := range []string{string(fixture.key), fixture.inboundToken, fixture.teamsConfig.SigningKeyFile, fixture.teamsConfig.InboundCredentialFile} {
		if strings.Contains(out.String(), secret) {
			t.Fatalf("the command printed key material or a credential path:\n%s", out.String())
		}
	}
	if len(recorder.calls) != 1 || recorder.calls[0].Decision.Actor.ID != fixture.githubLogin {
		t.Fatalf("lifecycle calls = %+v", recorder.calls)
	}
}

func TestTeamsDecisionCommandRefusesUnpublishedBinding(t *testing.T) {
	fixture := newTeamsIngressFixture(t)
	cfg := teamsExecCLIConfig(t, fixture)
	binding := fixture.ingressBinding()
	binding.Published = false
	recorder := &fakeTeamsRecorder{}
	useFakeTeamsIngress(t, recorder, binding)
	requestPath := writeIngressFile(t, t.TempDir(), "teams-request.json",
		string(fixture.request(t, chat.DecisionApprove, nil)))

	var out bytes.Buffer
	err := executeTeamsDecision(context.Background(), cfg, teamsDecisionOptions{
		ChangeID: fixture.binding.ChangeID, RequestFile: requestPath,
	}, &out)
	if err == nil || !strings.Contains(err.Error(), "published review surface") {
		t.Fatalf("error = %v, want an unpublished-binding refusal", err)
	}
	if len(recorder.calls) != 0 {
		t.Fatal("an unpublished binding reached the lifecycle")
	}
}

func TestTeamsDecisionCommandRefusesUnresolvedPermission(t *testing.T) {
	fixture := newTeamsIngressFixture(t)
	cfg := teamsExecCLIConfig(t, fixture)
	recorder := &fakeTeamsRecorder{out: factory.LifecycleChatDecisionOutput{
		Configured: true,
		Refused:    true,
		Reason:     `the linked login "carol" does not hold the required repository permission "write"`,
	}}
	useFakeTeamsIngress(t, recorder, fixture.ingressBinding())
	requestPath := writeIngressFile(t, t.TempDir(), "teams-request.json",
		string(fixture.request(t, chat.DecisionApprove, nil)))

	var out bytes.Buffer
	err := executeTeamsDecision(context.Background(), cfg, teamsDecisionOptions{
		ChangeID: fixture.binding.ChangeID, RequestFile: requestPath,
	}, &out)
	if err == nil || !strings.Contains(err.Error(), "does not hold the required repository permission") {
		t.Fatalf("error = %v, want a permission refusal", err)
	}
	if out.Len() != 0 {
		t.Fatalf("a refused decision printed a recorded line:\n%s", out.String())
	}
	if strings.Contains(err.Error(), string(fixture.key)) || strings.Contains(err.Error(), fixture.inboundToken) {
		t.Fatal("a refusal printed key material")
	}
	// A refused permission read produced no approval. The same signed
	// request must remain retryable after rebuilding the adapter.
	recorder.out = factory.LifecycleChatDecisionOutput{}
	err = executeTeamsDecision(context.Background(), cfg, teamsDecisionOptions{
		ChangeID: fixture.binding.ChangeID, RequestFile: requestPath,
	}, &out)
	if err != nil || len(recorder.calls) != 2 || !strings.Contains(out.String(), "recorded") {
		t.Fatalf("retry after permission recovery: %s, error %v, calls %d", out.String(), err, len(recorder.calls))
	}
}

func TestTeamsDecisionCommandRetriesInterruptedRecording(t *testing.T) {
	fixture := newTeamsIngressFixture(t)
	cfg := teamsExecCLIConfig(t, fixture)
	recorder := &fakeTeamsRecorder{err: errors.New("recorded but not delivered")}
	useFakeTeamsIngress(t, recorder, fixture.ingressBinding())
	path := writeIngressFile(t, t.TempDir(), "teams-request.json", string(fixture.request(t, chat.DecisionApprove, nil)))
	opts := teamsDecisionOptions{ChangeID: fixture.binding.ChangeID, RequestFile: path, Signal: true}
	var out bytes.Buffer
	if err := executeTeamsDecision(context.Background(), cfg, opts, &out); !errors.Is(err, recorder.err) {
		t.Fatalf("interrupted signal: %v", err)
	}
	recorder.err = nil
	if err := executeTeamsDecision(context.Background(), cfg, opts, &out); err != nil || len(recorder.calls) != 2 {
		t.Fatalf("retry: %v, calls %d", err, len(recorder.calls))
	}
	if err := executeTeamsDecision(context.Background(), cfg, opts, &out); !errors.Is(err, chat.ErrActionReplay) || len(recorder.calls) != 2 {
		t.Fatalf("replay after recovery: %v, calls %d", err, len(recorder.calls))
	}
}

func TestTeamsDecisionCommandRefusesReplayThroughAdapter(t *testing.T) {
	fixture := newTeamsIngressFixture(t)
	cfg := teamsExecCLIConfig(t, fixture)
	recorder := &fakeTeamsRecorder{}
	useFakeTeamsIngress(t, recorder, fixture.ingressBinding())
	requestPath := writeIngressFile(t, t.TempDir(), "teams-request.json",
		string(fixture.request(t, chat.DecisionApprove, nil)))
	opts := teamsDecisionOptions{ChangeID: fixture.binding.ChangeID, RequestFile: requestPath}

	var first bytes.Buffer
	if err := executeTeamsDecision(context.Background(), cfg, opts, &first); err != nil {
		t.Fatalf("first decision: %v\n%s", err, first.String())
	}
	var second bytes.Buffer
	err := executeTeamsDecision(context.Background(), cfg, opts, &second)
	if !errors.Is(err, chat.ErrActionReplay) {
		t.Fatalf("second decision error = %v, want ErrActionReplay", err)
	}
	if len(recorder.calls) != 1 {
		t.Fatalf("lifecycle calls = %d, want one", len(recorder.calls))
	}
}

func TestTeamsDecisionCommandFailsClosedWhenDisabled(t *testing.T) {
	fixture := newTeamsIngressFixture(t)

	disabledLifecycle := teamsExecCLIConfig(t, fixture)
	disabledLifecycle.Lifecycle.Enabled = false
	if err := executeTeamsDecision(context.Background(), disabledLifecycle, teamsDecisionOptions{ChangeID: "change-teams"}, &bytes.Buffer{}); !errors.Is(err, factory.ErrLifecycleDisabled) {
		t.Fatalf("disabled lifecycle error = %v, want ErrLifecycleDisabled", err)
	}

	disabledTeams := teamsExecCLIConfig(t, fixture)
	disabledTeams.Chat.Teams.Enabled = false
	if err := executeTeamsDecision(context.Background(), disabledTeams, teamsDecisionOptions{ChangeID: "change-teams"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("disabled Teams error = %v, want a disabled refusal", err)
	}
}

func TestTeamsDecisionRejectsCompactEnvelopeWithoutTransport(t *testing.T) {
	fixture := newTeamsIngressFixture(t)
	recorder := &fakeTeamsRecorder{}
	body, err := json.Marshal(fixture.envelope(t, chat.DecisionApprove, nil))
	if err != nil {
		t.Fatalf("encode envelope: %v", err)
	}
	_, _, err = runTeamsVerify(t, fixture, body, fixture.binding, recorder)
	if !errors.Is(err, chat.ErrUnverifiedTransport) && !errors.Is(err, chat.ErrMalformedAction) {
		t.Fatalf("compact envelope error = %v, want a transport or malformed refusal", err)
	}
	if len(recorder.calls) != 0 {
		t.Fatal("a compact envelope without transport reached the lifecycle")
	}
}

func TestTeamsDecisionCommandSurface(t *testing.T) {
	root := rootCommand()
	teams, _, err := root.Find([]string{"teams"})
	if err != nil {
		t.Fatalf("find teams: %v", err)
	}
	decision, _, err := root.Find([]string{"teams", "decision"})
	if err != nil {
		t.Fatalf("find teams decision: %v", err)
	}
	if teams.Short == "" || decision.Short == "" {
		t.Fatal("teams commands have no help text")
	}
	for _, name := range []string{"change", "request", "signal", "json"} {
		if decision.Flags().Lookup(name) == nil {
			t.Fatalf("teams decision is missing --%s", name)
		}
	}
	for _, forbidden := range []string{"merge", "deploy", "push", "token", "credential", "signing-key"} {
		if decision.Flags().Lookup(forbidden) != nil {
			t.Fatalf("teams decision exposes forbidden flag --%s", forbidden)
		}
	}
}

func TestLoadLifecycleIngressBindingReadsPublication(t *testing.T) {
	cfg := ingressCLIConfig(t)
	seedIngressChange(t, cfg, "change-bind")
	now := time.Now().UTC()
	publication := factory.LifecyclePublicationRecord{
		ChangeID:          "change-bind",
		Provider:          forge.ProviderGitHub,
		Repository:        "acme/service",
		BaseBranch:        "main",
		HeadSHA:           ingressTestHead,
		ArtifactDigest:    ingressDigest("a"),
		PullRequestNumber: 41,
		Draft:             true,
		TeamsNonce:        "nonce-publication",
		TeamsExpiresAt:    now.Add(time.Hour),
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	writeIngressPublication(t, cfg.Storage.DataDir, publication)

	binding, err := factory.LoadLifecycleIngressBinding(cfg.Storage.DataDir, "change-bind")
	if err != nil {
		t.Fatalf("LoadLifecycleIngressBinding: %v", err)
	}
	if !binding.Published || binding.PullRequestNumber != 41 || binding.HeadSHA != ingressTestHead {
		t.Fatalf("binding = %+v", binding)
	}
	if binding.Repository != "acme/service" || binding.ArtifactDigest != ingressDigest("a") {
		t.Fatalf("binding = %+v", binding)
	}
	wantChat := chat.Binding{
		ChangeID:         "change-bind",
		ArtifactDigest:   ingressDigest("a"),
		ApprovedHead:     ingressTestHead,
		SpecHash:         ingressDigest("b"),
		PolicyDigest:     ingressDigest("c"),
		DeploymentTarget: "staging",
	}
	if got := binding.ChatBinding(); got != wantChat {
		t.Fatalf("chat binding = %+v, want %+v", got, wantChat)
	}
	wantCI := forge.CIExpectation{Repository: "acme/service", Commit: ingressTestHead, CheckContext: "esf/verified"}
	if got := binding.CIExpectation("esf/verified"); got != wantCI {
		t.Fatalf("CI expectation = %+v, want %+v", got, wantCI)
	}

	// A publication that no longer describes the captured head is a moved
	// review target, not a binding to trust.
	publication.HeadSHA = ingressTestOtherHead
	writeIngressPublication(t, cfg.Storage.DataDir, publication)
	if _, err := factory.LoadLifecycleIngressBinding(cfg.Storage.DataDir, "change-bind"); err == nil {
		t.Fatal("a moved review target was accepted")
	}
}

func TestTeamsDecisionRefusesMalformedRequestEnvelopes(t *testing.T) {
	tests := []struct {
		name string
		raw  []byte
	}{
		{name: "not JSON", raw: []byte("not json")},
		{name: "empty", raw: nil},
		{name: "unknown envelope field", raw: []byte(`{"method":"POST","body":{},"extra":true}`)},
		{name: "no body", raw: []byte(`{"method":"POST","headers":{"Content-Type":"application/json"}}`)},
		{name: "unusable header name", raw: []byte(`{"method":"POST","headers":{"Bad Header":"x"},"body":{"type":"message"}}`)},
		{name: "newline in header value", raw: []byte(`{"method":"POST","headers":{"Authorization":"Bearer a\nInjected: x"},"body":{"type":"message"}}`)},
		{name: "relative path", raw: []byte(`{"method":"POST","path":"api/teams","headers":{},"body":{"type":"message"}}`)},
		{name: "duplicate case-insensitive header", raw: []byte(`{"method":"POST","headers":{"Authorization":"Bearer a","authorization":"Bearer b"},"body":{"type":"message"}}`)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newTeamsIngressFixture(t)
			recorder := &fakeTeamsRecorder{}
			_, _, err := runTeamsVerify(t, fixture, tc.raw, fixture.binding, recorder)
			if err == nil {
				t.Fatal("a malformed request envelope was accepted")
			}
			if len(recorder.calls) != 0 {
				t.Fatal("a malformed request envelope reached the lifecycle")
			}
		})
	}
}
