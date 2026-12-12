package chat

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func orderKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func orderBinding() OrderBinding {
	return OrderBinding{
		OrderID: "meters", Stage: "spec", Scope: "readings", Revision: 2, Generation: 0,
		SubjectDigest: fixedBinding().ArtifactDigest, PolicyDigest: fixedBinding().PolicyDigest,
		ContentDigest: fixedBinding().SpecHash, TenantID: testTenant, ConversationID: "private",
		UserID: testUserID, Reviewer: "42", Role: "owner",
	}
}

func orderChallenge(t *testing.T, issuer ed25519.PrivateKey, b OrderBinding, now time.Time) OrderChallenge {
	t.Helper()
	c, err := NewOrderChallenge(b, now, DefaultCardExpiry, issuer)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func orderEvent(c OrderChallenge, verdict string) OrderEvent {
	return OrderEvent{
		Challenge: c, TenantID: c.Binding.TenantID, ConversationID: c.Binding.ConversationID,
		UserID: c.Binding.UserID, AccountType: AccountTypeUser, Verdict: verdict,
		MessageID: "reply-1", ConfirmedAt: c.IssuedAt.Add(time.Second),
	}
}

func signOrderEvent(t *testing.T, gateway ed25519.PrivateKey, e OrderEvent) OrderEvent {
	t.Helper()
	payload, err := OrderEventPayload(e)
	if err != nil {
		t.Fatal(err)
	}
	e.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(gateway, payload))
	return e
}

func TestOrderGatewayWireContract(t *testing.T) {
	issuer, key := orderKeys(t)
	gateway, signer := orderKeys(t)
	b := orderBinding()
	c := orderChallenge(t, key, b, fixedIssuedAt)
	// Construct both payloads independently, as an external gateway would.
	challenge := fmt.Sprintf(`{"version":1,"binding":{"order_id":"meters","stage":"spec","scope":"readings","revision":2,"generation":0,`+
		`"subject_digest":%q,"policy_digest":%q,"content_digest":%q,"tenant_id":%q,"conversation_id":"private",`+
		`"user_id":%q,"reviewer":"42","role":"owner"},"nonce":%q,"issued_at":"2026-12-07T10:00:00Z","expires_at":"2026-12-07T11:00:00Z"}`,
		b.SubjectDigest, b.PolicyDigest, b.ContentDigest, testTenant, testUserID, c.Nonce)
	sig, err := base64.StdEncoding.DecodeString(c.Signature)
	if err != nil || !ed25519.Verify(issuer, []byte("esf.order.challenge.v1\n"+challenge), sig) {
		t.Fatal("gateway cannot verify challenge")
	}
	body := fmt.Sprintf(`{"challenge":%s,"signature":%q},"tenant_id":%q,"conversation_id":"private","user_id":%q,`+
		`"account_type":"User","verdict":"authorize","message_id":"reply-1","confirmed_at":"2026-12-07T10:00:01Z"}`,
		strings.TrimSuffix(challenge, "}"), c.Signature, testTenant, testUserID)
	signature := ed25519.Sign(signer, []byte("esf.order.event.v1\n"+body))
	wire := fmt.Sprintf(`%s,"signature":%q}`, strings.TrimSuffix(body, "}"), base64.StdEncoding.EncodeToString(signature))
	var event OrderEvent
	if err := json.Unmarshal([]byte(wire), &event); err != nil {
		t.Fatal(err)
	}
	if err := VerifyOrderEvent(event, c, issuer, gateway, fixedIssuedAt.Add(time.Minute), DefaultReplayWindow); err != nil {
		t.Fatal(err)
	}
}

func TestOrderVerdictsArePurposeSpecific(t *testing.T) {
	issuer, key := orderKeys(t)
	gateway, signer := orderKeys(t)
	for _, tc := range []struct {
		stage, verdict string
		ok             bool
	}{
		{"draft", "resolve", true}, {"draft", "authorize", false},
		{"spec", "authorize", true}, {"spec", "revise", true}, {"spec", "decline", true},
		{"spec", "attest", false}, {"spec", "approve", false},
		{"review", "attest", true}, {"review", "return", true}, {"review", "reject", true},
		{"review", "authorize", false}, {"review", "deploy", false}, {"review", "", false},
	} {
		t.Run(tc.stage+"/"+tc.verdict, func(t *testing.T) {
			b := orderBinding()
			b.Stage = tc.stage
			c := orderChallenge(t, key, b, fixedIssuedAt)
			e := signOrderEvent(t, signer, orderEvent(c, tc.verdict))
			err := VerifyOrderEvent(e, c, issuer, gateway, e.ConfirmedAt, DefaultReplayWindow)
			if (err == nil) != tc.ok {
				t.Fatalf("want accepted=%t, got %v", tc.ok, err)
			}
		})
	}
}

func TestOrderEventRequiresBothSignatures(t *testing.T) {
	issuer, key := orderKeys(t)
	gateway, signer := orderKeys(t)
	c := orderChallenge(t, key, orderBinding(), fixedIssuedAt)
	e := signOrderEvent(t, signer, orderEvent(c, "authorize"))
	refuse := func(event OrderEvent, factoryKey, gatewayKey ed25519.PublicKey) {
		t.Helper()
		if err := VerifyOrderEvent(event, event.Challenge, factoryKey, gatewayKey, fixedIssuedAt.Add(time.Minute), DefaultReplayWindow); err == nil {
			t.Error("accepted a decision without two independent valid signatures")
		}
	}
	refuse(e, nil, gateway)
	refuse(e, issuer, nil)
	refuse(signOrderEvent(t, key, e), issuer, issuer)
	refuse(signOrderEvent(t, key, e), issuer, gateway)
	e.Verdict = "revise"
	refuse(e, issuer, gateway)
	e.Challenge.Binding.ContentDigest = e.Challenge.Binding.PolicyDigest
	refuse(signOrderEvent(t, signer, e), issuer, gateway)
}

func TestOrderEventRequiresDesignatedHumanAndConversation(t *testing.T) {
	issuer, key := orderKeys(t)
	gateway, signer := orderKeys(t)
	c := orderChallenge(t, key, orderBinding(), fixedIssuedAt)
	for name, modify := range map[string]func(*OrderEvent){
		"wrong tenant":        func(e *OrderEvent) { e.TenantID = testOtherTenant },
		"wrong conversation":  func(e *OrderEvent) { e.ConversationID = "elsewhere" },
		"other signer":        func(e *OrderEvent) { e.UserID = testOtherUserID },
		"bot":                 func(e *OrderEvent) { e.AccountType = "Bot" },
		"missing message":     func(e *OrderEvent) { e.MessageID = "" },
		"before issue":        func(e *OrderEvent) { e.ConfirmedAt = fixedIssuedAt.Add(-time.Second) },
		"future confirmation": func(e *OrderEvent) { e.ConfirmedAt = fixedIssuedAt.Add(2 * time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			e := orderEvent(c, "authorize")
			modify(&e)
			e = signOrderEvent(t, signer, e)
			if err := VerifyOrderEvent(e, c, issuer, gateway, fixedIssuedAt.Add(time.Minute), DefaultReplayWindow); err == nil {
				t.Fatal("accepted invalid gateway facts")
			}
		})
	}
}

func TestOrderChallengeRenewalAndExpiry(t *testing.T) {
	issuer, key := orderKeys(t)
	gateway, signer := orderKeys(t)
	c := orderChallenge(t, key, orderBinding(), fixedIssuedAt)
	e := signOrderEvent(t, signer, orderEvent(c, "authorize"))
	later := fixedIssuedAt.Add(DefaultReplayWindow + time.Nanosecond)
	if err := VerifyOrderEvent(e, c, issuer, gateway, later, DefaultReplayWindow); !errors.Is(err, ErrStaleAction) {
		t.Fatalf("stale challenge: %v", err)
	}
	if err := VerifyOrderEvent(e, c, issuer, gateway, c.ExpiresAt, DefaultReplayWindow); !errors.Is(err, ErrExpiredCard) {
		t.Fatalf("expired challenge: %v", err)
	}
	renewed := orderChallenge(t, key, c.Binding, later)
	if c.Nonce == renewed.Nonce || c.Binding != renewed.Binding {
		t.Fatal("renewal must change nonce and preserve subject")
	}
	if err := VerifyOrderEvent(e, renewed, issuer, gateway, later, DefaultReplayWindow); !errors.Is(err, ErrBindingMismatch) {
		t.Fatalf("superseded challenge: %v", err)
	}
	fresh := signOrderEvent(t, signer, orderEvent(renewed, "authorize"))
	if err := VerifyOrderEvent(fresh, renewed, issuer, gateway, fresh.ConfirmedAt, DefaultReplayWindow); err != nil {
		t.Fatal(err)
	}
}

func TestOrderConcurrentReviewersHaveIndependentChallenges(t *testing.T) {
	issuer, key := orderKeys(t)
	gateway, signer := orderKeys(t)
	a, b := orderBinding(), orderBinding()
	b.UserID, b.Reviewer = testOtherUserID, "43"
	var invitations [2]OrderChallenge
	var pending sync.WaitGroup
	for index, binding := range []OrderBinding{a, b} {
		pending.Go(func() {
			c, err := NewOrderChallenge(binding, fixedIssuedAt, DefaultCardExpiry, key)
			if err != nil {
				t.Error(err)
			}
			invitations[index] = c
		})
	}
	pending.Wait()
	if invitations[0].Nonce == invitations[1].Nonce {
		t.Fatal("reviewers in the same role share a nonce")
	}
	for i, c := range invitations {
		e := signOrderEvent(t, signer, orderEvent(c, "authorize"))
		if err := VerifyOrderEvent(e, c, issuer, gateway, e.ConfirmedAt, DefaultReplayWindow); err != nil {
			t.Fatal(err)
		}
		if err := VerifyOrderEvent(e, invitations[1-i], issuer, gateway, e.ConfirmedAt, DefaultReplayWindow); !errors.Is(err, ErrBindingMismatch) {
			t.Fatalf("crossed reviewer invitations: %v", err)
		}
	}
}

func TestOrderChallengeRefusesIncompleteSubjects(t *testing.T) {
	_, key := orderKeys(t)
	for name, modify := range map[string]func(*OrderBinding){
		"unsupported stage": func(b *OrderBinding) { b.Stage = "merge" },
		"missing revision":  func(b *OrderBinding) { b.Revision = 0 },
		"missing signer":    func(b *OrderBinding) { b.Reviewer = "" },
		"missing role":      func(b *OrderBinding) { b.Role = "" },
		"bad subject":       func(b *OrderBinding) { b.SubjectDigest = "sha256:abc" },
		"bad policy":        func(b *OrderBinding) { b.PolicyDigest = "current" },
		"no frozen answer":  func(b *OrderBinding) { b.ContentDigest = "" },
		"bad scope":         func(b *OrderBinding) { b.Scope = " readings" },
	} {
		t.Run(name, func(t *testing.T) {
			b := orderBinding()
			modify(&b)
			if _, err := NewOrderChallenge(b, fixedIssuedAt, DefaultCardExpiry, key); err == nil {
				t.Fatal("issued invalid challenge")
			}
		})
	}
}
