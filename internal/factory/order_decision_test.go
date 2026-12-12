package factory

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/forge"
)

type testAccess struct{ revoke string }

func (a *testAccess) ReadPermission(_ context.Context, q forge.PermissionQuery) (forge.PermissionFact, error) {
	return forge.PermissionFact{Provider: forge.ProviderGitHub, Actor: q.Actor, Repository: q.Repository, AccountType: "User", Verified: true, Permission: "write", MeetsRequirement: a.revoke != q.Actor}, nil
}

func reviewDesk(t *testing.T) (*OrderDesk, ed25519.PrivateKey) {
	t.Helper()
	d := testOrderDesk(t)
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
func confirmOrder(t *testing.T, c chat.OrderChallenge, verdict string, key ed25519.PrivateKey) chat.OrderEvent {
	t.Helper()
	e := chat.OrderEvent{Challenge: c, Verdict: verdict, ConfirmedAt: time.Now().UTC(), TenantID: c.Binding.TenantID, ConversationID: c.Binding.ConversationID, UserID: c.Binding.UserID, MessageID: "msg-" + c.Nonce, AccountType: "User"}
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
