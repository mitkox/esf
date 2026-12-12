package factory

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/sandbox"
)

func testOrderDesk(t *testing.T) *OrderDesk {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(nil)
	p := OrderPolicy{Project: "power", Teams: map[string]forge.TeamPolicy{"product": {Owner: "owner", Requester: "author", Sponsor: "bob", MaxAgeSeconds: 3600, PublicKey: pub}}}
	d := &OrderDesk{journal: orderJournal{root: t.TempDir(), audit: t.TempDir(), key: key, pub: pub}, cfg: Config{Orders: OrderConfig{Mode: "protected", Root: t.TempDir()}}, policy: p}
	return d
}
func importPower(t *testing.T, d *OrderDesk) {
	t.Helper()
	input := forge.TeamInput{Order: "meter", Team: "product", Project: "power", Owner: "owner", Requester: "author", Sponsor: "bob", Revision: 1, Source: "req", Classification: "private", SignedAt: time.Now().UTC(), Statements: []forge.Statement{{ID: "unique", Text: "Persist each event once", Mandatory: true}}}
	if err := input.Sign(d.journal.key); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(input)
	for range 2 {
		r, err := d.Import("meter", b)
		if err != nil || r.Revision != 1 || r.Stage != "Draft" {
			t.Fatalf("import %+v %v", r, err)
		}
	}
}
func TestOrderPlannerAdmission(t *testing.T) {
	d := testOrderDesk(t)
	d.policy.Runtime = OrderRuntime{Template: "trusted", PolicyDigest: digestOf("policy"), UID: 1000, TimeoutSeconds: 30, AllowOut: []string{"approved.test"}}
	importPower(t, d)
	f := sandbox.NewFake()
	called := false
	err := d.withCube(context.Background(), f, "meter", "planning", func(_ context.Context, sb sandbox.Sandbox) error { called = true; return nil })
	if err == nil || called || len(f.Live()) != 0 || len(f.Created()) != 1 {
		t.Fatalf("unmeasured work or failed cleanup %v %v", called, err)
	}
	var s WorkOrder
	if _, err = d.journal.load("meter", &s); err != nil {
		t.Fatal(err)
	}
	if err = d.validateInputs(s, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err = d.validateInputs(s, time.Now().Add(2*time.Hour)); err == nil {
		t.Fatal("expired input accepted")
	}
	s.Policy = "obsolete"
	if err = d.validateInputs(s, time.Now()); err == nil {
		t.Fatal("policy change accepted")
	}
	if _, err = os.Stat(d.cfg.Orders.Root); err != nil {
		t.Fatal(err)
	}
}
