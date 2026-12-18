package factory

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/forge"
)

func v2TestDesk(t *testing.T) (*V2Desk, Config) {
	t.Helper()
	// macOS t.TempDir() lives under /var, a symlink to /private/var, while the
	// V2 desk requires canonical storage roots. Canonicalize before opening.
	root := v2TestDir(t)
	audit := v2TestDir(t)
	for _, dir := range []string{root, audit} {
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	// V2 policies require an explicit dedicated proof key distinct from the
	// console read key (KTD6).
	proofPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(root, "order.key")
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	pubFile := filepath.Join(root, "order.pub")
	pubPEM, err := evidence.EncodePublicKeyPEM(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(pubFile, pubPEM, 0600); err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(root, "repo")
	if err = os.MkdirAll(repo, 0700); err != nil {
		t.Fatal(err)
	}
	policy := OrderPolicy{
		Project: "proj",
		Approvals: OrderApprovals{
			ProofKey:     proofPub,
			ProofKeyMode: ProofKeyModeDedicated,
		},
		Repositories: map[string]OrderRepository{
			"api": {Source: "local:" + repo, Base: strings.Repeat("a", 40), Slug: "acme/api"},
		},
		Teams: map[string]forge.TeamPolicy{
			"core": {Owner: "owner", Requester: "requester", Sponsor: "sponsor", MaxAgeSeconds: 3600},
		},
	}
	policyFile := filepath.Join(root, "policy.json")
	if err = os.WriteFile(policyFile, orderJSON(policy), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{}
	cfg.Orders = OrderConfig{
		Repositories:     []string{"local:" + repo},
		V2Mode:           V2Protected,
		PolicyFile:       policyFile,
		Root:             root,
		AuditRoot:        audit,
		KeyFile:          keyFile,
		PublicKey:        pubFile,
		V2Queue:          "orders-v2",
		V2ExecutionQueue: "orders-v2-execution",
	}
	desk, err := OpenV2OrderDesk(cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	fixed := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	desk.now = func() time.Time { return fixed }
	return desk, cfg
}

func v2TestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

func v2CreateEvent(t *testing.T, action, principal, project, id string) V2Event {
	t.Helper()
	ev, err := NewV2Event(action, principal, project, time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC), map[string]string{"text": "Add CSV export of readings"})
	if err != nil {
		t.Fatal(err)
	}
	if err = ev.WithEventID(id); err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestV2CreateIsIdempotent(t *testing.T) {
	desk, _ := v2TestDesk(t)
	ev := v2CreateEvent(t, "create", "alice", "proj", "req-1")
	order, receipt, err := desk.Create(ev)
	if err != nil {
		t.Fatal(err)
	}
	if order.ID == "" || receipt.Sequence != 1 || order.Stage != V2StageIntake {
		t.Fatalf("unexpected create result: %+v %+v", order, receipt)
	}
	again, receipt2, err := desk.Create(ev)
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != order.ID || receipt2 != receipt {
		t.Fatalf("create was not idempotent: %s vs %s", again.ID, order.ID)
	}
	changed, err := NewV2Event("create", "alice", "proj", ev.At, map[string]string{"text": "different request"})
	if err != nil {
		t.Fatal(err)
	}
	if err = changed.WithEventID("req-1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err = desk.Create(changed); !errors.Is(err, errV2Conflict) {
		t.Fatalf("changed bytes under one create id: %v", err)
	}
}

func TestV2ConcurrentCreateRecoversOneOrder(t *testing.T) {
	desk, _ := v2TestDesk(t)
	ev := v2CreateEvent(t, "create", "alice", "proj", "req-race")
	var wg sync.WaitGroup
	ids := make([]string, 8)
	errs := make([]error, 8)
	for i := range ids {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			order, _, err := desk.Create(ev)
			ids[i], errs[i] = order.ID, err
		}(i)
	}
	wg.Wait()
	for i := range errs {
		if errs[i] != nil {
			t.Fatalf("caller %d: %v", i, errs[i])
		}
		if ids[i] != ids[0] {
			t.Fatalf("caller %d got order %s, want %s", i, ids[i], ids[0])
		}
	}
}

func TestV2UpdateReplaysDurableReceipt(t *testing.T) {
	desk, _ := v2TestDesk(t)
	created, _, err := desk.Create(v2CreateEvent(t, "create", "alice", "proj", "req-2"))
	if err != nil {
		t.Fatal(err)
	}
	ev, err := NewV2Event("contribute", "bob", "proj", time.Date(2026, 12, 14, 9, 5, 0, 0, time.UTC), map[string]string{"text": "replay duplicate"})
	if err != nil {
		t.Fatal(err)
	}
	if err = ev.WithEventID("contrib-1"); err != nil {
		t.Fatal(err)
	}
	receipt, err := desk.Update(created.ID, ev, func(o *V2Order) (string, error) {
		if err := o.AddContribution(V2Contribution{ID: "c1", Author: "bob", Text: "replay duplicate", At: ev.At}); err != nil {
			return "", err
		}
		return "contribution", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if receipt.Revision != 1 || receipt.Outcome != "contribution" {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
	// A later write must not change the earlier receipt.
	late, err := NewV2Event("hold", "owner", "proj", ev.At.Add(time.Hour), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = late.WithEventID("hold-1"); err != nil {
		t.Fatal(err)
	}
	if _, err = desk.Update(created.ID, late, func(o *V2Order) (string, error) {
		o.Hold = "awaiting owner"
		return "held", nil
	}); err != nil {
		t.Fatal(err)
	}
	replay, err := desk.Update(created.ID, ev, func(*V2Order) (string, error) {
		t.Fatal("mutation ran for a replayed action")
		return "", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if replay != receipt {
		t.Fatalf("replayed receipt changed: %+v", replay)
	}
	changed, err := NewV2Event("contribute", "bob", "proj", ev.At, map[string]string{"text": "different"})
	if err != nil {
		t.Fatal(err)
	}
	if err = changed.WithEventID("contrib-1"); err != nil {
		t.Fatal(err)
	}
	if _, err = desk.Update(created.ID, changed, func(*V2Order) (string, error) {
		return "", nil
	}); !errors.Is(err, errV2Conflict) {
		t.Fatalf("changed bytes under one event id: %v", err)
	}
	order, _, err := desk.Load(created.ID)
	if err != nil || order.Actions["contrib-1"] != receipt {
		t.Fatalf("receipt not durable: %v", err)
	}
}

func TestV2StagedTransitionRecovery(t *testing.T) {
	desk, _ := v2TestDesk(t)
	j := desk.journal
	if err := j.append("meter", 0, "grant", map[string]string{"state": "approved"}); err != nil {
		t.Fatal(err)
	}
	name := orderFilename(1)
	root, anchor := filepath.Join(j.root, "meter"), filepath.Join(j.audit, "meter", name)
	body, err := os.ReadFile(filepath.Join(root, name))
	if err != nil {
		t.Fatal(err)
	}
	proof, err := os.ReadFile(anchor)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(anchor); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(filepath.Join(root, name)); err != nil {
		t.Fatal(err)
	}
	if err = orderPublish(root, ".transition", append(append(body, '\n'), proof...)); err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if _, err = j.load("meter", &got); err != nil || got["state"] != "approved" {
		t.Fatalf("staged transition did not recover: %v %v", err, got)
	}
	if _, err = os.Stat(filepath.Join(root, ".transition")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stale staged transition survived recovery")
	}
	if err = os.Remove(anchor); err != nil {
		t.Fatal(err)
	}
	corrupt := append([]byte(nil), proof...)
	corrupt[20] ^= 1
	if err = orderPublish(root, ".transition", append(append(body, '\n'), corrupt...)); err != nil {
		t.Fatal(err)
	}
	if _, err = j.load("meter", &got); err == nil {
		t.Fatal("corrupt staged transition recovered")
	}
}

func TestV2UnknownSchemaRejected(t *testing.T) {
	desk, _ := v2TestDesk(t)
	ev := v2CreateEvent(t, "create", "alice", "proj", "req-schema")
	order, _, err := desk.Create(ev)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(desk.journal.root, order.ID)
	if err = os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	entry := v2Entry{Schema: "esf/order/v3", Order: order.ID, Sequence: 1, Action: "create", Snapshot: orderJSON(order)}
	raw := orderJSON(entry)
	h := digestOfBytes(raw)
	proof := orderJSON(v2Anchor{Digest: h, Signature: ed25519.Sign(desk.journal.key, []byte(v2JournalDomain+h))})
	// Replace the verified first entry with a signed but unknown-schema one.
	if err = os.Remove(filepath.Join(dir, orderFilename(1))); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(filepath.Join(desk.journal.audit, order.ID, orderFilename(1))); err != nil {
		t.Fatal(err)
	}
	if err = orderPublish(dir, orderFilename(1), raw); err != nil {
		t.Fatal(err)
	}
	if err = orderPublish(filepath.Join(desk.journal.audit, order.ID), orderFilename(1), proof); err != nil {
		t.Fatal(err)
	}
	if _, _, err = desk.Load(order.ID); err == nil || !strings.Contains(err.Error(), "unverified") {
		t.Fatalf("unknown V2 schema was accepted: %v", err)
	}
}

func TestV2InventoryMismatchBlocksLocate(t *testing.T) {
	desk, _ := v2TestDesk(t)
	order, _, err := desk.Create(v2CreateEvent(t, "create", "alice", "proj", "req-inv"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = desk.Locate(order.ID); err != nil {
		t.Fatalf("fresh inventory did not locate order: %v", err)
	}
	raw, err := os.ReadFile(desk.inventoryPath())
	if err != nil {
		t.Fatal(err)
	}
	var inv v2InventoryFile
	if err = decodeOrder(raw, &inv); err != nil {
		t.Fatal(err)
	}
	entry := inv.Orders[order.ID]
	entry.Digest = "sha256:" + strings.Repeat("0", 64)
	inv.Orders[order.ID] = entry
	raw = orderJSON(inv)
	if err = writeV2File(desk.journal.audit, "inventory.json", raw); err != nil {
		t.Fatal(err)
	}
	if _, err = desk.Locate(order.ID); !errors.Is(err, errV2Reconcile) {
		t.Fatalf("tampered inventory did not block locate: %v", err)
	}
	if err = desk.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if _, err = desk.Locate(order.ID); err != nil {
		t.Fatalf("reconciled inventory did not locate order: %v", err)
	}
}

func TestV2BlobsAreImmutableAndVerified(t *testing.T) {
	desk, _ := v2TestDesk(t)
	digest, err := desk.StoreBlob([]byte("package bytes"))
	if err != nil {
		t.Fatal(err)
	}
	again, err := desk.StoreBlob([]byte("package bytes"))
	if err != nil || again != digest {
		t.Fatalf("same blob digest changed: %v %q %q", err, digest, again)
	}
	got, err := desk.Blob(digest)
	if err != nil || string(got) != "package bytes" {
		t.Fatalf("blob read: %v %q", err, got)
	}
	path := filepath.Join(desk.cfg.Orders.Root, "v2", desk.policy.Project, "blobs", strings.TrimPrefix(digest, "sha256:"))
	if err = os.WriteFile(path, []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = desk.Blob(digest); err == nil {
		t.Fatal("tampered blob was accepted")
	}
}

func TestV2UnitStateIsBounded(t *testing.T) {
	desk, _ := v2TestDesk(t)
	order, _, err := desk.Create(v2CreateEvent(t, "create", "alice", "proj", "req-unit"))
	if err != nil {
		t.Fatal(err)
	}
	type unit struct{ Value string }
	if err = order.PutUnit("budget_state", unit{Value: "reserved"}); err != nil {
		t.Fatal(err)
	}
	var got unit
	if err = order.Unit("budget_state", &got); err != nil || got.Value != "reserved" {
		t.Fatalf("unit state roundtrip: %v %+v", err, got)
	}
	if err = order.PutUnit("../escape", unit{}); err == nil {
		t.Fatal("unsafe unit key accepted")
	}
	if err = order.PutUnit("oversized", strings.Repeat("x", v2UnitStateMax+1)); err == nil {
		t.Fatal("oversized unit state accepted")
	}
}

func TestV2DoesNotTouchV1Journal(t *testing.T) {
	desk, cfg := v2TestDesk(t)
	v1 := orderJournal{
		root:  filepath.Join(cfg.Orders.Root, desk.policy.Project, "journal"),
		audit: filepath.Join(cfg.Orders.AuditRoot, desk.policy.Project),
		key:   desk.journal.key,
		pub:   desk.journal.pub,
	}
	for _, dir := range []string{v1.root, v1.audit} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := v1.append("task", 0, "grant:v1", map[string]string{"state": "v1"}); err != nil {
		t.Fatalf("V1 journal append: %v", err)
	}
	order, _, err := desk.Create(v2CreateEvent(t, "create", "alice", "proj", "req-v1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = desk.Update(order.ID, mustV2Event(t, "hold", "owner", "proj", "hold-v1"), func(o *V2Order) (string, error) {
		o.Hold = "held"
		return "held", nil
	}); err != nil {
		t.Fatal(err)
	}
	var v1State map[string]string
	if _, err = v1.load("task", &v1State); err != nil || v1State["state"] != "v1" {
		t.Fatalf("V2 write disturbed V1 journal: %v %v", err, v1State)
	}
	rows, total, err := desk.List(0, 10)
	if err != nil || total != 1 || len(rows) != 1 || rows[0].ID != order.ID {
		t.Fatalf("V2 list scanned V1 storage: %v %d %+v", err, total, rows)
	}
	var export V2Export
	raw, err := desk.Export(order.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = decodeOrder(raw, &export); err != nil || export.Schema != "esf/order/export/v2" {
		t.Fatalf("invalid V2 export: %v", err)
	}
	if _, err = desk.Import(raw); err != nil {
		t.Fatalf("V2 export did not roundtrip: %v", err)
	}
	if _, err = desk.Import([]byte(`{"schema":"esf/order/export/v1"}`)); err == nil {
		t.Fatal("unknown export version accepted")
	}
}

func mustV2Event(t *testing.T, action, principal, project, id string) V2Event {
	t.Helper()
	ev, err := NewV2Event(action, principal, project, time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = ev.WithEventID(id); err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestV2ConfigRequiresDistinctQueues(t *testing.T) {
	_, cfg := v2TestDesk(t)
	bad := cfg
	bad.Orders.V2ExecutionQueue = bad.Orders.V2Queue
	if err := validateV2Orders(bad); err == nil {
		t.Fatal("colliding V2 queues accepted")
	}
	bad = cfg
	bad.Orders.V2Mode = V2Disabled
	if err := validateV2Orders(bad); err == nil {
		t.Fatal("disabled V2 desk opened")
	}
	bad = cfg
	bad.Orders.V2Mode = "typo"
	if err := validateV2Orders(bad); err == nil {
		t.Fatal("unknown V2 activation accepted")
	}
}
