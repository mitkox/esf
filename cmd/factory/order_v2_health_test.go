package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/forge"
)

func TestOrderV2OperationsWired(t *testing.T) {
	root := rootCommand()
	order, _, err := root.Find([]string{"order"})
	if err != nil || order == nil || order.Name() != "order" {
		t.Fatalf("order command missing: %v", err)
	}
	v2, _, err := order.Find([]string{"v2"})
	if err != nil || v2 == nil || v2.Name() != "v2" {
		t.Fatalf("order v2 command missing: %v", err)
	}
	for _, name := range []string{"worker", "health", "restore", "inventory", "reconcile-creation", "reconcile-trial", "cleanup-guests"} {
		command, _, findErr := v2.Find([]string{name})
		if findErr != nil || command == nil || command.Name() != name {
			t.Fatalf("order v2 %s command missing: %v", name, findErr)
		}
	}
	worker, _, _ := v2.Find([]string{"worker"})
	if worker.Hidden {
		t.Fatal("V2 worker command must be visible for the production worker roles")
	}
	if len(worker.ValidArgs) != 3 || worker.ValidArgs[0] != factory.V2RoleCoordinator || worker.ValidArgs[1] != factory.V2RoleExecution || worker.ValidArgs[2] != factory.V2RoleVerification {
		t.Fatalf("V2 worker roles = %v, want coordinator, execution and verification", worker.ValidArgs)
	}
	health, _, _ := v2.Find([]string{"health"})
	if health.Flags().Lookup("guests") == nil || health.Flags().Lookup("authority-window") == nil {
		t.Fatal("V2 health flags are not wired")
	}
	restore, _, _ := v2.Find([]string{"restore"})
	for _, name := range []string{"baseline", "check"} {
		command, _, findErr := restore.Find([]string{name})
		if findErr != nil || command == nil || command.Name() != name {
			t.Fatalf("order v2 restore %s command missing: %v", name, findErr)
		}
	}
	check, _, _ := restore.Find([]string{"check"})
	if check.Flags().Lookup("guests") == nil {
		t.Fatal("V2 restore check guest file flag is not wired")
	}
	inventory, _, _ := v2.Find([]string{"inventory"})
	if inventory.Hidden || inventory.Args(inventory, []string{"a", "b"}) == nil || inventory.Args(inventory, nil) != nil {
		t.Fatal("V2 inventory command must accept an optional output file and stay advertised")
	}
	reconcileCreation, _, _ := v2.Find([]string{"reconcile-creation"})
	if reconcileCreation.Hidden || reconcileCreation.Flags().Lookup("guests") == nil ||
		reconcileCreation.Flags().Lookup("evidence") == nil ||
		reconcileCreation.Args(reconcileCreation, []string{"order"}) == nil ||
		reconcileCreation.Args(reconcileCreation, []string{"order", "effect"}) != nil {
		t.Fatal("V2 reconcile-creation command surface is not wired")
	}
	reconcileTrial, _, _ := v2.Find([]string{"reconcile-trial"})
	if reconcileTrial.Hidden || reconcileTrial.Args(reconcileTrial, nil) == nil ||
		reconcileTrial.Args(reconcileTrial, []string{"order"}) != nil {
		t.Fatal("V2 reconcile-trial command surface is not wired")
	}
	cleanup, _, _ := v2.Find([]string{"cleanup-guests"})
	if cleanup.Hidden || cleanup.Args(cleanup, []string{"a", "b"}) == nil || cleanup.Args(cleanup, nil) != nil {
		t.Fatal("V2 cleanup-guests command surface is not wired")
	}
}

func TestOrderV2GuestInventory(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	if guests, err := v2OpsGuests(""); err != nil || guests != nil {
		t.Fatalf("empty guest path was not ignored: %v", err)
	}
	guests, err := v2OpsGuests(write("guests.json", `[{"id":"guest-1","metadata":{"origin":"v2","order_id":"v2-abc"}}]`))
	if err != nil {
		t.Fatal(err)
	}
	infos, err := guests()
	if err != nil || len(infos) != 1 || infos[0].ID != "guest-1" || infos[0].Metadata["order_id"] != "v2-abc" {
		t.Fatalf("guest inventory = %+v, %v", infos, err)
	}
	for name, body := range map[string]string{
		"empty id":    `[{"id":"","metadata":{}}]`,
		"spaced id":   `[{"id":" guest","metadata":{}}]`,
		"duplicate":   `[{"id":"same","metadata":{}},{"id":"same","metadata":{}}]`,
		"unknown key": `[{"id":"guest","owner":"alice"}]`,
		"not json":    `not-json`,
		"trailing":    `[] []`,
	} {
		if _, err := v2OpsGuests(write("bad-"+name+".json", body)); err == nil {
			t.Fatalf("%s: unsafe guest inventory was accepted", name)
		}
	}
	link := filepath.Join(dir, "guests-link.json")
	if err := os.Symlink(filepath.Join(dir, "guests.json"), link); err != nil {
		t.Fatal(err)
	}
	if _, err := v2OpsGuests(link); err == nil {
		t.Fatal("symlinked guest inventory was accepted")
	}
	public := write("public-guests.json", `[]`)
	if err := os.Chmod(public, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := v2OpsGuests(public); err == nil {
		t.Fatal("group/world-readable guest inventory was accepted")
	}
	if _, err := v2OpsGuests(dir); err == nil {
		t.Fatal("non-regular guest inventory was accepted")
	}
}

func TestOrderV2RestoreBaselineDecode(t *testing.T) {
	raw := []byte(`{"schema":"esf/order/restore/baseline/v2","project":"proj","captured":"2026-12-14T09:00:00Z","orders":[{"id":"order-1","sequence":3,"digest":"sha256:abc","stage":"Running","settled_micros":10,"open_micros":20}],"settled_micros":10,"open_micros":20}`)
	var baseline factory.V2RestoreBaseline
	if err := v2OpsDecode(raw, &baseline); err != nil || baseline.Project != "proj" || len(baseline.Orders) != 1 || baseline.Orders[0].Sequence != 3 {
		t.Fatalf("baseline decode = %+v, %v", baseline, err)
	}
	for name, body := range map[string]string{
		"unknown field": `{"schema":"esf/order/restore/baseline/v2","project":"proj","extra":true}`,
		"trailing":      `{} {}`,
		"not json":      `{`,
	} {
		if err := v2OpsDecode([]byte(body), &baseline); err == nil {
			t.Fatalf("%s: unsafe baseline was accepted", name)
		}
	}
}

// v2CLIFixture builds a temporary V2 project so the operational commands run
// through the real config, journal and policy paths.
func v2CLIFixture(t *testing.T) (configPath, orderID string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	audit, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{root, audit} {
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(root, "orders.key")
	if err = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	pubFile := filepath.Join(root, "orders.pub")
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
	proofPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	policy := factory.OrderPolicy{
		Project: "proj",
		Approvals: factory.OrderApprovals{
			ProofKey: proofPub, ProofKeyMode: factory.ProofKeyModeDedicated,
		},
		Limits: factory.OrderLimits{
			LifetimeSeconds: 3600, Parallel: 2, Repairs: 2, MaxAttempts: 3,
			MaxCostMicros: 1_000_000, AttemptMicros: 100_000, VerificationMicros: 100_000,
		},
		MaxPlans: 4,
		Repositories: map[string]factory.OrderRepository{
			"api": {Source: "local:" + repo, Base: strings.Repeat("a", 40), Slug: "acme/api"},
		},
		Teams: map[string]forge.TeamPolicy{
			"core": {Owner: "owner", Requester: "requester", Sponsor: "sponsor", MaxAgeSeconds: 3600},
		},
	}
	policyFile := filepath.Join(root, "policy.json")
	raw, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(policyFile, raw, 0600); err != nil {
		t.Fatal(err)
	}
	configPath = filepath.Join(t.TempDir(), "factory.toml")
	config := strings.Join([]string{
		"[orders]",
		`repositories = ["local:` + repo + `"]`,
		`v2_mode = "protected"`,
		`policy_file = "` + policyFile + `"`,
		`root = "` + root + `"`,
		`audit_root = "` + audit + `"`,
		`public_key = "` + pubFile + `"`,
		`key_file = "` + keyFile + `"`,
		`v2_queue = "orders-v2"`,
		"",
	}, "\n")
	if err = os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := factory.LoadConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	desk, err := factory.OpenV2OrderDesk(cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	event, err := factory.NewV2Event("create", "alice", "proj", time.Now().UTC(), map[string]string{"text": "request"})
	if err != nil {
		t.Fatal(err)
	}
	if err = event.WithEventID("req-cli"); err != nil {
		t.Fatal(err)
	}
	order, _, err := desk.Create(event)
	if err != nil {
		t.Fatal(err)
	}
	return configPath, order.ID
}

func runV2Command(t *testing.T, path []string, args ...string) (string, error) {
	t.Helper()
	root := rootCommand()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(io.Discard)
	root.SetArgs(append(append([]string{"order", "v2"}, path...), args...))
	err := root.Execute()
	return out.String(), err
}

func TestOrderV2HealthAndRestoreCommands(t *testing.T) {
	configPath, orderID := v2CLIFixture(t)
	dir := t.TempDir()
	guests := filepath.Join(dir, "guests.json")
	if err := os.WriteFile(guests, []byte(`[]`), 0600); err != nil {
		t.Fatal(err)
	}

	out, err := runV2Command(t, []string{"health"}, "--config", configPath, orderID, "30m")
	if err != nil || !strings.Contains(out, `"anchored":true`) || strings.Contains(out, orderID) {
		t.Fatalf("health command: %v %s", err, out)
	}
	if _, err = runV2Command(t, []string{"health"}, "--config", configPath, "absent", "30m"); err == nil || !strings.Contains(err.Error(), "cannot establish") {
		t.Fatalf("unknown order reported healthy: %v", err)
	}
	if _, err = runV2Command(t, []string{"health"}, "--config", configPath, orderID, "0s"); err == nil {
		t.Fatal("health accepted a nonpositive staleness window")
	}

	baselineOut, err := runV2Command(t, []string{"restore", "baseline"}, "--config", configPath)
	if err != nil {
		t.Fatalf("restore baseline: %v", err)
	}
	var baseline factory.V2RestoreBaseline
	if err = v2OpsDecode([]byte(baselineOut), &baseline); err != nil || baseline.Project != "proj" || len(baseline.Orders) != 1 {
		t.Fatalf("restore baseline output = %s, %v", baselineOut, err)
	}
	baselineFile := filepath.Join(dir, "baseline.json")
	if err = os.WriteFile(baselineFile, []byte(baselineOut), 0600); err != nil {
		t.Fatal(err)
	}

	out, err = runV2Command(t, []string{"restore", "check"}, "--config", configPath, "--guests", guests, baselineFile)
	if err != nil || !strings.Contains(out, `"alerts":[]`) {
		t.Fatalf("restore check: %v %s", err, out)
	}
	if _, err = runV2Command(t, []string{"restore", "check"}, "--config", configPath, baselineFile); err == nil {
		t.Fatal("restore check without a guest inventory reported safe")
	}
	badBaseline := filepath.Join(dir, "bad.json")
	if err = os.WriteFile(badBaseline, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = runV2Command(t, []string{"restore", "check"}, "--config", configPath, "--guests", guests, badBaseline); err == nil {
		t.Fatal("restore check accepted an invalid baseline")
	}
	publicBaseline := filepath.Join(dir, "public-baseline.json")
	if err = os.WriteFile(publicBaseline, []byte(baselineOut), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(publicBaseline, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = runV2Command(t, []string{"restore", "check"}, "--config", configPath, "--guests", guests, publicBaseline); err == nil {
		t.Fatal("restore check accepted a group/world-readable baseline")
	}
	linkBaseline := filepath.Join(dir, "baseline-link.json")
	if err = os.Symlink(baselineFile, linkBaseline); err != nil {
		t.Fatal(err)
	}
	if _, err = runV2Command(t, []string{"restore", "check"}, "--config", configPath, "--guests", guests, linkBaseline); err == nil {
		t.Fatal("restore check accepted a symlinked baseline")
	}
	if _, err = runV2Command(t, []string{"restore", "check"}, "--config", configPath, "--guests", guests, dir); err == nil {
		t.Fatal("restore check accepted a non-regular baseline")
	}
	publicGuests := filepath.Join(dir, "public-guests.json")
	if err = os.WriteFile(publicGuests, []byte(`[]`), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(publicGuests, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = runV2Command(t, []string{"health"}, "--config", configPath, "--guests", publicGuests, orderID, "30m"); err == nil {
		t.Fatal("health accepted a group/world-readable guest inventory")
	}
	linkGuests := filepath.Join(dir, "guests-link.json")
	if err = os.Symlink(guests, linkGuests); err != nil {
		t.Fatal(err)
	}
	if _, err = runV2Command(t, []string{"health"}, "--config", configPath, "--guests", linkGuests, orderID, "30m"); err == nil {
		t.Fatal("health accepted a symlinked guest inventory")
	}
	if _, err = runV2Command(t, []string{"health"}, "--config", configPath, "--guests", dir, orderID, "30m"); err == nil {
		t.Fatal("health accepted a non-regular guest inventory")
	}
}

func TestOrderV2InventoryAndReconcileCommandsValidate(t *testing.T) {
	configPath, orderID := v2CLIFixture(t)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "guests.json")

	for name, args := range map[string][]string{
		"relative inventory target": {"inventory", "relative.json"},
		"invalid order":             {"cleanup-guests", "../escape"},
		"invalid reconcile order":   {"reconcile-creation", "../escape", "effect"},
		"invalid reconcile effect":  {"reconcile-creation", orderID, "../escape"},
		"invalid trial order":       {"reconcile-trial", "../escape"},
	} {
		if _, err = runV2Command(t, args, "--config", configPath); err == nil {
			t.Fatalf("%s: invalid operator inventory/reconcile argument was accepted", name)
		}
	}

	publicDir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(publicDir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err = runV2Command(t, []string{"inventory", filepath.Join(publicDir, "guests.json")}, "--config", configPath); err == nil {
		t.Fatal("inventory accepted a public output directory")
	}
	if err = os.WriteFile(target, []byte("[]"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = runV2Command(t, []string{"inventory", target}, "--config", configPath); err == nil {
		t.Fatal("inventory accepted an existing public target file")
	}
	if err = os.Remove(target); err != nil {
		t.Fatal(err)
	}
	// A valid target still fails closed when the authenticated Cube provider
	// is not configured, and no partial file is written.
	if _, err = runV2Command(t, []string{"inventory", target}, "--config", configPath); err == nil {
		t.Fatal("inventory succeeded without an authenticated Cube provider")
	}
	if _, err = os.Lstat(target); !os.IsNotExist(err) {
		t.Fatalf("failed inventory wrote a file: %v", err)
	}
	// Cleanup and reconciliation fail closed without provider credentials.
	if _, err = runV2Command(t, []string{"cleanup-guests", orderID}, "--config", configPath); err == nil {
		t.Fatal("cleanup succeeded without an authenticated provider")
	}
	if _, err = runV2Command(t, []string{"reconcile-creation", orderID, "effect-1"}, "--config", configPath); err == nil {
		t.Fatal("creation reconciliation succeeded without an authenticated provider")
	}
	if _, err = runV2Command(t, []string{"reconcile-trial", orderID}, "--config", configPath); err == nil {
		t.Fatal("trial reconciliation succeeded without an authenticated provider")
	}
	// Health and restore accept the owner-only inventory format written by the
	// factory inventory writer.
	if err = factory.WriteV2GuestInventory(target, []factory.V2GuestRecord{}); err != nil {
		t.Fatalf("write operator inventory: %v", err)
	}
	if info, statErr := os.Lstat(target); statErr != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("inventory writer mode = %v %v", info, statErr)
	}
	if out, err := runV2Command(t, []string{"health"}, "--config", configPath, "--guests", target, orderID, "30m"); err != nil ||
		!strings.Contains(out, `"anchored":true`) {
		t.Fatalf("health with exported inventory = %v %s", err, out)
	}
	// An invalid evidence file is refused before provider access.
	evidence := filepath.Join(dir, "evidence.json")
	if err = os.WriteFile(evidence, []byte(`{"unknown":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = runV2Command(t, []string{"reconcile-creation", orderID, "effect-1", "--guests", target, "--evidence", evidence}, "--config", configPath); err == nil {
		t.Fatal("reconcile-creation accepted malformed evidence")
	}
}

func TestOrderV2InventoryCommandExportsOwnerOnlyProviderInventory(t *testing.T) {
	configPath, orderID := v2CLIFixture(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "inventory command must not mutate the provider", http.StatusMethodNotAllowed)
			return
		}
		_, _ = w.Write([]byte(`[{"sandboxID":"guest-cli","templateID":"tpl","state":"running","metadata":{"origin":"v2","order_id":"` + orderID + `","effect_id":"effect-1","purpose":"attempt"}}]`))
	}))
	defer server.Close()
	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, []byte("\n[cube]\napi_url = \""+server.URL+"\"\ntemplate_id = \"tpl\"\nproxy_node_ip = \"127.0.0.1\"\nproxy_port_http = 80\n")...)
	if err = os.WriteFile(configPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "guests.json")
	out, err := runV2Command(t, []string{"inventory", target}, "--config", configPath)
	if err != nil || !strings.Contains(out, `"guests":1`) {
		t.Fatalf("inventory command = %v %s", err, out)
	}
	info, err := os.Lstat(target)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatalf("inventory output mode = %v %v", info, err)
	}
	guests, err := v2OpsGuests(target)
	if err != nil {
		t.Fatalf("inventory output not compatible with --guests: %v", err)
	}
	infos, err := guests()
	if err != nil || len(infos) != 1 || infos[0].ID != "guest-cli" || infos[0].Metadata["order_id"] != orderID {
		t.Fatalf("inventory output = %+v %v", infos, err)
	}
	// stdout mode emits the same JSON array.
	out, err = runV2Command(t, []string{"inventory"}, "--config", configPath)
	if err != nil || !strings.Contains(out, `"guest-cli"`) || !strings.Contains(out, `"order_id":"`+orderID+`"`) {
		t.Fatalf("inventory stdout = %v %s", err, out)
	}
}

func TestOrderV2HealthAlertExitAndPrivacy(t *testing.T) {
	configPath, orderID := v2CLIFixture(t)
	// A 1ns threshold leaves the just-created order stale, so the health
	// command must report the code, keep private content out and exit nonzero.
	out, err := runV2Command(t, []string{"health"}, "--config", configPath, orderID, "1ns")
	if err == nil {
		t.Fatalf("health with a stale alert exited zero: %s", out)
	}
	if !strings.Contains(out, `"stale"`) || !strings.Contains(out, `"alerts"`) {
		t.Fatalf("health output did not carry the alert code and count fields: %s", out)
	}
	for _, secret := range []string{orderID, "alice", "Add CSV export of readings", "proj"} {
		if strings.Contains(out, secret) {
			t.Fatalf("health output leaked %q: %s", secret, out)
		}
	}
}
