package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/ordertest"
)

func TestOrderImportHasNoExecutionSelectors(t *testing.T) {
	c, _, e := rootCommand().Find([]string{"order", "import"})
	if e != nil || c.Name() != "import" {
		t.Fatal("missing order import command")
	}
	for _, f := range []string{"repo", "harness", "exec", "model", "approve", "allow-internet"} {
		if c.Flags().Lookup(f) != nil {
			t.Fatalf("import accepts execution selector %s", f)
		}
	}
	if e = c.Args(c, []string{"order"}); e == nil || !strings.Contains(e.Error(), "2") {
		t.Fatal("import needs order and file")
	}
}

func TestOrderCommands(t *testing.T) {
	for name, n := range map[string]int{"show": 1, "health": 2, "export": 1, "challenge": 4, "decide": 2, "resume": 1, "stop": 1, "reconcile": 1, "worker": 1, "verify": 2} {
		cmd, _, err := rootCommand().Find([]string{"order", name})
		if err != nil || cmd.Name() != name || cmd.Args == nil || cmd.Args(cmd, make([]string, n-1)) == nil || cmd.Args(cmd, make([]string, n+1)) == nil {
			t.Errorf("order %s must require exactly %d arguments", name, n)
			continue
		}
		if name == "worker" {
			if cmd.Args(cmd, []string{"coordinator"}) != nil || cmd.Args(cmd, []string{"execution"}) != nil || cmd.Args(cmd, []string{"unknown"}) == nil {
				t.Error("worker must select a specific order queue")
			}
		}
	}
}

func TestOrderV2Commands(t *testing.T) {
	for name, tc := range map[string]struct {
		args   []string
		count  int
		socket bool
	}{
		"submit":      {[]string{"order", "v2", "submit"}, 1, true},
		"contribute":  {[]string{"order", "v2", "contribute"}, 2, true},
		"inspect":     {[]string{"order", "v2", "inspect"}, 2, true},
		"team-import": {[]string{"order", "v2", "team-import"}, 2, true},
		"serve":       {[]string{"order", "v2", "serve"}, 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			cmd, _, err := rootCommand().Find(tc.args)
			if err != nil || cmd.Name() != name {
				t.Fatalf("missing order v2 %s command: %v", name, err)
			}
			if cmd.Args == nil || cmd.Args(cmd, make([]string, tc.count-1)) == nil || cmd.Args(cmd, make([]string, tc.count+1)) == nil {
				t.Fatalf("order v2 %s must require exactly %d arguments", name, tc.count)
			}
			flag := cmd.InheritedFlags().Lookup("socket")
			if flag == nil {
				flag = cmd.Flags().Lookup("socket")
			}
			if tc.socket && flag == nil {
				t.Fatalf("order v2 %s does not accept a private gateway socket", name)
			}
		})
	}
}

func orderV2Help(t *testing.T) string {
	t.Helper()
	var out bytes.Buffer
	root := rootCommand()
	root.SetOut(&out)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"order", "v2", "--help"})
	if err := root.Execute(); err != nil {
		t.Fatalf("order v2 help: %v", err)
	}
	return out.String()
}

// TestOrderV2ControlCommandsAreAdvertised keeps the production V2 lifecycle
// controls, package review and export visible in CLI help.
func TestOrderV2ControlCommandsAreAdvertised(t *testing.T) {
	help := orderV2Help(t)
	if strings.Contains(strings.ToLower(help), "library preview") {
		t.Fatalf("order v2 help still claims a library preview:\n%s", help)
	}
	for _, name := range []string{"worker", "dispatch", "scan", "wake", "stop"} {
		cmd, _, err := rootCommand().Find([]string{"order", "v2", name})
		if err != nil || cmd.Hidden {
			t.Fatalf("order v2 %s must be advertised: %v", name, err)
		}
		if !strings.Contains(help, "  "+name) {
			t.Fatalf("order v2 help does not list %s:\n%s", name, help)
		}
	}
	for _, name := range []string{"package", "export"} {
		cmd, _, err := rootCommand().Find([]string{"order", "v2", name})
		if err != nil || cmd.Name() != name || cmd.Hidden {
			t.Fatalf("order v2 %s must be advertised: %v", name, err)
		}
		if !strings.Contains(help, "  "+name) {
			t.Fatalf("order v2 help does not list %s:\n%s", name, help)
		}
	}
	for _, path := range [][]string{
		{"order", "v2", "package", "route"},
		{"order", "v2", "package", "issue"},
		{"order", "v2", "package", "decide"},
		{"order", "v2", "package", "status"},
	} {
		cmd, _, err := rootCommand().Find(path)
		if err != nil || cmd.Hidden {
			t.Fatalf("command %v must be advertised: %v", path, err)
		}
	}
	// Retained V2 operator surfaces stay visible.
	for _, name := range []string{"serve", "submit", "contribute", "inspect", "team-import", "health", "restore", "cutover", "verify", "worker", "dispatch", "scan", "wake", "stop"} {
		cmd, _, err := rootCommand().Find([]string{"order", "v2", name})
		if err != nil || cmd.Name() != name || cmd.Hidden {
			t.Fatalf("retained order v2 %s must stay advertised: %v", name, err)
		}
	}
	worker, _, _ := rootCommand().Find([]string{"order", "v2", "worker"})
	if len(worker.ValidArgs) != 3 || worker.ValidArgs[2] != factory.V2RoleVerification {
		t.Fatalf("order v2 worker roles = %v, want coordinator, execution and verification", worker.ValidArgs)
	}
}

// TestOrderV2LifecycleCLIValidates proves the production control commands run
// configuration and worker validation instead of the removed preview fail-fast.
func TestOrderV2LifecycleCLIValidates(t *testing.T) {
	config, _, _ := v2CLIConfig(t)
	// A broken activation row is rejected by the real configuration path before
	// any Temporal dial or worker start.
	raw, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	broken := strings.Replace(string(raw), `v2_mode = "protected"`, `v2_mode = "broken"`, 1)
	if broken == string(raw) {
		t.Fatal("test config did not contain the expected adjacent V2 mode")
	}
	brokenConfig := writeIngressFile(t, t.TempDir(), "broken.toml", broken)
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"v2 dispatch":     {[]string{"--config", brokenConfig, "order", "v2", "dispatch", "meter"}, "invalid V2 orders mode"},
		"v2 scan":         {[]string{"--config", brokenConfig, "order", "v2", "scan"}, "invalid V2 orders mode"},
		"v2 wake":         {[]string{"--config", brokenConfig, "order", "v2", "wake", "meter"}, "invalid V2 orders mode"},
		"v2 stop":         {[]string{"--config", brokenConfig, "order", "v2", "stop", "meter"}, "invalid V2 orders mode"},
		"v2 worker":       {[]string{"--config", brokenConfig, "order", "v2", "worker", "coordinator"}, "unknown V2 orders activation mode"},
		"v1 worker group": {[]string{"--config", brokenConfig, "order", "worker", "coordinator"}, "unknown V2 orders activation mode"},
	} {
		out, err := executeFactoryCommand(t, tc.args...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: got %v, want %q\n%s", name, err, tc.want, out)
		}
	}
	// A valid config reaches role validation before any poller. Verification
	// rejects shared policy authority and execution rejects the journal key.
	if out, err := executeFactoryCommand(t, "--config", config, "order", "v2", "worker", "verification"); err == nil ||
		strings.Contains(err.Error(), "library preview") || !strings.Contains(err.Error(), "V2 verification") {
		t.Fatalf("verification role validation = %v\n%s", err, out)
	}
	if out, err := executeFactoryCommand(t, "--config", config, "order", "v2", "worker", "execution"); err == nil || !strings.Contains(err.Error(), "must not carry") {
		t.Fatalf("execution role validation = %v\n%s", err, out)
	}
}

func TestOrderV2SignedFilesAreStrict(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"duplicate keys": `{"version":"esf/order/intake/v2","version":"esf/order/intake/v2"}`,
		"unknown field":  `{"version":"esf/order/intake/v2","owner":"alice"}`,
		"trailing value": `{"version":"esf/order/intake/v2"}{}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".json")
			if err := os.WriteFile(path, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			var intake chat.OrderIntake
			if err := readV2SignedFile(path, &intake); err == nil {
				t.Fatal("accepted a non-canonical signed object")
			}
		})
	}
}

func TestOrderV2SubmitRefusesReadAssertionBeforeReadingConfig(t *testing.T) {
	dir := t.TempDir()
	submit := func(path string) error {
		root := rootCommand()
		root.SetOut(io.Discard)
		root.SetErr(io.Discard)
		root.SetArgs([]string{"order", "v2", "submit", path})
		return root.Execute()
	}
	// A correctly shaped inspect-purpose envelope is refused as a command
	// before any configuration or gateway is opened.
	intake := chat.OrderIntake{Version: chat.OrderIntakeVersion, Purpose: chat.OrderPurposeInspect, Text: "Add a CSV export."}
	raw, err := json.Marshal(intake)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "inspect-envelope.json")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err = submit(path); err == nil || !strings.Contains(err.Error(), "request envelope") {
		t.Fatalf("inspect envelope was not refused as a submit: %v", err)
	}
	// A raw read assertion is not an intake envelope at all; the strict file
	// boundary refuses it before configuration is read.
	assertion := chat.OrderReadAssertion{Version: chat.OrderReadVersion, Purpose: chat.OrderPurposeInspect}
	raw, err = json.Marshal(assertion)
	if err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(dir, "assertion.json")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err = submit(path); err == nil {
		t.Fatal("raw read assertion was accepted as an intake envelope")
	}
}

func TestOrderShowWithoutSigningKey(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	private, public, _ := cliEvidenceKeys(t, 3)
	team, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := json.Marshal(factory.OrderPolicy{Project: "power", MaxPlans: 1, Teams: map[string]forge.TeamPolicy{
		"product": {Owner: "ana", Requester: "tom", Sponsor: "bob", MaxAgeSeconds: 3600, PublicKey: team},
	}})
	if err != nil {
		t.Fatal(err)
	}
	root, audit := filepath.Join(dir, "root"), filepath.Join(dir, "audit")
	for _, path := range []string{root, audit} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	config := writeIngressFile(t, dir, "factory.toml", fmt.Sprintf(`[orders]
mode = "protected"
repositories = ["https://github.com/acme/meter"]
queue = "meter"
root = %q
audit_root = %q
key_file = %q
public_key = %q
policy_file = %q
`, root, audit, private, public, writeIngressFile(t, dir, "policy.json", string(policy))))
	src := forge.TeamInput{Order: "meter", Project: "power", Team: "product", Owner: "ana", Requester: "tom", Sponsor: "bob",
		Source: "contract", Revision: 1, SignedAt: time.Now().UTC(), Classification: "private",
		Statements: []forge.Statement{{ID: "reading", Text: "private statement", Mandatory: true}}}
	if err := src.Sign(key); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(src)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeFactoryCommand(t, "--config", config, "order", "import", "meter", writeIngressFile(t, dir, "team.json", string(raw))); err != nil {
		t.Fatal(err)
	}
	if _, err := executeFactoryCommand(t, "--config", config, "order", "challenge", "meter", "ana", "owner", writeIngressFile(t, dir, "content.json", "{}")); err == nil || !strings.Contains(err.Error(), "permission_token_file") {
		t.Fatalf("missing dedicated token did not block challenge: %v", err)
	}
	if err := os.Remove(private); err != nil {
		t.Fatal(err)
	}
	out, err := executeFactoryCommand(t, "--config", config, "order", "show", "meter")
	var v factory.OrderView
	if err != nil || json.Unmarshal([]byte(out), &v) != nil || v.ID != "meter" || v.Stage != "Draft" || v.Subject == "" || strings.Contains(out, "private statement") {
		t.Fatalf("unexpected order view: %v %s", err, out)
	}
	health, err := executeFactoryCommand(t, "--config", config, "order", "health", "meter", "1h")
	if err != nil || !strings.Contains(health, `"alerts":[]`) || strings.Contains(health, "private statement") {
		t.Fatalf("health %q %v", health, err)
	}
	if _, err := executeFactoryCommand(t, "--config", config, "order", "health", "meter", "1ns"); err == nil {
		t.Fatal("stale order ignored")
	}
	if _, err := executeFactoryCommand(t, "--config", config, "order", "export", "meter"); err == nil {
		t.Fatal("exported a draft without a candidate")
	}
}

func TestOrderPermissionReaderUsesDedicatedCredential(t *testing.T) {
	token := strings.Repeat("a", 48)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/repos/acme/meter/collaborators/ana/permission" || r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("unexpected permission request")
		}
		fmt.Fprint(w, `{"permission":"write","user":{"login":"ana","type":"User"}}`)
	}))
	defer server.Close()
	cfg := factory.Default()
	cfg.ForgeConnector.GitHub.APIBaseURL = server.URL
	cfg.ForgeConnector.GitHub.TokenFile = writeIngressFile(t, t.TempDir(), "legacy", strings.Repeat("b", 48))
	if _, err := orderPermissionReader(cfg); err == nil {
		t.Fatal("accepted the legacy token")
	}
	cfg.Orders.PermissionTokenFile = writeIngressFile(t, t.TempDir(), "reader", token)
	reader, err := orderPermissionReader(cfg)
	if err != nil {
		t.Fatal(err)
	}
	fact, err := reader.ReadPermission(t.Context(), forge.PermissionQuery{Repository: "acme/meter", Actor: "ana", MinimumPermission: "write"})
	if err != nil || !fact.Verified || !fact.MeetsRequirement {
		t.Fatalf("permission: %v, %v", fact, err)
	}
}

func TestOrderDecisionRequiresPrivateObject(t *testing.T) {
	path := writeIngressFile(t, t.TempDir(), "answer.json", `{"Reason":"try another fixture"}`)
	var answer factory.OrderAnswer
	if err := readOrderDecision(path, &answer); err != nil || answer.Reason != "try another fixture" {
		t.Fatalf("valid answer: %v", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if err := readOrderDecision(path, &answer); err == nil {
		t.Fatal("public decision accepted")
	}
	for _, raw := range []string{`null`, `{}{}`, `{"grant":true}`, `{"Reason":"yes","Reason":"no"}`} {
		if err := readOrderDecision(writeIngressFile(t, t.TempDir(), "bad.json", raw), &answer); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestOrderVerifyOffline(t *testing.T) {
	_, pub, key := cliEvidenceKeys(t, 11)
	_, other, _ := cliEvidenceKeys(t, 12)
	seal := func(kind string, value any) evidence.OrderSeal {
		t.Helper()
		out, err := evidence.SealOrder(kind, value, key)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	details := json.RawMessage(`{"source":"private"}`)
	authorized, machine, manual := ordertest.Scope()
	files, qualification := ordertest.Package(ordertest.Base(), ordertest.Tool())
	b := evidence.OrderBundle{Scope: seal("scope", evidence.OrderScope{OrderID: "meter", Revision: 1, Details: authorized, Criteria: []evidence.OrderCondition{{ID: "replay", Details: machine}, {ID: "review", Manual: true, Details: manual}}}), Attachments: files}
	value := ordertest.Measurement(files, "replay", "one", "row", ordertest.Tool())
	c := evidence.OrderCandidate{ScopeDigest: b.Scope.Digest, Generation: 1, Details: qualification,
		Manifest: ordertest.Manifest(files),
		Results:  []evidence.OrderResult{{ID: "replay", Status: "PASS", Proof: "proof-replay.bin", Details: value}, {ID: "review", Status: "PENDING_HUMAN", Details: ordertest.Pending(files)}}}
	b.Candidate = seal("candidate", c)
	path := filepath.Join(t.TempDir(), "bundle.json")
	verify := func(data string, keys string, wantOK bool) string {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		out, err := executeFactoryCommand(t, "--config", path+".absent", "order", "verify", path, keys)
		if (err == nil) != wantOK || strings.Contains(out, "private") {
			t.Fatalf("unexpected verification result %s %v", out, err)
		}
		return out
	}
	encode := func() string {
		t.Helper()
		data, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		return string(data) + "\n"
	}
	raw := encode()
	var verdict evidence.OrderVerdict
	if err := json.Unmarshal([]byte(verify(raw, pub, true)), &verdict); err != nil || !verdict.Integrity || !verdict.MachineReady ||
		verdict.Attested || verdict.Freshness != "unknown" || verdict.Revocation != "unknown" {
		t.Fatalf("offline verdict = %+v, %v", verdict, err)
	}
	verify(raw, other, false)
	verify(raw+"{}", pub, false)
	verify(`{"scope":{},`+raw[1:], pub, false)
	verify(`{"extra":true,`+raw[1:], pub, false)
	b.Receipt = seal("receipt", evidence.OrderReceipt{OrderID: "meter", Revision: 1, Generation: 1, CandidateDigest: b.Candidate.Digest, Decision: "attest", Answers: map[string]bool{"review": true}, Details: details})
	if err := json.Unmarshal([]byte(verify(encode(), pub, true)), &verdict); err != nil || !verdict.Attested {
		t.Fatal("signed human receipt missing")
	}
	proof := b.Attachments["proof-replay.bin"]
	b.Attachments["proof-replay.bin"] = []byte("substituted")
	verify(encode(), pub, false)
	b.Attachments["proof-replay.bin"] = proof
	b.Receipt = evidence.OrderSeal{}
	c.Results[0].Status = "FAIL"
	c.Results[0].Details = ordertest.Measurement(files, "replay", "two", "row", ordertest.Tool())
	c.Manifest = ordertest.Manifest(files)
	b.Candidate = seal("candidate", c)
	verify(encode(), pub, false)
}

func TestOrderTeamExport(t *testing.T) {
	file, _, key := cliEvidenceKeys(t, 8)
	src := forge.TeamInput{Order: "meter", Project: "power", Team: "product", Owner: "ana", Requester: "tom", Sponsor: "bob", Source: "contract", Revision: 1, Classification: "private", Statements: []forge.Statement{{ID: "reading", Text: "Persist each event once", Mandatory: true}}}
	in, err := json.Marshal(src)
	if err != nil {
		t.Fatal(err)
	}
	out, err := executeFactoryCommand(t, "order", "sign-input", writeIngressFile(t, t.TempDir(), "team.json", string(in)), file)
	if err != nil {
		t.Fatal(err)
	}
	policy := map[string]forge.TeamPolicy{"product": {Owner: "ana", Requester: "tom", Sponsor: "bob", PublicKey: key.Public().(ed25519.PublicKey), MaxAgeSeconds: 3600}}
	if _, err = forge.ImportTeam([]byte(out), "meter", "power", policy, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestOrderProtectedHarnessExample(t *testing.T) {
	config := writeIngressFile(t, t.TempDir(), "factory.toml", `[harnesses.order-agent]
type="generic"
executable="/opt/esf/order-agent"
args=["--model","{{model}}"]
model="fixture-v1"
prompt_mode="stdin_file"
timeout="15m"
`)
	digest, err := executeFactoryCommand(t, "--config", config, "order", "harness-digest", "order-agent")
	if err != nil || !strings.HasPrefix(digest, "sha256:") || len(strings.TrimSpace(digest)) != 71 {
		t.Fatalf("example harness %s %v", digest, err)
	}
}

// ── V2 package review, export and verify ────────────────────────────────────

func v2CLIDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// v2CLIConfig writes one protected V2 order installation and returns its
// configuration, trusted public keys and signing key.
func v2CLIConfig(t *testing.T) (string, string, ed25519.PrivateKey) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	keyFile, pubFile, key := cliEvidenceKeys(t, 0x51)
	root, audit := filepath.Join(dir, "root"), filepath.Join(dir, "audit")
	for _, path := range []string{root, audit} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	proofPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := json.Marshal(factory.OrderPolicy{
		Project: "power",
		Approvals: factory.OrderApprovals{
			ProofKey: proofPub, ProofKeyMode: factory.ProofKeyModeDedicated,
		},
		Teams: map[string]forge.TeamPolicy{
			"product": {Owner: "ana", Requester: "tom", Sponsor: "bob", MaxAgeSeconds: 3600},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	policyFile := writeIngressFile(t, dir, "policy.json", string(policy))
	config := writeIngressFile(t, dir, "factory.toml", fmt.Sprintf(`[orders]
mode = "protected"
repositories = ["https://github.com/acme/api"]
queue = "orders"
root = %q
audit_root = %q
key_file = %q
public_key = %q
policy_file = %q
v2_mode = "protected"
v2_queue = "orders-v2"
v2_execution_queue = "orders-v2-execution"
`, root, audit, keyFile, pubFile, policyFile))
	return config, pubFile, key
}

// v2CLIEvidence builds one complete candidate that the committed V2 contract
// verifies offline: three distinct phases, one captured attempt and one
// programmatic observation with its fixture and raw proof.
func v2CLIEvidence(t *testing.T, key ed25519.PrivateKey, orderID string) (evidence.OrderSeal, evidence.OrderSeal, map[string][]byte) {
	t.Helper()
	digest := v2CLIDigest
	base, tree := strings.Repeat("a", 40), strings.Repeat("b", 40)
	patch := []byte("diff --git a/src/store/replay.go b/src/store/replay.go\n--- a/src/store/replay.go\n+++ b/src/store/replay.go\n@@ -1 +1 @@\n-old\n+new\n")
	pkg := []byte("v2 candidate package bytes")
	instructions := []byte("Open the export and read the quoted rows.\n")
	fixture := []byte("approved fixture bytes")
	rawProof := []byte("private raw proof bytes")
	const challenge = "challenge-1"
	builder, installer, verifier := digest("builder"), digest("installer"), digest("verifier")
	scope := evidence.OrderV2Scope{
		OrderID: orderID, Revision: 2, Generation: 1,
		PolicyDigest: digest("policy"), ContextDigest: digest("context"),
		Repositories: map[string]evidence.OrderV2Repository{"api": {Base: base}},
		Tasks: []evidence.OrderV2Task{{
			ID: "storage", Repository: "api", Owner: "ana",
			ReadPaths: []string{"src/store"}, WritePaths: []string{"src/store"},
		}},
		Checks: map[string]evidence.OrderV2Check{"replay": {
			Family: evidence.OrderV2FamilyProgrammatic, Expected: "A,B", Unit: "keys",
			FixtureDigest: digest(string(fixture)), ToolDigest: verifier, Mandatory: true,
		}},
		Obligations: []evidence.OrderV2Obligation{{ID: "replay", Check: "replay", Task: "storage"}},
		Programs:    evidence.OrderV2Programs{Builder: builder, Installer: installer, Verifier: verifier},
		Limits: evidence.OrderV2Limits{
			AttachmentBytes: 1 << 20, AttachmentFiles: 16, SpendMicros: 1000, RepairAttempts: 1, TrialMinutes: 5,
		},
		Phases:                  []string{evidence.OrderV2PhaseBuilder, evidence.OrderV2PhaseTarget, evidence.OrderV2PhaseVerifier},
		Files:                   []string{"package.bin", evidence.OrderV2TrialInstructionsFile},
		TrialInstructionsDigest: digest(string(instructions)),
		Trials:                  []evidence.OrderV2TrialAssignment{{ID: "trial-ana", Reviewer: "ana", Role: "reviewer"}},
	}
	scopeSeal, err := evidence.SealOrder(evidence.OrderKindScopeV2, scope, key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	phase := func(name, cube, program, input string, started, ended time.Time) evidence.OrderV2PhaseReceipt {
		return evidence.OrderV2PhaseReceipt{
			Phase: name, CubeID: cube, Challenge: challenge, ProgramDigest: program, InputDigest: input,
			Outcome: evidence.OrderV2PhasePass, Cleanup: true, Fresh: true, StartedAt: started, EndedAt: ended,
		}
	}
	phases := map[string]evidence.OrderV2PhaseReceipt{
		evidence.OrderV2PhaseBuilder:  phase(evidence.OrderV2PhaseBuilder, "cube-builder", builder, "", now.Add(-3*time.Hour), now.Add(-2*time.Hour)),
		evidence.OrderV2PhaseTarget:   phase(evidence.OrderV2PhaseTarget, "cube-target", installer, digest(string(pkg)), now.Add(-2*time.Hour), now.Add(-time.Hour)),
		evidence.OrderV2PhaseVerifier: phase(evidence.OrderV2PhaseVerifier, "cube-verifier", verifier, digest(string(pkg)), now.Add(-time.Hour), now.Add(-30*time.Minute)),
	}
	manifest := map[string]string{
		"package.bin":                               digest(string(pkg)),
		evidence.OrderV2TrialInstructionsFile:       digest(string(instructions)),
		evidence.OrderV2SourcePatchName("api"):      digest(string(patch)),
		evidence.OrderV2AttemptPatchName("storage"): digest(string(patch)),
		evidence.OrderV2FixtureName("replay"):       digest(string(fixture)),
		evidence.OrderV2ProofName("replay"):         digest(string(rawProof)),
	}
	candidate := evidence.OrderV2Candidate{
		OrderID: orderID, Revision: 2, ScopeDigest: scopeSeal.Digest, Generation: 1, Challenge: challenge,
		Attempts: []evidence.OrderV2Attempt{{
			ID: "storage", Task: "storage", InputTree: base, OutputTree: tree,
			PatchDigest: digest(string(patch)), Paths: []string{"src/store/replay.go"},
		}},
		Repositories:  map[string]evidence.OrderV2CombinedTree{"api": {Base: base, Tree: tree, PatchDigest: digest(string(patch))}},
		Phases:        phases,
		PackageDigest: digest(string(pkg)),
		Manifest:      manifest,
		ProofManifest: map[string]string{"replay": digest(string(rawProof))},
		Results: []evidence.OrderV2Result{{
			ID: "replay", Check: "replay", Status: evidence.OrderV2StatusPass, Actual: "A,B", Unit: "keys",
			PackageDigest: digest(string(pkg)), TargetCubeID: "cube-target", Challenge: challenge,
			FixtureDigest: digest(string(fixture)), ToolDigest: verifier, RawProofDigest: digest(string(rawProof)),
			Proof: evidence.OrderV2ProofName("replay"),
		}},
		TrialInstructions: digest(string(instructions)),
	}
	candidateSeal, err := evidence.SealOrder(evidence.OrderKindCandidateV2, candidate, key)
	if err != nil {
		t.Fatal(err)
	}
	attachments := map[string][]byte{
		"package.bin":                               pkg,
		evidence.OrderV2TrialInstructionsFile:       instructions,
		evidence.OrderV2SourcePatchName("api"):      patch,
		evidence.OrderV2AttemptPatchName("storage"): patch,
		evidence.OrderV2FixtureName("replay"):       fixture,
		evidence.OrderV2ProofName("replay"):         rawProof,
	}
	return scopeSeal, candidateSeal, attachments
}

func v2CLIRecordedOrder(t *testing.T, config string, key ed25519.PrivateKey) (string, evidence.OrderSeal, evidence.OrderSeal, map[string][]byte) {
	t.Helper()
	cfg, err := factory.LoadConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	desk, err := factory.OpenV2OrderDesk(cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	create, err := factory.NewV2Event("create", "requester", desk.Project(), time.Now().UTC(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = create.WithEventID("cli-create-1"); err != nil {
		t.Fatal(err)
	}
	order, _, err := desk.Create(create)
	if err != nil {
		t.Fatal(err)
	}
	scopeSeal, candidateSeal, attachments := v2CLIEvidence(t, key, order.ID)
	for _, data := range attachments {
		if _, err = desk.StoreBlob(data); err != nil {
			t.Fatal(err)
		}
	}
	publish, err := factory.NewV2Event("candidate_publish", "coordinator", desk.Project(), time.Now().UTC(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = publish.WithEventID("cli-publish-1"); err != nil {
		t.Fatal(err)
	}
	if _, err = desk.PublishCandidate(order.ID, publish, factory.V2CandidateRef{
		Digest: candidateSeal.Digest, Generation: 1, At: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err = desk.V2RecordCandidate(order.ID, scopeSeal, candidateSeal); err != nil {
		t.Fatal(err)
	}
	return order.ID, scopeSeal, candidateSeal, attachments
}

func v2CLIRejectedBundle(t *testing.T, key ed25519.PrivateKey, scopeSeal, candidateSeal evidence.OrderSeal, attachments map[string][]byte) evidence.OrderV2Bundle {
	t.Helper()
	var candidate evidence.OrderV2Candidate
	if err := evidence.VerifyOrderSeal(candidateSeal, evidence.OrderKindCandidateV2, []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}, &candidate); err != nil {
		t.Fatal(err)
	}
	disposition := evidence.OrderV2Disposition{
		OrderID: candidate.OrderID, Revision: candidate.Revision, Generation: candidate.Generation,
		CandidateDigest: candidateSeal.Digest, Outcome: evidence.OrderV2OutcomeRejected,
		HumanEvents: []evidence.OrderV2HumanEvent{{
			ID: "reject-1", Actor: "ana", Role: "reviewer", Purpose: "package_review",
			Subject: evidence.OrderV2OutcomeSubject, Answer: evidence.OrderV2AnswerReject, Digest: v2CLIDigest("reject-event"),
		}},
	}
	dispositionSeal, err := evidence.SealOrder(evidence.OrderKindDispositionV2, disposition, key)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := evidence.OrderV2Checkpoint{
		OrderID: candidate.OrderID, Revision: candidate.Revision, Generation: candidate.Generation,
		Sequence: 1, Candidate: candidateSeal.Digest, Disposition: dispositionSeal.Digest, ObservedAt: time.Now().UTC(),
	}
	checkpointSeal, err := evidence.SealOrder(evidence.OrderKindCheckpointV2, checkpoint, key)
	if err != nil {
		t.Fatal(err)
	}
	return evidence.OrderV2Bundle{
		Scope: scopeSeal, Candidate: candidateSeal, Disposition: dispositionSeal,
		Checkpoint: checkpointSeal, Attachments: attachments,
	}
}

func TestOrderV2PackageCommands(t *testing.T) {
	for name, count := range map[string]int{"route": 1, "issue": 4, "decide": 2, "status": 1} {
		cmd, _, err := rootCommand().Find([]string{"order", "v2", "package", name})
		if err != nil || cmd.Name() != name || cmd.Hidden {
			t.Fatalf("order v2 package %s must exist and be advertised: %v", name, err)
		}
		if cmd.Args == nil || cmd.Args(cmd, make([]string, count-1)) == nil || cmd.Args(cmd, make([]string, count+1)) == nil {
			t.Fatalf("order v2 package %s must require exactly %d arguments", name, count)
		}
	}
	for name, bounds := range map[string][2]int{"export": {1, 2}, "verify": {2, 2}} {
		cmd, _, err := rootCommand().Find([]string{"order", "v2", name})
		if err != nil || cmd.Name() != name {
			t.Fatalf("missing order v2 %s: %v", name, err)
		}
		if cmd.Args == nil || cmd.Args(cmd, make([]string, bounds[0]-1)) == nil ||
			cmd.Args(cmd, make([]string, bounds[0])) != nil || cmd.Args(cmd, make([]string, bounds[1])) != nil ||
			cmd.Args(cmd, make([]string, bounds[1]+1)) == nil {
			t.Fatalf("order v2 %s must accept %d to %d arguments", name, bounds[0], bounds[1])
		}
		if name == "export" && cmd.Hidden {
			t.Fatal("order v2 export must be advertised")
		}
	}
	verify, _, err := rootCommand().Find([]string{"order", "v2", "verify"})
	if err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"head", "generation", "as-of", "require-current"} {
		if verify.Flags().Lookup(flag) == nil {
			t.Fatalf("order v2 verify has no --%s flag", flag)
		}
	}
	// Production V2 lifecycle controls are advertised.
	for _, name := range []string{"dispatch", "scan", "wake", "stop"} {
		cmd, _, err := rootCommand().Find([]string{"order", "v2", name})
		if err != nil || cmd.Hidden {
			t.Fatalf("command %s must be advertised: %v", name, err)
		}
	}
}

func TestOrderV2PackageAnswerStrict(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		return writeIngressFile(t, dir, name, body)
	}
	for name, body := range map[string]string{
		"accept": `{"verdict":"accept","answers":{"review":true}}`,
		"return": `{"verdict":"return","criterion":"replay","correction":"quote embedded commas"}`,
		"reject": `{"verdict":"reject","reason":"the export misses the selected site"}`,
	} {
		if _, err := readV2PackageAnswerFile(write(name+".json", body)); err != nil {
			t.Fatalf("valid %s answer refused: %v", name, err)
		}
	}
	for name, body := range map[string]string{
		"accept without judgments":  `{"verdict":"accept"}`,
		"accept negative":           `{"verdict":"accept","answers":{"review":false}}`,
		"accept with correction":    `{"verdict":"accept","answers":{"review":true},"correction":"x"}`,
		"return without criterion":  `{"verdict":"return","correction":"x"}`,
		"return without correction": `{"verdict":"return","criterion":"replay"}`,
		"return with judgments":     `{"verdict":"return","criterion":"replay","correction":"x","answers":{"review":true}}`,
		"reject with criterion":     `{"verdict":"reject","criterion":"replay"}`,
		"unknown verdict":           `{"verdict":"maybe"}`,
		"unknown field":             `{"verdict":"reject","private":"text"}`,
		"duplicate keys":            `{"verdict":"accept","verdict":"reject"}`,
	} {
		path := write("bad-"+strings.ReplaceAll(name, " ", "-")+".json", body)
		if _, err := readV2PackageAnswerFile(path); err == nil {
			t.Fatalf("accepted invalid answer: %s", name)
		} else if orderExitCode(err) != orderExitRefused {
			t.Fatalf("%s must be refused, got exit %d", name, orderExitCode(err))
		}
	}
	public := write("public.json", `{"verdict":"reject"}`)
	if err := os.Chmod(public, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readV2PackageAnswerFile(public); err == nil {
		t.Fatal("accepted a public answer file")
	}
	// The gateway response wraps the signed event and the frozen answer.
	event := chat.V2DecisionEvent{
		Challenge: chat.V2DecisionChallenge{Binding: chat.V2DecisionBinding{
			OrderID: "meter", Purpose: chat.V2DecisionPackage, Generation: 1,
		}},
		Verdict: "reject",
	}
	valid, err := json.Marshal(v2PackageResponseFile{Version: v2CLIPackageResponseVersion, Event: event, Answer: factory.V2PackageAnswer{Verdict: "reject"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readV2PackageResponseFile(write("response.json", string(valid))); err != nil {
		t.Fatalf("valid response refused: %v", err)
	}
	for name, body := range map[string]string{
		"wrong version":   `{"version":"esf/order/package-response/v1","event":{"verdict":"reject"},"answer":{"verdict":"reject"}}`,
		"answer mismatch": `{"version":"esf/order/package-response/v2","event":{"verdict":"reject"},"answer":{"verdict":"return","criterion":"replay","correction":"x"}}`,
		"invalid answer":  `{"version":"esf/order/package-response/v2","event":{"verdict":"accept"},"answer":{"verdict":"accept"}}`,
	} {
		if _, err := readV2PackageResponseFile(write("bad-response-"+strings.ReplaceAll(name, " ", "-")+".json", body)); err == nil {
			t.Fatalf("accepted invalid response: %s", name)
		}
	}
}

func TestOrderV2ExitCodes(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want int
	}{
		"ok":                  {nil, orderExitOK},
		"generic":             {errors.New("unexpected"), orderExitFailure},
		"wrapped generic":     {fmt.Errorf("context: %w", errors.New("unexpected")), orderExitFailure},
		"refused":             {orderRefused(errors.New("bad bytes")), orderExitRefused},
		"stale":               {orderStale(errors.New("old subject")), orderExitStale},
		"closed":              {orderClosed(errors.New("recorded outcome")), orderExitClosed},
		"unavailable":         {orderUnavailable(errors.New("no desk")), orderExitUnavailable},
		"wrapped refused":     {fmt.Errorf("package: %w", orderRefused(errors.New("bad"))), orderExitRefused},
		"wrapped unavailable": {fmt.Errorf("package: %w", orderUnavailable(errors.New("bad"))), orderExitUnavailable},
	} {
		if got := orderExitCode(tc.err); got != tc.want {
			t.Errorf("%s: got exit %d want %d", name, got, tc.want)
		}
	}
}

func TestOrderV2PackageRefusesBeforeConfig(t *testing.T) {
	dir := t.TempDir()
	answer := writeIngressFile(t, dir, "answer.json", `{"verdict":"accept"}`)
	absent := filepath.Join(dir, "absent.toml")
	run := func(args ...string) (string, error) {
		return executeFactoryCommand(t, append([]string{"--config", absent}, args...)...)
	}
	if _, err := run("order", "v2", "package", "issue", "meter", "assignment", "ana", answer); err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("invalid answer was not refused locally: %v", err)
	}
	response := writeIngressFile(t, dir, "response.json", `{}`)
	if _, err := run("order", "v2", "package", "decide", "meter", response); err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("invalid response was not refused locally: %v", err)
	}
	valid := writeIngressFile(t, dir, "valid-answer.json", `{"verdict":"reject","reason":"wrong site"}`)
	if _, err := run("order", "v2", "package", "issue", "meter", "assignment", "ana", valid); err == nil || orderExitCode(err) != orderExitUnavailable {
		t.Fatalf("missing configuration was not reported as unavailable: %v", err)
	}
	if _, err := run("order", "v2", "package", "status", "meter"); err == nil || orderExitCode(err) != orderExitUnavailable {
		t.Fatalf("status without configuration was not unavailable: %v", err)
	}
}

func TestOrderV2ExportStatusVerify(t *testing.T) {
	config, publicKeys, key := v2CLIConfig(t)
	orderID, scopeSeal, candidateSeal, attachments := v2CLIRecordedOrder(t, config, key)
	statusOut, err := executeFactoryCommand(t, "--config", config, "order", "v2", "package", "status", orderID)
	if err != nil {
		t.Fatal(err)
	}
	var status factory.V2PackageStatus
	if json.Unmarshal([]byte(statusOut), &status) != nil || status.Candidate != candidateSeal.Digest || status.Generation != 1 || status.Outcome != "" {
		t.Fatalf("package status: %s", statusOut)
	}
	exportOut, err := executeFactoryCommand(t, "--config", config, "order", "v2", "export", orderID)
	if err != nil {
		t.Fatal(err)
	}
	var bundle evidence.OrderV2Bundle
	if json.Unmarshal([]byte(exportOut), &bundle) != nil || bundle.Candidate.Digest != candidateSeal.Digest || len(bundle.Attachments) != len(attachments) {
		t.Fatalf("package export did not bind the recorded candidate")
	}
	dir := t.TempDir()
	bundlePath := writeIngressFile(t, dir, "bundle.json", exportOut)
	verify := func(args ...string) (evidence.OrderV2Verdict, error) {
		out, err := executeFactoryCommand(t, append([]string{"order", "v2", "verify", bundlePath, publicKeys}, args...)...)
		var verdict evidence.OrderV2Verdict
		if out != "" {
			_ = json.Unmarshal([]byte(out), &verdict)
		}
		return verdict, err
	}
	if verdict, err := verify(); err != nil || verdict.Freshness != "unknown" || verdict.Current || verdict.Historical || !verdict.MachineReady {
		t.Fatalf("unanchored export: %+v %v", verdict, err)
	}
	asOf := time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano)
	if verdict, err := verify("--head", candidateSeal.Digest, "--generation", "1", "--as-of", asOf); err != nil ||
		!verdict.Trusted || !verdict.Integrity || !verdict.Current || verdict.Freshness != "current" {
		t.Fatalf("current export: %+v %v", verdict, err)
	}
	other := v2CLIDigest("replacement-candidate")
	if verdict, err := verify("--head", other, "--generation", "2", "--as-of", asOf); err != nil || !verdict.Historical || verdict.Current {
		t.Fatalf("historical export: %+v %v", verdict, err)
	}
	if _, err := verify("--head", other, "--generation", "2", "--as-of", asOf, "--require-current"); err == nil || orderExitCode(err) != orderExitStale {
		t.Fatalf("historical export was not stale for --require-current: %v", err)
	}
	_, wrongKeys, _ := cliEvidenceKeys(t, 0x71)
	if out, err := executeFactoryCommand(t, "order", "v2", "verify", bundlePath, wrongKeys); err == nil || orderExitCode(err) != orderExitRefused || strings.Contains(out, "private") {
		t.Fatalf("foreign key was not refused: %v", err)
	}
	tampered := strings.Replace(exportOut, `"scope":`, `"extra":true,"scope":`, 1)
	tamperedPath := writeIngressFile(t, dir, "tampered.json", tampered)
	if _, err := executeFactoryCommand(t, "order", "v2", "verify", tamperedPath, publicKeys); err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("tampered export was not refused: %v", err)
	}
	var candidateDoc evidence.OrderV2Candidate
	if err := evidence.VerifyOrderSeal(bundle.Candidate, evidence.OrderKindCandidateV2, []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}, &candidateDoc); err != nil {
		t.Fatal(err)
	}
	checkpointDoc := evidence.OrderV2Checkpoint{
		OrderID: candidateDoc.OrderID, Revision: candidateDoc.Revision, Generation: candidateDoc.Generation,
		Sequence: 1, Candidate: bundle.Candidate.Digest, ObservedAt: time.Now().UTC(),
	}
	checkpointSeal, err := evidence.SealOrder(evidence.OrderKindCheckpointV2, checkpointDoc, key)
	if err != nil {
		t.Fatal(err)
	}
	anchoredBundle := bundle
	anchoredBundle.Checkpoint = checkpointSeal
	anchoredPath := writeIngressFile(t, dir, "checkpoint-anchored.json", string(mustJSON(t, anchoredBundle)))
	if _, err := executeFactoryCommand(t, "order", "v2", "verify", anchoredPath, publicKeys,
		"--head", candidateSeal.Digest, "--generation", "1", "--as-of", asOf); err != nil {
		t.Fatalf("anchored checkpoint export did not verify: %v", err)
	}
	tamperedCheckpoint := anchoredBundle
	tamperedCheckpoint.Checkpoint = checkpointSeal
	tamperedCheckpoint.Checkpoint.Signature = append([]byte(nil), checkpointSeal.Signature...)
	tamperedCheckpoint.Checkpoint.Signature[0] ^= 0xff
	tamperedCheckpointPath := writeIngressFile(t, dir, "checkpoint-tampered.json", string(mustJSON(t, tamperedCheckpoint)))
	if _, err := executeFactoryCommand(t, "order", "v2", "verify", tamperedCheckpointPath, publicKeys); err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("tampered checkpoint seal was not refused: %v", err)
	}
	_, _, otherKey := cliEvidenceKeys(t, 0x72)
	foreignCheckpoint, err := evidence.SealOrder(evidence.OrderKindCheckpointV2, checkpointDoc, otherKey)
	if err != nil {
		t.Fatal(err)
	}
	foreignBundle := anchoredBundle
	foreignBundle.Checkpoint = foreignCheckpoint
	foreignPath := writeIngressFile(t, dir, "checkpoint-foreign.json", string(mustJSON(t, foreignBundle)))
	if _, err := executeFactoryCommand(t, "order", "v2", "verify", foreignPath, publicKeys); err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("checkpoint signed by an unknown key was not refused: %v", err)
	}
	malformedDoc := checkpointDoc
	malformedDoc.Candidate = "not-a-digest"
	malformedCheckpoint, err := evidence.SealOrder(evidence.OrderKindCheckpointV2, malformedDoc, key)
	if err != nil {
		t.Fatal(err)
	}
	malformedBundle := anchoredBundle
	malformedBundle.Checkpoint = malformedCheckpoint
	malformedPath := writeIngressFile(t, dir, "checkpoint-malformed.json", string(mustJSON(t, malformedBundle)))
	if _, err := executeFactoryCommand(t, "order", "v2", "verify", malformedPath, publicKeys); err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("malformed checkpoint structure was not refused: %v", err)
	}
	if _, err := executeFactoryCommand(t, "order", "v2", "verify", anchoredPath, publicKeys,
		"--head", other, "--generation", "1", "--as-of", asOf); err == nil || orderExitCode(err) != orderExitStale {
		t.Fatalf("mismatched trusted head was not stale: %v", err)
	}
	otherAnchorDoc := checkpointDoc
	otherAnchorDoc.Candidate = other
	otherAnchorDoc.Generation = 1
	otherAnchor, err := evidence.SealOrder(evidence.OrderKindCheckpointV2, otherAnchorDoc, key)
	if err != nil {
		t.Fatal(err)
	}
	otherAnchorBundle := anchoredBundle
	otherAnchorBundle.Checkpoint = otherAnchor
	otherAnchorPath := writeIngressFile(t, dir, "checkpoint-other-anchor.json", string(mustJSON(t, otherAnchorBundle)))
	if _, err := executeFactoryCommand(t, "order", "v2", "verify", otherAnchorPath, publicKeys,
		"--head", other, "--generation", "1", "--as-of", asOf); err == nil || orderExitCode(err) != orderExitStale {
		t.Fatalf("checkpoint naming another candidate was not stale: %v", err)
	}
	if _, err := executeFactoryCommand(t, "--config", config, "order", "v2", "export", orderID, v2CLIDigest("missing")); err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("unknown digest was not refused: %v", err)
	}
	if out, err := executeFactoryCommand(t, "--config", config, "order", "v2", "export", orderID, candidateSeal.Digest); err != nil || !strings.Contains(out, candidateSeal.Digest) {
		t.Fatalf("digest export: %v", err)
	}
	rejected := v2CLIRejectedBundle(t, key, scopeSeal, candidateSeal, attachments)
	rejectedPath := writeIngressFile(t, dir, "rejected.json", string(mustJSON(t, rejected)))
	out, err := executeFactoryCommand(t, "order", "v2", "verify", rejectedPath, publicKeys,
		"--head", candidateSeal.Digest, "--generation", "1", "--as-of", asOf)
	var verdict evidence.OrderV2Verdict
	if json.Unmarshal(firstJSONLine(out), &verdict) != nil || err == nil || orderExitCode(err) != orderExitClosed ||
		verdict.Outcome != evidence.OrderV2OutcomeRejected || !verdict.Current {
		t.Fatalf("closed record: %+v %v", verdict, err)
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// firstJSONLine returns the first JSON document in combined command output.
// A classified command prints its verdict before the error line.
func firstJSONLine(out string) []byte {
	if index := strings.IndexByte(out, '\n'); index >= 0 {
		return []byte(out[:index])
	}
	return []byte(out)
}

// ── V2 opening balance (cutover) ────────────────────────────────────────────

// v2CLICutoverConfig writes one protected V2 installation whose order policy
// carries the observer key and the approved budget the cutover path checks.
func v2CLICutoverConfig(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	journalKey, journalPub, _ := cliEvidenceKeys(t, 0x54)
	_, _, observer := cliEvidenceKeys(t, 0x55)
	_, _, proofPriv := cliEvidenceKeys(t, 0x56)
	root, audit := filepath.Join(dir, "root"), filepath.Join(dir, "audit")
	for _, path := range []string{root, audit} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	budget := factory.V2BudgetPolicy{
		CeilingMicros: 1000, OrderCeilingMicros: 500,
		Phases: map[string]int64{
			factory.V2PhasePlanning: 100, factory.V2PhaseAttempt: 500,
			factory.V2PhaseVerification: 300, factory.V2PhaseRepair: 100, factory.V2PhaseTrial: 100,
		},
		Account: "acct-team", MaxPlans: 2, MaxAttempts: 4, MaxRepairs: 1,
	}
	policy := factory.OrderPolicy{
		Project: "power",
		Approvals: factory.OrderApprovals{
			ProofKey: proofPriv.Public().(ed25519.PublicKey), ProofKeyMode: factory.ProofKeyModeDedicated,
		},
		Teams: map[string]forge.TeamPolicy{
			"product": {Owner: "ana", Requester: "tom", Sponsor: "bob", MaxAgeSeconds: 3600},
		},
		Limits: factory.OrderLimits{
			LifetimeSeconds: 3600, Parallel: 1, Repairs: 1, MaxAttempts: 4,
			MaxCostMicros: 500, AttemptMicros: 100, VerificationMicros: 100,
		},
		Options: map[string]string{"v2_budget": string(mustJSON(t, budget))},
		Runtime: factory.OrderRuntime{ObserverKey: observer.Public().(ed25519.PublicKey)},
	}
	policyFile := writeIngressFile(t, dir, "cutover-policy.json", string(mustJSON(t, policy)))
	config := writeIngressFile(t, dir, "cutover-factory.toml", fmt.Sprintf(`[orders]
mode = "protected"
repositories = ["https://github.com/acme/api"]
queue = "orders"
root = %q
audit_root = %q
key_file = %q
public_key = %q
policy_file = %q
v2_mode = "protected"
v2_queue = "orders-v2"
v2_execution_queue = "orders-v2-execution"
`, root, audit, journalKey, journalPub, policyFile))
	return config, observer
}

// v2CLICutoverDocument returns the compact signed cutover document the
// observer service hands to the operator. Tests never put a private key in the
// file.
func v2CLICutoverDocument(t *testing.T, observer ed25519.PrivateKey, mutate func(*factory.V2Cutover)) []byte {
	t.Helper()
	cutover := factory.V2Cutover{
		Project: "power", Account: "acct-team",
		At: time.Now().UTC().Add(-time.Hour), OpeningMicros: 25,
	}
	if mutate != nil {
		mutate(&cutover)
	}
	if err := cutover.Sign(observer); err != nil {
		t.Fatal(err)
	}
	return mustJSON(t, cutover)
}

func TestOrderV2CutoverCommandSurface(t *testing.T) {
	bind, _, err := rootCommand().Find([]string{"order", "v2", "cutover", "bind"})
	if err != nil || bind.Name() != "bind" {
		t.Fatalf("missing order v2 cutover bind: %v", err)
	}
	if bind.Args == nil || bind.Args(bind, nil) == nil || bind.Args(bind, []string{"file.json"}) != nil ||
		bind.Args(bind, []string{"one", "two"}) == nil {
		t.Fatal("cutover bind must require exactly one file")
	}
	status, _, err := rootCommand().Find([]string{"order", "v2", "cutover", "status"})
	if err != nil || status.Name() != "status" {
		t.Fatalf("missing order v2 cutover status: %v", err)
	}
	if status.Args == nil || status.Args(status, nil) != nil || status.Args(status, []string{"extra"}) == nil {
		t.Fatal("cutover status must take no arguments")
	}
	if _, _, err := rootCommand().Find([]string{"order", "v2", "verify"}); err != nil {
		t.Fatalf("offline verify command disappeared: %v", err)
	}
}

func TestOrderV2CutoverBindStatusIdempotent(t *testing.T) {
	config, observer := v2CLICutoverConfig(t)
	dir := t.TempDir()
	run := func(args ...string) (string, error) {
		return executeFactoryCommand(t, append([]string{"--config", config}, args...)...)
	}
	valid := writeIngressFile(t, dir, "valid.json", string(v2CLICutoverDocument(t, observer, func(cutover *factory.V2Cutover) {
		cutover.OpeningMicros = 25
	})))

	out, err := run("order", "v2", "cutover", "status")
	var status factory.V2CutoverStatus
	if json.Unmarshal(firstJSONLine(out), &status) != nil || err == nil ||
		orderExitCode(err) != orderExitRefused || status.State != factory.V2CutoverStateMissing || status.Bound {
		t.Fatalf("unbound status: %v %v\n%s", err, orderExitCode(err), out)
	}

	out, err = run("order", "v2", "cutover", "bind", valid)
	var bound struct {
		Bound         bool                    `json:"bound"`
		OpeningMicros int64                   `json:"opening_micros"`
		Status        factory.V2CutoverStatus `json:"status"`
	}
	if err != nil || json.Unmarshal(firstJSONLine(out), &bound) != nil {
		t.Fatalf("bind: %v\n%s", err, out)
	}
	if !bound.Bound || bound.OpeningMicros != 25 || bound.Status.State != factory.V2CutoverStateBound || !bound.Status.Valid {
		t.Fatalf("bind result: %+v", bound)
	}

	out, err = run("order", "v2", "cutover", "status")
	if err != nil || json.Unmarshal(firstJSONLine(out), &status) != nil ||
		status.State != factory.V2CutoverStateBound || !status.Bound || !status.Valid || status.OpeningMicros != 25 {
		t.Fatalf("bound status: %v\n%s", err, out)
	}

	// The same signed bytes replay without a second opening balance.
	out, err = run("order", "v2", "cutover", "bind", valid)
	if err != nil || json.Unmarshal(firstJSONLine(out), &bound) != nil || bound.OpeningMicros != 25 {
		t.Fatalf("replay: %v\n%s", err, out)
	}

	// Different bytes under the same project and account are refused and the
	// original amount remains committed.
	changed := writeIngressFile(t, dir, "changed.json", string(v2CLICutoverDocument(t, observer, func(cutover *factory.V2Cutover) {
		cutover.OpeningMicros = 26
	})))
	out, err = run("order", "v2", "cutover", "bind", changed)
	if err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("changed opening bytes were accepted: %v\n%s", err, out)
	}
	if strings.Contains(out, "26") {
		t.Fatalf("changed opening leaked into the refusal: %s", out)
	}
	out, err = run("order", "v2", "cutover", "status")
	if err != nil || json.Unmarshal(firstJSONLine(out), &status) != nil || status.OpeningMicros != 25 {
		t.Fatalf("refused bytes changed the bound evidence: %v\n%s", err, out)
	}

	_, _, foreign := cliEvidenceKeys(t, 0x56)
	wrongSigner := writeIngressFile(t, dir, "wrong-signer.json", string(v2CLICutoverDocument(t, foreign, nil)))
	if _, err = run("order", "v2", "cutover", "bind", wrongSigner); err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("foreign signer was accepted: %v", err)
	}

	mismatched := writeIngressFile(t, dir, "mismatched.json", string(v2CLICutoverDocument(t, observer, func(cutover *factory.V2Cutover) {
		cutover.Account = "acct-other"
	})))
	if _, err = run("order", "v2", "cutover", "bind", mismatched); err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("mismatched account was accepted: %v", err)
	}

	stale := writeIngressFile(t, dir, "stale.json", string(v2CLICutoverDocument(t, observer, func(cutover *factory.V2Cutover) {
		cutover.OpeningMicros = 0
		cutover.Prior = []factory.V2CutoverPriorCharge{{EffectID: "failed-plan", Phase: factory.V2PhasePlanning, Micros: 5}}
	})))
	if _, err = run("order", "v2", "cutover", "bind", stale); err == nil || orderExitCode(err) != orderExitStale {
		t.Fatalf("older evidence was not stale: %v", err)
	}
	out, err = run("order", "v2", "cutover", "status")
	if err != nil || json.Unmarshal(firstJSONLine(out), &status) != nil || status.OpeningMicros != 25 || !status.Valid {
		t.Fatalf("stale refusal changed the bound evidence: %v\n%s", err, out)
	}
}

func TestOrderV2CutoverFileStrict(t *testing.T) {
	dir := t.TempDir()
	config, observer := v2CLICutoverConfig(t)
	valid := v2CLICutoverDocument(t, observer, nil)
	write := func(name string, body []byte, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, body, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	pretty := bytes.Buffer{}
	if err := json.Indent(&pretty, valid, "", "  "); err != nil {
		t.Fatal(err)
	}
	unknownField := append([]byte(`{"private":"marker",`), valid[1:]...)
	for name, body := range map[string][]byte{
		"duplicate keys": []byte(`{"schema":"esf/order/budget/cutover/v2","schema":"esf/order/budget/cutover/v2"}`),
		"unknown field":  unknownField,
		"trailing value": append(append([]byte(nil), valid...), []byte(`{}`)...),
		"noncanonical":   pretty.Bytes(),
		"empty":          nil,
		"oversized":      bytes.Repeat([]byte("x"), v2CLICutoverBytes+1),
	} {
		path := write(strings.ReplaceAll(name, " ", "-")+".json", body, 0600)
		if _, err := readV2CutoverFile(path); err == nil || orderExitCode(err) != orderExitRefused {
			t.Fatalf("%s was not refused: %v", name, err)
		}
	}
	public := write("public.json", valid, 0644)
	if _, err := readV2CutoverFile(public); err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatal("a public cutover file was accepted")
	}
	// A valid document that an operator cannot have signed (no signature) is
	// readable locally but refused by the committed budget path.
	var unsigned factory.V2Cutover
	if err := json.Unmarshal(valid, &unsigned); err != nil {
		t.Fatal(err)
	}
	unsigned.Signature = nil
	unsignedPath := write("unsigned.json", mustJSON(t, unsigned), 0600)
	if _, err := executeFactoryCommand(t, "--config", config, "order", "v2", "cutover", "bind", unsignedPath); err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("unsigned evidence was accepted: %v", err)
	}
	// Decoding is refused before configuration is opened.
	absent := filepath.Join(dir, "absent.toml")
	malformed := write("malformed.json", unknownField, 0600)
	if _, err := executeFactoryCommand(t, "--config", absent, "order", "v2", "cutover", "bind", malformed); err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("malformed evidence was not refused locally: %v", err)
	}
	if _, err := executeFactoryCommand(t, "--config", absent, "order", "v2", "cutover", "bind", write("good.json", valid, 0600)); err == nil || orderExitCode(err) != orderExitUnavailable {
		t.Fatalf("missing configuration was not unavailable: %v", err)
	}
}

func TestOrderV2DisposeReloadClassifiedStale(t *testing.T) {
	config, _, _ := v2CLIConfig(t)
	cfg, err := loadConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	desk, err := factory.OpenV2OrderDesk(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	binding := chat.V2DecisionBinding{OrderID: "missing-order", Generation: 7}
	for name, wrapped := range map[string]error{
		"stale subject":     fmt.Errorf("decision: %w", factory.ErrV2DecisionStale),
		"reload contention": fmt.Errorf("decision: %w", factory.ErrV2DecisionReload),
		"reload exhaustion": fmt.Errorf("decision: %w: reload attempts exhausted", factory.ErrV2DecisionStale),
	} {
		if got := orderExitCode(classifyV2DisposeError(desk, binding, wrapped)); got != orderExitStale {
			t.Errorf("%s: got exit %d want stale", name, got)
		}
	}
}
