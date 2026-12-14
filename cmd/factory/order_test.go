package main

import (
	"crypto/ed25519"
	"encoding/json"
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
