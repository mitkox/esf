package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/operator"
	"github.com/mitkox/esf/internal/spec"
	"github.com/mitkox/esf/internal/tomlx"
)

func TestOrderGatewayCommandsAttached(t *testing.T) {
	gateway, _, err := rootCommand().Find([]string{"order", "gateway"})
	if err != nil || gateway.Name() != "gateway" || gateway.Hidden {
		t.Fatalf("order gateway command is missing or hidden: %v", err)
	}
	for name, count := range map[string]int{"serve": 1, "session": 0} {
		cmd, _, err := rootCommand().Find([]string{"order", "gateway", name})
		if err != nil || cmd.Name() != name || cmd.Hidden {
			t.Fatalf("order gateway %s is missing or hidden: %v", name, err)
		}
		if cmd.Args == nil {
			t.Fatalf("order gateway %s has no argument validator", name)
		}
		if count == 0 {
			if err := cmd.Args(cmd, nil); err != nil {
				t.Fatalf("order gateway %s rejected no args: %v", name, err)
			}
			if err := cmd.Args(cmd, []string{"extra"}); err == nil {
				t.Fatalf("order gateway %s accepted an unexpected argument", name)
			}
		} else if cmd.Args(cmd, make([]string, count)) != nil || cmd.Args(cmd, make([]string, count-1)) == nil || cmd.Args(cmd, make([]string, count+1)) == nil {
			t.Fatalf("order gateway %s must require exactly %d argument(s)", name, count)
		}
	}
	session, _, _ := rootCommand().Find([]string{"order", "gateway", "session"})
	for _, flag := range []string{"socket", "role"} {
		if session.Flags().Lookup(flag) == nil {
			t.Fatalf("order gateway session is missing --%s", flag)
		}
	}
	// The standalone coordinator compatibility surface remains available.
	if _, _, err := rootCommand().Find([]string{"order", "v2", "serve"}); err != nil {
		t.Fatalf("order v2 serve compatibility command disappeared: %v", err)
	}
	var help bytes.Buffer
	root := rootCommand()
	root.SetOut(&help)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"order", "gateway", "--help"})
	if err := root.Execute(); err != nil {
		t.Fatalf("order gateway help: %v", err)
	}
	for _, want := range []string{"serve", "session"} {
		if !strings.Contains(help.String(), want) {
			t.Fatalf("order gateway help does not advertise %s:\n%s", want, help.String())
		}
	}
	// The independent proof service is an explicit gateway subcommand whose
	// serve command requires a config path and never reads a gateway key.
	proof, _, err := rootCommand().Find([]string{"order", "gateway", "proof"})
	if err != nil || proof.Name() != "proof" || proof.Hidden {
		t.Fatalf("order gateway proof command is missing or hidden: %v", err)
	}
	proofServe, _, err := rootCommand().Find([]string{"order", "gateway", "proof", "serve"})
	if err != nil || proofServe.Name() != "serve" || proofServe.Args == nil {
		t.Fatalf("order gateway proof serve command is missing: %v", err)
	}
	if proofServe.Args(proofServe, make([]string, 2)) == nil || proofServe.Args(proofServe, make([]string, 0)) == nil {
		t.Fatal("order gateway proof serve must require exactly one config argument")
	}
	if proofServe.Args(proofServe, make([]string, 1)) != nil {
		t.Fatal("order gateway proof serve rejected one config argument")
	}
	if !strings.Contains(help.String(), "proof") {
		t.Fatalf("order gateway help does not advertise proof:\n%s", help.String())
	}
}

func TestOrderGatewayProofServeRefusesBadInput(t *testing.T) {
	// Missing config file is refused before any listener opens.
	output, err := executeFactoryCommand(t, "order", "gateway", "proof", "serve", filepath.Join(t.TempDir(), "missing.json"))
	if err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("proof serve with missing config = %v (exit %d)\n%s", err, orderExitCode(err), output)
	}
	dir, err := os.MkdirTemp("/tmp", "esf-proofcli-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(real, "proof.json")
	if err = os.WriteFile(configPath, []byte(`{"project":"power"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Owner-only but incomplete config fails closed with the refusal class.
	output, err = executeFactoryCommand(t, "order", "gateway", "proof", "serve", configPath)
	if err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("proof serve with incomplete config = %v (exit %d)\n%s", err, orderExitCode(err), output)
	}
	for _, secret := range []string{"PRIVATE KEY", "proof_key"} {
		if strings.Contains(output, secret) || (err != nil && strings.Contains(err.Error(), secret)) {
			t.Fatalf("proof serve output leaked %q:\n%s\nerr=%v", secret, output, err)
		}
	}
	// World-readable config is refused before decoding.
	if err = os.Chmod(configPath, 0o644); err != nil {
		t.Fatal(err)
	}
	output, err = executeFactoryCommand(t, "order", "gateway", "proof", "serve", configPath)
	if err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("proof serve with world-readable config = %v (exit %d)\n%s", err, orderExitCode(err), output)
	}
}

func TestOrderGatewayServeAndSessionRefuseBadInput(t *testing.T) {
	fixture := newGatewayCLIFixture(t, uint32(os.Geteuid()), "http://127.0.0.1:9")
	// Missing config file is refused before any listener opens.
	output, err := executeFactoryCommand(t, "order", "gateway", "serve", filepath.Join(fixture.dir, "missing.json"))
	if err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("serve with missing config = %v (exit %d)\n%s", err, orderExitCode(err), output)
	}
	// World-readable config is refused and no secret is printed.
	if err = os.Chmod(fixture.cfgPath, 0o644); err != nil {
		t.Fatal(err)
	}
	output, err = executeFactoryCommand(t, "order", "gateway", "serve", fixture.cfgPath)
	if err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("serve with world-readable config = %v (exit %d)\n%s", err, orderExitCode(err), output)
	}
	for _, secret := range []string{fixture.bearer, "PRIVATE KEY"} {
		if strings.Contains(output, secret) || (err != nil && strings.Contains(err.Error(), secret)) {
			t.Fatalf("serve output leaked %q:\n%s\nerr=%v", secret, output, err)
		}
	}
	// Session requires a socket and never reads gateway keys.
	output, err = executeFactoryCommand(t, "order", "gateway", "session")
	if err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("session without socket = %v (exit %d)\n%s", err, orderExitCode(err), output)
	}
}

func TestOrderGatewaySessionCommandAndConsoleRead(t *testing.T) {
	fixture := newGatewayCLIFixture(t, uint32(os.Geteuid()), "")
	var indexRequests atomic.Int32
	var unauthorized atomic.Int32
	var sawIdentityHeader atomic.Bool
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+fixture.bearer {
			unauthorized.Add(1)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/api/v1/console/orders" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		for _, header := range []string{"X-ESF-Order-Identity", "X-ESF-Order-Head", "X-ESF-Order-Projection", "X-ESF-Order-Subject"} {
			if len(r.Header.Values(header)) != 0 {
				sawIdentityHeader.Store(true)
			}
		}
		indexRequests.Add(1)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer console.Close()
	fixture.writeConfig(t, console.URL)

	cfg, err := operator.LoadConfig(fixture.cfgPath)
	if err != nil {
		t.Fatalf("operator.LoadConfig: %v", err)
	}
	gateway, err := operator.NewGateway(cfg)
	if err != nil {
		t.Fatalf("operator.NewGateway: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- gateway.Serve(ctx) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("gateway serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("gateway did not stop")
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if gateway.HTTPAddress() != "" {
			if _, statErr := os.Stat(fixture.socket); statErr == nil {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("gateway did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}

	output, err := executeFactoryCommand(t, "order", "gateway", "session", "--socket", fixture.socket)
	if err != nil {
		t.Fatalf("order gateway session: %v\n%s", err, output)
	}
	link := strings.TrimSpace(output)
	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatalf("session output is not a URL: %q", output)
	}
	if parsed.Scheme != "http" || parsed.Hostname() != "127.0.0.1" ||
		parsed.Path != "/gateway/session" || parsed.Query().Get("token") == "" {
		t.Fatalf("session link = %q, want a loopback one-time link", link)
	}
	for _, secret := range []string{fixture.bearer, "PRIVATE KEY"} {
		if strings.Contains(output, secret) {
			t.Fatalf("session output leaked %q: %s", secret, output)
		}
	}

	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       5 * time.Second,
	}
	response, err := noRedirect.Get(link)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("session link status = %d body=%s", response.StatusCode, body)
	}
	var sessionCookie *http.Cookie
	for _, cookie := range response.Cookies() {
		if cookie.Name == "esf_operator_session" {
			sessionCookie = cookie
		}
	}
	if sessionCookie == nil || !sessionCookie.HttpOnly || sessionCookie.Value == "" {
		t.Fatalf("session cookie = %+v, want a private HttpOnly cookie", sessionCookie)
	}
	base, _ := url.Parse("http://" + gateway.HTTPAddress())
	request, err := http.NewRequest(http.MethodGet, base.String()+"/api/v1/console/orders", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.AddCookie(sessionCookie)
	readResponse, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	readBody, _ := io.ReadAll(readResponse.Body)
	readResponse.Body.Close()
	if readResponse.StatusCode != http.StatusOK || strings.TrimSpace(string(readBody)) != "[]" {
		t.Fatalf("proxied console index = %d %s", readResponse.StatusCode, readBody)
	}
	if indexRequests.Load() != 1 || unauthorized.Load() != 0 || sawIdentityHeader.Load() {
		t.Fatalf("console index forwarding: requests=%d unauthorized=%d identityHeaders=%v",
			indexRequests.Load(), unauthorized.Load(), sawIdentityHeader.Load())
	}
	if strings.Contains(string(readBody), fixture.bearer) {
		t.Fatal("console bearer leaked to the browser response")
	}

	// A second gateway whose registry does not enroll this OS UID refuses the
	// CLI session with the refusal exit class.
	other := newGatewayCLIFixture(t, uint32(os.Geteuid())+1000, "")
	other.writeConfig(t, console.URL)
	otherCfg, err := operator.LoadConfig(other.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	otherGateway, err := operator.NewGateway(otherCfg)
	if err != nil {
		t.Fatal(err)
	}
	otherCtx, otherCancel := context.WithCancel(context.Background())
	otherDone := make(chan error, 1)
	go func() { otherDone <- otherGateway.Serve(otherCtx) }()
	deadline = time.Now().Add(5 * time.Second)
	for {
		if otherGateway.HTTPAddress() != "" {
			if _, statErr := os.Stat(other.socket); statErr == nil {
				break
			}
		}
		if time.Now().After(deadline) {
			otherCancel()
			t.Fatal("second gateway did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	output, err = executeFactoryCommand(t, "order", "gateway", "session", "--socket", other.socket)
	if err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("unregistered principal session = %v (exit %d)\n%s", err, orderExitCode(err), output)
	}
	otherCancel()
	select {
	case err := <-otherDone:
		if err != nil {
			t.Fatalf("second gateway serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second gateway did not stop")
	}
}

// ── CLI gateway fixtures ───────────────────────────────────────────────────

type gatewayCLIFixture struct {
	dir          string
	cfgPath      string
	socket       string
	bearer       string
	bearerPath   string
	registryPath string
	coordDir     string
	intakeKey    string
	decisionKey  string
	readKey      string
	consoleURL   string
}

func newGatewayCLIFixture(t *testing.T, uid uint32, consoleURL string) *gatewayCLIFixture {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "esf-gwcli-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(real, 0o700); err != nil {
		t.Fatal(err)
	}
	socketDir := filepath.Join(real, "sock")
	coordDir := filepath.Join(real, "coord")
	for _, path := range []string{socketDir, coordDir} {
		if err = os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	fixture := &gatewayCLIFixture{
		dir: real, cfgPath: filepath.Join(real, "gateway.json"),
		bearer:       "cli-console-bearer-secret-0123456789abcdef",
		bearerPath:   filepath.Join(real, "console-bearer"),
		registryPath: filepath.Join(real, "registry.json"),
		coordDir:     coordDir,
		socket:       filepath.Join(socketDir, "op.sock"),
	}
	if err = os.WriteFile(fixture.bearerPath, []byte(fixture.bearer+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, seed := range map[string]byte{"intake": 0x41, "decision": 0x42, "read": 0x43} {
		private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
		der, keyErr := x509.MarshalPKCS8PrivateKey(private)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		path := filepath.Join(real, name+".key")
		if err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		switch name {
		case "intake":
			fixture.intakeKey = path
		case "decision":
			fixture.decisionKey = path
		case "read":
			fixture.readKey = path
		}
	}
	registry, err := json.Marshal(operator.OperatorRegistry{
		Schema: "esf/operator/registry/v1",
		Principals: []operator.OperatorPrincipal{{
			UID: uid, Person: "ana", Project: "power", Roles: []string{"reader"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(fixture.registryPath, registry, 0o600); err != nil {
		t.Fatal(err)
	}
	fixture.writeConfig(t, consoleURL)
	return fixture
}

func (f *gatewayCLIFixture) writeConfig(t *testing.T, consoleURL string) {
	t.Helper()
	f.consoleURL = consoleURL
	cfg := operator.Config{
		Project:              "power",
		ConsoleURL:           consoleURL,
		ConsoleBearerFile:    f.bearerPath,
		ListenAddress:        "127.0.0.1:0",
		Socket:               f.socket,
		OperatorGID:          uint32(os.Getgid()),
		OperatorRegistryFile: f.registryPath,
		CoordinatorSocket:    filepath.Join(f.coordDir, "command.sock"),
		IntakeKeyFile:        f.intakeKey,
		DecisionKeyFile:      f.decisionKey,
		ReadKeyFile:          f.readKey,
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(f.cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// ── U4 authenticated CLI stack fixture ─────────────────────────────────────

const cliOperatorTenant = "11111111-1234-4321-8123-123456789012"

type cliOrderAuthority struct{}

func (cliOrderAuthority) ReadPermission(_ context.Context, q forge.PermissionQuery) (forge.PermissionFact, error) {
	return forge.PermissionFact{
		Provider: forge.ProviderGitHub, Actor: q.Actor, Repository: q.Repository,
		AccountType: "User", Verified: true, Permission: "write", MeetsRequirement: true,
	}, nil
}

func cliOperatorRiskPolicy() factory.RiskPolicy {
	return factory.RiskPolicy{
		Ceiling:            "low",
		Approvals:          map[string]int{"low": 0, "human-approval": 1, "high": 2},
		AutoMerge:          []string{"low"},
		DocsAllowlist:      []string{"docs/", "*.md", "README.md"},
		TestAllowlist:      []string{"*_test.go", "tests/", "testdata/"},
		RequiredPermission: factory.DefaultRiskPolicyPermission,
		ApprovalLifetime:   tomlx.FromStd(24 * time.Hour),
		Scopes:             map[string]factory.ScopeRisk{"default": {Ceiling: "low"}},
		WorkTypes: map[string]factory.WorkTypeRisk{
			"docs": {Tier: "low"}, "maintenance": {Tier: "low"},
			"feature": {Tier: "human-approval", RequiresSpec: true},
			"release": {Tier: "high", RequiresSpec: true},
		},
	}
}

type cliGatewayStack struct {
	dir            string
	desk           *factory.V2Desk
	operatorSocket string
	coordSocket    string
	publicKeyFile  string
	journalKey     ed25519.PrivateKey
	intakeKey      ed25519.PrivateKey
	decisionKey    ed25519.PrivateKey
	readKey        ed25519.PrivateKey
	bearer         string
	registryPath   string
	gatewayCfgPath string

	peerMu      sync.Mutex
	currentPeer operator.PeerIdentity

	stopOnce sync.Once
	stopFn   func()
}

func writeCLIKeyFile(t *testing.T, path string, key ed25519.PrivateKey) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func waitForCLISocket(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSocket != 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("socket %s did not appear", path)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func newCLIGatewayStack(t *testing.T) *cliGatewayStack {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	root, audit := filepath.Join(dir, "root"), filepath.Join(dir, "audit")
	operatorDir, coordDir, proofDir := filepath.Join(dir, "op"), filepath.Join(dir, "coord"), filepath.Join(dir, "proof")
	for _, path := range []string{root, audit, operatorDir, coordDir, proofDir} {
		if err = os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if err = os.Chmod(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	journalPub, journalKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	intakePub, intakeKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	decisionPub, decisionKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	readPub, readKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	proofPub, proofKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	journalKeyFile := filepath.Join(dir, "order.key")
	writeCLIKeyFile(t, journalKeyFile, journalKey)
	publicPEM, err := evidence.EncodePublicKeyPEM(journalPub)
	if err != nil {
		t.Fatal(err)
	}
	publicKeyFile := filepath.Join(dir, "order.pub")
	if err = os.WriteFile(publicKeyFile, publicPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	writeCLIKeyFile(t, filepath.Join(dir, "intake.key"), intakeKey)
	writeCLIKeyFile(t, filepath.Join(dir, "decision.key"), decisionKey)
	writeCLIKeyFile(t, filepath.Join(dir, "read.key"), readKey)

	// A local proof socket signs the coordinator's read-only proof request
	// lines with the pinned dedicated key. It performs no policy work; the
	// coordinator and real proof service tests own proof-service behavior.
	proofSocket := filepath.Join(proofDir, "proof.sock")
	proofListener, err := net.Listen("unix", proofSocket)
	if err != nil {
		t.Fatal(err)
	}
	stopProof := func() {
		_ = proofListener.Close()
		_ = os.Remove(proofSocket)
	}
	go func() {
		for {
			conn, acceptErr := proofListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				line, readErr := bufio.NewReader(c).ReadBytes('\n')
				if readErr != nil || len(line) == 0 {
					return
				}
				body := bytes.TrimSuffix(line, []byte("\n"))
				sig := ed25519.Sign(proofKey, append([]byte(factory.OrderProofAllowDomain), body...))
				_, _ = c.Write(sig)
			}(conn)
		}
	}()

	policy := factory.OrderPolicy{
		Project:      "power",
		Repositories: map[string]factory.OrderRepository{"api": {Slug: "acme/api"}},
		Teams: map[string]forge.TeamPolicy{
			"core": {Owner: "ana", Requester: "tom", Sponsor: "bob", MaxAgeSeconds: 3600},
		},
		Limits:     factory.OrderLimits{LifetimeSeconds: 3600},
		RiskPolicy: "standard", WorkType: "feature", MaxRisk: factory.RiskTierHumanApproval,
		ReadPublicKey: []byte(readPub),
		V2IntakeKeys: map[string][]byte{
			string(chat.OrderPurposeRequest):    intakePub,
			string(chat.OrderPurposeContribute): intakePub,
			string(chat.OrderPurposeInspect):    readPub,
		},
		Approvals: factory.OrderApprovals{
			GatewayKey: intakePub, DecisionKey: decisionPub,
			ProofKey: proofPub, ProofKeyMode: factory.ProofKeyModeDedicated, ProofSocket: proofSocket,
			Tenant: cliOperatorTenant, Conversation: "conversation-1",
			People: map[string]factory.OrderPerson{
				"tom": {GitHub: "tom-gh", Teams: "teams-tom", Roles: []string{"requester"}},
				"ana": {GitHub: "ana-gh", Teams: "teams-ana", Roles: []string{"owner", "reviewer"}},
				"ops": {GitHub: "ops-gh", Teams: "teams-ops", Roles: []string{"owner", "operator", "reviewer"}},
				"bob": {GitHub: "bob-gh", Teams: "teams-bob", Roles: []string{"sponsor", "owner"}},
			},
		},
	}
	policyFile := writeIngressFile(t, dir, "policy.json", string(mustJSON(t, policy)))
	configPath := writeIngressFile(t, dir, "factory.toml", fmt.Sprintf(`[orders]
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
`, root, audit, journalKeyFile, publicKeyFile, policyFile))
	cfg, err := factory.LoadConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Policies = map[string]factory.RiskPolicy{"standard": cliOperatorRiskPolicy()}
	desk, err := factory.OpenV2OrderDesk(cfg, true)
	if err != nil {
		t.Fatal(err)
	}

	keys := chat.OrderPurposeKeys{
		chat.OrderPurposeRequest: intakePub, chat.OrderPurposeContribute: intakePub,
		chat.OrderPurposeInspect: readPub,
	}
	coordSocket := filepath.Join(coordDir, "command.sock")
	coordinator, err := factory.NewV2GatewayWithAuthority(desk, keys, cliOrderAuthority{})
	if err != nil {
		t.Fatal(err)
	}
	coordCtx, coordCancel := context.WithCancel(context.Background())
	coordDone := make(chan error, 1)
	go func() { coordDone <- coordinator.Serve(coordCtx, coordSocket) }()
	waitForCLISocket(t, coordSocket)

	bearer := "cli-console-bearer-secret-0123456789abcdef"
	bearerFile := writeIngressFile(t, dir, "bearer", bearer+"\n")
	registryPath := writeIngressFile(t, dir, "registry.json", string(mustJSON(t, operator.OperatorRegistry{
		Schema: "esf/operator/registry/v1",
		Principals: []operator.OperatorPrincipal{
			{UID: 1001, Person: "tom", Project: "power", Roles: []string{"contributor"}, TeamsUserID: "teams-tom"},
			{UID: 1002, Person: "ana", Project: "power", Roles: []string{"reviewer"}, TeamsUserID: "teams-ana"},
			{UID: 1003, Person: "ops", Project: "power", Roles: []string{"reviewer"}, TeamsUserID: "teams-ops"},
			{UID: 1004, Person: "bob", Project: "power", Roles: []string{"reader"}, TeamsUserID: "teams-bob"},
		},
	})))
	operatorSocket := filepath.Join(operatorDir, "operator.sock")
	gatewayCfgPath := writeIngressFile(t, dir, "gateway.json", string(mustJSON(t, operator.Config{
		Project: "power", ConsoleURL: "http://127.0.0.1:9", ConsoleBearerFile: bearerFile,
		ListenAddress: "127.0.0.1:0", Socket: operatorSocket,
		OperatorGID: uint32(os.Getgid()), OperatorRegistryFile: registryPath,
		CoordinatorSocket: coordSocket,
		IntakeKeyFile:     filepath.Join(dir, "intake.key"), DecisionKeyFile: filepath.Join(dir, "decision.key"),
		ReadKeyFile: filepath.Join(dir, "read.key"),
		TenantID:    cliOperatorTenant, Team: "core", ConversationID: "conversation-1",
	})))
	stack := &cliGatewayStack{
		dir: dir, desk: desk, operatorSocket: operatorSocket, coordSocket: coordSocket,
		publicKeyFile: publicKeyFile, journalKey: journalKey,
		intakeKey: intakeKey, decisionKey: decisionKey, readKey: readKey,
		bearer: bearer, registryPath: registryPath, gatewayCfgPath: gatewayCfgPath,
	}
	gatewayCfg, err := operator.LoadConfig(gatewayCfgPath)
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := operator.NewGatewayWithPeerResolver(gatewayCfg, func(net.Conn) (operator.PeerIdentity, error) {
		stack.peerMu.Lock()
		defer stack.peerMu.Unlock()
		return stack.currentPeer, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	gwCtx, gwCancel := context.WithCancel(context.Background())
	gwReady := make(chan struct{})
	gwDone := make(chan error, 1)
	go func() {
		readyOnce := sync.Once{}
		gwDone <- gateway.ServeReady(gwCtx, func(_, _ string) { readyOnce.Do(func() { close(gwReady) }) })
	}()
	select {
	case <-gwReady:
	case err := <-gwDone:
		t.Fatalf("operator gateway stopped before ready: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("operator gateway did not become ready")
	}
	stack.stopFn = func() {
		gwCancel()
		coordCancel()
		select {
		case <-gwDone:
		case <-time.After(3 * time.Second):
		}
		select {
		case <-coordDone:
		case <-time.After(3 * time.Second):
		}
		stopProof()
	}
	t.Cleanup(stack.stop)
	return stack
}

func (s *cliGatewayStack) stop() {
	s.stopOnce.Do(func() {
		if s.stopFn != nil {
			s.stopFn()
		}
	})
}

func (s *cliGatewayStack) runAs(t *testing.T, uid uint32, args ...string) (string, error) {
	t.Helper()
	s.peerMu.Lock()
	s.currentPeer = operator.PeerIdentity{UID: uid, GID: uint32(os.Getgid()), Groups: []uint32{uint32(os.Getgid())}}
	s.peerMu.Unlock()
	return executeFactoryCommand(t, args...)
}

func (s *cliGatewayStack) submitOrder(t *testing.T, uid uint32, requestID, text string) string {
	t.Helper()
	out, err := s.runAs(t, uid, "order", "gateway", "submit", "--socket", s.operatorSocket, "--request-id", requestID, text)
	if err != nil {
		t.Fatalf("gateway submit %s: %v\n%s", requestID, err, out)
	}
	var result factory.V2GatewayResult
	if err := json.Unmarshal([]byte(out), &result); err != nil || result.Order == "" {
		t.Fatalf("submit output: %s %v", out, err)
	}
	return result.Order
}

func (s *cliGatewayStack) update(t *testing.T, orderID, action, eventID string, fn func(*factory.V2Order) (string, error)) {
	t.Helper()
	ev, err := factory.NewV2Event(action, "coordinator", "power", time.Now().UTC(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = ev.WithEventID(eventID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.desk.Update(orderID, ev, fn); err != nil {
		t.Fatalf("update %s/%s: %v", action, eventID, err)
	}
}

func (s *cliGatewayStack) transition(t *testing.T, orderID, stage, eventID string) {
	t.Helper()
	ev, err := factory.NewV2Event("stage_transition", "coordinator", "power", time.Now().UTC(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = ev.WithEventID(eventID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.desk.Update(orderID, ev, func(order *factory.V2Order) (string, error) {
		return "transitioned", order.Transition(stage, "cli test transition", ev)
	}); err != nil {
		t.Fatalf("transition to %s: %v", stage, err)
	}
}

func (s *cliGatewayStack) installProposal(t *testing.T, orderID, eventID string, frozen spec.V2Frozen, env spec.V2Envelope) {
	t.Helper()
	frozen.Seal()
	env.Seal()
	s.update(t, orderID, "scope_mapping", eventID, func(order *factory.V2Order) (string, error) {
		return "proposed", order.PutUnit("proposal", factory.V2ProposalState{
			Schema: "esf/order/proposal/state/v2", Envelope: env, Frozen: frozen,
		})
	})
}

func (s *cliGatewayStack) prepareScopeOrder(t *testing.T, orderID string, people []string, eventPrefix string) factory.V2DecisionRoute {
	t.Helper()
	peopleMap := map[string]spec.V2Person{}
	for _, person := range people {
		peopleMap[person] = spec.V2Person{Roles: []string{"reviewer"}}
	}
	frozen := spec.V2Frozen{
		Schema: "esf/spec/v2/frozen", Project: "power",
		Examples: []spec.V2Example{{
			ID: "review", Requirement: "The export carries the reviewed rows",
			Given: "the approved site", When: "the reviewer exports", Then: "the rows are readable",
			Expected: "found", Unit: "section",
		}},
		Checks:  map[string]spec.V2CheckBinding{"review": {Family: "review", ManualRole: "reviewer", Rubric: "check rows"}},
		Tasks:   []spec.V2Task{{ID: "task-export", Owner: "ana"}},
		Roles:   map[string][]string{"reviewer": append([]string(nil), people...)},
		MaxRisk: string(factory.RiskTierLow),
	}
	env := spec.V2Envelope{
		Schema: spec.V2EnvelopeSchema, Project: "power", People: peopleMap,
		Roles: map[string]int{"reviewer": len(people)},
	}
	s.installProposal(t, orderID, eventPrefix+"-proposal", frozen, env)
	s.transition(t, orderID, factory.V2StageScopeReview, eventPrefix+"-scope-stage")
	ev, err := factory.NewV2Event("decision_route", "coordinator", "power", time.Now().UTC(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = ev.WithEventID(eventPrefix + "-route"); err != nil {
		t.Fatal(err)
	}
	route, err := s.desk.V2Route(context.Background(), cliOrderAuthority{}, orderID, ev, factory.V2DecisionTarget{Purpose: chat.V2DecisionScope})
	if err != nil {
		t.Fatalf("route scope: %v", err)
	}
	if len(route.Assignments) != len(people) {
		t.Fatalf("scope route assignments = %d, want %d", len(route.Assignments), len(people))
	}
	return route
}

func (s *cliGatewayStack) preparePackageOrder(t *testing.T, requestID string, people []string, eventPrefix string) (string, string) {
	t.Helper()
	orderID := s.submitOrder(t, 1001, requestID, "Add a CSV export of readings for the selected site.")
	scopeSeal, candidateSeal, attachments := v2CLIEvidence(t, s.journalKey, orderID)
	for _, data := range attachments {
		if _, err := s.desk.StoreBlob(data); err != nil {
			t.Fatal(err)
		}
	}
	publish, err := factory.NewV2Event("candidate_publish", "coordinator", "power", time.Now().UTC(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = publish.WithEventID(eventPrefix + "-publish"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.desk.PublishCandidate(orderID, publish, factory.V2CandidateRef{
		Digest: candidateSeal.Digest, Generation: 1, At: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	peopleMap := map[string]spec.V2Person{}
	for _, person := range people {
		peopleMap[person] = spec.V2Person{Roles: []string{"reviewer"}}
	}
	frozen := spec.V2Frozen{
		Schema: "esf/spec/v2/frozen", Project: "power",
		Examples: []spec.V2Example{{
			ID: "replay", Requirement: "Replaying the backlog does not duplicate readings",
			Given: "a replayed backlog", When: "the export runs", Then: "each reading appears once",
			Expected: "A,B", Unit: "keys",
		}},
		Checks:  map[string]spec.V2CheckBinding{"replay": {Family: "replay", ManualRole: "reviewer", Rubric: "check exported rows"}},
		Roles:   map[string][]string{"reviewer": append([]string(nil), people...)},
		MaxRisk: string(factory.RiskTierLow),
	}
	env := spec.V2Envelope{
		Schema: spec.V2EnvelopeSchema, Project: "power", People: peopleMap,
		Roles: map[string]int{"reviewer": len(people)},
	}
	s.installProposal(t, orderID, eventPrefix+"-proposal", frozen, env)
	if _, err = s.desk.V2RecordCandidate(orderID, scopeSeal, candidateSeal); err != nil {
		t.Fatalf("record candidate: %v", err)
	}
	s.transition(t, orderID, factory.V2StageVerified, eventPrefix+"-verified")
	return orderID, candidateSeal.Digest
}

func (s *cliGatewayStack) assertNoSecrets(t *testing.T, outputs ...string) {
	t.Helper()
	privateValues := []string{
		base64.StdEncoding.EncodeToString(s.intakeKey),
		base64.StdEncoding.EncodeToString(s.decisionKey),
		base64.StdEncoding.EncodeToString(s.readKey),
		base64.StdEncoding.EncodeToString(s.journalKey),
	}
	for _, output := range outputs {
		if strings.Contains(output, s.bearer) || strings.Contains(output, "PRIVATE KEY") {
			t.Fatalf("CLI output leaked gateway private material: %q", output)
		}
		for _, value := range privateValues {
			if strings.Contains(output, value) {
				t.Fatalf("CLI output leaked a private key: %q", output)
			}
		}
	}
}

func TestOrderGatewayCLISubmitContributeInspect(t *testing.T) {
	s := newCLIGatewayStack(t)
	text := "Add a CSV export of readings for the selected site and date range."
	submitArgs := []string{
		"order", "gateway", "submit", "--socket", s.operatorSocket,
		"--request-id", "req-cli-1", text,
	}
	out, err := s.runAs(t, 1001, submitArgs...)
	if err != nil {
		t.Fatalf("submit: %v\n%s", err, out)
	}
	var result factory.V2GatewayResult
	if err = json.Unmarshal([]byte(out), &result); err != nil || result.Order == "" || result.Outcome != "created" {
		t.Fatalf("submit result: %s %v", out, err)
	}
	orderID := result.Order
	// A duplicate CLI submission with the same request ID and content returns
	// the recorded order and receipt; the coordinator allocated no second order.
	out2, err := s.runAs(t, 1001, submitArgs...)
	if err != nil {
		t.Fatalf("submit replay: %v\n%s", err, out2)
	}
	var replay factory.V2GatewayResult
	if err = json.Unmarshal([]byte(out2), &replay); err != nil || replay.Order != orderID ||
		replay.Receipt.EventID != result.Receipt.EventID || replay.Outcome != "created" {
		t.Fatalf("submit replay result: %s %v", out2, err)
	}
	if _, total, listErr := s.desk.List(0, 10); listErr != nil || total != 1 {
		t.Fatalf("submissions created %d orders: %v", total, listErr)
	}
	changed, err := s.runAs(t, 1001, "order", "gateway", "submit", "--socket", s.operatorSocket,
		"--request-id", "req-cli-1", "Add a CSV export with a different shape.")
	if err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("changed content under one request ID: %v\nexit=%d\n%s", err, orderExitCode(err), changed)
	}
	if _, total, _ := s.desk.List(0, 10); total != 1 {
		t.Fatalf("changed replay created an extra order: total=%d", total)
	}

	// A distinct local principal contributes; the gateway derives author/team
	// from the kernel-authenticated principal.
	contribArgs := []string{
		"order", "gateway", "contribute", "--socket", s.operatorSocket,
		"--request-id", "c-cli-1", "--revision", "0", orderID,
		"Duplicated rows appear after a restart.",
	}
	outC, err := s.runAs(t, 1002, contribArgs...)
	if err != nil {
		t.Fatalf("contribute: %v\n%s", err, outC)
	}
	var contribution factory.V2GatewayResult
	if err = json.Unmarshal([]byte(outC), &contribution); err != nil || contribution.Outcome != "recorded" {
		t.Fatalf("contribute result: %s %v", outC, err)
	}
	loaded, _, err := s.desk.Load(orderID)
	if err != nil {
		t.Fatal(err)
	}
	recorded, ok := loaded.Contribution(contribution.Receipt.EventID)
	if !ok || recorded.Author != "ana" || recorded.Team != "core" || recorded.Role != "owner" ||
		recorded.Text != "Duplicated rows appear after a restart." {
		t.Fatalf("contribution attribution: %+v", recorded)
	}
	// Publish a candidate reference and contribute against it with a parent.
	candidateDigest := v2CLIDigest("cli-candidate")
	publish, err := factory.NewV2Event("candidate_publish", "coordinator", "power", time.Now().UTC(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = publish.WithEventID("cli-publish-contrib"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.desk.PublishCandidate(orderID, publish, factory.V2CandidateRef{
		Digest: candidateDigest, Generation: 1, At: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	loaded, _, _ = s.desk.Load(orderID)
	outC2, err := s.runAs(t, 1002, "order", "gateway", "contribute", "--socket", s.operatorSocket,
		"--request-id", "c-cli-2", "--revision", fmt.Sprint(loaded.Revision),
		"--parent", "c-cli-1", "--candidate-digest", candidateDigest, "--generation", "1",
		orderID, "The export header should stay lowercase.")
	if err != nil {
		t.Fatalf("parent contribution: %v\n%s", err, outC2)
	}
	var parentResult factory.V2GatewayResult
	if err = json.Unmarshal([]byte(outC2), &parentResult); err != nil {
		t.Fatalf("parent contribution result: %s %v", outC2, err)
	}
	loaded, _, _ = s.desk.Load(orderID)
	parent, ok := loaded.Contribution(parentResult.Receipt.EventID)
	if !ok || parent.Parent != contribution.Receipt.EventID || parent.CandidateDigest != candidateDigest ||
		parent.Generation != 1 {
		t.Fatalf("parent/candidate references lost: %+v", parent)
	}
	// Reusing a contribution request ID with changed content is refused.
	if _, err = s.runAs(t, 1002, "order", "gateway", "contribute", "--socket", s.operatorSocket,
		"--request-id", "c-cli-1", "--revision", "0", orderID, "Changed contribution text."); err == nil ||
		orderExitCode(err) != orderExitRefused {
		t.Fatalf("changed contribution under one request ID: %v", err)
	}
	// Distinct operators inspect through the gateway as distinct people/roles.
	outInspect, err := s.runAs(t, 1002, "order", "gateway", "inspect", "--socket", s.operatorSocket, orderID)
	if err != nil {
		t.Fatalf("inspect ana: %v", err)
	}
	var view factory.V2GatewayView
	if err = json.Unmarshal([]byte(outInspect), &view); err != nil || view.Order != orderID || view.Person != "ana" || view.Role != "reviewer" {
		t.Fatalf("ana inspect view: %s %v", outInspect, err)
	}
	outInspect2, err := s.runAs(t, 1003, "order", "gateway", "inspect", "--socket", s.operatorSocket, orderID)
	if err != nil {
		t.Fatalf("inspect ops: %v", err)
	}
	var view2 factory.V2GatewayView
	if err = json.Unmarshal([]byte(outInspect2), &view2); err != nil || view2.Person != "ops" || view2.Person == view.Person {
		t.Fatalf("ops inspect view: %s %v", outInspect2, err)
	}
	s.assertNoSecrets(t, out, out2, outC, outC2, outInspect, outInspect2)

	// An unavailable dependency reports the unavailable exit class.
	_, err = s.runAs(t, 1001, "order", "gateway", "inspect", "--socket", filepath.Join(s.dir, "missing.sock"), orderID)
	if err == nil || orderExitCode(err) != orderExitUnavailable {
		t.Fatalf("missing operator socket exit = %d err=%v", orderExitCode(err), err)
	}
}

func TestOrderGatewayCLIDecisionQuorumAndConfirmation(t *testing.T) {
	s := newCLIGatewayStack(t)
	orderID := s.submitOrder(t, 1001, "req-cli-decision", "Add a CSV export of readings for the selected site and date range.")
	route := s.prepareScopeOrder(t, orderID, []string{"ana", "ops"}, "dec")
	assignments := map[string]factory.V2Assignment{}
	for _, assignment := range route.Assignments {
		assignments[assignment.Owner] = assignment
	}
	answerFile := writeIngressFile(t, s.dir, "authorize.json", `{"verdict":"authorize"}`)

	// Inbox and durable acknowledgement authenticate separately per principal.
	inboxOut, err := s.runAs(t, 1002, "order", "gateway", "inbox", "--socket", s.operatorSocket, orderID)
	if err != nil {
		t.Fatalf("ana inbox: %v\n%s", err, inboxOut)
	}
	var inbox []factory.V2Delivery
	if err = json.Unmarshal([]byte(inboxOut), &inbox); err != nil || len(inbox) != 1 || inbox[0].Recipient != "ana" {
		t.Fatalf("ana inbox output: %s %v", inboxOut, err)
	}
	ackArgs := []string{
		"order", "gateway", "ack", "--socket", s.operatorSocket,
		"--request-id", "ack-ana-1", orderID, inbox[0].ID,
	}
	ackOut, err := s.runAs(t, 1002, ackArgs...)
	if err != nil {
		t.Fatalf("ana ack: %v\n%s", err, ackOut)
	}
	var ack struct {
		Delivery factory.V2Delivery `json:"delivery"`
		Receipt  factory.V2Receipt  `json:"receipt"`
	}
	if err = json.Unmarshal([]byte(ackOut), &ack); err != nil || ack.Delivery.Acknowledged.IsZero() || ack.Receipt.EventID == "" {
		t.Fatalf("ana ack output: %s %v", ackOut, err)
	}
	ackReplay, err := s.runAs(t, 1002, ackArgs...)
	if err != nil || ackReplay != ackOut {
		t.Fatalf("ack replay diverged: %v\n%s\n%s", err, ackOut, ackReplay)
	}

	// Pickup returns the exact presentation and a fresh factory-signed
	// challenge without recording a vote.
	pickupOut, err := s.runAs(t, 1002, "order", "gateway", "pickup", "--socket", s.operatorSocket,
		"--request-id", "pickup-ana", orderID, assignments["ana"].ID, answerFile)
	if err != nil {
		t.Fatalf("ana pickup: %v\n%s", err, pickupOut)
	}
	var picked factory.V2GatewayPickupResult
	if err = json.Unmarshal([]byte(pickupOut), &picked); err != nil || picked.Challenge.Signature == "" ||
		!picked.RequiresConfirmation || picked.Confirmed || picked.Presentation.SubjectDigest == "" ||
		picked.Presentation.Requested == "" || picked.Decision == nil || picked.Decision.Verdict != "authorize" {
		t.Fatalf("pickup output: %s %v", pickupOut, err)
	}
	pickupFile := writeIngressFile(t, s.dir, "pickup-ana.json", pickupOut)

	// Wrong principal, missing explicit verdict and an answer mismatch are all
	// refused without recording a vote.
	if wrong, err := s.runAs(t, 1003, "order", "gateway", "confirm", "--socket", s.operatorSocket,
		orderID, pickupFile, "--confirm-verdict", "authorize"); err == nil ||
		orderExitCode(err) != orderExitRefused || !strings.Contains(err.Error(), "wrong-person") {
		t.Fatalf("wrong-person confirm = %v\n%s", err, wrong)
	}
	if missing, err := s.runAs(t, 1002, "order", "gateway", "confirm", "--socket", s.operatorSocket,
		orderID, pickupFile); err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("missing explicit verdict = %v\n%s", err, missing)
	}
	if mismatch, err := s.runAs(t, 1002, "order", "gateway", "confirm", "--socket", s.operatorSocket,
		orderID, pickupFile, "--confirm-verdict", "revise"); err == nil ||
		orderExitCode(err) != orderExitRefused {
		t.Fatalf("mismatched explicit verdict = %v\n%s", err, mismatch)
	}

	// Explicit confirmation by ana records exactly one seat; a duplicate
	// confirmation returns the recorded outcome without a second vote.
	confirmOut, err := s.runAs(t, 1002, "order", "gateway", "confirm", "--socket", s.operatorSocket,
		orderID, pickupFile, "--confirm-verdict", "authorize")
	if err != nil {
		t.Fatalf("ana confirm: %v\n%s", err, confirmOut)
	}
	var first factory.V2GatewayConfirmation
	if err = json.Unmarshal([]byte(confirmOut), &first); err != nil || first.Decision == nil ||
		first.Decision.Complete || first.Decision.Counted != 1 || len(first.Decision.Pending) != 1 ||
		first.Decision.Receipt.EventID == "" {
		t.Fatalf("ana confirmation: %s %v", confirmOut, err)
	}
	replayOut, err := s.runAs(t, 1002, "order", "gateway", "confirm", "--socket", s.operatorSocket,
		orderID, pickupFile, "--confirm-verdict", "authorize")
	if err != nil {
		t.Fatalf("ana confirm replay: %v\n%s", err, replayOut)
	}
	var replay factory.V2GatewayConfirmation
	if err = json.Unmarshal([]byte(replayOut), &replay); err != nil || replay.Decision == nil ||
		replay.Decision.Receipt.EventID != first.Decision.Receipt.EventID || replay.Decision.Counted != 1 {
		t.Fatalf("confirmation replay: %s %v", replayOut, err)
	}

	// The same person cannot fill the second seat through a pickup of ops's
	// assignment, even though an eligible alternate would otherwise remain.
	if dup, err := s.runAs(t, 1002, "order", "gateway", "pickup", "--socket", s.operatorSocket,
		"--request-id", "pickup-ana-duplicate", orderID, assignments["ops"].ID, answerFile); err == nil ||
		orderExitCode(err) != orderExitRefused || !strings.Contains(err.Error(), "ineligible") {
		t.Fatalf("same person second seat pickup = %v\n%s", err, dup)
	}

	// The second distinct linked principal completes the two-seat quorum.
	opsPickupOut, err := s.runAs(t, 1003, "order", "gateway", "pickup", "--socket", s.operatorSocket,
		"--request-id", "pickup-ops", orderID, assignments["ops"].ID, answerFile)
	if err != nil {
		t.Fatalf("ops pickup: %v\n%s", err, opsPickupOut)
	}
	opsPickupFile := writeIngressFile(t, s.dir, "pickup-ops.json", opsPickupOut)
	opsConfirmOut, err := s.runAs(t, 1003, "order", "gateway", "confirm", "--socket", s.operatorSocket,
		orderID, opsPickupFile, "--confirm-verdict", "authorize")
	if err != nil {
		t.Fatalf("ops confirm: %v\n%s", err, opsConfirmOut)
	}
	var complete factory.V2GatewayConfirmation
	if err = json.Unmarshal([]byte(opsConfirmOut), &complete); err != nil || complete.Decision == nil ||
		!complete.Decision.Complete || complete.Decision.Counted != 2 || complete.Decision.Grant == nil ||
		complete.Decision.Stage != factory.V2StageApproved {
		t.Fatalf("two-principal quorum: %s %v", opsConfirmOut, err)
	}
	order, _, err := s.desk.Load(orderID)
	if err != nil || order.Stage != factory.V2StageApproved {
		t.Fatalf("order stage after quorum: %q %v", order.Stage, err)
	}
	s.assertNoSecrets(t, inboxOut, ackOut, pickupOut, confirmOut, replayOut, opsPickupOut, opsConfirmOut)
}

func TestOrderGatewayCLIPackageCommandsExportAndOfflineVerify(t *testing.T) {
	s := newCLIGatewayStack(t)
	orderID, candidateDigest := s.preparePackageOrder(t, "req-cli-pkg-1", []string{"ana"}, "pkg1")
	routeOut, err := s.runAs(t, 1002, "order", "gateway", "package", "route", "--socket", s.operatorSocket, orderID)
	if err != nil {
		t.Fatalf("package route: %v\n%s", err, routeOut)
	}
	var route factory.V2PackageRoute
	if err = json.Unmarshal([]byte(routeOut), &route); err != nil || len(route.Assignments) != 1 ||
		route.Assignments[0].Owner != "ana" {
		t.Fatalf("package route output: %s %v", routeOut, err)
	}
	assignmentID := route.Assignments[0].ID
	statusOut, err := s.runAs(t, 1002, "order", "gateway", "package", "status", "--socket", s.operatorSocket, orderID)
	if err != nil {
		t.Fatalf("package status: %v\n%s", err, statusOut)
	}
	var status factory.V2PackageStatus
	if err = json.Unmarshal([]byte(statusOut), &status); err != nil || status.Candidate != candidateDigest ||
		status.Outcome != "" {
		t.Fatalf("package status output: %s %v", statusOut, err)
	}
	exportOut, err := s.runAs(t, 1002, "order", "gateway", "export", "--socket", s.operatorSocket, orderID)
	if err != nil {
		t.Fatalf("gateway export: %v\n%s", err, exportOut)
	}
	var bundle evidence.OrderV2Bundle
	if err = json.Unmarshal([]byte(exportOut), &bundle); err != nil || bundle.Candidate.Digest != candidateDigest ||
		len(bundle.Attachments) == 0 {
		t.Fatalf("gateway export output: %s %v", exportOut, err)
	}
	exportDigestOut, err := s.runAs(t, 1002, "order", "gateway", "export", "--socket", s.operatorSocket, orderID, candidateDigest)
	if err != nil || !strings.Contains(exportDigestOut, candidateDigest) {
		t.Fatalf("gateway digest export: %v\n%s", err, exportDigestOut)
	}

	// Acceptance without the required trial receipt is refused; no disposition
	// or closed stage is recorded.
	acceptFile := writeIngressFile(t, s.dir, "accept.json", `{"verdict":"accept","answers":{"replay":true}}`)
	if out, err := s.runAs(t, 1002, "order", "gateway", "package", "accept", "--socket", s.operatorSocket,
		orderID, assignmentID, acceptFile, "--confirm", "accept"); err == nil ||
		orderExitCode(err) != orderExitRefused || !strings.Contains(err.Error(), "evidence-incomplete") {
		t.Fatalf("trial-less acceptance = %v\n%s", err, out)
	}
	if out, err := s.runAs(t, 1002, "order", "gateway", "package", "accept", "--socket", s.operatorSocket,
		orderID, assignmentID, acceptFile); err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("accept without explicit --confirm = %v\n%s", err, out)
	}
	if statusOut, err = s.runAs(t, 1002, "order", "gateway", "package", "status", "--socket", s.operatorSocket, orderID); err != nil {
		t.Fatalf("status after refused acceptance: %v\n%s", err, statusOut)
	}
	var afterAccept factory.V2PackageStatus
	if err = json.Unmarshal([]byte(statusOut), &afterAccept); err != nil || afterAccept.Outcome != "" ||
		afterAccept.Stage == factory.V2StageAccepted || afterAccept.Stage == factory.V2StageRejected {
		t.Fatalf("trial-less acceptance changed status: %s %v", statusOut, err)
	}

	// Return records one correction-bearing disposition; reject closes the
	// candidate and a repeated confirm returns the recorded closed outcome.
	returnFile := writeIngressFile(t, s.dir, "return.json",
		`{"verdict":"return","criterion":"replay","correction":"Sort the exported rows by site."}`)
	returnOut, err := s.runAs(t, 1002, "order", "gateway", "package", "return", "--socket", s.operatorSocket,
		orderID, assignmentID, returnFile, "--confirm", "return")
	if err != nil {
		t.Fatalf("package return: %v\n%s", err, returnOut)
	}
	var returned struct {
		Order        string                         `json:"order"`
		Assignment   string                         `json:"assignment"`
		Presentation factory.V2DecisionPresentation `json:"presentation"`
		Challenge    chat.V2DecisionChallenge       `json:"challenge"`
		Delivery     factory.V2Delivery             `json:"delivery"`
		Confirmed    bool                           `json:"confirmed"`
		Confirmation factory.V2GatewayConfirmation  `json:"confirmation"`
	}
	if err = json.Unmarshal([]byte(returnOut), &returned); err != nil || !returned.Confirmed ||
		returned.Confirmation.Package == nil ||
		returned.Confirmation.Package.Outcome != evidence.OrderV2OutcomeReturned ||
		returned.Presentation.SubjectDigest == "" || returned.Challenge.Signature == "" {
		t.Fatalf("package return output: %s %v", returnOut, err)
	}

	// A second candidate is routed and rejected through an explicitly
	// confirmed two-step pickup and confirmation.
	order2, _ := s.preparePackageOrder(t, "req-cli-pkg-2", []string{"ana"}, "pkg2")
	route2Out, err := s.runAs(t, 1002, "order", "gateway", "package", "route", "--socket", s.operatorSocket, order2)
	if err != nil {
		t.Fatalf("package 2 route: %v\n%s", err, route2Out)
	}
	var route2 factory.V2PackageRoute
	if err = json.Unmarshal([]byte(route2Out), &route2); err != nil || len(route2.Assignments) != 1 {
		t.Fatalf("package 2 route output: %s %v", route2Out, err)
	}
	assignment2 := route2.Assignments[0].ID
	rejectFile := writeIngressFile(t, s.dir, "reject.json",
		`{"verdict":"reject","reason":"The export omits the selected site."}`)
	rejectPickupOut, err := s.runAs(t, 1002, "order", "gateway", "pickup", "--socket", s.operatorSocket,
		"--request-id", "pkg2-reject-pickup", order2, assignment2, rejectFile)
	if err != nil {
		t.Fatalf("package reject pickup: %v\n%s", err, rejectPickupOut)
	}
	rejectPickupFile := writeIngressFile(t, s.dir, "pkg2-reject-pickup.json", rejectPickupOut)
	rejectOut, err := s.runAs(t, 1002, "order", "gateway", "confirm", "--socket", s.operatorSocket,
		order2, rejectPickupFile, "--confirm-verdict", "reject")
	if err != nil {
		t.Fatalf("package reject confirm: %v\n%s", err, rejectOut)
	}
	// Exercise the visible package reject command on a third order too.
	order3, _ := s.preparePackageOrder(t, "req-cli-pkg-3", []string{"ana"}, "pkg3")
	route3Out, err := s.runAs(t, 1002, "order", "gateway", "package", "route", "--socket", s.operatorSocket, order3)
	if err != nil {
		t.Fatalf("package 3 route: %v\n%s", err, route3Out)
	}
	var route3 factory.V2PackageRoute
	if err = json.Unmarshal([]byte(route3Out), &route3); err != nil || len(route3.Assignments) != 1 {
		t.Fatalf("package 3 route output: %s %v", route3Out, err)
	}
	reject3Out, err := s.runAs(t, 1002, "order", "gateway", "package", "reject", "--socket", s.operatorSocket,
		order3, route3.Assignments[0].ID, rejectFile, "--confirm", "reject")
	if err != nil {
		t.Fatalf("package reject command: %v\n%s", err, reject3Out)
	}
	var rejected3 struct {
		Confirmation factory.V2GatewayConfirmation `json:"confirmation"`
	}
	if err = json.Unmarshal([]byte(reject3Out), &rejected3); err != nil || rejected3.Confirmation.Package == nil ||
		rejected3.Confirmation.Package.Outcome != evidence.OrderV2OutcomeRejected ||
		rejected3.Confirmation.Package.Stage != factory.V2StageRejected {
		t.Fatalf("package reject output: %s %v", reject3Out, err)
	}
	// Replaying the exact recorded reject confirmation prints the recorded
	// outcome and exits with the closed-outcome class.
	closedOut, err := s.runAs(t, 1002, "order", "gateway", "confirm", "--socket", s.operatorSocket,
		order2, rejectPickupFile, "--confirm-verdict", "reject")
	var replayed factory.V2GatewayConfirmation
	if parseErr := json.Unmarshal(firstJSONLine(closedOut), &replayed); parseErr != nil ||
		replayed.Package == nil || replayed.Package.Outcome != evidence.OrderV2OutcomeRejected ||
		err == nil || orderExitCode(err) != orderExitClosed {
		t.Fatalf("closed package replay: %v\nexit=%d\n%s\nparse=%v", err, orderExitCode(err), closedOut, parseErr)
	}

	// Export verified offline after every local gateway/coordinator/listener is
	// stopped: only the bundle and independently trusted public key are read.
	bundleFile := writeIngressFile(t, s.dir, "export.json", exportOut)
	s.stop()
	asOf := time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano)
	verifyOut, err := executeFactoryCommand(t, "order", "v2", "verify", bundleFile, s.publicKeyFile,
		"--head", candidateDigest, "--generation", "1", "--as-of", asOf)
	if err != nil {
		t.Fatalf("offline verify after services stopped: %v\n%s", err, verifyOut)
	}
	var verdict evidence.OrderV2Verdict
	if err = json.Unmarshal([]byte(verifyOut), &verdict); err != nil ||
		!verdict.Trusted || !verdict.Integrity || !verdict.Current {
		t.Fatalf("offline verify verdict: %s %v", verifyOut, err)
	}
	if _, err = s.runAs(t, 1002, "order", "gateway", "inspect", "--socket", s.operatorSocket, order3); err == nil ||
		orderExitCode(err) != orderExitUnavailable {
		t.Fatalf("stopped gateway did not report unavailable: %v", err)
	}
	s.assertNoSecrets(t, routeOut, statusOut, exportOut, returnOut, rejectPickupOut, rejectOut, reject3Out, closedOut)
}

func TestOrderGatewayCLIFeedbackOwnerResolutionAndExitClasses(t *testing.T) {
	s := newCLIGatewayStack(t)
	orderID := s.submitOrder(t, 1001, "req-cli-fb", "Add a CSV export of readings for the selected site and date range.")
	frozen := spec.V2Frozen{
		Schema: "esf/spec/v2/frozen", Project: "power",
		Tasks:   []spec.V2Task{{ID: "task-export", Owner: "ana"}},
		Roles:   map[string][]string{"reviewer": {"ana"}},
		MaxRisk: string(factory.RiskTierLow),
	}
	env := spec.V2Envelope{
		Schema: spec.V2EnvelopeSchema, Project: "power",
		People: map[string]spec.V2Person{"ana": {Roles: []string{"reviewer"}}},
		Roles:  map[string]int{"reviewer": 1},
	}
	s.installProposal(t, orderID, "fb-proposal", frozen, env)
	contribOut, err := s.runAs(t, 1002, "order", "gateway", "contribute", "--socket", s.operatorSocket,
		"--request-id", "fb-contrib", "--revision", "0", orderID,
		"Duplicated rows appear after a restart.")
	if err != nil {
		t.Fatalf("feedback contribution: %v\n%s", err, contribOut)
	}
	var contribResult factory.V2GatewayResult
	if err = json.Unmarshal([]byte(contribOut), &contribResult); err != nil {
		t.Fatal(err)
	}
	claimFile := writeIngressFile(t, s.dir, "claim.json", string(mustJSON(t, factory.V2FeedbackClaim{
		Contributions: []string{contribResult.Receipt.EventID}, Kind: "defect", Requirement: "task-export",
	})))
	adviceFile := writeIngressFile(t, s.dir, "advice.json", string(mustJSON(t, factory.V2FeedbackAdvice{
		Recommendation: "Keep the approved export promise.", Recipient: "ana",
	})))
	feedbackOut, err := s.runAs(t, 1002, "order", "gateway", "feedback", "--socket", s.operatorSocket,
		"--request-id", "fb-request-1", orderID, claimFile, adviceFile)
	if err != nil {
		t.Fatalf("gateway feedback: %v\n%s", err, feedbackOut)
	}
	var outcome factory.V2FeedbackOutcome
	if err = json.Unmarshal([]byte(feedbackOut), &outcome); err != nil || outcome.Report == "" || outcome.Owner != "ana" {
		t.Fatalf("feedback outcome: %s %v", feedbackOut, err)
	}
	if outcome.Class == factory.V2FeedbackUnknownImpact && outcome.Hold == "" {
		t.Fatalf("unknown feedback was not visibly held: %+v", outcome)
	}
	// Invalid feedback input is refused, not silently dropped.
	badClaim := writeIngressFile(t, s.dir, "bad-claim.json", `{}`)
	if out, err := s.runAs(t, 1002, "order", "gateway", "feedback", "--socket", s.operatorSocket,
		orderID, badClaim); err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("invalid feedback input = %v\n%s", err, out)
	}
	// Only the mapped owner resolves; another local principal and an unknown
	// report are refused.
	if out, err := s.runAs(t, 1003, "order", "gateway", "resolve", "--socket", s.operatorSocket,
		"--request-id", "resolve-bad", "--verdict", "change", "--reason", "not the owner",
		orderID, outcome.Report); err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("non-owner resolution = %v\n%s", err, out)
	}
	if out, err := s.runAs(t, 1002, "order", "gateway", "resolve", "--socket", s.operatorSocket,
		orderID, outcome.Report, "--reason", "no verdict"); err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("resolve without --verdict = %v\n%s", err, out)
	}
	resolveArgs := []string{
		"order", "gateway", "resolve", "--socket", s.operatorSocket,
		"--request-id", "resolve-1", "--verdict", "change", "--reason", "Revise the export rows.",
		orderID, outcome.Report,
	}
	resolveOut, err := s.runAs(t, 1002, resolveArgs...)
	if err != nil {
		t.Fatalf("owner resolution: %v\n%s", err, resolveOut)
	}
	var resolved factory.V2FeedbackOutcome
	if err = json.Unmarshal([]byte(resolveOut), &resolved); err != nil || resolved.Resolved != "change" {
		t.Fatalf("owner resolution outcome: %s %v", resolveOut, err)
	}
	resolveReplay, err := s.runAs(t, 1002, resolveArgs...)
	if err != nil {
		t.Fatalf("owner resolution replay: %v\n%s", err, resolveReplay)
	}
	var replayed factory.V2FeedbackOutcome
	if err = json.Unmarshal([]byte(resolveReplay), &replayed); err != nil ||
		replayed.Resolved != "change" || replayed.Report != resolved.Report {
		t.Fatalf("owner resolution replay outcome: %s %v", resolveReplay, err)
	}
	// Changed content under the same request ID is refused at the gateway.
	if out, err := s.runAs(t, 1002, "order", "gateway", "resolve", "--socket", s.operatorSocket,
		"--request-id", "resolve-1", "--verdict", "change", "--reason", "Different reason.",
		orderID, outcome.Report); err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("changed resolution under one request ID = %v\n%s", err, out)
	}
	s.assertNoSecrets(t, contribOut, feedbackOut, resolveOut, resolveReplay)
}

func TestOrderGatewayCLIStaleChallengeRefusedWithoutVote(t *testing.T) {
	s := newCLIGatewayStack(t)
	orderID := s.submitOrder(t, 1001, "req-cli-stale", "Add a CSV export of readings for the selected site and date range.")
	route := s.prepareScopeOrder(t, orderID, []string{"ana", "ops"}, "stale")
	assignments := map[string]factory.V2Assignment{}
	for _, assignment := range route.Assignments {
		assignments[assignment.Owner] = assignment
	}
	answerFile := writeIngressFile(t, s.dir, "authorize.json", `{"verdict":"authorize"}`)
	pickupOut, err := s.runAs(t, 1002, "order", "gateway", "pickup", "--socket", s.operatorSocket,
		"--request-id", "pickup-stale-ana", orderID, assignments["ana"].ID, answerFile)
	if err != nil {
		t.Fatalf("ana pickup: %v\n%s", err, pickupOut)
	}
	pickupFile := writeIngressFile(t, s.dir, "pickup-stale.json", pickupOut)
	// Another authenticated principal cannot confirm ana's challenge.
	if out, err := s.runAs(t, 1003, "order", "gateway", "confirm", "--socket", s.operatorSocket,
		orderID, pickupFile, "--confirm-verdict", "authorize"); err == nil ||
		orderExitCode(err) != orderExitRefused || !strings.Contains(err.Error(), "wrong-person") {
		t.Fatalf("wrong principal confirm = %v\n%s", err, out)
	}
	// The answer does not match the challenge's frozen answer digest: the
	// coordinator refuses it as stale and records no vote.
	var picked factory.V2GatewayPickupResult
	if err = json.Unmarshal([]byte(pickupOut), &picked); err != nil {
		t.Fatal(err)
	}
	picked.Decision = &factory.V2DecisionAnswer{Verdict: "revise"}
	modifiedFile := writeIngressFile(t, s.dir, "pickup-stale-modified.json", string(mustJSON(t, picked)))
	if out, err := s.runAs(t, 1002, "order", "gateway", "confirm", "--socket", s.operatorSocket,
		orderID, modifiedFile, "--confirm-verdict", "revise"); err == nil ||
		orderExitCode(err) != orderExitStale {
		t.Fatalf("stale confirm = %v (exit %d)\n%s", err, orderExitCode(err), out)
	}
	order, _, err := s.desk.Load(orderID)
	if err != nil || order.Stage != factory.V2StageScopeReview {
		t.Fatalf("stale confirmation changed order stage to %q: %v", order.Stage, err)
	}
	// A fresh challenge for both distinct principals still completes with
	// exactly two counted principals, proving the stale response added none.
	freshAnaOut, err := s.runAs(t, 1002, "order", "gateway", "pickup", "--socket", s.operatorSocket,
		"--request-id", "pickup-fresh-ana", orderID, assignments["ana"].ID, answerFile)
	if err != nil {
		t.Fatalf("fresh ana pickup: %v\n%s", err, freshAnaOut)
	}
	freshAnaFile := writeIngressFile(t, s.dir, "pickup-fresh-ana.json", freshAnaOut)
	anaConfirmOut, err := s.runAs(t, 1002, "order", "gateway", "confirm", "--socket", s.operatorSocket,
		orderID, freshAnaFile, "--confirm-verdict", "authorize")
	if err != nil {
		t.Fatalf("fresh ana confirm: %v\n%s", err, anaConfirmOut)
	}
	var anaConfirmation factory.V2GatewayConfirmation
	if err = json.Unmarshal([]byte(anaConfirmOut), &anaConfirmation); err != nil ||
		anaConfirmation.Decision == nil || anaConfirmation.Decision.Complete ||
		anaConfirmation.Decision.Counted != 1 {
		t.Fatalf("fresh ana confirmation: %s %v", anaConfirmOut, err)
	}
	freshOpsOut, err := s.runAs(t, 1003, "order", "gateway", "pickup", "--socket", s.operatorSocket,
		"--request-id", "pickup-fresh-ops", orderID, assignments["ops"].ID, answerFile)
	if err != nil {
		t.Fatalf("fresh ops pickup: %v\n%s", err, freshOpsOut)
	}
	freshOpsFile := writeIngressFile(t, s.dir, "pickup-fresh-ops.json", freshOpsOut)
	opsConfirmOut, err := s.runAs(t, 1003, "order", "gateway", "confirm", "--socket", s.operatorSocket,
		orderID, freshOpsFile, "--confirm-verdict", "authorize")
	if err != nil {
		t.Fatalf("fresh ops confirm: %v\n%s", err, opsConfirmOut)
	}
	var opsConfirmation factory.V2GatewayConfirmation
	if err = json.Unmarshal([]byte(opsConfirmOut), &opsConfirmation); err != nil ||
		opsConfirmation.Decision == nil || !opsConfirmation.Decision.Complete ||
		opsConfirmation.Decision.Counted != 2 || opsConfirmation.Decision.Grant == nil {
		t.Fatalf("fresh ops confirmation: %s %v", opsConfirmOut, err)
	}
	s.assertNoSecrets(t, pickupOut, freshAnaOut, anaConfirmOut, freshOpsOut, opsConfirmOut)
}

func TestClassifyGatewayActionErrorClasses(t *testing.T) {
	cases := []struct {
		class string
		exit  int
	}{
		{"stale", orderExitStale},
		{"stale-revision", orderExitStale},
		{"stale-candidate", orderExitStale},
		{"expired", orderExitStale},
		{"challenge-expired", orderExitStale},
		{"authorization-expired", orderExitStale},
		{"binding-mismatch", orderExitStale},
		{"policy-changed", orderExitStale},
		{"closed", orderExitClosed},
		{"historical", orderExitClosed},
		{"unavailable", orderExitUnavailable},
		{"wrong-person", orderExitRefused},
		{"wrong-key", orderExitRefused},
		{"wrong-purpose", orderExitRefused},
		{"ineligible", orderExitRefused},
		{"evidence-incomplete", orderExitRefused},
		{"conflict", orderExitRefused},
		{"malformed", orderExitRefused},
		{"unregistered", orderExitRefused},
	}
	for _, tc := range cases {
		err := classifyGatewayActionError(&operator.OperatorRefusalError{Class: tc.class})
		if err == nil || orderExitCode(err) != tc.exit {
			t.Errorf("class %s: exit = %d, want %d (%v)", tc.class, orderExitCode(err), tc.exit, err)
		}
	}
	if err := classifyGatewayActionError(errors.New("dial unix: no such file")); orderExitCode(err) != orderExitUnavailable {
		t.Errorf("transport error exit = %d, want %d", orderExitCode(err), orderExitUnavailable)
	}
}
