package operator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/factory"
)

const (
	testGatewayBearer = "super-secret-console-bearer-0123456789abcdef"
	testGatewayTenant = "11111111-1234-4321-8123-123456789012"
)

// ── test setup helpers ──────────────────────────────────────────────────────

func gatewayTestDir(t *testing.T) string {
	t.Helper()
	base, err := filepath.EvalSymlinks("/tmp")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, "esf-op-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeOwnerFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeGatewayKey(t *testing.T, dir, name string, seed byte) (string, ed25519.PrivateKey) {
	t.Helper()
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	writeOwnerFile(t, path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	return path, private
}

func testHead(tag string) string {
	raw := make([]byte, 24)
	copy(raw, []byte(tag))
	for i := len(tag); i < len(raw); i++ {
		raw[i] = byte('a' + i%26)
	}
	return "h2-" + base64.RawURLEncoding.EncodeToString(raw)
}

type gatewayTestSetup struct {
	dir           string
	cfgPath       string
	registryPath  string
	bearerPath    string
	bearer        string
	socket        string
	coordinator   string
	intakeKeyPath string
	decisionKey   string
	readKeyPath   string
	intakePriv    ed25519.PrivateKey
	decisionPriv  ed25519.PrivateKey
	readPriv      ed25519.PrivateKey
}

func newGatewayTestSetup(t *testing.T) *gatewayTestSetup {
	t.Helper()
	dir := gatewayTestDir(t)
	socketDir := filepath.Join(dir, "sock")
	coordDir := filepath.Join(dir, "coord")
	for _, path := range []string{socketDir, coordDir} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	s := &gatewayTestSetup{
		dir: dir, cfgPath: filepath.Join(dir, "gateway.json"),
		registryPath: filepath.Join(dir, "registry.json"),
		bearerPath:   filepath.Join(dir, "console-bearer"),
		bearer:       testGatewayBearer,
		socket:       filepath.Join(socketDir, "operator.sock"),
		coordinator:  filepath.Join(coordDir, "command.sock"),
	}
	s.intakeKeyPath, s.intakePriv = writeGatewayKey(t, dir, "intake.key", 0x11)
	s.decisionKey, s.decisionPriv = writeGatewayKey(t, dir, "decision.key", 0x22)
	s.readKeyPath, s.readPriv = writeGatewayKey(t, dir, "read.key", 0x33)
	writeOwnerFile(t, s.bearerPath, []byte(s.bearer+"\n"))
	s.writeRegistry(t, nil)
	return s
}

func (s *gatewayTestSetup) registry() OperatorRegistry {
	return OperatorRegistry{
		Schema: operatorRegistrySchema,
		Principals: []OperatorPrincipal{
			{UID: 1001, Person: "ana", Project: "power", Roles: []string{"reviewer", "reader"}},
			{UID: 1002, Person: "tom", Project: "power", Roles: []string{"reader"}},
			{UID: 1003, Person: "tia", Project: "power", Roles: []string{"trial"}},
		},
	}
}

func (s *gatewayTestSetup) writeRegistry(t *testing.T, mutate func(*OperatorRegistry)) {
	t.Helper()
	registry := s.registry()
	if mutate != nil {
		mutate(&registry)
	}
	raw, err := json.Marshal(registry)
	if err != nil {
		t.Fatal(err)
	}
	writeOwnerFile(t, s.registryPath, raw)
}

func (s *gatewayTestSetup) config() Config {
	return Config{
		Project:              "power",
		ConsoleURL:           "http://127.0.0.1:9",
		ConsoleBearerFile:    s.bearerPath,
		ListenAddress:        "127.0.0.1:0",
		Socket:               s.socket,
		OperatorGID:          uint32(os.Getgid()),
		OperatorRegistryFile: s.registryPath,
		CoordinatorSocket:    s.coordinator,
		IntakeKeyFile:        s.intakeKeyPath,
		DecisionKeyFile:      s.decisionKey,
		ReadKeyFile:          s.readKeyPath,
	}
}

func (s *gatewayTestSetup) writeConfig(t *testing.T, mutate func(*Config)) string {
	t.Helper()
	cfg := s.config()
	if mutate != nil {
		mutate(&cfg)
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	writeOwnerFile(t, s.cfgPath, raw)
	return s.cfgPath
}

func (s *gatewayTestSetup) load(t *testing.T, mutate func(*Config)) *Config {
	t.Helper()
	s.writeConfig(t, mutate)
	cfg, err := LoadConfig(s.cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	return cfg
}

func (s *gatewayTestSetup) newGateway(t *testing.T, mutate func(*Config)) *Gateway {
	t.Helper()
	cfg := s.load(t, mutate)
	gateway, err := NewGateway(cfg)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	return gateway
}

func startTestGateway(t *testing.T, gateway *Gateway) (string, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- gateway.Serve(ctx) }()
	deadline := time.Now().Add(20 * time.Second)
	var address string
	for {
		address = gateway.HTTPAddress()
		if address != "" {
			if _, err := os.Lstat(gateway.cfg.Socket); err == nil {
				break
			}
		}
		select {
		case err := <-done:
			cancel()
			t.Fatalf("gateway stopped before ready: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("gateway did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("gateway serve error: %v", err)
				}
			case <-time.After(20 * time.Second):
				t.Error("gateway did not stop")
			}
		})
	}
	t.Cleanup(stop)
	return "http://" + address, stop
}

func setTestPeer(gateway *Gateway, peer PeerIdentity) {
	setGatewayPeerResolver(gateway, func(net.Conn) (PeerIdentity, error) { return peer, nil })
}

func setGatewayPeerResolver(gateway *Gateway, resolver peerResolverFunc) {
	gateway.peerMu.Lock()
	gateway.peerResolver = resolver
	gateway.peerMu.Unlock()
}

func operatorPeer(uid uint32) PeerIdentity {
	return PeerIdentity{UID: uid, GID: uint32(os.Getgid()), Groups: []uint32{uint32(os.Getgid())}}
}

type sessionClient struct {
	client  *http.Client
	baseURL string
	cookie  *http.Cookie
}

func openTestSession(t *testing.T, gateway *Gateway, baseURL string, peer PeerIdentity, role string) sessionClient {
	t.Helper()
	setTestPeer(gateway, peer)
	bootstrap, err := RequestSession(context.Background(), gateway.cfg.Socket, role)
	if err != nil {
		t.Fatalf("RequestSession: %v", err)
	}
	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       5 * time.Second,
	}
	response, err := noRedirect.Get(bootstrap.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("session link status = %d body=%s", response.StatusCode, body)
	}
	var cookie *http.Cookie
	for _, candidate := range response.Cookies() {
		if candidate.Name == sessionCookieName {
			cookie = candidate
		}
	}
	if cookie == nil || cookie.Value == "" || !cookie.HttpOnly {
		t.Fatalf("session cookie is missing or not HttpOnly: %+v", cookie)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	jar.SetCookies(base, []*http.Cookie{cookie})
	return sessionClient{
		client:  &http.Client{Jar: jar, Timeout: 5 * time.Second},
		baseURL: baseURL, cookie: cookie,
	}
}

func gatewayRequest(t *testing.T, client *http.Client, method, target string, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	request, err := http.NewRequest(method, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return response, body
}

// ── fake console server ─────────────────────────────────────────────────────

type fakeConsoleIdentity struct {
	Audience   string `json:"aud"`
	Expires    int64  `json:"exp"`
	Issued     int64  `json:"iat"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	Project    string `json:"project"`
	Role       string `json:"role"`
	User       string `json:"user"`
	Head       string `json:"head"`
	Projection string `json:"projection,omitempty"`
	Subject    string `json:"subject,omitempty"`
}

type fakeConsoleArtifact struct {
	Name    string
	Subject string
	Bytes   []byte
}

type fakeConsoleRequest struct {
	method            string
	path              string
	query             string
	identity          fakeConsoleIdentity
	hasIdentity       bool
	head              string
	projection        string
	subject           string
	projectionPresent bool
	subjectPresent    bool
	identityOnIndex   bool
	bearerOK          bool
	roleHeader        string
}

type fakeConsole struct {
	t       *testing.T
	server  *httptest.Server
	bearer  string
	project string
	readPub ed25519.PublicKey

	mu              sync.Mutex
	orderID         string
	head            string
	artifacts       []fakeConsoleArtifact
	requests        []fakeConsoleRequest
	indexCalls      int
	detailCalls     int
	downloadCalls   int
	detailForbidden bool
	detailOverride  string
	rejectDownload  bool
	beforeDetail    func(*fakeConsole, string)
	beforeDownload  func(*fakeConsole)
}

func newFakeConsole(t *testing.T, bearer, project string, readPub ed25519.PublicKey, orderID, head string, artifacts []fakeConsoleArtifact) *fakeConsole {
	t.Helper()
	fc := &fakeConsole{
		t: t, bearer: bearer, project: project, readPub: readPub,
		orderID: orderID, head: head, artifacts: artifacts,
	}
	fc.server = httptest.NewServer(http.HandlerFunc(fc.handle))
	t.Cleanup(fc.server.Close)
	return fc
}

func (c *fakeConsole) URL() string { return c.server.URL }

func (c *fakeConsole) setHead(head string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.head = head
}

func (c *fakeConsole) snapshot() ([]fakeConsoleRequest, int, int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]fakeConsoleRequest(nil), c.requests...), c.indexCalls, c.detailCalls, c.downloadCalls
}

func (c *fakeConsole) projectionForLocked(head string) string {
	sum := sha256.Sum256([]byte("fake-projection\x00" + c.project + "\x00" + c.orderID + "\x00" + head))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (c *fakeConsole) handle(w http.ResponseWriter, r *http.Request) {
	record := fakeConsoleRequest{method: r.Method, path: r.URL.EscapedPath(), query: r.URL.RawQuery}
	authorization := r.Header.Values("Authorization")
	record.bearerOK = len(authorization) == 1 && authorization[0] == "Bearer "+c.bearer
	record.roleHeader = r.Header.Get("X-ESF-Order-Role")
	if !record.bearerOK {
		c.record(record)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodGet {
		c.record(record)
		http.Error(w, "read-only", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path == ordersPath {
		record.identityOnIndex = hasInboundIdentityHeaders(r)
		c.mu.Lock()
		c.indexCalls++
		c.requests = append(c.requests, record)
		head := c.head
		c.mu.Unlock()
		row := map[string]any{"id": c.orderID, "version": factory.V2ViewVersion, "head": head, "stage": "Review"}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if r.URL.Query().Has("limit") || r.URL.Query().Has("cursor") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"orders": []any{row},
				"page":   map[string]any{"limit": 100, "offset": 0, "total": 1},
			})
			return
		}
		_ = json.NewEncoder(w).Encode([]any{row})
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, ordersPath+"/")
	parts := strings.Split(rest, "/")
	if len(parts) != 1 && !(len(parts) == 3 && parts[1] == "artifacts") {
		c.record(record)
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	identity, ok := fakeVerifyReadIdentity(r, c.readPub, time.Now())
	record.identity = identity
	record.hasIdentity = ok
	record.head = r.Header.Get(orderHeadHeader)
	record.projection = r.Header.Get(orderProjectionHeader)
	record.subject = r.Header.Get(orderSubjectHeader)
	record.projectionPresent = len(r.Header.Values(orderProjectionHeader)) != 0
	record.subjectPresent = len(r.Header.Values(orderSubjectHeader)) != 0
	c.record(record)
	if !ok || identity.Project != c.project {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if len(parts) == 1 {
		c.mu.Lock()
		c.detailCalls++
		hook := c.beforeDetail
		c.mu.Unlock()
		if hook != nil {
			hook(c, identity.Head)
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.orderID != parts[0] || c.detailForbidden || identity.Head != c.head {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		project := c.project
		if c.detailOverride != "" {
			project = c.detailOverride
		}
		artifacts := make([]map[string]string, 0, len(c.artifacts))
		for _, artifact := range c.artifacts {
			entry := map[string]string{"name": artifact.Name, "digest": "sha256:" + strings.Repeat("a", 64), "kind": "generated"}
			if artifact.Subject != "" {
				entry["subject"] = artifact.Subject
			}
			artifacts = append(artifacts, entry)
		}
		view := map[string]any{
			"schema": factory.V2ViewSchema, "id": c.orderID, "version": factory.V2ViewVersion,
			"project": project, "head": c.head, "projection": c.projectionForLocked(c.head),
			"person": identity.User, "role": identity.Role, "artifacts": artifacts,
			"_private_marker": "fake-private-console-bytes",
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(view)
		return
	}
	name := parts[2]
	c.mu.Lock()
	c.downloadCalls++
	hook := c.beforeDownload
	c.mu.Unlock()
	if hook != nil {
		hook(c)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.orderID != parts[0] || identity.Head != c.head || identity.Projection != c.projectionForLocked(c.head) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if c.rejectDownload {
		c.rejectDownload = false
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	for _, artifact := range c.artifacts {
		if artifact.Name != name {
			continue
		}
		if identity.Subject != artifact.Subject {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="`+artifact.Name+`"`)
		_, _ = w.Write(artifact.Bytes)
		return
	}
	http.Error(w, "forbidden", http.StatusForbidden)
}

func (c *fakeConsole) record(request fakeConsoleRequest) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.requests = append(c.requests, request)
}

func fakeVerifyReadIdentity(r *http.Request, key ed25519.PublicKey, now time.Time) (fakeConsoleIdentity, bool) {
	var identity fakeConsoleIdentity
	values := r.Header.Values(orderIdentityHeader)
	if len(key) != ed25519.PublicKeySize || len(values) != 1 || r.URL.RawQuery != "" || r.URL.ForceQuery {
		return identity, false
	}
	payload, signature, ok := strings.Cut(values[0], ".")
	encoding := base64.RawURLEncoding.Strict()
	if !ok || len(signature) != encoding.EncodedLen(ed25519.SignatureSize) {
		return identity, false
	}
	raw, err := encoding.DecodeString(payload)
	if err != nil {
		return identity, false
	}
	sig, err := encoding.DecodeString(signature)
	if err != nil || !ed25519.Verify(key, append([]byte(factory.V2ReadAudience+"\n"), raw...), sig) {
		return identity, false
	}
	if json.Unmarshal(raw, &identity) != nil {
		return identity, false
	}
	canonical, err := json.Marshal(identity)
	if err != nil || !bytes.Equal(raw, canonical) ||
		identity.Audience != factory.V2ReadAudience || identity.Method != r.Method ||
		identity.Path != r.URL.EscapedPath() ||
		identity.Issued <= 0 || identity.Issued > now.Unix() ||
		identity.Expires <= now.Unix() || identity.Expires > identity.Issued+60 ||
		identity.Project == "" || identity.User == "" || !validReadRole(identity.Role) ||
		!gatewayHeadPattern.MatchString(identity.Head) ||
		(identity.Projection != "" && !gatewayDigestPattern.MatchString(identity.Projection)) ||
		(identity.Subject != "" && !gatewayDigestPattern.MatchString(identity.Subject)) {
		return identity, false
	}
	heads := r.Header.Values(orderHeadHeader)
	if len(heads) != 1 || heads[0] != identity.Head {
		return identity, false
	}
	projections := r.Header.Values(orderProjectionHeader)
	if identity.Projection == "" {
		if len(projections) != 0 {
			return identity, false
		}
	} else if len(projections) != 1 || projections[0] != identity.Projection {
		return identity, false
	}
	subjects := r.Header.Values(orderSubjectHeader)
	if identity.Subject == "" {
		if len(subjects) != 0 {
			return identity, false
		}
	} else if len(subjects) != 1 || subjects[0] != identity.Subject {
		return identity, false
	}
	return identity, true
}

// ── config validation tests ────────────────────────────────────────────────

func TestGatewayConfigValidationFailsClosed(t *testing.T) {
	s := newGatewayTestSetup(t)
	cfg := s.load(t, nil)
	if cfg.sessionTTL != defaultSessionTTL || cfg.bootstrapTTL != defaultBootstrapTTL {
		t.Fatalf("default TTLs = %v/%v", cfg.sessionTTL, cfg.bootstrapTTL)
	}
	if _, err := NewGateway(cfg); err != nil {
		t.Fatalf("NewGateway(valid): %v", err)
	}
	if cfg.consoleToken != testGatewayBearer || string(cfg.intakeKey) == "" {
		t.Fatal("loaded private material is missing")
	}
	// The config path is owner-only; locate it from the config struct.
	marshaled, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(marshaled), testGatewayBearer) ||
		strings.Contains(string(marshaled), "consoleToken") || strings.Contains(string(marshaled), "PRIVATE KEY") {
		t.Fatalf("marshaled config exposed private material: %s", marshaled)
	}

	cases := []struct {
		name   string
		mutate func(*gatewayTestSetup, *Config)
		// mutateRegistry runs after the config has been loaded/closed for
		// registry-only failures.
		mutateRegistry func(*OperatorRegistry)
		chmodPath      string
		chmodMode      os.FileMode
		symlinkConfig  bool
	}{
		{name: "missing project", mutate: func(_ *gatewayTestSetup, c *Config) { c.Project = "" }},
		{name: "invalid project", mutate: func(_ *gatewayTestSetup, c *Config) { c.Project = "bad project!" }},
		{name: "missing console url", mutate: func(_ *gatewayTestSetup, c *Config) { c.ConsoleURL = "" }},
		{name: "plaintext remote console", mutate: func(_ *gatewayTestSetup, c *Config) { c.ConsoleURL = "http://console.example:9000" }},
		{name: "console url query", mutate: func(_ *gatewayTestSetup, c *Config) { c.ConsoleURL = "https://console.example:9000/?a=1" }},
		{name: "missing bearer", mutate: func(_ *gatewayTestSetup, c *Config) { c.ConsoleBearerFile = "" }},
		{name: "missing intake key", mutate: func(_ *gatewayTestSetup, c *Config) { c.IntakeKeyFile = "" }},
		{name: "missing decision key", mutate: func(_ *gatewayTestSetup, c *Config) { c.DecisionKeyFile = "" }},
		{name: "missing read key", mutate: func(_ *gatewayTestSetup, c *Config) { c.ReadKeyFile = "" }},
		{name: "nonexistent key", mutate: func(_ *gatewayTestSetup, c *Config) { c.ReadKeyFile = filepath.Join(s.dir, "missing.key") }},
		{name: "missing registry", mutate: func(_ *gatewayTestSetup, c *Config) { c.OperatorRegistryFile = "" }},
		{name: "missing coordinator socket", mutate: func(_ *gatewayTestSetup, c *Config) { c.CoordinatorSocket = "" }},
		{name: "relative operator socket", mutate: func(_ *gatewayTestSetup, c *Config) { c.Socket = "relative/operator.sock" }},
		{name: "non-private operator socket dir", mutate: func(_ *gatewayTestSetup, c *Config) { _ = os.Chmod(filepath.Dir(c.Socket), 0o755) }},
		{name: "group-writable operator socket dir", mutate: func(_ *gatewayTestSetup, c *Config) { _ = os.Chmod(filepath.Dir(c.Socket), 0o770) }},
		{name: "non-private coordinator socket dir", mutate: func(_ *gatewayTestSetup, c *Config) {
			_ = os.Chmod(filepath.Dir(c.CoordinatorSocket), 0o755)
		}},
		{name: "existing operator socket path", mutate: func(_ *gatewayTestSetup, c *Config) {
			writeOwnerFile(t, c.Socket, []byte("stale"))
		}},
		{name: "non-loopback listen without TLS", mutate: func(_ *gatewayTestSetup, c *Config) { c.ListenAddress = "0.0.0.0:8443" }},
		{name: "TLS cert without key", mutate: func(_ *gatewayTestSetup, c *Config) { c.TLSCertFile = filepath.Join(s.dir, "tls.crt") }},
		{name: "invalid TTL", mutate: func(_ *gatewayTestSetup, c *Config) { c.SessionTTLSeconds = -1 }},
		{name: "registry project mismatch", mutateRegistry: func(r *OperatorRegistry) { r.Principals[0].Project = "other" }},
		{name: "duplicate UID", mutateRegistry: func(r *OperatorRegistry) { r.Principals[1].UID = r.Principals[0].UID }},
		{name: "duplicate person", mutateRegistry: func(r *OperatorRegistry) { r.Principals[1].Person = r.Principals[0].Person }},
		{name: "invalid role class", mutateRegistry: func(r *OperatorRegistry) { r.Principals[0].Roles = []string{"owner"} }},
		{name: "empty roles", mutateRegistry: func(r *OperatorRegistry) { r.Principals[0].Roles = nil }},
		{name: "wrong registry schema", mutateRegistry: func(r *OperatorRegistry) { r.Schema = "esf/operator/registry/v9" }},
		{name: "empty registry", mutateRegistry: func(r *OperatorRegistry) { r.Principals = nil }},
		{name: "same key purpose", mutate: func(_ *gatewayTestSetup, c *Config) { c.ReadKeyFile = c.IntakeKeyFile }},
		{name: "world-readable config", chmodPath: "cfg", chmodMode: 0o644},
		{name: "world-readable bearer", chmodPath: "bearer", chmodMode: 0o644},
		{name: "world-readable key", chmodPath: "intake", chmodMode: 0o644},
		{name: "world-readable registry", chmodPath: "registry", chmodMode: 0o644},
		{name: "symlinked config", symlinkConfig: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Restore the base files and directories before each mutation.
			if err := os.Chmod(filepath.Dir(s.socket), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Dir(s.coordinator), 0o700); err != nil {
				t.Fatal(err)
			}
			_ = os.Remove(s.socket)
			_ = os.Chmod(s.cfgPath, 0o600)
			_ = os.Chmod(s.bearerPath, 0o600)
			_ = os.Chmod(s.intakeKeyPath, 0o600)
			_ = os.Chmod(s.registryPath, 0o600)
			s.writeRegistry(t, tc.mutateRegistry)
			configPath := s.writeConfig(t, nil)
			if tc.mutate != nil {
				baseConfig := s.config()
				tc.mutate(s, &baseConfig)
				raw, err := json.Marshal(baseConfig)
				if err != nil {
					t.Fatal(err)
				}
				writeOwnerFile(t, configPath, raw)
			}
			switch tc.chmodPath {
			case "cfg":
				_ = os.Chmod(configPath, tc.chmodMode)
			case "bearer":
				_ = os.Chmod(s.bearerPath, tc.chmodMode)
			case "intake":
				_ = os.Chmod(s.intakeKeyPath, tc.chmodMode)
			case "registry":
				_ = os.Chmod(s.registryPath, tc.chmodMode)
			}
			loadPath := configPath
			if tc.symlinkConfig {
				link := filepath.Join(s.dir, "gateway-link.json")
				_ = os.Remove(link)
				if err := os.Symlink(configPath, link); err != nil {
					t.Fatal(err)
				}
				loadPath = link
			}
			if _, err := LoadConfig(loadPath); err == nil {
				t.Fatal("invalid gateway config was accepted")
			} else if strings.Contains(err.Error(), testGatewayBearer) {
				t.Fatalf("config error leaked the console bearer: %v", err)
			}
		})
	}
}

func TestGatewayConfigRejectsMissingFieldsAndOversize(t *testing.T) {
	s := newGatewayTestSetup(t)
	base := s.config()
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err = json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		"project", "console_url", "console_bearer_file", "listen_address", "socket",
		"operator_gid", "operator_registry_file", "coordinator_socket",
		"intake_key_file", "decision_key_file", "read_key_file",
	} {
		t.Run("missing "+field, func(t *testing.T) {
			copied := map[string]any{}
			for key, value := range fields {
				if key != field {
					copied[key] = value
				}
			}
			body, err := json.Marshal(copied)
			if err != nil {
				t.Fatal(err)
			}
			writeOwnerFile(t, s.cfgPath, body)
			if _, err = LoadConfig(s.cfgPath); err == nil {
				t.Fatalf("config without %s was accepted", field)
			}
		})
	}
	// Unknown fields are refused instead of being ignored.
	extra := map[string]any{}
	for key, value := range fields {
		extra[key] = value
	}
	extra["teams_service_url"] = "https://teams.example"
	body, _ := json.Marshal(extra)
	writeOwnerFile(t, s.cfgPath, body)
	if _, err := LoadConfig(s.cfgPath); err == nil {
		t.Fatal("config with an unknown field was accepted")
	}
	// Size cap.
	oversized := make([]byte, gatewayConfigMaxBytes+1)
	writeOwnerFile(t, s.cfgPath, oversized)
	if _, err := LoadConfig(s.cfgPath); err == nil {
		t.Fatal("oversized config was accepted")
	}
}

func TestGatewayConfigValidTLSAndNonLoopback(t *testing.T) {
	s := newGatewayTestSetup(t)
	certPath, keyPath := writeSelfSignedCert(t, s.dir)
	cfg := s.load(t, func(c *Config) {
		c.ListenAddress = "0.0.0.0:8443"
		c.TLSCertFile = certPath
		c.TLSKeyFile = keyPath
	})
	if cfg.tlsConfig == nil || len(cfg.tlsConfig.Certificates) != 1 {
		t.Fatal("TLS config was not loaded")
	}
	// A malformed certificate/key pair fails closed.
	badKey := filepath.Join(s.dir, "bad-tls.key")
	writeOwnerFile(t, badKey, []byte("not a key"))
	writeOwnerFile(t, s.cfgPath, mustJSON(t, func() Config {
		bad := s.config()
		bad.ListenAddress = "0.0.0.0:8443"
		bad.TLSCertFile = certPath
		bad.TLSKeyFile = badKey
		return bad
	}()))
	if _, err := LoadConfig(s.cfgPath); err == nil {
		t.Fatal("malformed TLS material was accepted")
	}
	// TLS key file must stay owner-only.
	_ = os.Chmod(keyPath, 0o644)
	writeOwnerFile(t, s.cfgPath, mustJSON(t, func() Config {
		bad := s.config()
		bad.ListenAddress = "127.0.0.1:0"
		bad.TLSCertFile = certPath
		bad.TLSKeyFile = keyPath
		return bad
	}()))
	if _, err := LoadConfig(s.cfgPath); err == nil {
		t.Fatal("world-readable TLS key was accepted")
	}
}

func TestGatewayTLSListenerSetsSecureCookie(t *testing.T) {
	s := newGatewayTestSetup(t)
	certPath, keyPath := writeSelfSignedCert(t, s.dir)
	gateway := s.newGateway(t, func(c *Config) {
		c.ListenAddress = "127.0.0.1:0"
		c.TLSCertFile = certPath
		c.TLSKeyFile = keyPath
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- gateway.Serve(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("TLS gateway serve error: %v", err)
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for gateway.HTTPAddress() == "" {
		if time.Now().After(deadline) {
			t.Fatal("TLS gateway did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	setTestPeer(gateway, operatorPeer(1001))
	bootstrap, err := RequestSession(context.Background(), gateway.cfg.Socket, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(bootstrap.URL, "https://") {
		t.Fatalf("TLS session link = %q", bootstrap.URL)
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			// The test certificate is self-signed for 127.0.0.1.
			InsecureSkipVerify: true, //nolint:gosec
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := client.Get(bootstrap.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("TLS session link status = %d", response.StatusCode)
	}
	var cookie *http.Cookie
	for _, candidate := range response.Cookies() {
		if candidate.Name == sessionCookieName {
			cookie = candidate
		}
	}
	if cookie == nil || !cookie.HttpOnly || !cookie.Secure {
		t.Fatalf("TLS session cookie = %+v, want HttpOnly and Secure", cookie)
	}
}

// ── per-principal identity and session tests ───────────────────────────────

func TestGatewayOperatorSocketMapsDistinctPrincipals(t *testing.T) {
	s := newGatewayTestSetup(t)
	head := testHead("principal-head")
	artifact := fakeConsoleArtifact{Name: "sources.json", Bytes: []byte(`{"sources":[]}`)}
	console := newFakeConsole(t, s.bearer, "power", s.readPriv.Public().(ed25519.PublicKey), "v2-order-1", head, []fakeConsoleArtifact{artifact})
	gateway := s.newGateway(t, func(c *Config) { c.ConsoleURL = console.URL() })
	baseURL, _ := startTestGateway(t, gateway)

	// ana and tom are distinct OS UIDs in the operator registry and must map
	// to distinct policy people with distinct sessions.
	ana := openTestSession(t, gateway, baseURL, operatorPeer(1001), "")
	tom := openTestSession(t, gateway, baseURL, operatorPeer(1002), "reader")
	if ana.cookie.Value == tom.cookie.Value {
		t.Fatal("distinct operators shared a session cookie")
	}
	if ana.cookie.SameSite != http.SameSiteStrictMode || ana.cookie.Path != "/" || ana.cookie.Secure {
		t.Fatalf("unexpected cookie attributes: %+v", ana.cookie)
	}

	req, body := gatewayRequest(t, ana.client, http.MethodGet, baseURL+ordersPath+"/v2-order-1", nil)
	if req.StatusCode != http.StatusOK {
		t.Fatalf("ana detail = %d %s", req.StatusCode, body)
	}
	req, body = gatewayRequest(t, tom.client, http.MethodGet, baseURL+ordersPath+"/v2-order-1", nil)
	if req.StatusCode != http.StatusOK {
		t.Fatalf("tom detail = %d %s", req.StatusCode, body)
	}
	requests, _, _, _ := console.snapshot()
	var detailRequests []fakeConsoleRequest
	for _, request := range requests {
		if request.path == ordersPath+"/v2-order-1" && request.hasIdentity {
			detailRequests = append(detailRequests, request)
		}
	}
	if len(detailRequests) != 2 {
		t.Fatalf("detail requests = %d, want 2", len(detailRequests))
	}
	if detailRequests[0].identity.User != "ana" || detailRequests[0].identity.Role != "reviewer" ||
		detailRequests[1].identity.User != "tom" || detailRequests[1].identity.Role != "reader" {
		t.Fatalf("distinct principals mapped incorrectly: %+v / %+v", detailRequests[0].identity, detailRequests[1].identity)
	}
	if detailRequests[0].identity.Project != "power" || detailRequests[0].identity.Head != head {
		t.Fatalf("signed binding is wrong: %+v", detailRequests[0].identity)
	}
}

func TestGatewayRefusesUnknownPrincipalWrongGroupAndBadRequests(t *testing.T) {
	s := newGatewayTestSetup(t)
	gateway := s.newGateway(t, nil)
	_, _ = startTestGateway(t, gateway)

	// Unknown UID.
	setGatewayPeerResolver(gateway, func(net.Conn) (PeerIdentity, error) { return operatorPeer(9999), nil })
	if _, err := RequestSession(context.Background(), gateway.cfg.Socket, ""); err == nil {
		t.Fatal("unknown UID was accepted")
	} else {
		var refusal *OperatorRefusalError
		if !errors.As(err, &refusal) || refusal.Class != "unregistered" {
			t.Fatalf("unknown UID refusal = %v", err)
		}
	}
	// Correct UID, wrong group.
	wrongGroup := PeerIdentity{UID: 1001, GID: 7777, Groups: []uint32{7777}}
	setGatewayPeerResolver(gateway, func(net.Conn) (PeerIdentity, error) { return wrongGroup, nil })
	if _, err := RequestSession(context.Background(), gateway.cfg.Socket, ""); err == nil {
		t.Fatal("wrong group was accepted")
	} else {
		var refusal *OperatorRefusalError
		if !errors.As(err, &refusal) || refusal.Class != "wrong-group" {
			t.Fatalf("wrong group refusal = %v", err)
		}
	}
	// Resolver unavailable (the non-Linux default) fails closed.
	setGatewayPeerResolver(gateway, func(net.Conn) (PeerIdentity, error) { return PeerIdentity{}, errPeerIdentityUnavailable })
	if _, err := RequestSession(context.Background(), gateway.cfg.Socket, ""); err == nil {
		t.Fatal("unavailable peer credentials were accepted")
	}
	// Unenrolled role class for a valid principal.
	setTestPeer(gateway, operatorPeer(1002))
	if _, err := RequestSession(context.Background(), gateway.cfg.Socket, "reviewer"); err == nil {
		t.Fatal("role class outside the registry entry was accepted")
	} else {
		var refusal *OperatorRefusalError
		if !errors.As(err, &refusal) || refusal.Class != "role-not-allowed" {
			t.Fatalf("role refusal = %v", err)
		}
	}

	// Malformed protocol frames are refused after authentication.
	conn, err := net.Dial("unix", gateway.cfg.Socket)
	if err != nil {
		t.Fatal(err)
	}
	setTestPeer(gateway, operatorPeer(1001))
	if err = writeOperatorFrame(conn, OperatorRequest{Version: "wrong", Operation: "session"}); err != nil {
		t.Fatal(err)
	}
	var response OperatorResponse
	if err = readOperatorFrame(conn, &response); err != nil {
		t.Fatal(err)
	}
	if response.OK || response.Error != "wrong-version" {
		t.Fatalf("wrong-version response = %+v", response)
	}
	_ = conn.Close()
	conn, err = net.Dial("unix", gateway.cfg.Socket)
	if err != nil {
		t.Fatal(err)
	}
	setTestPeer(gateway, operatorPeer(1001))
	if err = writeOperatorFrame(conn, OperatorRequest{Version: OperatorGatewayVersion, Operation: "decide"}); err != nil {
		t.Fatal(err)
	}
	response = OperatorResponse{}
	if err = readOperatorFrame(conn, &response); err != nil {
		t.Fatal(err)
	}
	if response.OK || response.Error != "unknown-operation" {
		t.Fatalf("unknown-operation response = %+v", response)
	}
	_ = conn.Close()
	// Oversized frames are refused before reading content.
	conn, err = net.Dial("unix", gateway.cfg.Socket)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Write([]byte{0x00, 0x20, 0x00, 0x00}); err != nil {
		t.Fatal(err)
	}
	response = OperatorResponse{}
	if err = readOperatorFrame(conn, &response); err != nil {
		t.Fatal(err)
	}
	if response.OK || response.Error != "malformed" {
		t.Fatalf("oversized frame response = %+v", response)
	}
	_ = conn.Close()

	// The operator socket is group-accessible only: mode 0660 and no world bits.
	info, err := os.Lstat(gateway.cfg.Socket)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o660 {
		t.Fatalf("operator socket mode = %v, want socket 0660", info.Mode())
	}
}

func TestGatewaySessionsExpireAndLogoutIndependently(t *testing.T) {
	s := newGatewayTestSetup(t)
	head := testHead("session-head")
	console := newFakeConsole(t, s.bearer, "power", s.readPriv.Public().(ed25519.PublicKey), "v2-order-1", head, nil)
	gateway := s.newGateway(t, func(c *Config) {
		c.ConsoleURL = console.URL()
		c.SessionTTLSeconds = 1800
		c.BootstrapTTLSeconds = 60
	})
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	gateway.now = func() time.Time { return now }
	baseURL, _ := startTestGateway(t, gateway)

	ana := openTestSession(t, gateway, baseURL, operatorPeer(1001), "")
	tom := openTestSession(t, gateway, baseURL, operatorPeer(1002), "reader")

	// Logout of ana leaves tom's session valid.
	req, _ := gatewayRequest(t, ana.client, http.MethodPost, baseURL+"/gateway/logout", nil)
	if req.StatusCode != http.StatusNoContent {
		t.Fatalf("logout status = %d", req.StatusCode)
	}
	req, _ = gatewayRequest(t, ana.client, http.MethodGet, baseURL+ordersPath, nil)
	if req.StatusCode != http.StatusUnauthorized {
		t.Fatalf("logged-out session status = %d, want 401", req.StatusCode)
	}
	req, body := gatewayRequest(t, tom.client, http.MethodGet, baseURL+ordersPath, nil)
	if req.StatusCode != http.StatusOK {
		t.Fatalf("other session after logout = %d %s", req.StatusCode, body)
	}

	// Create two more sessions at different times. Their expiries are
	// independent even though both use the configured lifetime.
	now = time.Date(2026, 12, 16, 11, 0, 0, 0, time.UTC)
	first := openTestSession(t, gateway, baseURL, operatorPeer(1001), "")
	now = now.Add(20 * time.Minute)
	second := openTestSession(t, gateway, baseURL, operatorPeer(1002), "reader")
	now = now.Add(11 * time.Minute) // first expired at +30m, second expires at +50m
	req, _ = gatewayRequest(t, first.client, http.MethodGet, baseURL+ordersPath, nil)
	if req.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired session status = %d, want 401", req.StatusCode)
	}
	req, body = gatewayRequest(t, second.client, http.MethodGet, baseURL+ordersPath, nil)
	if req.StatusCode != http.StatusOK {
		t.Fatalf("unexpired session status = %d %s", req.StatusCode, body)
	}

	// A bootstrap link is single-use and expires.
	now = now.Add(time.Hour)
	setTestPeer(gateway, operatorPeer(1001))
	bootstrap, err := RequestSession(context.Background(), gateway.cfg.Socket, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(bootstrap.URL, "/gateway/session?token=") {
		t.Fatalf("bootstrap URL = %q", bootstrap.URL)
	}
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := noRedirect.Get(bootstrap.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("bootstrap status = %d", response.StatusCode)
	}
	response, err = noRedirect.Get(bootstrap.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("reused bootstrap status = %d, want 403", response.StatusCode)
	}
	// Expired bootstrap link.
	bootstrap, err = RequestSession(context.Background(), gateway.cfg.Socket, "reader")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	response, err = noRedirect.Get(bootstrap.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("expired bootstrap status = %d, want 403", response.StatusCode)
	}
	// Forged session cookie is refused.
	req, _ = gatewayRequest(t, &http.Client{Timeout: 5 * time.Second}, http.MethodGet, baseURL+ordersPath,
		map[string]string{"Cookie": sessionCookieName + "=forged-cookie"})
	if req.StatusCode != http.StatusUnauthorized {
		t.Fatalf("forged cookie status = %d, want 401", req.StatusCode)
	}
	// A cookie from one browser cannot select another person's identity.
	// Session identity is server-side and bound when the link is consumed.
	if ana.cookie.Value == tom.cookie.Value {
		t.Fatal("two operators shared a cookie value")
	}
}

// ── signing tests ──────────────────────────────────────────────────────────

func TestGatewaySigningBoundaries(t *testing.T) {
	s := newGatewayTestSetup(t)
	gateway := s.newGateway(t, nil)
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	gateway.now = func() time.Time { return now }
	keys := gateway.PublicKeys()
	readPub := s.readPriv.Public().(ed25519.PublicKey)
	decisionPub := s.decisionPriv.Public().(ed25519.PublicKey)
	if !bytes.Equal(keys.Read, readPub) || !bytes.Equal(keys.Decision, decisionPub) {
		t.Fatal("public key accessors do not match the configured keys")
	}
	purposeKeys := chat.OrderPurposeKeys{
		chat.OrderPurposeRequest: keys.Intake, chat.OrderPurposeContribute: keys.Intake, chat.OrderPurposeInspect: keys.Read,
	}
	envelope := chat.OrderIntake{
		Version: chat.OrderIntakeVersion, Purpose: chat.OrderPurposeRequest, Project: "power",
		TenantID: testGatewayTenant, Person: "tom", TeamsUserID: "teams-tom",
		AccountType: chat.AccountTypeUser, ConversationID: "conv", Team: "core", Sponsor: "bob",
		RequestID: "req-sign-1", MessageID: "msg-1", Text: "Add a CSV export of readings for the selected site.",
		IssuedAt: now,
	}
	if err := gateway.SignIntake(&envelope); err != nil {
		t.Fatalf("SignIntake: %v", err)
	}
	if err := chat.VerifyOrderIntake(envelope, purposeKeys, "power", testGatewayTenant, now.Add(time.Second), chat.DefaultReplayWindow); err != nil {
		t.Fatalf("signed intake did not verify with pinned keys: %v", err)
	}
	// Wrong purpose/key: the request key cannot verify a read purpose and the
	// read key cannot verify a request.
	wrongKeys := chat.OrderPurposeKeys{
		chat.OrderPurposeRequest: readPub, chat.OrderPurposeContribute: keys.Intake, chat.OrderPurposeInspect: keys.Intake,
	}
	if err := chat.VerifyOrderIntake(envelope, wrongKeys, "power", testGatewayTenant, now.Add(time.Second), chat.DefaultReplayWindow); !errors.Is(err, chat.ErrInvalidSignature) {
		t.Fatalf("intake verified with the wrong purpose key: %v", err)
	}
	readEnvelope := envelope
	readEnvelope.Purpose = chat.OrderPurposeInspect
	if err := gateway.SignIntake(&readEnvelope); !errors.Is(err, chat.ErrWrongPurpose) {
		t.Fatalf("intake signed an inspect purpose: %v", err)
	}
	wrongProject := envelope
	wrongProject.Project = "other"
	if err := gateway.SignIntake(&wrongProject); !errors.Is(err, chat.ErrWrongProject) {
		t.Fatalf("intake signed another project: %v", err)
	}

	// Read assertion signing.
	assertion := chat.OrderReadAssertion{
		Version: chat.OrderReadVersion, Purpose: chat.OrderPurposeInspect, Project: "power",
		TenantID: testGatewayTenant, Person: "tom", TeamsUserID: "teams-tom",
		ConversationID: "conv", Team: "core", Role: "reader", Order: "v2-order-1",
		Revision: 1, Generation: 1, Head: "sha256:" + strings.Repeat("1", 64),
		IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}
	if err := gateway.SignReadAssertion(&assertion); err != nil {
		t.Fatalf("SignReadAssertion: %v", err)
	}
	if err := chat.VerifyOrderReadAssertion(assertion, purposeKeys, "power", testGatewayTenant, now.Add(time.Second), chat.DefaultReplayWindow); err != nil {
		t.Fatalf("signed read assertion did not verify: %v", err)
	}
	badAssertion := assertion
	badAssertion.Purpose = chat.OrderPurposeRequest
	if err := gateway.SignReadAssertion(&badAssertion); !errors.Is(err, chat.ErrWrongPurpose) {
		t.Fatalf("read signing accepted a command purpose: %v", err)
	}
	wrongReadKeys := chat.OrderPurposeKeys{
		chat.OrderPurposeRequest: keys.Intake, chat.OrderPurposeContribute: keys.Intake, chat.OrderPurposeInspect: keys.Intake,
	}
	if err := chat.VerifyOrderReadAssertion(assertion, wrongReadKeys, "power", testGatewayTenant, now.Add(time.Second), chat.DefaultReplayWindow); !errors.Is(err, chat.ErrInvalidSignature) {
		t.Fatalf("read assertion verified with the intake key: %v", err)
	}

	// Decision response signing: the coordinator signs challenges, the gateway
	// signs only responses.
	_, coordinatorKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	binding := chat.V2DecisionBinding{
		Version: chat.OrderDecisionV2Version, Project: "power", OrderID: "v2-order-1",
		Purpose: chat.V2DecisionScope, Assignment: "a-1", Reviewer: "ana", Role: "owner",
		TenantID: testGatewayTenant, ConversationID: "conv", UserID: "teams-ana",
		PolicyDigest: "sha256:" + strings.Repeat("2", 64), ScopeRevision: 1,
		ScopeDigest: "sha256:" + strings.Repeat("3", 64), Generation: 1,
		SubjectDigest: "sha256:" + strings.Repeat("4", 64),
		AnswerDigest:  "sha256:" + strings.Repeat("5", 64), DetailDigest: "sha256:" + strings.Repeat("6", 64),
	}
	challenge, err := chat.NewV2DecisionChallenge(binding, now, now.Add(10*time.Minute), coordinatorKey)
	if err != nil {
		t.Fatal(err)
	}
	event := chat.V2DecisionEvent{
		Challenge: challenge, TenantID: testGatewayTenant, ConversationID: "conv",
		UserID: "teams-ana", AccountType: chat.AccountTypeUser, Verdict: "authorize",
		MessageID: "msg-decision", ConfirmedAt: now.Add(30 * time.Second),
	}
	event.Challenge.Signature = ""
	if err := gateway.SignDecisionEvent(&event); err == nil {
		t.Fatal("signed a response to an unsigned challenge")
	}
	event.Challenge = challenge
	if err := gateway.SignDecisionEvent(&event); err != nil {
		t.Fatalf("SignDecisionEvent: %v", err)
	}
	coordinatorPub := coordinatorKey.Public().(ed25519.PublicKey)
	if err := chat.VerifyV2DecisionEvent(event, challenge, coordinatorPub, decisionPub, now.Add(time.Minute), chat.DefaultReplayWindow); err != nil {
		t.Fatalf("signed decision response did not verify: %v", err)
	}
	if err := chat.VerifyV2DecisionEvent(event, challenge, coordinatorPub, keys.Intake, now.Add(time.Minute), chat.DefaultReplayWindow); !errors.Is(err, chat.ErrUnverifiedTransport) {
		t.Fatalf("decision response verified with the wrong purpose key: %v", err)
	}
	wrongProjectEvent := event
	wrongProjectEvent.Challenge.Binding.Project = "other"
	if err := gateway.SignDecisionEvent(&wrongProjectEvent); !errors.Is(err, chat.ErrWrongProject) {
		t.Fatalf("decision response signed for another project: %v", err)
	}

	// Console read assertions carry the exact signed fields and fail under a
	// wrong key or malformed binding.
	head := testHead("sign-head")
	projection := "sha256:" + strings.Repeat("7", 64)
	subject := "sha256:" + strings.Repeat("8", 64)
	path := ordersPath + "/v2-order-1/artifacts/packet.json"
	value, err := gateway.SignConsoleRead(ConsoleReadAssertion{
		User: "ana", Role: "reviewer", Path: path, Head: head, Projection: projection, Subject: subject,
	})
	if err != nil {
		t.Fatalf("SignConsoleRead: %v", err)
	}
	identity, ok := verifyTestConsoleIdentity(value, readPub, now, http.MethodGet, path)
	if !ok {
		t.Fatal("console identity did not verify with the read key")
	}
	if identity.User != "ana" || identity.Role != "reviewer" || identity.Project != "power" ||
		identity.Head != head || identity.Projection != projection || identity.Subject != subject ||
		identity.Expires-identity.Issued > 60 || identity.Expires <= now.Unix() {
		t.Fatalf("signed console identity = %+v", identity)
	}
	if _, ok = verifyTestConsoleIdentity(value, keys.Intake, now, http.MethodGet, path); ok {
		t.Fatal("console identity verified with the intake key")
	}
	for name, input := range map[string]ConsoleReadAssertion{
		"detail with projection":      {User: "ana", Role: "reviewer", Path: ordersPath + "/v2-order-1", Head: head, Projection: projection},
		"artifact without projection": {User: "ana", Role: "reviewer", Path: path, Head: head},
		"invalid role":                {User: "ana", Role: "owner", Path: ordersPath + "/v2-order-1", Head: head},
		"invalid head":                {User: "ana", Role: "reviewer", Path: ordersPath + "/v2-order-1", Head: "bad"},
		"invalid path":                {User: "ana", Role: "reviewer", Path: "/api/v1/console/runs", Head: head},
	} {
		if _, err := gateway.SignConsoleRead(input); err == nil {
			t.Fatalf("%s: invalid console read assertion was signed", name)
		}
	}
}

func verifyTestConsoleIdentity(value string, key ed25519.PublicKey, now time.Time, method, path string) (fakeConsoleIdentity, bool) {
	var identity fakeConsoleIdentity
	payload, signature, ok := strings.Cut(value, ".")
	encoding := base64.RawURLEncoding.Strict()
	if !ok || len(signature) != encoding.EncodedLen(ed25519.SignatureSize) {
		return identity, false
	}
	raw, err := encoding.DecodeString(payload)
	if err != nil {
		return identity, false
	}
	sig, err := encoding.DecodeString(signature)
	if err != nil || !ed25519.Verify(key, append([]byte(factory.V2ReadAudience+"\n"), raw...), sig) {
		return identity, false
	}
	if json.Unmarshal(raw, &identity) != nil {
		return identity, false
	}
	canonical, err := json.Marshal(identity)
	if err != nil || !bytes.Equal(raw, canonical) ||
		identity.Audience != factory.V2ReadAudience || identity.Method != method ||
		identity.Path != path || identity.Issued <= 0 || identity.Issued > now.Unix() ||
		identity.Expires <= now.Unix() || identity.Expires > identity.Issued+60 {
		return identity, false
	}
	return identity, true
}

// ── console proxy tests ────────────────────────────────────────────────────

func TestGatewayConsoleProxySignsExactReadsAndRefusesBadRequests(t *testing.T) {
	s := newGatewayTestSetup(t)
	head := testHead("proxy-head")
	subject := "sha256:" + strings.Repeat("9", 64)
	artifacts := []fakeConsoleArtifact{
		{Name: "sources.json", Bytes: []byte(`{"sources":["core"]}`)},
		{Name: "packet-abc.json", Subject: subject, Bytes: []byte(`{"packet":true}`)},
	}
	console := newFakeConsole(t, s.bearer, "power", s.readPriv.Public().(ed25519.PublicKey), "v2-order-1", head, artifacts)
	gateway := s.newGateway(t, func(c *Config) { c.ConsoleURL = console.URL() })
	var logBuf bytes.Buffer
	gateway.log = slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	baseURL, _ := startTestGateway(t, gateway)
	ana := openTestSession(t, gateway, baseURL, operatorPeer(1001), "")

	// Index proxy uses the console bearer outbound only and no identity
	// assertion, and preserves the caller's pagination query.
	req, body := gatewayRequest(t, ana.client, http.MethodGet, baseURL+ordersPath+"?limit=50", nil)
	if req.StatusCode != http.StatusOK {
		t.Fatalf("index status = %d body=%s", req.StatusCode, body)
	}
	if !bytes.Contains(body, []byte("v2-order-1")) || bytes.Contains(body, []byte(s.bearer)) {
		t.Fatalf("unexpected index response: %s", body)
	}
	requests, _, _, _ := console.snapshot()
	if len(requests) != 1 || !requests[0].bearerOK || requests[0].method != http.MethodGet ||
		requests[0].query != "limit=50" || requests[0].identityOnIndex {
		t.Fatalf("index request = %+v", requests)
	}

	// Detail proxy: exact path, head, person, role and project binding.
	detailPath := ordersPath + "/v2-order-1"
	req, body = gatewayRequest(t, ana.client, http.MethodGet, baseURL+detailPath, nil)
	if req.StatusCode != http.StatusOK {
		t.Fatalf("detail status = %d body=%s", req.StatusCode, body)
	}
	if req.Header.Get("Cache-Control") != "no-store" || bytes.Contains(body, []byte(s.bearer)) {
		t.Fatalf("detail headers/body unsafe: %v", req.Header)
	}
	requests, _, _, _ = console.snapshot()
	last := requests[len(requests)-1]
	if !last.hasIdentity || last.path != detailPath || last.identity.User != "ana" ||
		last.identity.Role != "reviewer" || last.identity.Project != "power" ||
		last.identity.Path != detailPath || last.identity.Head != head ||
		last.identity.Projection != "" || last.identity.Subject != "" ||
		last.head != head || last.projectionPresent || last.subjectPresent {
		t.Fatalf("detail request binding = %+v", last)
	}

	// Artifact without a subject.
	artifactPath := detailPath + "/artifacts/sources.json"
	req, body = gatewayRequest(t, ana.client, http.MethodGet, baseURL+artifactPath, nil)
	if req.StatusCode != http.StatusOK || string(body) != string(artifacts[0].Bytes) {
		t.Fatalf("artifact status = %d body=%s", req.StatusCode, body)
	}
	if req.Header.Get("Content-Type") != "application/octet-stream" ||
		!strings.Contains(req.Header.Get("Content-Disposition"), "sources.json") {
		t.Fatalf("artifact headers = %v", req.Header)
	}
	requests, _, _, _ = console.snapshot()
	last = requests[len(requests)-1]
	if !last.hasIdentity || last.path != artifactPath || last.identity.Path != artifactPath ||
		last.identity.Head != head || !gatewayDigestPattern.MatchString(last.identity.Projection) ||
		last.identity.Projection != last.projection || last.projectionPresent != true ||
		last.identity.Subject != "" || last.subjectPresent {
		t.Fatalf("artifact request binding = %+v", last)
	}

	// Artifact with an immutable decision subject.
	packetPath := detailPath + "/artifacts/packet-abc.json"
	req, body = gatewayRequest(t, ana.client, http.MethodGet, baseURL+packetPath, nil)
	if req.StatusCode != http.StatusOK || string(body) != string(artifacts[1].Bytes) {
		t.Fatalf("packet status = %d body=%s", req.StatusCode, body)
	}
	requests, _, _, _ = console.snapshot()
	last = requests[len(requests)-1]
	if last.identity.Subject != subject || last.subject != subject || !last.subjectPresent {
		t.Fatalf("packet subject binding = %+v", last)
	}

	// Client-supplied role and identity headers cannot select another role.
	requestsBefore, _, _, _ := console.snapshot()
	req, _ = gatewayRequest(t, ana.client, http.MethodGet, baseURL+detailPath, map[string]string{"X-ESF-Order-Role": "reader"})
	if req.StatusCode != http.StatusOK {
		t.Fatalf("role header request status = %d", req.StatusCode)
	}
	requests, _, _, _ = console.snapshot()
	last = requests[len(requests)-1]
	if last.identity.Role != "reviewer" || last.roleHeader != "" {
		t.Fatalf("client-supplied role affected the signed assertion: %+v", last)
	}
	if len(requests) != len(requestsBefore)+2 { // index + detail
		t.Fatalf("unexpected console requests after role header: %d -> %d", len(requestsBefore), len(requests))
	}

	// Guessed paths and non-allowlisted artifacts are refused without
	// forwarding an artifact request.
	requestsBefore, _, _, downloadsBefore := console.snapshot()
	for _, path := range []string{
		ordersPath + "/v2-order-1/artifacts/guessed.json",
		ordersPath + "/../runs",
		ordersPath + "/v2-order-1/extra",
		ordersPath + "/v2-order-1/artifacts/",
		ordersPath + "/v2-order-1/",
		ordersPath + "/v2-order-1/artifacts/sources.json/extra",
		ordersPath + "/v2-order-1?project=other",
		"/api/v1/console/runs",
		"/api/v1/console/orders/v2-order-1%2f..",
	} {
		req, body = gatewayRequest(t, ana.client, http.MethodGet, baseURL+path, nil)
		if req.StatusCode != http.StatusForbidden {
			t.Fatalf("path %q status = %d body=%s, want 403", path, req.StatusCode, body)
		}
	}
	_, _, _, downloadsAfter := console.snapshot()
	if downloadsAfter != downloadsBefore {
		t.Fatalf("refused requests reached the artifact endpoint: %d -> %d", downloadsBefore, downloadsAfter)
	}

	// Forged identity headers are refused and never forwarded.
	requestsBefore, _, _, _ = console.snapshot()
	forged := map[string]string{
		orderIdentityHeader:   "forged.assertion",
		orderHeadHeader:       head,
		orderProjectionHeader: "sha256:" + strings.Repeat("a", 64),
		orderSubjectHeader:    subject,
	}
	for _, header := range []string{orderIdentityHeader, orderHeadHeader, orderProjectionHeader, orderSubjectHeader} {
		req, _ = gatewayRequest(t, ana.client, http.MethodGet, baseURL+detailPath, map[string]string{header: forged[header]})
		if req.StatusCode != http.StatusForbidden {
			t.Fatalf("forged %s status = %d, want 403", header, req.StatusCode)
		}
	}
	// Without a session the forged headers are still refused (401).
	anon := &http.Client{Timeout: 5 * time.Second}
	req, _ = gatewayRequest(t, anon, http.MethodGet, baseURL+detailPath, forged)
	if req.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous forged request status = %d, want 401", req.StatusCode)
	}
	requests, _, _, _ = console.snapshot()
	if len(requests) != len(requestsBefore) {
		t.Fatalf("forged requests reached the console: %d -> %d", len(requestsBefore), len(requests))
	}

	// Only GET reaches the console; other methods are refused with 405.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		for _, path := range []string{ordersPath, detailPath, artifactPath} {
			req, _ = gatewayRequest(t, ana.client, method, baseURL+path, nil)
			if req.StatusCode != http.StatusMethodNotAllowed || !strings.Contains(req.Header.Get("Allow"), http.MethodGet) {
				t.Fatalf("%s %s status = %d, want 405", method, path, req.StatusCode)
			}
		}
	}
	requests, _, _, _ = console.snapshot()
	if len(requests) != len(requestsBefore) {
		t.Fatalf("non-GET requests reached the console: %d -> %d", len(requestsBefore), len(requests))
	}

	// Another project is refused: a console projection for another project is
	// not forwarded to the browser.
	console.mu.Lock()
	console.detailOverride = "other-project"
	console.mu.Unlock()
	req, body = gatewayRequest(t, ana.client, http.MethodGet, baseURL+detailPath, nil)
	if req.StatusCode != http.StatusForbidden || bytes.Contains(body, []byte("fake-private-console-bytes")) {
		t.Fatalf("other-project detail = %d %s", req.StatusCode, body)
	}
	// Wrong bearer/unavailable console fails closed with 502 and no leak.
	console.mu.Lock()
	console.detailOverride = ""
	console.mu.Unlock()
	console.server.Close()
	req, body = gatewayRequest(t, ana.client, http.MethodGet, baseURL+detailPath, nil)
	if req.StatusCode != http.StatusBadGateway || bytes.Contains(body, []byte(s.bearer)) {
		t.Fatalf("unavailable console detail = %d %s", req.StatusCode, body)
	}

	// Check logs never carry keys, bearer, tokens or assertions.
	logs := logBuf.String()
	for _, secret := range []string{s.bearer, "PRIVATE KEY", "forged.assertion", "token="} {
		if strings.Contains(logs, secret) {
			t.Fatalf("gateway logs leaked %q:\n%s", secret, logs)
		}
	}
}

func TestGatewayConsoleProxyRefreshesMovedHeadAndRefusesStale(t *testing.T) {
	s := newGatewayTestSetup(t)
	head1 := testHead("head-one")
	head2 := testHead("head-two")
	head3 := testHead("head-three")
	artifact := fakeConsoleArtifact{Name: "sources.json", Bytes: []byte(`{"sources":["fresh"]}`)}
	console := newFakeConsole(t, s.bearer, "power", s.readPriv.Public().(ed25519.PublicKey), "v2-order-1", head1, []fakeConsoleArtifact{artifact})
	gateway := s.newGateway(t, func(c *Config) { c.ConsoleURL = console.URL() })
	baseURL, _ := startTestGateway(t, gateway)
	ana := openTestSession(t, gateway, baseURL, operatorPeer(1001), "")

	// The head moves after the gateway reads the index but before the console
	// validates the detail assertion. The first request is refused; the
	// gateway refreshes the index and retries exactly once.
	var once sync.Once
	console.mu.Lock()
	console.beforeDetail = func(c *fakeConsole, attemptedHead string) {
		once.Do(func() {
			if attemptedHead == head1 {
				c.setHead(head2)
			}
		})
	}
	console.mu.Unlock()
	detailPath := ordersPath + "/v2-order-1"
	req, body := gatewayRequest(t, ana.client, http.MethodGet, baseURL+detailPath, nil)
	if req.StatusCode != http.StatusOK {
		t.Fatalf("refreshed detail = %d %s", req.StatusCode, body)
	}
	if !bytes.Contains(body, []byte(head2)) {
		t.Fatalf("refreshed detail did not carry the fresh head: %s", body)
	}
	requests, _, details, _ := console.snapshot()
	if details != 2 {
		t.Fatalf("detail attempts = %d, want 2 (one stale + one refresh)", details)
	}
	seenHeads := map[string]bool{}
	for _, request := range requests {
		if request.path == detailPath && request.hasIdentity {
			seenHeads[request.identity.Head] = true
		}
	}
	if !seenHeads[head1] || !seenHeads[head2] {
		t.Fatalf("detail did not rebind to the moved head: %+v", seenHeads)
	}

	// A persistent 403 at the same head is refused after one refresh, never
	// looping and never returning stale bytes.
	console.mu.Lock()
	console.beforeDetail = nil
	console.detailForbidden = true
	console.mu.Unlock()
	detailsBefore := details
	req, body = gatewayRequest(t, ana.client, http.MethodGet, baseURL+detailPath, nil)
	if req.StatusCode != http.StatusForbidden {
		t.Fatalf("persistent denial status = %d %s", req.StatusCode, body)
	}
	_, _, details, _ = console.snapshot()
	if details != detailsBefore+1 {
		t.Fatalf("persistent denial detail attempts = %d, want 1", details-detailsBefore)
	}
	console.mu.Lock()
	console.detailForbidden = false
	console.mu.Unlock()

	// The head moves between detail resolution and the artifact download. The
	// download is refused once, then refreshed and retried with fresh head and
	// projection; the browser receives only fresh bytes.
	console.mu.Lock()
	console.beforeDownload = func(c *fakeConsole) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.head == head2 {
			c.head = head3
		}
	}
	console.mu.Unlock()
	artifactPath := detailPath + "/artifacts/sources.json"
	req, body = gatewayRequest(t, ana.client, http.MethodGet, baseURL+artifactPath, nil)
	if req.StatusCode != http.StatusOK || string(body) != string(artifact.Bytes) {
		t.Fatalf("refreshed artifact = %d %s", req.StatusCode, body)
	}
	requests, _, _, downloads := console.snapshot()
	if downloads != 2 {
		t.Fatalf("download attempts = %d, want 2", downloads)
	}
	var downloadHeads []string
	for _, request := range requests {
		if request.path == artifactPath && request.hasIdentity {
			downloadHeads = append(downloadHeads, request.identity.Head)
		}
	}
	if len(downloadHeads) != 2 || downloadHeads[0] != head2 || downloadHeads[1] != head3 {
		t.Fatalf("download heads = %v, want %s then %s", downloadHeads, head2, head3)
	}

	// A projection refusal at the same head is refused without retrying or
	// serving stale bytes.
	console.mu.Lock()
	console.beforeDownload = nil
	console.rejectDownload = true
	console.mu.Unlock()
	downloadsBefore := downloads
	req, body = gatewayRequest(t, ana.client, http.MethodGet, baseURL+artifactPath, nil)
	if req.StatusCode != http.StatusForbidden || string(body) == string(artifact.Bytes) {
		t.Fatalf("projection denial = %d %s", req.StatusCode, body)
	}
	_, _, _, downloads = console.snapshot()
	if downloads != downloadsBefore+1 {
		t.Fatalf("same-head projection denial retried: %d -> %d", downloadsBefore, downloads)
	}
}

func TestGatewayDoesNotCachePrivateReads(t *testing.T) {
	s := newGatewayTestSetup(t)
	head := testHead("cache-head")
	artifact := fakeConsoleArtifact{Name: "sources.json", Bytes: []byte("artifact-bytes")}
	console := newFakeConsole(t, s.bearer, "power", s.readPriv.Public().(ed25519.PublicKey), "v2-order-1", head, []fakeConsoleArtifact{artifact})
	gateway := s.newGateway(t, func(c *Config) { c.ConsoleURL = console.URL() })
	baseURL, _ := startTestGateway(t, gateway)
	ana := openTestSession(t, gateway, baseURL, operatorPeer(1001), "")
	detailPath := ordersPath + "/v2-order-1"
	artifactPath := detailPath + "/artifacts/sources.json"
	for range 2 {
		if req, body := gatewayRequest(t, ana.client, http.MethodGet, baseURL+detailPath, nil); req.StatusCode != http.StatusOK {
			t.Fatalf("detail = %d %s", req.StatusCode, body)
		}
		if req, body := gatewayRequest(t, ana.client, http.MethodGet, baseURL+artifactPath, nil); req.StatusCode != http.StatusOK || string(body) != "artifact-bytes" {
			t.Fatalf("artifact = %d %s", req.StatusCode, body)
		}
	}
	_, indexCalls, detailCalls, downloadCalls := console.snapshot()
	if indexCalls < 4 || detailCalls < 4 || downloadCalls != 2 {
		t.Fatalf("console calls index=%d detail=%d download=%d; reads must be refetched", indexCalls, detailCalls, downloadCalls)
	}
}

// ── small test helpers ─────────────────────────────────────────────────────

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func writeSelfSignedCert(t *testing.T, dir string) (string, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "esf-operator-gateway-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	writeOwnerFile(t, certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	writeOwnerFile(t, keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	return certPath, keyPath
}
