package console

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/forge"
)

const (
	ordersPath  = "/api/v1/console/orders"
	meterPath   = ordersPath + "/meter"
	sourcesPath = meterPath + "/artifacts/sources.json"
)

func TestOrderRoutesAreReadOnly(t *testing.T) {
	server := newTestServer(t, t.TempDir(), &testClock{current: time.Now()}, nil)
	for _, path := range []string{ordersPath, meterPath, sourcesPath} {
		if status, _, _ := request(t, server, http.MethodGet, path, ""); status != http.StatusUnauthorized {
			t.Errorf("unauthenticated GET %s = %d, want 401", path, status)
		}
		status, body, _ := request(t, server, http.MethodGet, path, testToken)
		if path == ordersPath {
			if status != http.StatusOK || strings.TrimSpace(string(body)) != "[]" {
				t.Errorf("disabled index = %d %s, want empty array", status, body)
			}
		} else if status != http.StatusForbidden {
			t.Errorf("shared bearer GET %s = %d, want 403", path, status)
		}
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			status, _, headers := request(t, server, method, path, testToken)
			if status != http.StatusMethodNotAllowed || !strings.Contains(headers.Get("Allow"), "GET") {
				t.Errorf("%s %s = %d, want 405", method, path, status)
			}
		}
	}
}

func writeOrderPolicy(t *testing.T, cfg factory.Config, policy factory.OrderPolicy) {
	t.Helper()
	body, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Orders.PolicyFile, body, 0600); err != nil {
		t.Fatal(err)
	}
}

// Use a real signed import, separate gateway key, and a console without the
// journal signing credential. The policy can change while the server runs.
func orderReaderFixture(t *testing.T, now time.Time) (factory.Config, factory.OrderPolicy, ed25519.PrivateKey) {
	t.Helper()
	cfg := factory.Default()
	cfg.Storage.DataDir = t.TempDir()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg.Orders = factory.OrderConfig{
		Mode: "protected", Repositories: []string{"https://github.com/acme/meter.git"},
		Root: filepath.Join(root, "orders"), AuditRoot: filepath.Join(root, "audit"), Queue: "meter-review",
		PolicyFile: filepath.Join(t.TempDir(), "order-policy.json"),
	}
	for _, root := range []string{cfg.Orders.Root, cfg.Orders.AuditRoot} {
		if err := os.Mkdir(root, 0700); err != nil {
			t.Fatal(err)
		}
	}
	cfg.Orders.KeyFile, cfg.Orders.PublicKey = writeConsoleEvidenceKey(t)
	pub, gateway, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, team, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	policy := factory.OrderPolicy{
		Project: "power", ReadPublicKey: pub,
		Approvals: factory.OrderApprovals{People: map[string]factory.OrderPerson{
			"reviewer": {Roles: []string{"quality"}, Teams: "tenant-user", GitHub: "reviewer-gh"},
		}},
		Teams: map[string]forge.TeamPolicy{
			"product": {Owner: "olga", Requester: "sam", Sponsor: "bob", PublicKey: signer, MaxAgeSeconds: 3600},
		},
	}
	writeOrderPolicy(t, cfg, policy)
	desk, err := factory.OpenOrderDesk(cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	src := forge.TeamInput{Order: "meter", Project: "power", Team: "product", Source: "contract",
		Owner: "olga", Requester: "sam", Sponsor: "bob", Revision: 1, Classification: "private", SignedAt: now,
		Statements: []forge.Statement{{ID: "reading", Text: "Private meter contract", Mandatory: true}}}
	if err := src.Sign(team); err != nil {
		t.Fatal(err)
	}
	input, err := json.Marshal(src)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := desk.Import("meter", input); err != nil {
		t.Fatal(err)
	}
	cfg.Orders.KeyFile = ""
	return cfg, policy, gateway
}

func TestOrderImportStaysOutsideLegacyConsole(t *testing.T) {
	now := time.Now().UTC()
	cfg, _, _ := orderReaderFixture(t, now)
	server := newTestServer(t, cfg.Storage.DataDir, &testClock{current: now}, func(c *Config) { c.Factory = cfg })
	for path, want := range map[string]int{
		"/runs?window=all":                     http.StatusOK,
		"/search?q=meter":                      http.StatusOK,
		"/runs/meter":                          http.StatusNotFound,
		"/runs/meter/patch":                    http.StatusNotFound,
		"/runs/meter/artifacts?path=task.json": http.StatusNotFound,
	} {
		status, body, _ := request(t, server, http.MethodGet, "/api/v1/console"+path, testToken)
		if status != want || bytes.Contains(body, []byte("Private meter contract")) {
			t.Errorf("%s unexpectedly exposed an order, status %d", path, status)
		}
		if status == http.StatusOK {
			var page struct {
				Runs, Results []json.RawMessage
			}
			decode(t, body, &page)
			if len(page.Runs)+len(page.Results) != 0 {
				t.Errorf("%s included work order records", path)
			}
		}
	}
}

func TestOrderGatewayReads(t *testing.T) {
	now := time.Now().UTC()
	cfg, policy, gateway := orderReaderFixture(t, now)
	var log bytes.Buffer
	server, err := New(Config{Factory: cfg, DataDir: cfg.Storage.DataDir, ReadToken: testToken,
		Logger: slog.New(slog.NewJSONHandler(&log, nil)), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	var displayed []string
	serve := func(path string, want int, assertions ...string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "https://console.example"+path, nil)
		req.Header.Set("Authorization", "Bearer "+testToken)
		if strings.Contains(path, "/artifacts/") {
			for _, subject := range displayed {
				req.Header.Add("X-ESF-Order-Subject", subject)
			}
		}
		for _, assertion := range assertions {
			req.Header.Add("X-ESF-Order-Identity", assertion)
		}
		r := httptest.NewRecorder()
		server.Handler().ServeHTTP(r, req)
		if r.Code != want || r.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("GET %s = %d, want %d no-store", path, r.Code, want)
		}
		if want == http.StatusForbidden && (strings.Contains(r.Body.String(), "Private meter") ||
			strings.Contains(r.Body.String(), cfg.Orders.Root) || strings.Contains(r.Body.String(), "reviewer")) {
			t.Fatal("access denial leaked private data")
		}
		return r
	}
	index := serve(ordersPath, http.StatusOK)
	var rows []map[string]any
	decode(t, index.Body.Bytes(), &rows)
	if len(rows) != 1 || rows[0]["id"] != "meter" || rows[0]["stage"] != "Draft" {
		t.Fatalf("missing sanitized index entry")
	}
	for k := range rows[0] {
		switch k {
		case "id", "stage", "revision", "generation", "updated", "subject":
		default:
			t.Errorf("unexpected shared field %q", k)
		}
	}
	subject, ok := rows[0]["subject"].(string)
	if !ok || !strings.HasPrefix(subject, "sha256:") {
		t.Fatal("missing current order digest")
	}
	sign := func(path, field string, value any) string {
		t.Helper()
		fields := map[string]any{
			"aud": "esf.order.read.v1", "exp": now.Unix() + 30, "iat": now.Unix(),
			"method": "GET", "path": path, "project": "power", "role": "quality",
			"subject": subject, "user": "reviewer",
		}
		if field != "" {
			fields[field] = value
		}
		payload, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(gateway, append([]byte("esf.order.read.v1\n"), payload...))
		return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(sig)
	}
	detail, download := sign(meterPath, "", nil), sign(sourcesPath, "", nil)
	view := serve(meterPath, http.StatusOK, detail)
	var current struct{ ID, Subject string }
	decode(t, view.Body.Bytes(), &current)
	if current.ID != "meter" || current.Subject != subject {
		t.Fatal("detail did not match the authorized index row")
	}
	serve(sourcesPath, http.StatusForbidden, download)
	displayed = []string{"sha256:" + strings.Repeat("0", 64)}
	serve(sourcesPath, http.StatusForbidden, download)
	displayed = []string{subject, subject}
	serve(sourcesPath, http.StatusForbidden, download)
	displayed = []string{subject}
	proof := serve(sourcesPath, http.StatusOK, download)
	if proof.Header().Get("Content-Type") != "application/octet-stream" ||
		proof.Header().Get("Content-Disposition") != "attachment; filename=sources.json" ||
		!strings.Contains(proof.Body.String(), "Private meter contract") {
		t.Fatal("expected a download of the authorized source export")
	}
	for field, wrong := range map[string]any{
		"user": "stranger", "role": "admin", "project": "gas", "aud": "decide",
		"exp": now.Unix(), "iat": now.Unix() + 1, "method": "POST", "path": meterPath,
		"subject": "sha256:" + strings.Repeat("0", 64),
	} {
		t.Logf("expect denial with incorrect %s", field)
		serve(sourcesPath, http.StatusForbidden, sign(sourcesPath, field, wrong))
	}
	serve(sourcesPath, http.StatusForbidden, sign(sourcesPath, "exp", now.Unix()+61))
	serve(sourcesPath, http.StatusForbidden, sign(sourcesPath, "User", "reviewer"))
	serve(sourcesPath+"?copy=1", http.StatusForbidden, download)
	serve(sourcesPath, http.StatusForbidden, download, download)
	serve(sourcesPath, http.StatusForbidden, download+"x")
	payload, signature, _ := strings.Cut(download, ".")
	serve(sourcesPath, http.StatusForbidden, payload+"."+strings.Repeat("A", len(signature)))
	serve(meterPath, http.StatusForbidden, sign(meterPath, "subject", "sha256:"+strings.Repeat("0", 64)))
	serve(meterPath, http.StatusForbidden, download)
	serve(meterPath, http.StatusForbidden)
	serve(sourcesPath, http.StatusForbidden)
	for _, name := range []string{"..%2Fsources.json", "%2e%2e", "a%5Csources.json", "sources.json%0A"} {
		path := meterPath + "/artifacts/" + name
		serve(path, http.StatusForbidden, sign(path, "", nil))
	}
	t.Run("transport", func(t *testing.T) {
		checkOrderTransport(t, server, cfg, detail)
	})
	// Even a valid, unexpired credential fails after key rotation and
	// after removal from the registry, without restarting the server.
	pub := policy.ReadPublicKey
	policy.ReadPublicKey = nil
	writeOrderPolicy(t, cfg, policy)
	serve(meterPath, http.StatusForbidden, detail)
	replacement, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	policy.ReadPublicKey = replacement
	writeOrderPolicy(t, cfg, policy)
	serve(meterPath, http.StatusForbidden, detail)
	policy.ReadPublicKey = pub
	writeOrderPolicy(t, cfg, policy)
	serve(meterPath, http.StatusOK, detail)
	delete(policy.Approvals.People, "reviewer")
	writeOrderPolicy(t, cfg, policy)
	serve(meterPath, http.StatusForbidden, detail)
	serve(sourcesPath, http.StatusForbidden, download)
	if !strings.Contains(log.String(), "reviewer") || !strings.Contains(log.String(), subject) {
		t.Error("missing access record")
	}
	for _, secret := range []string{detail, download, testToken, "Private meter contract", cfg.Orders.Root, "sources.json"} {
		if strings.Contains(log.String(), secret) {
			t.Error("order credential or evidence in access log")
		}
	}
}

func TestOrderIndexPages(t *testing.T) {
	now := time.Now().UTC()
	cfg, _, _ := orderReaderFixture(t, now)
	server := newTestServer(t, cfg.Storage.DataDir, &testClock{current: now}, func(c *Config) { c.Factory = cfg })
	for _, cursor := range []string{"0", "1"} {
		status, body, _ := request(t, server, http.MethodGet, ordersPath+"?limit=1&cursor="+cursor, testToken)
		var result struct {
			Orders []factory.OrderView
			Page   PageMeta
		}
		decode(t, body, &result)
		if status != http.StatusOK || result.Page.Total != 1 || result.Page.Limit != 1 || result.Page.NextCursor != "" ||
			result.Orders == nil || result.Page.Offset != parseOffset(cursor) || len(result.Orders) != 1-result.Page.Offset {
			t.Errorf("unexpected order page for cursor %s: %d %s", cursor, status, body)
		}
	}
}

func checkOrderTransport(t *testing.T, server *Server, cfg factory.Config, detail string) {
	t.Helper()
	// A gateway assertion alone cannot authorize remote plaintext, even
	// with a forged forwarded protocol or client address.
	req := httptest.NewRequest(http.MethodGet, meterPath, nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("X-ESF-Order-Identity", detail)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-For", "127.0.0.1")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, req)
	if result.Code != http.StatusForbidden {
		t.Fatalf("remote plaintext = %d", result.Code)
	}
	req.RemoteAddr = "127.0.0.1:8080"
	result = httptest.NewRecorder()
	server.Handler().ServeHTTP(result, req)
	if result.Code != http.StatusOK {
		t.Fatalf("loopback = %d", result.Code)
	}
	local, err := New(Config{Factory: cfg, DataDir: cfg.Storage.DataDir, AllowNoAuth: true, Now: server.now})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	req.Header.Del("Authorization")
	result = httptest.NewRecorder()
	local.Handler().ServeHTTP(result, req)
	if result.Code != http.StatusForbidden {
		t.Fatalf("local evaluation exposed order detail, status %d", result.Code)
	}
}
