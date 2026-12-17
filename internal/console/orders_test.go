package console

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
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
	"github.com/mitkox/esf/internal/spec"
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
		var raw struct {
			Orders []map[string]json.RawMessage `json:"orders"`
		}
		if err := json.Unmarshal(body, &raw); err != nil {
			t.Fatal(err)
		}
		for _, row := range raw.Orders {
			if subject, ok := row["subject"]; !ok || string(subject) == `""` {
				t.Errorf("V1 index row lost its subject for cursor %s: %s", cursor, body)
			}
		}
		if status != http.StatusOK || result.Page.Total != 1 || result.Page.Limit != 1 || result.Page.NextCursor != "" ||
			result.Orders == nil || result.Page.Offset != parseOffset(cursor) || len(result.Orders) != 1-result.Page.Offset {
			t.Errorf("unexpected order page for cursor %s: %d %s", cursor, status, body)
		}
	}
}

// ── V2 team view console (U14) ─────────────────────────────────────────────

type v2ConsoleSetup struct {
	cfg         factory.Config
	policy      factory.OrderPolicy
	desk        *factory.V2Desk
	readKey     ed25519.PrivateKey
	orderID     string
	proof       []byte
	trial       []byte
	frozen      spec.V2Frozen
	candidate   factory.V2CandidateRef
	requestText string
}

func writeV2ConsoleKey(t *testing.T) (string, string, ed25519.PrivateKey) {
	t.Helper()
	dir := t.TempDir()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	privatePath := filepath.Join(dir, "order.pem")
	if err = os.WriteFile(privatePath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	publicPEM, err := evidence.EncodePublicKeyPEM(pub)
	if err != nil {
		t.Fatal(err)
	}
	publicPath := filepath.Join(dir, "order.pub")
	if err = os.WriteFile(publicPath, publicPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return privatePath, publicPath, key
}

// v2ConsoleFixture creates one signed V2 order with a frozen proposal, a routed
// reviewer assignment and a published candidate. The server configuration has
// no signing key, so the read path must work from public material alone.
func v2ConsoleFixture(t *testing.T, now time.Time) v2ConsoleSetup {
	t.Helper()
	cfg := factory.Default()
	cfg.Storage.DataDir = t.TempDir()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg.Orders = factory.OrderConfig{
		V2Mode: "protected", Repositories: []string{"https://github.com/acme/meter.git"},
		Root: filepath.Join(root, "orders"), AuditRoot: filepath.Join(root, "audit"),
		V2Queue: "orders-v2", PolicyFile: filepath.Join(t.TempDir(), "order-policy.json"),
	}
	for _, dir := range []string{cfg.Orders.Root, cfg.Orders.AuditRoot} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	keyPath, publicPath, key := writeV2ConsoleKey(t)
	cfg.Orders.KeyFile, cfg.Orders.PublicKey = keyPath, publicPath
	readPub, readKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	proofPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policy := factory.OrderPolicy{
		Project: "power", ReadPublicKey: readPub,
		Approvals: factory.OrderApprovals{ProofKey: proofPub, ProofKeyMode: factory.ProofKeyModeDedicated, People: map[string]factory.OrderPerson{
			"dev":      {Teams: "dev-teams", GitHub: "dev-gh", Roles: []string{"contributor"}},
			"reviewer": {Teams: "review-teams", GitHub: "review-gh", Roles: []string{"reviewer"}},
			"trialist": {Teams: "trial-teams", GitHub: "trial-gh", Roles: []string{"trial"}},
			"owner":    {Teams: "owner-teams", GitHub: "owner-gh", Roles: []string{"owner"}},
		}},
		Teams: map[string]forge.TeamPolicy{
			"core": {Owner: "owner", Requester: "alice", Sponsor: "owner", MaxAgeSeconds: 3600},
		},
	}
	writeOrderPolicy(t, cfg, policy)
	desk, err := factory.OpenV2OrderDesk(cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	requestText := "Add a CSV export of readings. <script>alert('hostile')</script>"
	create, err := factory.NewV2Event("create", "alice", "power", now, factory.V2Request{
		Text: requestText, Author: "alice", Team: "core", Role: "requester", At: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = create.WithEventID("console-request"); err != nil {
		t.Fatal(err)
	}
	order, _, err := desk.Create(create)
	if err != nil {
		t.Fatal(err)
	}
	contribution, err := factory.NewV2Event("contribute", "dev", "power", now, map[string]string{"step": "contribution"})
	if err != nil {
		t.Fatal(err)
	}
	if err = contribution.WithEventID("console-contribution"); err != nil {
		t.Fatal(err)
	}
	if _, err = desk.Update(order.ID, contribution, func(o *factory.V2Order) (string, error) {
		return "contribution", o.AddContribution(factory.V2Contribution{
			ID: "note", Author: "dev", Text: "Include the device identity.", Revision: 1, At: now,
			Digest: "sha256:" + strings.Repeat("1", 64),
		})
	}); err != nil {
		t.Fatal(err)
	}
	env := spec.V2Envelope{
		Schema: spec.V2EnvelopeSchema, Project: "power",
		People: map[string]spec.V2Person{
			"dev":      {Roles: []string{"contributor"}},
			"reviewer": {Roles: []string{"reviewer"}},
			"trialist": {Roles: []string{"trial"}},
			"owner":    {Roles: []string{"owner"}},
		},
		Roles: map[string]int{"reviewer": 1},
		Limits: spec.V2Limits{
			Parallel: 2, MaxTasks: 4, MaxAttempts: 8, Repairs: 1, LifetimeSeconds: 3600,
			AttemptMicros: 1_000_000, VerificationMicros: 1_000_000, TrialMicros: 1_000_000, MaxCostMicros: 10_000_000,
		},
		Budget: spec.V2Budget{PlanningMicros: 100_000, AttemptMicros: 1_000_000, VerificationMicros: 1_000_000, RepairMicros: 0, TrialMicros: 1_000_000, TotalMicros: 3_100_000},
		Risk:   spec.V2Risk{Tiers: []string{"low", "high"}, Max: "low"},
	}
	env.Seal()
	frozen := spec.V2Frozen{
		Schema: "esf/order/proposal/frozen/v2", Project: "power",
		EnvelopeDigest: env.Digest, EvidenceDigest: "sha256:" + strings.Repeat("2", 64),
		DraftDigest: "sha256:" + strings.Repeat("3", 64),
		Examples: []spec.V2Example{{
			ID: "restart", Sources: []string{"request"}, Requirement: "A restart replay keeps one row per event",
			Given: "a backlog", When: "the service restarts", Then: "each identity appears once",
			Expected: "0", Unit: "duplicate event identity",
			Check: spec.V2CheckRequest{Family: "restart-identities"}, Tasks: []string{"service-replay"},
		}},
		Tasks:      []spec.V2Task{{ID: "service-replay", Owner: "dev", Repository: "service", Writes: []string{"internal/ingest"}}},
		Exclusions: []string{"request: context only"},
		Risks:      []string{"legacy readings need an agreed event key"},
		Cost:       spec.V2Cost{Planning: 100_000, Attempt: 1_000_000, Verification: 1_000_000, Trial: 1_000_000},
		MaxRisk:    "low",
		Checks: map[string]spec.V2CheckBinding{
			// A private expectation that must never appear in the projection.
			"restart": {Family: "restart-identities", Expected: "console-private-expectation", Unit: "duplicate event identity"},
		},
	}
	frozen.Seal()
	proposal := factory.V2ProposalState{
		Schema: "esf/order/proposal/state/v2", Envelope: env, Frozen: frozen,
		InputDigest: "sha256:" + strings.Repeat("4", 64), DiscoveryDigest: "sha256:" + strings.Repeat("5", 64),
	}
	propose, _ := factory.NewV2Event("propose", "owner", "power", now, map[string]string{"step": "propose"})
	if err = propose.WithEventID("console-propose"); err != nil {
		t.Fatal(err)
	}
	if _, err = desk.Update(order.ID, propose, func(o *factory.V2Order) (string, error) {
		return "proposed", o.PutUnit("proposal", proposal)
	}); err != nil {
		t.Fatal(err)
	}
	subject := "sha256:" + strings.Repeat("6", 64)
	decisions := factory.V2DecisionState{
		Schema:        "esf/order/decision/state/v2",
		Presentations: map[string]factory.V2DecisionPresentation{},
		Assignments: map[string]factory.V2Assignment{"seat": {
			ID: "seat", Purpose: "scope", Role: "reviewer", SubjectDigest: subject,
			ScopeDigest: frozen.Digest, Generation: 1, Requires: 1, Owner: "reviewer", Created: now, Updated: now,
		}},
		Deliveries: map[string]factory.V2Delivery{"delivery": {
			ID: "delivery", Assignment: "seat", Purpose: "scope", Role: "reviewer",
			Recipient: "reviewer", SubjectDigest: subject, IssuedAt: now, Deadline: now.Add(time.Hour),
		}},
		Opens:          map[string]factory.V2OpenDecision{subject: {SubjectDigest: subject, Purpose: "scope", Roles: []string{"reviewer"}, Opened: now}},
		Challenges:     map[string]chat.V2DecisionChallenge{},
		Votes:          map[string][]factory.V2DecisionVote{},
		Grants:         map[string]factory.V2Grant{},
		Dispatch:       map[string]factory.V2Dispatch{},
		Handled:        map[string]factory.V2HandledDecision{},
		ScopeRevisions: map[string]uint64{},
	}
	decideState, _ := factory.NewV2Event("decide_state", "owner", "power", now, map[string]string{"step": "decisions"})
	if err = decideState.WithEventID("console-decisions"); err != nil {
		t.Fatal(err)
	}
	if _, err = desk.Update(order.ID, decideState, func(o *factory.V2Order) (string, error) {
		return "routed", o.PutUnit("decisions", decisions)
	}); err != nil {
		t.Fatal(err)
	}
	proof, err := desk.StoreBlob([]byte("raw programmatic proof bytes"))
	if err != nil {
		t.Fatal(err)
	}
	trial, err := desk.StoreBlob([]byte("# Trial\nChoose a permitted site."))
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := desk.StoreBlob([]byte("package bytes"))
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := desk.StoreBlob([]byte("private fixture"))
	if err != nil {
		t.Fatal(err)
	}
	if order, _, err = desk.Load(order.ID); err != nil {
		t.Fatal(err)
	}
	scope := evidence.OrderV2Scope{OrderID: order.ID, Revision: order.Revision, Generation: 1, TrialInstructionsDigest: trial}
	scopeSeal, err := evidence.SealOrder(evidence.OrderKindScopeV2, scope, key)
	if err != nil {
		t.Fatal(err)
	}
	candidate := evidence.OrderV2Candidate{
		OrderID: order.ID, Revision: order.Revision, ScopeDigest: scopeSeal.Digest, Generation: 1,
		Challenge: "challenge-1", Repositories: map[string]evidence.OrderV2CombinedTree{},
		Phases: map[string]evidence.OrderV2PhaseReceipt{}, PackageDigest: pkg,
		Manifest:      map[string]string{"package.bin": pkg, "trial.md": trial, "proof-restart.bin": proof, "fixture-restart.bin": fixture},
		ProofManifest: map[string]string{"restart": proof},
		Results: []evidence.OrderV2Result{{
			ID: "restart", Check: "restart-identities", Status: evidence.OrderV2StatusFail,
			Actual: "2", Unit: "duplicate event identity", PackageDigest: pkg, TargetCubeID: "cube-target",
			Challenge: "challenge-1", FixtureDigest: fixture, ToolDigest: "sha256:" + strings.Repeat("7", 64),
			RawProofDigest: proof, Proof: "proof-restart.bin",
		}},
		TrialInstructions: trial,
	}
	seal, err := evidence.SealOrder(evidence.OrderKindCandidateV2, candidate, key)
	if err != nil {
		t.Fatal(err)
	}
	ref := factory.V2CandidateRef{Digest: seal.Digest, Generation: 1, At: now}
	publish, _ := factory.NewV2Event("publish_candidate", "owner", "power", now, map[string]string{"step": "candidate"})
	if err = publish.WithEventID("console-candidate"); err != nil {
		t.Fatal(err)
	}
	if _, err = desk.PublishCandidate(order.ID, publish, ref); err != nil {
		t.Fatal(err)
	}
	if _, err = desk.V2RecordCandidate(order.ID, scopeSeal, seal); err != nil {
		t.Fatal(err)
	}
	start, _ := factory.NewV2Event("start", "owner", "power", now, map[string]string{"step": "start"})
	if err = start.WithEventID("console-start"); err != nil {
		t.Fatal(err)
	}
	if _, err = desk.Update(order.ID, start, func(o *factory.V2Order) (string, error) {
		return "running", o.Transition(factory.V2StageRunning, "execution started", start)
	}); err != nil {
		t.Fatal(err)
	}
	readCfg := cfg
	readCfg.Orders.KeyFile = ""
	return v2ConsoleSetup{
		cfg: readCfg, policy: policy, desk: desk, readKey: readKey, orderID: order.ID,
		proof: []byte("raw programmatic proof bytes"), trial: []byte("# Trial\nChoose a permitted site."),
		frozen: frozen, candidate: ref, requestText: requestText,
	}
}

func v2Assertion(t *testing.T, key ed25519.PrivateKey, now time.Time, fields map[string]any) string {
	t.Helper()
	identity := v2OrderIdentity{
		Audience: factory.V2ReadAudience, Expires: now.Unix() + 30, Issued: now.Unix(),
		Method: http.MethodGet, Path: ordersPath, Project: "power", Role: factory.V2RoleReader,
		User: "dev",
	}
	for name, value := range fields {
		text, _ := value.(string)
		switch name {
		case "path":
			identity.Path = text
		case "role":
			identity.Role = text
		case "user":
			identity.User = text
		case "head":
			identity.Head = text
		case "projection":
			identity.Projection = text
		case "subject":
			identity.Subject = text
		}
	}
	raw, err := json.Marshal(identity)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(key, append([]byte(factory.V2ReadAudience+"\n"), raw...))
	return base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

type v2ReadHeaders struct {
	assertion, head, projection, subject string
}

func v2Get(t *testing.T, server *httptest.Server, path string, headers v2ReadHeaders) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, server.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testToken)
	if headers.assertion != "" {
		req.Header.Set(orderIdentityHeader, headers.assertion)
	}
	if headers.head != "" {
		req.Header.Set(orderHeadHeader, headers.head)
	}
	if headers.projection != "" {
		req.Header.Set(orderProjectionHeader, headers.projection)
	}
	if headers.subject != "" {
		req.Header.Set(orderSubjectHeader, headers.subject)
	}
	response, err := http.DefaultClient.Do(req)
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

func v2IndexHead(t *testing.T, server *httptest.Server) (string, string) {
	t.Helper()
	status, body, headers := request(t, server, http.MethodGet, ordersPath, testToken)
	if status != http.StatusOK || headers.Get("Cache-Control") != "no-store" {
		t.Fatalf("V2 index = %d %s", status, body)
	}
	var rows []factory.OrderView
	decode(t, body, &rows)
	if len(rows) != 1 || rows[0].Version != factory.V2ViewVersion || !strings.HasPrefix(rows[0].Head, "h2-") {
		t.Fatalf("unexpected V2 index: %s", body)
	}
	var raw []map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 1 {
		t.Fatalf("unexpected V2 raw index: %s", body)
	}
	if _, ok := raw[0]["subject"]; ok {
		t.Fatalf("V2 index row emitted the V1 subject field: %s", body)
	}
	for _, key := range []string{"version", "head"} {
		if _, ok := raw[0][key]; !ok {
			t.Fatalf("V2 index row is missing %s: %s", key, body)
		}
	}
	return rows[0].ID, rows[0].Head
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

func TestV2OrderConsoleRoleFilteredProjection(t *testing.T) {
	now := time.Now().UTC()
	f := v2ConsoleFixture(t, now)
	var log bytes.Buffer
	console, err := New(Config{
		Factory: f.cfg, DataDir: f.cfg.Storage.DataDir, ReadToken: testToken,
		Logger: slog.New(slog.NewJSONHandler(&log, nil)), Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(console.Close)
	server := httptest.NewServer(console.Handler())
	t.Cleanup(server.Close)

	orderID, head := v2IndexHead(t, server)
	readDesk, err := factory.OpenV2OrderReader(f.cfg)
	if err != nil {
		t.Fatalf("open V2 reader: %v", err)
	}
	if _, locateErr := readDesk.Locate(orderID); locateErr != nil {
		t.Fatalf("locate V2 order: %v", locateErr)
	}
	if _, viewErr := readDesk.V2ViewFor(orderID, "dev", factory.V2RoleContributor); viewErr != nil {
		t.Fatalf("direct V2 view: %v", viewErr)
	}
	detailPath := ordersPath + "/" + orderID
	artifactPath := detailPath + "/artifacts/"
	if status, body, _ := request(t, server, http.MethodGet, detailPath, testToken); status != http.StatusForbidden ||
		strings.Contains(string(body), "console-private-expectation") {
		t.Fatalf("detail without a gateway assertion = %d %s", status, body)
	}

	detail := func(role, user string) (string, factory.V2TeamView) {
		t.Helper()
		assertion := v2Assertion(t, f.readKey, now, map[string]any{
			"path": detailPath, "role": role, "user": user, "head": head,
		})
		response, body := v2Get(t, server, detailPath, v2ReadHeaders{assertion: assertion, head: head})
		if response.StatusCode != http.StatusOK {
			t.Fatalf("%s detail = %d %s", role, response.StatusCode, body)
		}
		if response.Header.Get("Cache-Control") != "no-store" || strings.Contains(string(body), "console-private-expectation") {
			t.Fatalf("%s detail leaked private material or skipped no-store: %s", role, body)
		}
		var view factory.V2TeamView
		decode(t, body, &view)
		return string(body), view
	}

	contributorBody, contributor := detail(factory.V2RoleContributor, "dev")
	if contributor.ID != orderID || contributor.Head != head || contributor.Person != "dev" ||
		contributor.Role != factory.V2RoleContributor || !strings.HasPrefix(contributor.Projection, "sha256:") {
		t.Fatalf("unexpected contributor projection: %+v", contributor)
	}
	if contributor.Goal.Text != f.requestText || contributor.Goal.Author != "alice" {
		t.Fatalf("goal is not the recorded request: %+v", contributor.Goal)
	}
	if strings.Contains(contributorBody, "<script>") {
		t.Fatal("hostile request text was not JSON-escaped")
	}
	if contributor.State.Class != "failed" || contributor.Candidate == nil || !contributor.Candidate.Sealed {
		t.Fatalf("failed candidate evidence is not projected: %+v %+v", contributor.State, contributor.Candidate)
	}
	if contributor.Current == nil || contributor.Current.Status != "pending" ||
		len(contributor.Current.Owners) != 1 || contributor.Current.Owners[0].Person != "reviewer" {
		t.Fatalf("current decision and owner are missing: %+v", contributor.Current)
	}
	var failedHold *factory.V2HoldView
	for i := range contributor.Holds {
		if contributor.Holds[i].Kind == "failed" {
			failedHold = &contributor.Holds[i]
		}
	}
	if failedHold == nil || len(failedHold.Owners) != 1 || failedHold.Owners[0].Person != "dev" {
		t.Fatalf("failed hold does not name who can clear it: %+v", contributor.Holds)
	}
	contributorArtifacts := map[string]factory.V2ArtifactView{}
	for _, artifact := range contributor.Artifacts {
		contributorArtifacts[artifact.Name] = artifact
	}
	for _, name := range []string{"request.json", "proposal.json", "decisions.json", "trial.md", "package.bin"} {
		if _, ok := contributorArtifacts[name]; !ok {
			t.Errorf("contributor is missing the shared artifact %s", name)
		}
	}
	if _, ok := contributorArtifacts["proof-restart.bin"]; ok {
		t.Fatal("contributor sees a reviewer-only proof in the allowlist")
	}
	if len(contributor.Examples) != 1 || contributor.Examples[0].Status != "fail" ||
		contributor.Examples[0].Observed != "2" || !contributor.Examples[0].ProofRestricted {
		t.Fatalf("observed behavior or restriction is wrong: %+v", contributor.Examples)
	}

	_, reviewer := detail(factory.V2RoleReviewer, "reviewer")
	reviewerArtifacts := map[string]factory.V2ArtifactView{}
	for _, artifact := range reviewer.Artifacts {
		reviewerArtifacts[artifact.Name] = artifact
	}
	if _, ok := reviewerArtifacts["proof-restart.bin"]; !ok {
		t.Fatal("reviewer cannot see the proof allowlist entry")
	}
	if reviewer.Examples[0].Proof != "proof-restart.bin" || reviewer.Examples[0].ProofRestricted {
		t.Fatalf("reviewer proof is not bound to the example: %+v", reviewer.Examples[0])
	}

	// An enrolled contributor cannot claim the reviewer class.
	escalation := v2Assertion(t, f.readKey, now, map[string]any{
		"path": detailPath, "role": factory.V2RoleReviewer, "user": "dev", "head": head,
	})
	if response, _ := v2Get(t, server, detailPath, v2ReadHeaders{assertion: escalation, head: head}); response.StatusCode != http.StatusForbidden {
		t.Fatalf("contributor claimed reviewer class, status %d", response.StatusCode)
	}
	// The trial class is the operator-enrolled trial role.
	_, trialView := detail(factory.V2RoleTrial, "trialist")
	if trialView.Role != factory.V2RoleTrial || trialView.Trial == nil || !trialView.Trial.Available {
		t.Fatalf("trial projection is missing instructions: %+v %+v", trialView.Role, trialView.Trial)
	}
	// Removing the live trial role denies the next read even though the frozen
	// envelope still names the trial role.
	trialPolicy := f.policy
	trialist := trialPolicy.Approvals.People["trialist"]
	trialist.Roles = []string{}
	trialPolicy.Approvals.People["trialist"] = trialist
	writeOrderPolicy(t, f.cfg, trialPolicy)
	revokedTrial := v2Assertion(t, f.readKey, now, map[string]any{
		"path": detailPath, "role": factory.V2RoleTrial, "user": "trialist", "head": head,
	})
	if response, _ := v2Get(t, server, detailPath, v2ReadHeaders{assertion: revokedTrial, head: head}); response.StatusCode != http.StatusForbidden {
		t.Fatalf("revoked trial role kept the trial class, status %d", response.StatusCode)
	}

	download := func(role, user, name, projection, subject string) (*http.Response, []byte) {
		t.Helper()
		assertion := v2Assertion(t, f.readKey, now, map[string]any{
			"path": artifactPath + name, "role": role, "user": user, "head": head,
			"projection": projection, "subject": subject,
		})
		return v2Get(t, server, artifactPath+name, v2ReadHeaders{
			assertion: assertion, head: head, projection: projection, subject: subject,
		})
	}
	response, data := download(factory.V2RoleReviewer, "reviewer", "request.json", reviewer.Projection, "")
	var exported factory.V2GoalView
	if response.StatusCode == http.StatusOK {
		decode(t, data, &exported)
	}
	if response.StatusCode != http.StatusOK || !strings.HasPrefix(response.Header.Get("Content-Type"), "application/octet-stream") ||
		exported.Text != f.requestText || exported.Author != "alice" {
		t.Fatalf("reviewer request.json download = %d %s", response.StatusCode, data)
	}
	response, data = download(factory.V2RoleReviewer, "reviewer", "proof-restart.bin", reviewer.Projection, "")
	if response.StatusCode != http.StatusOK || !bytes.Equal(data, f.proof) {
		t.Fatalf("reviewer proof download = %d %q", response.StatusCode, data)
	}
	if response, _ := download(factory.V2RoleContributor, "dev", "proof-restart.bin", contributor.Projection, ""); response.StatusCode != http.StatusForbidden {
		t.Fatalf("contributor fetched a reviewer-only proof, status %d", response.StatusCode)
	}
	if response, _ := download(factory.V2RoleReviewer, "reviewer", "trial.md", reviewer.Projection, ""); response.StatusCode != http.StatusOK {
		t.Fatalf("trial instructions are not downloadable, status %d", response.StatusCode)
	}
	// A download must bind the projection, and an artifact without a decision
	// subject must not accept one.
	noProjection := v2Assertion(t, f.readKey, now, map[string]any{
		"path": artifactPath + "request.json", "role": factory.V2RoleReviewer, "user": "reviewer", "head": head,
	})
	if response, _ := v2Get(t, server, artifactPath+"request.json", v2ReadHeaders{assertion: noProjection, head: head}); response.StatusCode != http.StatusForbidden {
		t.Fatalf("unbound download was accepted, status %d", response.StatusCode)
	}
	stale := "sha256:" + strings.Repeat("0", 64)
	if response, _ := download(factory.V2RoleReviewer, "reviewer", "request.json", stale, ""); response.StatusCode != http.StatusForbidden {
		t.Fatalf("stale projection was accepted, status %d", response.StatusCode)
	}
	if response, _ := download(factory.V2RoleReviewer, "reviewer", "request.json", reviewer.Projection, stale); response.StatusCode != http.StatusForbidden {
		t.Fatalf("unexpected decision subject was accepted, status %d", response.StatusCode)
	}

	// A comment changes the head. The old detail and download assertions stop
	// matching while the new projection remains usable.
	comment, err := factory.NewV2Event("contribute", "dev", "power", now, map[string]string{"step": "comment"})
	if err != nil {
		t.Fatal(err)
	}
	if err = comment.WithEventID("console-comment"); err != nil {
		t.Fatal(err)
	}
	if _, err = f.desk.Update(orderID, comment, func(o *factory.V2Order) (string, error) {
		return "contribution", o.AddContribution(factory.V2Contribution{
			ID: "later", Author: "dev", Text: "One more example.", Revision: o.Revision, At: now,
			Digest: "sha256:" + strings.Repeat("8", 64),
		})
	}); err != nil {
		t.Fatal(err)
	}
	staleDetail := v2Assertion(t, f.readKey, now, map[string]any{
		"path": detailPath, "role": factory.V2RoleContributor, "user": "dev", "head": head,
	})
	if response, _ := v2Get(t, server, detailPath, v2ReadHeaders{assertion: staleDetail, head: head}); response.StatusCode != http.StatusForbidden {
		t.Fatalf("stale head read was accepted, status %d", response.StatusCode)
	}
	reloadedID, newHead := v2IndexHead(t, server)
	if reloadedID != orderID || newHead == head {
		t.Fatalf("comment did not change the head: %s", newHead)
	}
	currentAssertion := v2Assertion(t, f.readKey, now, map[string]any{
		"path": detailPath, "role": factory.V2RoleReviewer, "user": "reviewer", "head": newHead,
	})
	response, currentBody := v2Get(t, server, detailPath, v2ReadHeaders{assertion: currentAssertion, head: newHead})
	if response.StatusCode != http.StatusOK {
		t.Fatalf("new projection after the comment = %d %s", response.StatusCode, currentBody)
	}
	var current factory.V2TeamView
	decode(t, currentBody, &current)
	if current.Projection == reviewer.Projection {
		t.Fatal("projection did not change with the head")
	}
	if response, _ := download(factory.V2RoleReviewer, "reviewer", "request.json", reviewer.Projection, ""); response.StatusCode != http.StatusForbidden {
		t.Fatalf("old projection download was accepted, status %d", response.StatusCode)
	}
	currentAssertion = v2Assertion(t, f.readKey, now, map[string]any{
		"path": artifactPath + "request.json", "role": factory.V2RoleReviewer, "user": "reviewer",
		"head": newHead, "projection": current.Projection,
	})
	if response, _ := v2Get(t, server, artifactPath+"request.json", v2ReadHeaders{
		assertion: currentAssertion, head: newHead, projection: current.Projection,
	}); response.StatusCode != http.StatusOK {
		t.Fatalf("new projection download was refused, status %d", response.StatusCode)
	}

	// The console is read-only for every V2 path.
	for _, path := range []string{detailPath, artifactPath + "request.json"} {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			status, _, headers := request(t, server, method, path, testToken)
			if status != http.StatusMethodNotAllowed || !strings.Contains(headers.Get("Allow"), "GET") {
				t.Fatalf("%s %s = %d, want 405", method, path, status)
			}
		}
	}
	// Removing the reviewer role takes effect on the next read without restart.
	policy := f.policy
	delete(policy.Approvals.People, "reviewer")
	writeOrderPolicy(t, f.cfg, policy)
	revoked := v2Assertion(t, f.readKey, now, map[string]any{
		"path": detailPath, "role": factory.V2RoleReviewer, "user": "reviewer", "head": newHead,
	})
	if response, _ := v2Get(t, server, detailPath, v2ReadHeaders{assertion: revoked, head: newHead}); response.StatusCode != http.StatusForbidden {
		t.Fatalf("revoked reviewer kept access, status %d", response.StatusCode)
	}
	if !strings.Contains(log.String(), "V2 order access granted") || !strings.Contains(log.String(), newHead) ||
		!strings.Contains(log.String(), "reviewer") {
		t.Error("missing V2 access record")
	}
	for _, secret := range []string{f.requestText, "console-private-expectation", testToken} {
		if strings.Contains(log.String(), secret) {
			t.Error("V2 access log leaked a credential or private content")
		}
	}
}

func TestV2OrderConsoleLiveAssignmentRoleAccess(t *testing.T) {
	now := time.Now().UTC()
	f := v2ConsoleFixture(t, now)
	// Reroute the seat to the non-reviewer owner role. The live policy grants
	// owner to this person and the frozen envelope names it too.
	order, _, err := f.desk.Load(f.orderID)
	if err != nil {
		t.Fatal(err)
	}
	var decisions factory.V2DecisionState
	if err := order.Unit("decisions", &decisions); err != nil {
		t.Fatal(err)
	}
	seat := decisions.Assignments["seat"]
	subject := seat.SubjectDigest
	seat.Role, seat.Owner, seat.Alternates = "owner", "owner", nil
	decisions.Assignments["seat"] = seat
	for id, delivery := range decisions.Deliveries {
		if delivery.Assignment == "seat" {
			delivery.Role, delivery.Recipient = "owner", "owner"
			decisions.Deliveries[id] = delivery
		}
	}
	if open, ok := decisions.Opens[subject]; ok {
		open.Roles = []string{"owner"}
		decisions.Opens[subject] = open
	}
	reroute, err := factory.NewV2Event("route", "owner", "power", now, map[string]string{"step": "console-reroute-owner"})
	if err != nil {
		t.Fatal(err)
	}
	if err = reroute.WithEventID("console-reroute-owner"); err != nil {
		t.Fatal(err)
	}
	if _, err = f.desk.Update(f.orderID, reroute, func(o *factory.V2Order) (string, error) {
		return "rerouted", o.PutUnit("decisions", decisions)
	}); err != nil {
		t.Fatal(err)
	}

	var log bytes.Buffer
	console, err := New(Config{
		Factory: f.cfg, DataDir: f.cfg.Storage.DataDir, ReadToken: testToken,
		Logger: slog.New(slog.NewJSONHandler(&log, nil)), Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(console.Close)
	server := httptest.NewServer(console.Handler())
	t.Cleanup(server.Close)

	orderID, head := v2IndexHead(t, server)
	if orderID != f.orderID {
		t.Fatalf("index order = %q, want %q", orderID, f.orderID)
	}
	detailPath := ordersPath + "/" + orderID
	artifactPath := detailPath + "/artifacts/"
	read := func(role, user string) (*http.Response, []byte, factory.V2TeamView) {
		t.Helper()
		assertion := v2Assertion(t, f.readKey, now, map[string]any{
			"path": detailPath, "role": role, "user": user, "head": head,
		})
		response, body := v2Get(t, server, detailPath, v2ReadHeaders{assertion: assertion, head: head})
		var view factory.V2TeamView
		if response.StatusCode == http.StatusOK {
			decode(t, body, &view)
		}
		return response, body, view
	}

	response, body, reviewer := read(factory.V2RoleReviewer, "owner")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("owner reviewer detail = %d %s", response.StatusCode, body)
	}
	if reviewer.Role != factory.V2RoleReviewer || reviewer.Person != "owner" {
		t.Fatalf("owner reviewer projection = %q %q", reviewer.Role, reviewer.Person)
	}
	artifacts := map[string]factory.V2ArtifactView{}
	for _, artifact := range reviewer.Artifacts {
		artifacts[artifact.Name] = artifact
	}
	for _, name := range []string{"proof-restart.bin", "fixture-restart.bin"} {
		if _, ok := artifacts[name]; !ok {
			t.Fatalf("owner reviewer is missing %s: %+v", name, reviewer.Artifacts)
		}
	}
	proofAssertion := v2Assertion(t, f.readKey, now, map[string]any{
		"path": artifactPath + "proof-restart.bin", "role": factory.V2RoleReviewer, "user": "owner",
		"head": head, "projection": reviewer.Projection,
	})
	response, data := v2Get(t, server, artifactPath+"proof-restart.bin", v2ReadHeaders{
		assertion: proofAssertion, head: head, projection: reviewer.Projection,
	})
	if response.StatusCode != http.StatusOK || !bytes.Equal(data, f.proof) {
		t.Fatalf("owner reviewer proof download = %d %q", response.StatusCode, data)
	}
	response, body, reader := read(factory.V2RoleReader, "owner")
	if response.StatusCode != http.StatusOK || reader.Role != factory.V2RoleReader {
		t.Fatalf("owner reader detail = %d %s", response.StatusCode, body)
	}
	for _, artifact := range reader.Artifacts {
		if artifact.Name == "proof-restart.bin" || artifact.Name == "fixture-restart.bin" {
			t.Fatalf("owner reader saw reviewer-only artifact %q", artifact.Name)
		}
	}

	// Removing the live owner role denies the next read and drops the derived
	// reviewer artifacts even though the frozen envelope still names owner.
	policy := f.policy
	owner := policy.Approvals.People["owner"]
	owner.Roles = []string{}
	policy.Approvals.People["owner"] = owner
	writeOrderPolicy(t, f.cfg, policy)
	if response, body, _ := read(factory.V2RoleReviewer, "owner"); response.StatusCode != http.StatusForbidden {
		t.Fatalf("revoked owner kept reviewer access = %d %s", response.StatusCode, body)
	}
	response, body, reader = read(factory.V2RoleReader, "owner")
	if response.StatusCode != http.StatusOK || reader.Role != factory.V2RoleReader {
		t.Fatalf("revoked owner reader detail = %d %s", response.StatusCode, body)
	}
	for _, artifact := range reader.Artifacts {
		if artifact.Name == "proof-restart.bin" || artifact.Name == "fixture-restart.bin" {
			t.Fatalf("revoked owner reader saw reviewer-only artifact %q", artifact.Name)
		}
	}
}
