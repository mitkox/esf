package console

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"
	"unicode/utf8"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/threatmon"
)

const testToken = "0123456789abcdef0123456789abcdef" // gitleaks:allow (fixed test credential)

type testClock struct {
	current time.Time
}

func (c *testClock) Now() time.Time { return c.current }

func writeJSONFile(t *testing.T, path string, value any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(path, data, 0o640); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func writeTextFile(t *testing.T, path, value string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte(value), 0o640); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func int64Ptr(value int64) *int64       { return &value }
func float64Ptr(value float64) *float64 { return &value }

func buildFixtureStore(t *testing.T) (string, *testClock) {
	t.Helper()
	root := t.TempDir()
	clock := &testClock{current: time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)}
	now := clock.current

	success := factory.RunManifest{
		RunID: "run-success", ChangeID: "change-success", Scope: "default",
		Repository: "github.com/acme/api", RepositoryKind: "remote",
		RequestedRevision: "aaaa1111", BaselineSHA: "aaaa1111",
		AgentHarness: "opencode2", VerificationProfile: "default",
		SandboxID: "sandbox-a", FactoryResult: factory.StateSucceeded,
		AgentResult: factory.OutcomeSuccess, VerificationResult: factory.OutcomeSuccess,
		StartedAt: now.Add(-2 * time.Hour), CompletedAt: now.Add(-2*time.Hour + 10*time.Second),
		Duration:      10 * time.Second,
		CleanupResult: factory.CleanupResult{Attempted: true, Outcome: factory.OutcomeSuccess, Verified: true, FinishedAt: now.Add(-2 * time.Hour)},
		TokensIn:      int64Ptr(100), TokensOut: int64Ptr(50), InferenceCost: float64Ptr(0.25),
	}
	failed := factory.RunManifest{
		RunID: "run-failed", Scope: "default",
		Repository: "github.com/acme/web", RequestedRevision: "bbbb2222",
		AgentHarness: "conformance", VerificationProfile: "default",
		SandboxID: "sandbox-b", FactoryResult: factory.StateVerificationFailed,
		AgentResult: factory.OutcomeSuccess, VerificationResult: factory.OutcomeFailed,
		StartedAt: now.Add(-3 * time.Hour), CompletedAt: now.Add(-3*time.Hour + 20*time.Second),
		Duration:      20 * time.Second,
		CleanupResult: factory.CleanupResult{Attempted: true, Outcome: factory.OutcomeSuccess, Verified: true},
	}
	security := factory.RunManifest{
		RunID: "run-security", Scope: "default",
		Repository: "github.com/acme/api", RequestedRevision: "cccc3333",
		AgentHarness: "opencode2", VerificationProfile: "default",
		SandboxID: "sandbox-c", FactoryResult: factory.StateQuarantined,
		AgentResult: factory.OutcomeSuccess, VerificationResult: factory.OutcomeSkipped,
		StartedAt: now.Add(-1 * time.Hour), CompletedAt: now.Add(-time.Hour + 5*time.Second),
		Duration:      5 * time.Second,
		CleanupResult: factory.CleanupResult{Attempted: true, Outcome: factory.OutcomeSuccess, Verified: true},
		Hardening: &factory.HardeningEvidence{
			Behavior: &threatmon.Report{
				RulesetVersion: "1",
				Findings:       []threatmon.Finding{{RuleID: "PE-001", Category: "privilege-escalation", Severity: threatmon.SeverityHigh, Stream: "stdout", Line: 3}},
				Tripped:        true, MaxSeverity: threatmon.SeverityHigh,
			},
			GateIntegrity: &factory.GateIntegrity{Checked: true, Modified: []string{"build.sh"}},
			EgressProbe: &factory.EgressProbeResult{
				Policy:     "local-model",
				Canary:     factory.ProbeObservation{URL: "https://example.com/", Reachable: true, Decided: true},
				Metadata:   factory.ProbeObservation{URL: "http://169.254.169.254/", Reachable: false, Decided: false},
				Violations: []string{"canary reachable while policy expects deny"},
			},
			Alerts: []factory.AlertRecord{{Kind: "run.quarantined", Severity: "HIGH", Summary: "quarantined", Delivered: false, At: now.Add(-time.Hour)}},
		},
	}
	old := factory.RunManifest{
		RunID: "run-old", Scope: "default", Repository: "github.com/acme/old",
		AgentHarness: "conformance", VerificationProfile: "default",
		FactoryResult: factory.StateSucceeded, StartedAt: now.AddDate(0, 0, -60),
		CompletedAt: now.AddDate(0, 0, -60).Add(time.Second), Duration: time.Second,
		CleanupResult: factory.CleanupResult{Attempted: true, Outcome: factory.OutcomeSuccess, Verified: true},
	}

	for _, manifest := range []factory.RunManifest{success, failed, security, old} {
		dir := filepath.Join(root, "runs", manifest.RunID)
		writeJSONFile(t, filepath.Join(dir, "run.json"), manifest)
	}
	writeJSONFile(t, filepath.Join(root, "runs", "run-success", "task.json"), taskFile{
		Task: "Change the greeting to hello factory", TaskHash: "hash-success",
		AgentHarness: "opencode2", VerificationProfile: "default", Scope: "default",
		RecordedAt: now.Add(-2 * time.Hour),
	})
	writeTextFile(t, filepath.Join(root, "runs", "run-success", "verification", "result.json"), `{
  "passed": true,
  "profile": "default",
  "duration": 5000000000,
  "steps": [
    {"id":"build","description":"build","argv":["./build.sh"],"exit_code":0,"passed":true,"mandatory":true,"timed_out":false,"duration":1000000000}
  ]
}`)
	writeTextFile(t, filepath.Join(root, "runs", "run-success", "changes.patch"), "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1,2 @@\n-old\n+new\n+line\n")
	writeTextFile(t, filepath.Join(root, "runs", "run-success", "agent", "stdout.log"), "agent output\n")
	writeTextFile(t, filepath.Join(root, "runs", "run-success", "audit", "actions.jsonl"), `{"at":"2026-10-27T11:00:00Z","action":"review-decision","run_id":"run-success","actor":"operator","outcome":"SUCCESS"}`+"\n")
	writeTextFile(t, filepath.Join(root, "runs", "run-success", "inventory.json"), "{}\n")

	writeJSONFile(t, filepath.Join(root, "changes", "change-success.json"), factory.Change{
		ChangeID: "change-success", Scope: "default", Repository: "github.com/acme/api",
		RequestedRevision: "aaaa1111", Task: "Change the greeting", TaskHash: "hash-success",
		CreatedAt: now.Add(-2 * time.Hour), UpdatedAt: now.Add(-time.Hour), Status: factory.ChangeInReview,
		Activations: []factory.Activation{{RunID: "run-success", Reason: "initial", CreatedAt: now.Add(-2 * time.Hour)}},
		Attempts:    1, LastRunID: "run-success", LastResult: factory.StateSucceeded,
	})
	writeJSONFile(t, filepath.Join(root, "changes", "change-done.json"), factory.Change{
		ChangeID: "change-done", Scope: "default", Repository: "github.com/acme/web",
		RequestedRevision: "bbbb2222", CreatedAt: now.Add(-3 * time.Hour), UpdatedAt: now.Add(-2 * time.Hour),
		Status: factory.ChangeDone, Attempts: 1, LastRunID: "run-failed", LastResult: factory.StateSucceeded,
		Activations: []factory.Activation{{RunID: "run-failed", Reason: "initial", CreatedAt: now.Add(-3 * time.Hour)}},
	})
	return root, clock
}

func newTestServer(t *testing.T, root string, clock *testClock, mutate func(*Config)) *httptest.Server {
	t.Helper()
	cfg := Config{
		DataDir:     root,
		ReadToken:   testToken,
		Environment: "test",
		Live:        false,
		Version:     "0.7.0-test",
		Now:         clock.Now,
		Static: fstest.MapFS{
			"index.html": &fstest.MapFile{Data: []byte("<!doctype html><html><body>console</body></html>")},
		},
	}
	// Start from the real default configuration so verification profiles and
	// hardening defaults behave exactly as in production, then remove every
	// network target the test must not dial.
	cfg.Factory = factory.Default()
	cfg.Factory.Storage.DataDir = root
	cfg.Factory.Cube.APIKey = ""
	cfg.Factory.Cube.APIURL = ""
	cfg.Factory.Temporal.HostPort = ""
	cfg.Factory.Hardening.AcknowledgeOpenEgress = true
	cfg.Factory.Models = map[string]factory.ModelConfig{
		"test-model": {Provider: "openai", Model: "gpt-test", APIKeyEnv: "SECRET_MODEL_KEY", BaseURL: "https://models.invalid/v1"},
	}
	if mutate != nil {
		mutate(&cfg)
	}
	server, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(server.Close)
	httpServer := httptest.NewServer(server.Handler())
	t.Cleanup(httpServer.Close)
	return httpServer
}

func request(t *testing.T, server *httptest.Server, method, path, token string) (int, []byte, http.Header) {
	t.Helper()
	req, err := http.NewRequest(method, server.URL+path, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := server.Client().Do(req)
	if err != nil {
		t.Fatalf("request %s: %v", path, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return response.StatusCode, body, response.Header
}

func decode(t *testing.T, body []byte, target any) {
	t.Helper()
	if err := json.Unmarshal(body, target); err != nil {
		t.Fatalf("decode %s: %v", string(body)[:minInt(len(body), 400)], err)
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestAuthentication(t *testing.T) {
	root, clock := buildFixtureStore(t)
	server := newTestServer(t, root, clock, nil)

	status, _, header := request(t, server, http.MethodGet, "/api/v1/console/overview", "")
	if status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", status)
	}
	if got := header.Get("WWW-Authenticate"); !strings.Contains(got, "Bearer") {
		t.Fatalf("WWW-Authenticate = %q", got)
	}
	if status, _, _ := request(t, server, http.MethodGet, "/api/v1/console/overview", "wrong"); status != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d", status)
	}
	status, body, header := request(t, server, http.MethodGet, "/api/v1/console/session", testToken)
	if status != http.StatusOK {
		t.Fatalf("session status = %d: %s", status, body)
	}
	if got := header.Get("Content-Security-Policy"); !strings.Contains(got, "default-src 'self'") {
		t.Fatalf("missing CSP: %q", got)
	}
	if got := header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
	var session SessionResponse
	decode(t, body, &session)
	if !session.Authenticated || session.FactoryVersion != factory.Version || session.Capabilities.Actions {
		t.Fatalf("unexpected session: %+v", session)
	}
}

func TestHealthzIsPublic(t *testing.T) {
	root, clock := buildFixtureStore(t)
	server := newTestServer(t, root, clock, nil)
	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/healthz", "")
	if status != http.StatusOK || !strings.Contains(string(body), `"ok"`) {
		t.Fatalf("healthz status=%d body=%s", status, body)
	}
}

func TestOverviewAggregatesEvidence(t *testing.T) {
	root, clock := buildFixtureStore(t)
	server := newTestServer(t, root, clock, nil)
	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/overview?window=30d", testToken)
	if status != http.StatusOK {
		t.Fatalf("status = %d: %s", status, body)
	}
	var overview Overview
	decode(t, body, &overview)
	if overview.KPIs.Runs.Value != 3 {
		t.Fatalf("runs = %v, want 3 (the 60-day-old run must be excluded)", overview.KPIs.Runs.Value)
	}
	if overview.KPIs.SecurityStops.Value != 1 {
		t.Fatalf("security stops = %v, want 1", overview.KPIs.SecurityStops.Value)
	}
	if overview.KPIs.Reviews.Value != 1 {
		t.Fatalf("pending reviews = %v, want 1", overview.KPIs.Reviews.Value)
	}
	if !containsAttentionKind(overview.Attention, "security_stop") {
		t.Fatalf("attention is missing the security stop: %+v", overview.Attention)
	}
	if overview.Security.Tripped != 1 || overview.Security.EgressViolations != 1 {
		t.Fatalf("unexpected security summary: %+v", overview.Security)
	}
	if overview.Health.Status != "attention" {
		t.Fatalf("health status = %q, want attention", overview.Health.Status)
	}
	if overview.KPIs.CostUSD.Sample != 1 || overview.KPIs.CostUSD.Value != 0.25 {
		t.Fatalf("cost KPI = %+v", overview.KPIs.CostUSD)
	}
	if overview.KPIs.InFlight.Available {
		t.Fatalf("in-flight should be unavailable when live orchestration is off")
	}
	if len(overview.Series.Points) == 0 {
		t.Fatalf("expected series points")
	}
}

func containsAttentionKind(items []AttentionItem, kind string) bool {
	for _, item := range items {
		if item.Kind == kind {
			return true
		}
	}
	return false
}

func TestRunsFilteringAndPagination(t *testing.T) {
	root, clock := buildFixtureStore(t)
	server := newTestServer(t, root, clock, nil)

	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/runs?window=all&limit=2", testToken)
	if status != http.StatusOK {
		t.Fatalf("status = %d: %s", status, body)
	}
	var page RunsResponse
	decode(t, body, &page)
	if page.Page.Total != 4 || len(page.Runs) != 2 || page.Page.NextCursor == "" {
		t.Fatalf("unexpected page: %+v", page.Page)
	}
	if page.Runs[0].RunID != "run-security" {
		t.Fatalf("default sort should be newest first, got %s", page.Runs[0].RunID)
	}

	status, body, _ = request(t, server, http.MethodGet, "/api/v1/console/runs?window=all&state=SUCCEEDED", testToken)
	if status != http.StatusOK {
		t.Fatalf("status = %d: %s", status, body)
	}
	decode(t, body, &page)
	if page.Page.Total != 2 {
		t.Fatalf("SUCCEEDED total = %d, want 2", page.Page.Total)
	}
	for _, run := range page.Runs {
		if run.FactoryResult != "SUCCEEDED" {
			t.Fatalf("state filter leaked %q", run.FactoryResult)
		}
	}

	status, body, _ = request(t, server, http.MethodGet, "/api/v1/console/runs?window=all&query=acme%2Fweb", testToken)
	if status != http.StatusOK {
		t.Fatalf("status = %d: %s", status, body)
	}
	decode(t, body, &page)
	if page.Page.Total != 1 || page.Runs[0].RunID != "run-failed" {
		t.Fatalf("query filter = %+v", page.Runs)
	}

	status, body, _ = request(t, server, http.MethodGet, "/api/v1/console/runs?window=all&sort=duration", testToken)
	if status != http.StatusOK {
		t.Fatalf("status = %d: %s", status, body)
	}
	decode(t, body, &page)
	if page.Runs[0].RunID != "run-failed" {
		// Bare "duration" sorts descending: failed 20s, success 10s,
		// security 5s, old 1s.
		t.Fatalf("descending duration sort first = %s, want run-failed", page.Runs[0].RunID)
	}
	status, body, _ = request(t, server, http.MethodGet, "/api/v1/console/runs?window=all&sort=%2Bduration", testToken)
	if status != http.StatusOK {
		t.Fatalf("status = %d: %s", status, body)
	}
	decode(t, body, &page)
	if page.Runs[0].RunID != "run-old" {
		t.Fatalf("ascending duration sort first = %s, want run-old", page.Runs[0].RunID)
	}
}

func TestRunDetailContainsEvidence(t *testing.T) {
	root, clock := buildFixtureStore(t)
	server := newTestServer(t, root, clock, nil)
	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/runs/run-success", testToken)
	if status != http.StatusOK {
		t.Fatalf("status = %d: %s", status, body)
	}
	var detail RunDetail
	decode(t, body, &detail)
	if detail.Manifest == nil || detail.Manifest.RunID != "run-success" {
		t.Fatalf("manifest missing: %+v", detail)
	}
	if detail.Task == nil || !strings.Contains(detail.Task.Task, "hello factory") {
		t.Fatalf("task missing: %+v", detail.Task)
	}
	if !detail.Verification.Available || len(detail.Verification.Steps) != 1 {
		t.Fatalf("verification = %+v", detail.Verification)
	}
	if !detail.Patch.Available || detail.Patch.Additions != 2 || detail.Patch.Deletions != 1 {
		t.Fatalf("patch = %+v", detail.Patch)
	}
	if len(detail.Artifacts) == 0 {
		t.Fatalf("expected artifacts")
	}
	if len(detail.Audit) != 1 || detail.Audit[0].Action != factory.AuditReviewDecision {
		t.Fatalf("audit = %+v", detail.Audit)
	}
	if detail.Change == nil || detail.Change.ChangeID != "change-success" {
		t.Fatalf("change = %+v", detail.Change)
	}
	if detail.Actions.ApproveCommand != "" || detail.Actions.RejectCommand != "" || detail.Actions.CancelCommand != "" || detail.Actions.Describe == "" {
		t.Fatalf("actions = %+v", detail.Actions)
	}
}

func TestPatchAndArtifactEndpoints(t *testing.T) {
	root, clock := buildFixtureStore(t)
	server := newTestServer(t, root, clock, nil)

	status, body, header := request(t, server, http.MethodGet, "/api/v1/console/runs/run-success/patch", testToken)
	if status != http.StatusOK {
		t.Fatalf("patch status = %d: %s", status, body)
	}
	if !strings.HasPrefix(header.Get("Content-Type"), "text/plain") || !strings.Contains(string(body), "diff --git") {
		t.Fatalf("unexpected patch response: %s", body)
	}

	status, body, _ = request(t, server, http.MethodGet, "/api/v1/console/runs/run-success/artifacts?path=task.json", testToken)
	if status != http.StatusOK {
		t.Fatalf("artifact status = %d: %s", status, body)
	}
	var artifact struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	decode(t, body, &artifact)
	if artifact.Path != "task.json" || !strings.Contains(artifact.Content, "hello factory") {
		t.Fatalf("artifact = %+v", artifact)
	}

	for _, path := range []string{"..%2F..%2Fetc%2Fpasswd", "hardening%2F..%2F..%2Frun.json", "run.json%00.txt"} {
		status, _, _ = request(t, server, http.MethodGet, "/api/v1/console/runs/run-success/artifacts?path="+path, testToken)
		if status == http.StatusOK {
			t.Fatalf("path %q should not be previewable", path)
		}
	}
}

func TestMissingAndInvalidRuns(t *testing.T) {
	root, clock := buildFixtureStore(t)
	server := newTestServer(t, root, clock, nil)
	for _, path := range []string{"/api/v1/console/runs/does-not-exist", "/api/v1/console/runs/..%2F..%2Fetc"} {
		status, _, _ := request(t, server, http.MethodGet, path, testToken)
		if status != http.StatusNotFound {
			t.Fatalf("%s status = %d, want 404", path, status)
		}
	}
}

func TestChangesAndReviews(t *testing.T) {
	root, clock := buildFixtureStore(t)
	server := newTestServer(t, root, clock, nil)

	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/changes?window=all&status=IN_REVIEW", testToken)
	if status != http.StatusOK {
		t.Fatalf("changes status = %d: %s", status, body)
	}
	var changes ChangesResponse
	decode(t, body, &changes)
	if changes.Page.Total != 1 || changes.Changes[0].ChangeID != "change-success" {
		t.Fatalf("changes = %+v", changes)
	}

	status, body, _ = request(t, server, http.MethodGet, "/api/v1/console/changes/change-success", testToken)
	if status != http.StatusOK {
		t.Fatalf("detail status = %d: %s", status, body)
	}
	var detail ChangeDetail
	decode(t, body, &detail)
	if len(detail.Runs) != 1 || detail.Runs[0].RunID != "run-success" {
		t.Fatalf("change runs = %+v", detail.Runs)
	}
	if !detail.Review.Pending || detail.Review.Actionable {
		t.Fatalf("durable review record should be pending but not actionable without a live gate: %+v", detail.Review)
	}
	if detail.Review.ApproveCommand != "" || detail.Review.RejectCommand != "" || detail.Review.Note == "" {
		t.Fatalf("durable review record must withhold commands and explain why: %+v", detail.Review)
	}

	status, body, _ = request(t, server, http.MethodGet, "/api/v1/console/reviews", testToken)
	if status != http.StatusOK {
		t.Fatalf("reviews status = %d: %s", status, body)
	}
	var reviews ReviewsResponse
	decode(t, body, &reviews)
	if reviews.Total != 1 || len(reviews.Items) != 1 {
		t.Fatalf("reviews = %+v", reviews)
	}
	if reviews.Items[0].Kind != "in_review" || reviews.Items[0].Change == nil {
		t.Fatalf("review item = %+v", reviews.Items[0])
	}
	if reviews.Items[0].Actionable || reviews.Items[0].Note == "" || reviews.Items[0].ApproveCommand != "" {
		t.Fatalf("durable review item must not advertise a no-op command: %+v", reviews.Items[0])
	}
}

func TestSecurityAggregate(t *testing.T) {
	root, clock := buildFixtureStore(t)
	server := newTestServer(t, root, clock, nil)
	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/security?window=30d", testToken)
	if status != http.StatusOK {
		t.Fatalf("status = %d: %s", status, body)
	}
	var security SecurityResponse
	decode(t, body, &security)
	if security.Inspected != 3 || security.Tripped != 1 || security.GateTampered != 1 {
		t.Fatalf("security counts = %+v", security)
	}
	if security.EgressViolations != 1 || security.Egress.CanaryReachable != 1 {
		t.Fatalf("egress = %+v", security.Egress)
	}
	if security.AlertsUndelivered != 1 || len(security.Alerts) != 1 {
		t.Fatalf("alerts = %+v", security.Alerts)
	}
	if len(security.Rules) != 1 || security.Rules[0].RuleID != "PE-001" {
		t.Fatalf("rules = %+v", security.Rules)
	}
	if !security.Posture.EgressProbeEnabled || !security.Posture.BehaviorMonitorEnabled {
		t.Fatalf("posture should default both protections on: %+v", security.Posture)
	}
}

func TestOperationsAndCatalogRedaction(t *testing.T) {
	root, clock := buildFixtureStore(t)
	server := newTestServer(t, root, clock, func(cfg *Config) {
		cfg.Factory.Cube.APIKey = "cube-super-secret-value"
		cfg.Factory.Temporal.HostPort = "127.0.0.1:1" // nothing listens here; probe must not fail the page
	})
	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/operations", testToken)
	if status != http.StatusOK {
		t.Fatalf("operations status = %d: %s", status, body)
	}
	var operations OperationsResponse
	decode(t, body, &operations)
	if operations.Cleanup.Verified != 4 || operations.Cleanup.Failed != 0 {
		t.Fatalf("cleanup = %+v", operations.Cleanup)
	}
	if operations.LiveSandboxes.Available {
		t.Fatalf("live sandboxes should be unavailable when live is disabled")
	}
	if operations.LiveSandboxes.AttributionAvailable {
		t.Fatalf("sandbox attribution cannot be available when live orchestration is disabled")
	}
	if len(operations.Probes) == 0 {
		t.Fatalf("expected probes for the configured Temporal target")
	}
	for _, probe := range operations.Probes {
		if probe.ID == "temporal" && probe.State != "unreachable" {
			t.Fatalf("temporal probe = %+v, want unreachable", probe)
		}
	}

	status, body, _ = request(t, server, http.MethodGet, "/api/v1/console/catalog", testToken)
	if status != http.StatusOK {
		t.Fatalf("catalog status = %d: %s", status, body)
	}
	if strings.Contains(string(body), "cube-super-secret-value") {
		t.Fatalf("catalog leaked the Cube API key")
	}
	var catalog CatalogResponse
	decode(t, body, &catalog)
	if catalog.Cube.CredentialsPresent != true {
		t.Fatalf("catalog should report credential presence, got %+v", catalog.Cube)
	}
	if len(catalog.Models) != 1 || catalog.Models[0].APIKeyEnv != "SECRET_MODEL_KEY" {
		t.Fatalf("models = %+v", catalog.Models)
	}
	if len(catalog.Harnesses) == 0 || len(catalog.Verification) == 0 {
		t.Fatalf("catalog is missing harnesses or verification profiles")
	}
}

func TestSearch(t *testing.T) {
	root, clock := buildFixtureStore(t)
	server := newTestServer(t, root, clock, nil)
	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/search?q=acme", testToken)
	if status != http.StatusOK {
		t.Fatalf("status = %d: %s", status, body)
	}
	var search SearchResponse
	decode(t, body, &search)
	if len(search.Results) == 0 {
		t.Fatalf("expected search results")
	}
	foundRun, foundChange := false, false
	for _, result := range search.Results {
		if result.Kind == "run" && result.Href == "#/runs/run-success" {
			foundRun = true
		}
		if result.Kind == "change" && result.ID == "change-success" {
			foundChange = true
		}
	}
	if !foundRun || !foundChange {
		t.Fatalf("search results = %+v", search.Results)
	}
}

func TestStaticAppIsServed(t *testing.T) {
	root, clock := buildFixtureStore(t)
	server := newTestServer(t, root, clock, nil)
	status, body, _ := request(t, server, http.MethodGet, "/", "")
	if status != http.StatusOK || !strings.Contains(string(body), "console") {
		t.Fatalf("static status = %d, body = %s", status, body)
	}
	status, _, _ = request(t, server, http.MethodGet, "/some/client/route", "")
	if status != http.StatusOK {
		t.Fatalf("SPA fallback status = %d", status)
	}
}

func TestIndexRefreshIsIncremental(t *testing.T) {
	root, clock := buildFixtureStore(t)
	server := newTestServer(t, root, clock, nil)
	_, body, _ := request(t, server, http.MethodGet, "/api/v1/console/runs?window=all", testToken)
	var page RunsResponse
	decode(t, body, &page)
	if page.Page.Total != 4 {
		t.Fatalf("initial total = %d", page.Page.Total)
	}

	manifest := factory.RunManifest{
		RunID: "run-late", Scope: "default", Repository: "github.com/acme/late",
		AgentHarness: "conformance", FactoryResult: factory.StateSucceeded,
		StartedAt: clock.current.Add(-30 * time.Minute), CompletedAt: clock.current.Add(-29 * time.Minute),
		Duration: time.Minute, CleanupResult: factory.CleanupResult{Attempted: true, Outcome: factory.OutcomeSuccess, Verified: true},
	}
	dir := filepath.Join(root, "runs", "run-late")
	writeJSONFile(t, filepath.Join(dir, "run.json"), manifest)
	// Force a refresh by advancing beyond the configured interval.
	clock.current = clock.current.Add(2 * time.Minute)
	_, body, _ = request(t, server, http.MethodGet, "/api/v1/console/runs?window=all", testToken)
	decode(t, body, &page)
	if page.Page.Total != 5 {
		t.Fatalf("after refresh total = %d, want 5", page.Page.Total)
	}
	if page.Runs[0].RunID != "run-late" {
		t.Fatalf("newest run = %s", page.Runs[0].RunID)
	}
}

func TestWindowsAndParsing(t *testing.T) {
	now := time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		raw      string
		expected string
		started  bool
	}{
		{"", "30d", true}, {"24h", "24h", true}, {"7d", "7d", true}, {"90d", "90d", true}, {"all", "all", false}, {"nonsense", "30d", true},
	} {
		spec := parseWindow(tc.raw, now)
		if spec.Key != tc.expected || spec.HasStart != tc.started {
			t.Fatalf("parseWindow(%q) = %+v", tc.raw, spec)
		}
	}
	stats := parsePatchStats("diff --git a/main.go b/main.go\n--- a/main.go\n+++ b/main.go\n@@ -1 +1,2 @@\n-old\n+new\n+other\n")
	if stats.Additions != 2 || stats.Deletions != 1 || len(stats.Files) != 1 || stats.Files[0].Path != "main.go" {
		t.Fatalf("patch stats = %+v", stats)
	}
}

func TestLoopbackListenerRules(t *testing.T) {
	for address, expected := range map[string]bool{
		"127.0.0.1:7331": true, "localhost:7331": true, "[::1]:7331": true,
		"0.0.0.0:7331": false, ":7331": false, "10.0.0.5:7331": false,
	} {
		if got := isLoopbackListen(address); got != expected {
			t.Fatalf("isLoopbackListen(%q) = %v, want %v", address, got, expected)
		}
	}
	if _, err := New(Config{DataDir: t.TempDir(), Live: false}); err == nil {
		t.Fatalf("expected New to require a token")
	}
	if _, err := New(Config{DataDir: t.TempDir(), ReadToken: "short"}); err == nil {
		t.Fatalf("expected New to reject a short token")
	}
}

func TestSummarizeHardeningDistinguishesUnmeasuredControls(t *testing.T) {
	empty := summarizeHardening(&factory.HardeningEvidence{})
	if empty.Measured || empty.BehaviorMeasured || empty.EgressMeasured {
		t.Fatalf("missing hardening evidence must not be measured: %+v", empty)
	}
	egressOnly := summarizeHardening(&factory.HardeningEvidence{EgressProbe: &factory.EgressProbeResult{}})
	if !egressOnly.Measured || !egressOnly.EgressMeasured || egressOnly.BehaviorMeasured {
		t.Fatalf("egress-only evidence should not imply a behavior scan: %+v", egressOnly)
	}
	behavior := summarizeHardening(&factory.HardeningEvidence{Behavior: &threatmon.Report{}})
	if !behavior.Measured || !behavior.BehaviorMeasured {
		t.Fatalf("recorded behavior scan should be measured: %+v", behavior)
	}
}

func TestSecurityEmptyWindowEmitsArrays(t *testing.T) {
	root, clock := buildFixtureStore(t)
	server := newTestServer(t, root, clock, nil)
	// Move the clock past every fixture and ask for a 24h window: the response
	// must carry empty arrays, never JSON null, for list-shaped fields.
	clock.current = clock.current.AddDate(0, 0, 10)
	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/security?window=24h", testToken)
	if status != http.StatusOK {
		t.Fatalf("status = %d: %s", status, body)
	}
	for _, field := range []string{`"entries":[]`, `"alerts":[]`, `"stops":[]`, `"rules":[]`} {
		if !strings.Contains(string(body), field) {
			t.Fatalf("security response is missing %s: %s", field, body)
		}
	}
	if strings.Contains(string(body), `"entries":null`) {
		t.Fatalf("security response contains a null list: %s", body)
	}
}

func TestStaleIndexIsReportedNotHidden(t *testing.T) {
	root, clock := buildFixtureStore(t)
	server := newTestServer(t, root, clock, nil)
	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/overview", testToken)
	if status != http.StatusOK {
		t.Fatalf("initial overview status = %d: %s", status, body)
	}
	var overview Overview
	decode(t, body, &overview)
	if overview.Index.Stale || overview.Index.Runs != 4 {
		t.Fatalf("initial index = %+v", overview.Index)
	}

	// Make the evidence directory unreadable to the scan while keeping the
	// previously indexed data alive.
	runsDir := filepath.Join(root, "runs")
	moved := filepath.Join(root, "runs-moved")
	if err := os.Rename(runsDir, moved); err != nil {
		t.Fatalf("rename runs: %v", err)
	}
	defer func() {
		_ = os.Remove(filepath.Join(root, "runs"))
		_ = os.Rename(moved, runsDir)
	}()
	if err := os.WriteFile(filepath.Join(root, "runs"), []byte("not a directory"), 0o640); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	clock.current = clock.current.Add(2 * time.Minute)
	status, body, _ = request(t, server, http.MethodGet, "/api/v1/console/overview", testToken)
	if status != http.StatusOK {
		t.Fatalf("stale overview status = %d: %s", status, body)
	}
	decode(t, body, &overview)
	if !overview.Index.Stale || overview.Index.ScanError == "" {
		t.Fatalf("expected a stale index with an error, got %+v", overview.Index)
	}
	if overview.Index.Runs != 4 {
		t.Fatalf("stale index should retain the last complete projection, got %d runs", overview.Index.Runs)
	}
}

func TestArtifactSymlinkCannotEscapeRunDirectory(t *testing.T) {
	root, clock := buildFixtureStore(t)
	outside := filepath.Join(root, "outside-secret.txt")
	writeTextFile(t, outside, "top secret host content")
	link := filepath.Join(root, "runs", "run-success", "verification", "escape.txt")
	if err := os.MkdirAll(filepath.Dir(link), 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Symlink(outside, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	server := newTestServer(t, root, clock, nil)
	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/runs/run-success/artifacts?path=verification%2Fescape.txt", testToken)
	if status == http.StatusOK && strings.Contains(string(body), "top secret") {
		t.Fatalf("artifact endpoint followed an escaping symlink: %s", body)
	}
}

func TestPatchPathComesFromTheFactoryNotTheManifest(t *testing.T) {
	root, clock := buildFixtureStore(t)
	secret := filepath.Join(root, "outside.patch")
	writeTextFile(t, secret, "SECRET HOST PATCH CONTENT")
	// Corrupt the manifest's patch pointer; the handler must ignore it.
	manifestPath := filepath.Join(root, "runs", "run-success", "run.json")
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var manifest factory.RunManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	manifest.Patch = "../outside.patch"
	writeJSONFile(t, manifestPath, manifest)
	server := newTestServer(t, root, clock, nil)
	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/runs/run-success/patch", testToken)
	if status != http.StatusOK {
		t.Fatalf("patch status = %d: %s", status, body)
	}
	if strings.Contains(string(body), "SECRET HOST PATCH CONTENT") {
		t.Fatalf("patch endpoint followed the manifest pointer outside the run directory")
	}
	if !strings.Contains(string(body), "diff --git") {
		t.Fatalf("expected the factory-owned patch, got %s", body)
	}
}

func TestServeRefusesNoAuthOnNonLoopback(t *testing.T) {
	root, clock := buildFixtureStore(t)
	server, err := New(Config{
		DataDir: root, AllowNoAuth: true, Live: false, Now: clock.Now,
		Static: fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("<html></html>")}},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer server.Close()
	if err := server.Serve(context.Background(), "0.0.0.0:0", nil); err == nil {
		t.Fatalf("expected Serve to refuse no-auth on a non-loopback listener")
	}
}

func TestQueryAndFacetBounds(t *testing.T) {
	root, clock := buildFixtureStore(t)
	server := newTestServer(t, root, clock, nil)
	long := strings.Repeat("a", 5000)
	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/runs?window=all&query="+long, testToken)
	if status != http.StatusOK {
		t.Fatalf("long query status = %d: %s", status, body)
	}
	// The query is bounded, so it cannot match a 5,000-character needle.
	if !strings.Contains(string(body), `"total":0`) {
		t.Fatalf("bounded query unexpectedly matched: %s", body[:minInt(len(body), 300)])
	}
	states := strings.Repeat("state=SUCCEEDED&", maxFacetValues+10) + "state=SUCCEEDED"
	status, _, _ = request(t, server, http.MethodGet, "/api/v1/console/runs?window=all&"+states, testToken)
	if status != http.StatusOK {
		t.Fatalf("facet flood status = %d", status)
	}
}

func TestShellArgQuotesUnsafeRunIDs(t *testing.T) {
	if got := shellArg("run-safe_1.2"); got != "run-safe_1.2" {
		t.Fatalf("safe id should stay readable, got %q", got)
	}
	unsafe := []string{"id with space", "id;rm -rf /", "id$(id)", "id'quote"}
	for _, value := range unsafe {
		got := shellArg(value)
		if !strings.HasPrefix(got, "'") || !strings.HasSuffix(got, "'") {
			t.Fatalf("shellArg(%q) = %q, want a single-quoted argument", value, got)
		}
	}
	actions := runActions("demo$(id)", factory.StateRunning)
	if !strings.Contains(actions.CancelCommand, "'demo$(id)'") {
		t.Fatalf("cancel command did not quote the run id: %q", actions.CancelCommand)
	}
}

func TestArtifactTailStartsAtUTF8Boundary(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "large.log")
	// Repeated 3-byte runes guarantee that a byte-offset tail starts mid-rune.
	content := strings.Repeat("€", maxArtifactBytes/3+100)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write log: %v", err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatalf("open log: %v", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		t.Fatalf("stat log: %v", err)
	}
	data, truncated, err := readArtifactContent(file, info.Size())
	if err != nil {
		t.Fatalf("readArtifactContent: %v", err)
	}
	if !truncated {
		t.Fatalf("expected a truncated tail")
	}
	if !utf8.Valid(data) {
		t.Fatalf("tail starts inside a rune and is not valid UTF-8")
	}
}

func TestDetailHrefEncodesIDAsOneSegment(t *testing.T) {
	cases := map[string]string{
		"run-123":    "#/runs/run-123",
		"demo%20run": "#/runs/demo%2520run",
		"a b":        "#/runs/a%20b",
		"a#b":        "#/runs/a%23b",
		"a/b":        "#/runs/a%2Fb",
	}
	for id, want := range cases {
		if got := detailHref("#/runs/", id); got != want {
			t.Fatalf("detailHref(%q) = %q, want %q", id, got, want)
		}
	}
	if got := detailHref("#/changes/", "demo%20run"); got != "#/changes/demo%2520run" {
		t.Fatalf("change detail href = %q", got)
	}
}

func TestSummarizeRunOmitsZeroTimestamps(t *testing.T) {
	summary := summarizeRun("run-notime", factory.RunManifest{RunID: "run-notime", FactoryResult: factory.StateInvalidRequest})
	if summary.StartedAt != nil || summary.CompletedAt != nil {
		t.Fatalf("zero timestamps must be omitted, got %+v/%+v", summary.StartedAt, summary.CompletedAt)
	}
	encoded, err := json.Marshal(summary)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(encoded), "0001-01-01") {
		t.Fatalf("summary rendered a year-1 timestamp: %s", encoded)
	}
}

// ── Signed change evidence (U9) ─────────────────────────────────────────────

func writeConsoleEvidenceKey(t *testing.T) (privatePath, publicPath string) {
	t.Helper()
	dir := t.TempDir()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	privatePath = filepath.Join(dir, "evidence-signing-key.pem")
	if err := os.WriteFile(privatePath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write signing key: %v", err)
	}
	publicPEM, err := evidence.EncodePublicKeyPEM(privateKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatalf("encode public key: %v", err)
	}
	publicPath = filepath.Join(dir, "evidence-public-key.pem")
	if err := os.WriteFile(publicPath, publicPEM, 0o600); err != nil {
		t.Fatalf("write public key: %v", err)
	}
	return privatePath, publicPath
}

// writeConsoleChangeEvidence creates a terminal change and its signed bundle so
// the console can read and verify it over the same filesystem layout the
// lifecycle writes.
func writeConsoleChangeEvidence(t *testing.T, root, changeID string, now time.Time) (bundlePath, bundleDigest, publicKeyPath string) {
	t.Helper()
	privatePath, publicKeyPath := writeConsoleEvidenceKey(t)
	bundle := evidence.Bundle{
		SchemaVersion: evidence.SchemaVersion,
		Change: evidence.ChangeIdentity{
			ID: changeID, Scope: "default", Repository: "github.com/acme/api",
			RiskTier: "human-approval", FinalState: evidence.FinalStateRejected,
		},
		WorkItem:       evidence.WorkItem{Kind: evidence.WorkItemForge, ID: "WI-1", Requester: "alice"},
		TaskHash:       strings.Repeat("a", 64),
		ArtifactDigest: "sha256:" + strings.Repeat("b", 64),
		BaselineCommit: strings.Repeat("1", 40),
		ResultCommit:   strings.Repeat("2", 40),
		Policy:         evidence.PolicyEvidence{Name: "standard", Digest: "sha256:" + strings.Repeat("c", 64), Tier: "human-approval", RequiredApprovals: 1},
		Stages: []evidence.StageTimestamp{
			{Stage: "INTAKE", At: now.Add(-time.Hour)},
			{Stage: "REJECTED", At: now.Add(-time.Minute)},
		},
		NonClaims: evidence.DefaultNonClaims(),
	}
	directory := filepath.Join(root, factory.ChangeDirName, factory.ChangeEvidenceDirName)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatalf("mkdir evidence: %v", err)
	}
	bundlePath = filepath.Join(directory, changeID+".json")
	signature, err := evidence.SignAndWrite(bundlePath, bundle, evidence.SignOptions{
		PrivateKeyPath: privatePath, KeyRef: "console-evidence-key", SignedAt: now,
	})
	if err != nil {
		t.Fatalf("sign bundle: %v", err)
	}
	lifecycle := factory.NewChangeLifecycle(now.Add(-time.Hour))
	lifecycle.State = factory.LifecycleRejected
	lifecycle.UpdatedAt = now.Add(-time.Minute)
	lifecycle.Evidence = &factory.ChangeEvidence{
		BundleDigest: signature.BundleDigest,
		Path:         bundlePath,
		SignedAt:     timePointer(now),
	}
	writeJSONFile(t, filepath.Join(root, factory.ChangeDirName, changeID+".json"), factory.Change{
		ChangeID: changeID, Scope: "default", Repository: "github.com/acme/api",
		RequestedRevision: strings.Repeat("1", 40), Task: "rejected change", TaskHash: strings.Repeat("a", 64),
		CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Minute), Status: factory.ChangeAbandoned,
		Lifecycle: &lifecycle, Attempts: 1, LastRunID: "run-" + changeID,
		Activations: []factory.Activation{{RunID: "run-" + changeID, Reason: "initial", CreatedAt: now.Add(-time.Hour)}},
	})
	return bundlePath, signature.BundleDigest, publicKeyPath
}

func timePointer(value time.Time) *time.Time { return &value }

func TestCaptureArtifactIsAllowlistedAndPreviewable(t *testing.T) {
	root, clock := buildFixtureStore(t)
	writeTextFile(t, filepath.Join(root, "runs", "run-success", factory.ArtifactPatchCapture), `{"patch":"changes.patch"}`)
	if !allowedArtifactPath(factory.ArtifactPatchCapture) {
		t.Fatal("patch-capture.json is not on the console artifact allowlist")
	}
	server := newTestServer(t, root, clock, nil)
	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/runs/run-success/artifacts?path="+factory.ArtifactPatchCapture, testToken)
	if status != http.StatusOK {
		t.Fatalf("capture artifact status = %d: %s", status, body)
	}
	var artifact struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	decode(t, body, &artifact)
	if artifact.Path != factory.ArtifactPatchCapture || !strings.Contains(artifact.Content, "changes.patch") {
		t.Fatalf("capture artifact = %+v", artifact)
	}
}

func TestChangeEvidenceAllowlistOnlyExposesSignedBundles(t *testing.T) {
	valid := factory.ChangeDirName + "/" + factory.ChangeEvidenceDirName + "/change-one.json"
	if !allowedChangeEvidencePath(valid) {
		t.Fatalf("signed bundle path %q was refused", valid)
	}
	for _, path := range []string{
		"changes/change-one.json",
		"changes/evidence/../change-one.json",
		"changes/evidence/nested/change-one.json",
		"runs/run-one/run.json",
		"changes/evidence/change-one.txt",
		"changes/evidence/.json",
		"/changes/evidence/change-one.json",
	} {
		if allowedChangeEvidencePath(path) {
			t.Fatalf("path %q was exposed by the change evidence allowlist", path)
		}
	}
}

func TestChangeDetailRefusesSignedEvidenceForDifferentState(t *testing.T) {
	root := t.TempDir()
	clock := &testClock{current: time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)}
	_, _, key := writeConsoleChangeEvidence(t, root, "change-state", clock.current)
	record := filepath.Join(root, factory.ChangeDirName, "change-state.json")
	raw, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	var change factory.Change
	if err := json.Unmarshal(raw, &change); err != nil {
		t.Fatal(err)
	}
	change.Lifecycle.State = factory.LifecycleSuperseded
	writeJSONFile(t, record, change)
	server := newTestServer(t, root, clock, func(cfg *Config) {
		cfg.Factory.Evidence.PublicKeyFiles = []string{key}
	})
	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/changes/change-state", testToken)
	if status != http.StatusOK {
		t.Fatalf("change detail status = %d: %s", status, body)
	}
	var detail ChangeDetail
	decode(t, body, &detail)
	summary := detail.Evidence
	if summary == nil || !summary.Available || summary.Verified || summary.VerificationError == "" {
		t.Fatalf("wrong-state evidence verdict = %+v", summary)
	}
}

func TestChangeDetailVerifiesSignedEvidenceBundle(t *testing.T) {
	root := t.TempDir()
	clock := &testClock{current: time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)}
	_, digest, publicKeyPath := writeConsoleChangeEvidence(t, root, "change-evidence", clock.current)
	server := newTestServer(t, root, clock, func(cfg *Config) {
		cfg.Factory.Evidence.PublicKeyFiles = []string{publicKeyPath}
	})
	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/changes/change-evidence", testToken)
	if status != http.StatusOK {
		t.Fatalf("change detail status = %d: %s", status, body)
	}
	var detail ChangeDetail
	decode(t, body, &detail)
	if detail.Evidence == nil || !detail.Evidence.Available || !detail.Evidence.Verified {
		t.Fatalf("evidence summary = %+v (warnings %v)", detail.Evidence, detail.Warnings)
	}
	if detail.Evidence.BundleDigest != digest || detail.Evidence.KeyRef != "console-evidence-key" {
		t.Fatalf("evidence summary = %+v", detail.Evidence)
	}
	if detail.Evidence.FinalState != string(evidence.FinalStateRejected) || detail.Evidence.Path == "" {
		t.Fatalf("evidence summary = %+v", detail.Evidence)
	}
	for _, warning := range detail.Warnings {
		if strings.Contains(warning, "not verified") || strings.Contains(warning, "evidence bundle") {
			t.Fatalf("verified evidence produced an evidence warning: %v", detail.Warnings)
		}
	}
}

func TestChangeDetailDoesNotPresentTamperedEvidenceAsValid(t *testing.T) {
	root := t.TempDir()
	clock := &testClock{current: time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)}
	bundlePath, _, publicKeyPath := writeConsoleChangeEvidence(t, root, "change-evidence-tampered", clock.current)
	data, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := []byte(strings.Replace(string(data), `"final_state":"REJECTED"`, `"final_state":"CANCELLED"`, 1))
	if string(tampered) == string(data) {
		t.Fatal("the tamper fixture did not change the signed bundle")
	}
	if err := os.WriteFile(bundlePath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	server := newTestServer(t, root, clock, func(cfg *Config) {
		cfg.Factory.Evidence.PublicKeyFiles = []string{publicKeyPath}
	})
	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/changes/change-evidence-tampered", testToken)
	if status != http.StatusOK {
		t.Fatalf("change detail status = %d: %s", status, body)
	}
	var detail ChangeDetail
	decode(t, body, &detail)
	if detail.Evidence == nil || detail.Evidence.Verified {
		t.Fatalf("tampered evidence was presented as verified: %+v", detail.Evidence)
	}
	if detail.Evidence.VerificationError == "" {
		t.Fatal("tampered evidence carries no verification error")
	}
	found := false
	for _, warning := range detail.Warnings {
		if strings.Contains(warning, "not verified") {
			found = true
		}
	}
	if !found {
		t.Fatalf("tampered evidence produced no warning: %v", detail.Warnings)
	}
}

// TestLifecycleRoutesAreReadOnly pins the console's hard boundary for the
// lifecycle views: the list, detail and evidence routes exist for GET, and
// every mutating method is refused. The console never acts on a change; the
// operator runs the rendered CLI command instead.
func TestLifecycleRoutesAreReadOnly(t *testing.T) {
	root, clock := buildFixtureStore(t)
	server := newTestServer(t, root, clock, nil)

	routes := []string{
		"/api/v1/console/lifecycle",
		"/api/v1/console/lifecycle/change-success",
		"/api/v1/console/lifecycle/change-success/evidence",
	}
	for _, route := range routes {
		status, body, _ := request(t, server, http.MethodGet, route, testToken)
		if status != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200: %s", route, status, body)
		}
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			status, body, header := request(t, server, method, route, testToken)
			if status != http.StatusMethodNotAllowed {
				t.Fatalf("%s %s = %d, want 405: %s", method, route, status, body)
			}
			if allow := header.Get("Allow"); !strings.Contains(allow, http.MethodGet) {
				t.Fatalf("%s %s Allow = %q, want GET", method, route, allow)
			}
		}
	}
	// The read-only token is the console's only credential: it can view the
	// lifecycle views, but the session reports that actions are not available.
	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/session", testToken)
	if status != http.StatusOK {
		t.Fatalf("session status = %d: %s", status, body)
	}
	var session SessionResponse
	decode(t, body, &session)
	if session.Capabilities.Actions {
		t.Fatalf("the console advertised an action capability: %+v", session.Capabilities)
	}
	if !session.Capabilities.Lifecycle {
		t.Fatalf("the console did not advertise the read-only lifecycle views: %+v", session.Capabilities)
	}
}

// lifecycleTestChange writes one durable change record.
func lifecycleTestChange(t *testing.T, root string, change factory.Change) factory.Change {
	t.Helper()
	if change.Status == "" {
		change.Status = factory.ChangeOpen
	}
	writeJSONFile(t, filepath.Join(root, factory.ChangeDirName, change.ChangeID+".json"), change)
	return change
}

func lifecycleTestLifecycle(state factory.ChangeState, at time.Time) factory.ChangeLifecycle {
	return factory.ChangeLifecycle{
		Stage:     state.Stage(),
		State:     state,
		UpdatedAt: at,
		History:   []factory.LifecycleTransition{{To: state, Action: factory.LifecycleActionCreate, At: at}},
	}
}

func writeLifecycleApproval(t *testing.T, root string, record map[string]any) {
	t.Helper()
	changeID, _ := record["change_id"].(string)
	approvalID, _ := record["approval_id"].(string)
	writeJSONFile(t, filepath.Join(root, factory.ChangeDirName, "approvals", changeID, approvalID+".json"), record)
}

func writeLifecycleApprovalMarker(t *testing.T, root, changeID, approvalID, suffix, content string) {
	t.Helper()
	writeTextFile(t, filepath.Join(root, factory.ChangeDirName, "approvals", changeID, approvalID+suffix), content)
}

func approvalRecord(changeID, approvalID string, expires time.Time) map[string]any {
	return map[string]any{
		"approval_id":         approvalID,
		"change_id":           changeID,
		"decision":            "approve",
		"actor":               map[string]any{"id": "alice@example.com", "source": "forge", "verified": true},
		"account_type":        "User",
		"permission":          "write",
		"permission_verified": true,
		"channel":             "forge",
		"artifact_digest":     "sha256:" + strings.Repeat("a", 64),
		"approved_head":       strings.Repeat("b", 40),
		"policy_digest":       "sha256:" + strings.Repeat("c", 64),
		"tier":                "human-approval",
		"nonce":               "nonce-" + approvalID,
		"created_at":          expires.Add(-time.Hour).Format(time.RFC3339),
		"approved_at":         expires.Add(-time.Hour).Format(time.RFC3339),
		"expires_at":          expires.Format(time.RFC3339),
	}
}

func urlPathEscape(value string) string {
	return strings.ReplaceAll(url.PathEscape(value), "/", "%2F")
}

func TestLifecycleDetailShowsStaleApprovalsAndDeadMan(t *testing.T) {
	root, clock := buildFixtureStore(t)
	now := clock.current
	changeID := "change-review"
	lifecycle := lifecycleTestLifecycle(factory.LifecycleReview, now.Add(-2*time.Hour))
	lifecycle.WorkType = "feature"
	lifecycle.Sponsor = "sponsor@example.com"
	lifecycleTestChange(t, root, factory.Change{
		ChangeID: changeID, Scope: "default", Repository: "github.com/acme/api",
		RequestedRevision: strings.Repeat("d", 40), Task: "a reviewable change",
		CreatedAt: now.Add(-3 * time.Hour), UpdatedAt: now.Add(-2 * time.Hour),
		Lifecycle: &lifecycle, Attempts: 1, LastRunID: "run-success",
	})
	writeLifecycleApproval(t, root, approvalRecord(changeID, "approval-expired", now.Add(-time.Hour)))
	writeLifecycleApproval(t, root, approvalRecord(changeID, "approval-stale", now.Add(time.Hour)))
	writeLifecycleApprovalMarker(t, root, changeID, "approval-stale", ".invalidated",
		`{"kind":"stale","reason":"a newer commit moved the review target","at":"`+now.Add(-30*time.Minute).Format(time.RFC3339)+`"}`)
	writeJSONFile(t, filepath.Join(root, factory.ChangeDirName, "triage", changeID+".json"), map[string]any{
		"change_id": changeID, "work_type": "feature", "policy_name": "default",
		"policy_digest": "sha256:" + strings.Repeat("c", 64),
		"provisional":   map[string]any{"tier": "human-approval", "required_approvals": 1},
		"enforced":      map[string]any{"tier": "human-approval", "required_approvals": 1},
		"created_at":    now.Add(-3 * time.Hour).Format(time.RFC3339),
		"updated_at":    now.Add(-2 * time.Hour).Format(time.RFC3339),
	})
	server := newTestServer(t, root, clock, func(cfg *Config) {
		cfg.Factory.Lifecycle.Enabled = true
	})

	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/lifecycle/"+changeID, testToken)
	if status != http.StatusOK {
		t.Fatalf("lifecycle detail status = %d: %s", status, body)
	}
	var detail LifecycleDetailResponse
	decode(t, body, &detail)
	view := detail.Change
	if view.State != string(factory.LifecycleReview) || view.Stage != string(factory.StageActive) {
		t.Fatalf("state/stage = %q/%q", view.State, view.Stage)
	}
	if view.FinalRiskTier != "human-approval" || view.FinalRiskTierSource != "triage-enforced" || view.RequiredApprovals != 1 {
		t.Fatalf("risk = %q via %q required %d", view.FinalRiskTier, view.FinalRiskTierSource, view.RequiredApprovals)
	}
	states := map[string]int{}
	for _, approval := range view.Approvals {
		states[approval.State]++
		if approval.Current {
			t.Fatalf("approval %s presented as current: %+v", approval.ApprovalID, approval)
		}
	}
	if states["expired"] != 1 || states["stale"] != 1 {
		t.Fatalf("approval states = %v, want one expired and one stale", states)
	}
	if view.ApprovalSummary.State != "expired" || view.ApprovalSummary.Expired != 1 || view.ApprovalSummary.Stale != 1 || view.ApprovalSummary.Current != 0 {
		t.Fatalf("approval summary = %+v", view.ApprovalSummary)
	}
	if !view.DeadMan.Stuck || view.DeadMan.Kind != "approval" {
		t.Fatalf("dead-man = %+v, want a stuck approval", view.DeadMan)
	}
	if view.Deploy == nil || !view.Deploy.NotMeasured || view.Deploy.Recorded {
		t.Fatalf("deploy = %+v, want a not-measured deployment", view.Deploy)
	}
	if view.Merge != nil {
		t.Fatalf("merge = %+v, want no merge receipt", view.Merge)
	}
	var commands []string
	for _, action := range view.Actions {
		commands = append(commands, action.Command)
		if action.ID == "approve" || action.ID == "reject" || strings.Contains(action.Command, " approve") || strings.Contains(action.Command, " reject") {
			t.Fatalf("console rendered a lifecycle decision command: %+v", action)
		}
	}
	joined := strings.Join(commands, "\n")
	for _, want := range []string{"factory lifecycle reopen", "factory lifecycle cancel", "factory describe changes"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("rendered commands are missing %q: %s", want, joined)
		}
	}
	status, body, _ = request(t, server, http.MethodGet, "/api/v1/console/changes/"+changeID, testToken)
	if status != http.StatusOK {
		t.Fatalf("change detail status = %d: %s", status, body)
	}
	var changeDetail ChangeDetail
	decode(t, body, &changeDetail)
	if changeDetail.LifecycleDetail == nil || !changeDetail.LifecycleDetail.DeadMan.Stuck {
		t.Fatalf("change detail lifecycle projection = %+v", changeDetail.LifecycleDetail)
	}
}

func TestLifecycleDetailShowsMissingDeploymentReceiptAsNotMeasured(t *testing.T) {
	root, clock := buildFixtureStore(t)
	now := clock.current
	changeID := "change-merged"
	lifecycle := lifecycleTestLifecycle(factory.LifecycleMerged, now.Add(-10*time.Minute))
	mergedAt := now.Add(-20 * time.Minute)
	lifecycle.Merge = &factory.ChangeMerge{OperationID: "merge-0123456789abcdef", Commit: strings.Repeat("e", 40), Revision: strings.Repeat("d", 40), At: &mergedAt}
	lifecycleTestChange(t, root, factory.Change{
		ChangeID: changeID, Repository: "github.com/acme/api", RequestedRevision: strings.Repeat("d", 40),
		CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-10 * time.Minute), Lifecycle: &lifecycle,
	})
	server := newTestServer(t, root, clock, func(cfg *Config) {
		cfg.Factory.Lifecycle.Enabled = true
	})
	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/lifecycle/"+changeID, testToken)
	if status != http.StatusOK {
		t.Fatalf("lifecycle detail status = %d: %s", status, body)
	}
	var detail LifecycleDetailResponse
	decode(t, body, &detail)
	view := detail.Change
	if view.Merge == nil || !view.Merge.Recorded || view.Merge.Verified || view.Merge.Commit == "" {
		t.Fatalf("merge receipt = %+v", view.Merge)
	}
	if view.Deploy == nil || view.Deploy.Recorded || !view.Deploy.NotMeasured {
		t.Fatalf("deploy = %+v, want a recorded-as-missing deployment", view.Deploy)
	}
	if view.Deploy.Verified {
		t.Fatal("a missing deployment receipt was presented as verified")
	}
	found := false
	for _, warning := range detail.Warnings {
		if strings.Contains(warning, "No deployment receipt") && strings.Contains(warning, "not measured") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing deployment receipt produced no not-measured warning: %v", detail.Warnings)
	}
}

func writeLifecycleDeployRecord(t *testing.T, root, changeID, operationID, state string, createdAt time.Time) {
	t.Helper()
	writeJSONFile(t, filepath.Join(root, factory.ChangeDirName, "deploy", "receipts", changeID, operationID+".json"), map[string]any{
		"change_id": changeID, "stage": "deploy", "operation_id": operationID, "state": state,
		"attempts": 1, "target": map[string]any{"name": "production", "environment": "production"},
		"environment": "production", "revision": strings.Repeat("d", 40),
		"created_at": createdAt.Format(time.RFC3339), "updated_at": createdAt.Add(time.Minute).Format(time.RFC3339),
	})
}

func writeLifecycleRollbackRecord(t *testing.T, root, changeID, operationID, state string, createdAt time.Time) {
	t.Helper()
	writeJSONFile(t, filepath.Join(root, factory.ChangeDirName, "deploy", "rollbacks", changeID, operationID+".json"), map[string]any{
		"change_id": changeID, "stage": "deploy", "operation_id": operationID, "state": state,
		"attempts": 1, "failed_operation_id": "deploy-0123456789abcdef",
		"target":      map[string]any{"name": "production", "environment": "production"},
		"environment": "production", "created_at": createdAt.Format(time.RFC3339),
		"updated_at": createdAt.Add(time.Minute).Format(time.RFC3339),
	})
}

func TestRollbackSummaryAndOperationWithoutReceiptAreUnverified(t *testing.T) {
	root, clock := buildFixtureStore(t)
	server := &Server{root: root}
	lifecycle := lifecycleTestLifecycle(factory.LifecycleRolledBack, clock.current)
	const operation = "rollback-0123456789abcdef"
	lifecycle.Rollback = &factory.ChangeRollback{OperationID: operation}
	change := factory.Change{ChangeID: "change-rollback", Lifecycle: &lifecycle}
	for _, withRecord := range []bool{false, true} {
		if withRecord {
			writeLifecycleRollbackRecord(t, root, change.ChangeID, operation, factory.RollbackOperationVerified, clock.current)
		}
		_, rollback, _, _ := server.lifecycleDeployReceipts(change)
		if rollback == nil || !rollback.Recorded || rollback.Verified || rollback.Completed {
			t.Errorf("withRecord=%t incomplete rollback = %+v", withRecord, rollback)
		}
	}
}

func TestLifecycleDeadManCoversMergeDeployAndRollback(t *testing.T) {
	root, clock := buildFixtureStore(t)
	now := clock.current
	stuckAt := now.Add(-2 * time.Hour)

	mergeLifecycle := lifecycleTestLifecycle(factory.LifecycleMerging, stuckAt)
	lifecycleTestChange(t, root, factory.Change{ChangeID: "change-stuck-merge", Repository: "github.com/acme/merge", Lifecycle: &mergeLifecycle, UpdatedAt: stuckAt})
	deployLifecycle := lifecycleTestLifecycle(factory.LifecycleDeploying, stuckAt)
	lifecycleTestChange(t, root, factory.Change{ChangeID: "change-stuck-deploy", Repository: "github.com/acme/deploy", Lifecycle: &deployLifecycle, UpdatedAt: stuckAt})
	writeLifecycleDeployRecord(t, root, "change-stuck-deploy", "deploy-0123456789abcdef", "ambiguous", stuckAt)

	rollbackLifecycle := lifecycleTestLifecycle(factory.LifecycleReconciling, stuckAt)
	lifecycleTestChange(t, root, factory.Change{ChangeID: "change-stuck-rollback", Repository: "github.com/acme/rollback", Lifecycle: &rollbackLifecycle, UpdatedAt: stuckAt})
	writeLifecycleRollbackRecord(t, root, "change-stuck-rollback", "rollback-0123456789abcdef", "ambiguous", stuckAt)

	server := newTestServer(t, root, clock, func(cfg *Config) {
		cfg.Factory.Lifecycle.Enabled = true
	})
	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/lifecycle?stuck=true&window=all", testToken)
	if status != http.StatusOK {
		t.Fatalf("lifecycle list status = %d: %s", status, body)
	}
	var list LifecycleListResponse
	decode(t, body, &list)
	if list.Stuck != 3 || len(list.Changes) != 3 {
		t.Fatalf("stuck list = %d changes (stuck %d), want 3: %+v", len(list.Changes), list.Stuck, list.Changes)
	}
	kinds := map[string]string{}
	operations := map[string]string{}
	for _, view := range list.Changes {
		if !view.DeadMan.Stuck {
			t.Fatalf("change %s is not stuck: %+v", view.ChangeID, view.DeadMan)
		}
		kinds[view.ChangeID] = view.DeadMan.Kind
		if view.Deploy != nil {
			operations[view.ChangeID] = view.Deploy.OperationID
		}
		if view.Reconciliation.OperationID != "" {
			operations[view.ChangeID] = view.Reconciliation.OperationID
		}
	}
	if kinds["change-stuck-merge"] != "merge" || kinds["change-stuck-deploy"] != "deploy" || kinds["change-stuck-rollback"] != "rollback" {
		t.Fatalf("dead-man kinds = %v", kinds)
	}
	if operations["change-stuck-deploy"] != "deploy-0123456789abcdef" {
		t.Fatalf("deploy operation id = %q", operations["change-stuck-deploy"])
	}
	status, body, _ = request(t, server, http.MethodGet, "/api/v1/console/lifecycle/change-stuck-rollback", testToken)
	if status != http.StatusOK {
		t.Fatalf("rollback detail status = %d: %s", status, body)
	}
	var detail LifecycleDetailResponse
	decode(t, body, &detail)
	if !detail.Change.Reconciliation.Active || detail.Change.Reconciliation.Kind != "rollback" ||
		detail.Change.Reconciliation.OperationID != "rollback-0123456789abcdef" {
		t.Fatalf("reconciliation = %+v", detail.Change.Reconciliation)
	}
	found := false
	for _, action := range detail.Change.Actions {
		if action.ID == "reconcile" && action.Available && strings.Contains(action.Command, "rollback-0123456789abcdef") {
			found = true
		}
	}
	if !found {
		t.Fatalf("reconcile command does not name the operation: %+v", detail.Change.Actions)
	}
}

func TestLifecycleRecoveryCommandsRespectReceiptAndRollback(t *testing.T) {
	s := &Server{root: t.TempDir()}
	const op = "deploy-0123456789abcdef"
	view := LifecycleView{State: string(factory.LifecyclePostDeployVerify), Deploy: &LifecycleDeployReceipt{
		Recorded: true, OperationID: op, State: factory.DeployOperationVerified, Verified: true,
	}}
	check := func(id string, want bool, fragment string) {
		t.Helper()
		for _, action := range s.lifecycleCommands(factory.Change{ChangeID: "change-retry"}, view) {
			if action.ID == id {
				if action.Available != want || !strings.Contains(action.Command, fragment) {
					t.Errorf("action %+v, want available=%v and %q", action, want, fragment)
				}
				return
			}
		}
		t.Fatalf("missing action %s", id)
	}
	check("retry-deploy", true, "factory lifecycle retry-deploy change-retry --operation "+op+" --confirm")
	view.Deploy.Verified = false
	check("retry-deploy", false, op)
	view.Deploy.Verified = true
	view.Rollback = &LifecycleRollbackReceipt{Recorded: true, FailedOperationID: op}
	check("retry-deploy", false, op)
	dir := filepath.Join(s.root, factory.ChangeDirName, lifecycleDeployStore, "rollbacks", "change-retry")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rollback-0123456789abcdef.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	_, view.Rollback, _, _ = s.lifecycleDeployReceipts(factory.Change{ChangeID: "change-retry"})
	check("retry-deploy", false, op)
	view.Rollback = nil
	view.State = string(factory.LifecycleDeployed)
	s.cfg.Factory.Evidence.Enabled = true
	check("deploy", true, "factory lifecycle deploy")
}

// Even when a deploy receipt also exists, reconcile names the rollback operation.
func TestLifecycleReconcileCommandUsesTheRollbackOperation(t *testing.T) {
	root, clock := buildFixtureStore(t)
	now := clock.current
	const (
		changeID   = "change-reconcile-rollback"
		deployID   = "deploy-0123456789abcdef"
		rollbackID = "rollback-0123456789abcdef"
	)
	reconciling := lifecycleTestLifecycle(factory.LifecycleReconciling, now.Add(-time.Minute))
	lifecycleTestChange(t, root, factory.Change{
		ChangeID: changeID, Repository: "github.com/acme/rollback", Lifecycle: &reconciling, UpdatedAt: now.Add(-time.Minute),
	})
	// A deploy record is present too: the reconcile command must not let it
	// overwrite the rollback operation the change is actually reconciling.
	writeLifecycleDeployRecord(t, root, changeID, deployID, "failed", now.Add(-2*time.Minute))
	writeLifecycleRollbackRecord(t, root, changeID, rollbackID, "ambiguous", now.Add(-time.Minute))

	server := newTestServer(t, root, clock, func(cfg *Config) {
		cfg.Factory.Lifecycle.Enabled = true
	})
	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/lifecycle/"+changeID, testToken)
	if status != http.StatusOK {
		t.Fatalf("lifecycle detail status = %d: %s", status, body)
	}
	var detail LifecycleDetailResponse
	decode(t, body, &detail)
	if detail.Change.Reconciliation.Kind != "rollback" || detail.Change.Reconciliation.OperationID != rollbackID {
		t.Fatalf("reconciliation = %+v", detail.Change.Reconciliation)
	}
	found := false
	for _, action := range detail.Change.Actions {
		if action.ID != "reconcile" {
			continue
		}
		found = true
		if !action.Available {
			t.Fatalf("the reconcile action is unavailable: %+v", action)
		}
		if !strings.Contains(action.Command, "--kind rollback ") {
			t.Fatalf("reconcile command does not use --kind rollback: %q", action.Command)
		}
		if !strings.Contains(action.Command, rollbackID) {
			t.Fatalf("reconcile command does not name the rollback operation: %q", action.Command)
		}
		if strings.Contains(action.Command, deployID) {
			t.Fatalf("reconcile command names the deploy operation instead: %q", action.Command)
		}
	}
	if !found {
		t.Fatalf("no reconcile action: %+v", detail.Change.Actions)
	}
}

func TestLifecycleEvidenceViewReportsVerdictAndMissingBundle(t *testing.T) {
	root := t.TempDir()
	clock := &testClock{current: time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)}
	_, digest, publicKeyPath := writeConsoleChangeEvidence(t, root, "change-evidence", clock.current)
	now := clock.current
	lifecycle := lifecycleTestLifecycle(factory.LifecycleRejected, now.Add(-time.Minute))
	lifecycleTestChange(t, root, factory.Change{
		ChangeID: "change-no-evidence", Repository: "github.com/acme/api",
		CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Minute), Lifecycle: &lifecycle,
	})
	server := newTestServer(t, root, clock, func(cfg *Config) {
		cfg.Factory.Evidence.PublicKeyFiles = []string{publicKeyPath}
		cfg.Factory.Lifecycle.Enabled = true
	})
	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/lifecycle/change-evidence/evidence", testToken)
	if status != http.StatusOK {
		t.Fatalf("evidence view status = %d: %s", status, body)
	}
	var evidenceView LifecycleEvidenceDetailResponse
	decode(t, body, &evidenceView)
	if evidenceView.Evidence == nil || !evidenceView.Evidence.Verified || evidenceView.Evidence.BundleDigest != digest {
		t.Fatalf("evidence view = %+v", evidenceView.Evidence)
	}
	if evidenceView.VerifyCommand != "factory lifecycle verify-evidence change-evidence" {
		t.Fatalf("verify command = %q", evidenceView.VerifyCommand)
	}

	status, body, _ = request(t, server, http.MethodGet, "/api/v1/console/lifecycle/change-no-evidence/evidence", testToken)
	if status != http.StatusOK {
		t.Fatalf("missing evidence status = %d: %s", status, body)
	}
	var missing LifecycleEvidenceDetailResponse
	decode(t, body, &missing)
	if missing.Evidence != nil {
		t.Fatalf("missing bundle was not reported as missing: %+v", missing.Evidence)
	}
	if missing.VerifyCommand != "" {
		t.Fatalf("missing bundle rendered a verify command: %q", missing.VerifyCommand)
	}
	found := false
	for _, warning := range missing.Warnings {
		if strings.Contains(warning, "No signed evidence bundle") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing bundle warnings = %v", missing.Warnings)
	}
}

func TestLifecycleCommandsQuoteUnsafeChangeIDs(t *testing.T) {
	root, clock := buildFixtureStore(t)
	now := clock.current
	changeID := "change-$; echo owned"
	lifecycle := lifecycleTestLifecycle(factory.LifecycleReview, now)
	lifecycleTestChange(t, root, factory.Change{ChangeID: changeID, Repository: "github.com/acme/api", Lifecycle: &lifecycle, UpdatedAt: now})
	server := newTestServer(t, root, clock, func(cfg *Config) {
		cfg.Factory.Lifecycle.Enabled = true
	})
	status, body, _ := request(t, server, http.MethodGet, "/api/v1/console/lifecycle/"+urlPathEscape(changeID), testToken)
	if status != http.StatusOK {
		t.Fatalf("lifecycle detail status = %d: %s", status, body)
	}
	var detail LifecycleDetailResponse
	decode(t, body, &detail)
	found := false
	for _, action := range detail.Change.Actions {
		if action.ID == "cancel" {
			found = true
			if !strings.Contains(action.Command, `'change-$; echo owned'`) {
				t.Fatalf("unsafe change id was not shell-quoted: %q", action.Command)
			}
		}
	}
	if !found {
		t.Fatal("cancel command is missing")
	}
}

func TestLifecycleReadsCreateNoStoreDirectories(t *testing.T) {
	root, clock := buildFixtureStore(t)
	server := newTestServer(t, root, clock, func(cfg *Config) {
		cfg.Factory.Lifecycle.Enabled = true
	})
	for _, route := range []string{
		"/api/v1/console/lifecycle?window=all",
		"/api/v1/console/lifecycle/change-success",
		"/api/v1/console/lifecycle/change-success/evidence",
	} {
		status, body, _ := request(t, server, http.MethodGet, route, testToken)
		if status != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", route, status, body)
		}
	}
	for _, created := range []string{
		filepath.Join(root, factory.ChangeDirName, "deploy"),
		filepath.Join(root, factory.ChangeDirName, "merge"),
		filepath.Join(root, factory.ChangeDirName, "approvals"),
		filepath.Join(root, factory.ChangeDirName, "actions"),
	} {
		if _, err := os.Stat(created); err == nil {
			t.Fatalf("a console read created %s", created)
		}
	}
}
