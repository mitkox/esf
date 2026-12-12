package deploy

// Contract and negative tests for the generic HTTP deploy adapter.
//
// These tests encode the plans shipped-adapters contract:
//   - a 2xx dispatch response is never deployment success;
//   - completion requires an independent observation of the matching revision
//     and an advanced deployment generation plus healthy state;
//   - a lost or ambiguous mutation response is classified ambiguous and is
//     reconciled by operation id, never blindly retried;
//   - a rollback is dispatched only for the safe class and requires the prior
//     revision/generation baseline;
//   - no credential value reaches an error, a receipt or a serialized record.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testToken = "0123456789abcdef0123456789abcdef" // gitleaks:allow (fixed test credential)

	testTargetName = "staging-api"
	testEnv        = "staging"
)

var (
	testRevision      = strings.Repeat("a", 40)
	testPriorRevision = strings.Repeat("b", 40)
	otherRevision     = strings.Repeat("c", 40)

	testArtifactDigest = "sha256:" + strings.Repeat("1", 64)
	testEvidenceDigest = "sha256:" + strings.Repeat("2", 64)
	testPolicyDigest   = "sha256:" + strings.Repeat("3", 64)

	testClock = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
)

// ── Test helpers ────────────────────────────────────────────────────────────

// writeTokenFile writes an owner-only credential file the shared private-file
// reader accepts.
func writeTokenFile(t *testing.T, token string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "deploy.token")
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	return path
}

// baseHTTPConfig returns an enabled configuration with test-sized bounds.
func baseHTTPConfig(t *testing.T, endpoint, tokenFile string) HTTPConfig {
	t.Helper()
	return HTTPConfig{
		Enabled:          true,
		Endpoint:         endpoint,
		DeployPath:       "/deploy",
		StatusPath:       "/status",
		RollbackPath:     "/rollback",
		TokenFile:        tokenFile,
		RequestTimeout:   2 * time.Second,
		MaxAttempts:      3,
		RetryBaseBackoff: time.Millisecond,
		RetryMaxBackoff:  2 * time.Millisecond,
		MaxResponseBytes: 1 << 20,
		PollInterval:     time.Millisecond,
		PollTimeout:      2 * time.Second,
		Capabilities: Capabilities{
			IdempotencyKey:         true,
			OperationStatus:        true,
			PostDeployVerification: true,
			Rollback:               true,
		},
	}
}

func newTestDeployer(t *testing.T, cfg HTTPConfig) *HTTPDeployer {
	t.Helper()
	deployer, err := NewHTTP(cfg)
	if err != nil {
		t.Fatalf("NewHTTP: %v", err)
	}
	return deployer
}

func testTarget() Target {
	return Target{
		Name:            testTargetName,
		Environment:     testEnv,
		CompletionClass: CompletionDeployedAndVerified,
		RollbackClass:   RollbackSafe,
	}
}

func baseDeployRequest() DeployRequest {
	return DeployRequest{
		Target:         testTarget(),
		Revision:       testRevision,
		ArtifactDigest: testArtifactDigest,
		EvidenceDigest: testEvidenceDigest,
		Approver:       "alice",
		PolicyDigest:   testPolicyDigest,
		OperationID:    "deploy-0123456789abcdef",
		Prior:          DeploymentBaseline{Revision: testPriorRevision, Generation: 7},
		RollbackClass:  RollbackSafe,
		RequestedAt:    testClock,
	}
}

func baseRollbackRequest() RollbackRequest {
	return RollbackRequest{
		Target:            testTarget(),
		FailedOperationID: "deploy-0123456789abcdef",
		FailedRevision:    testRevision,
		FailedGeneration:  8,
		ArtifactDigest:    testArtifactDigest,
		EvidenceDigest:    testEvidenceDigest,
		PolicyDigest:      testPolicyDigest,
		OperationID:       "rollback-fedcba9876543210",
		Prior:             DeploymentBaseline{Revision: testPriorRevision, Generation: 7},
		RollbackClass:     RollbackSafe,
		Reason:            "post-deploy verification failed",
		RequestedAt:       testClock,
	}
}

func requireErrorIs(t *testing.T, err, want error) {
	t.Helper()
	if err == nil {
		t.Fatalf("got nil error, want %v", want)
	}
	if !errors.Is(err, want) {
		t.Fatalf("error %q does not match %v", err, want)
	}
}

func requireNoError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

// requireNoSecret fails when any rendered diagnostic leaks the credential.
func requireNoSecret(t *testing.T, secret string, values map[string]string) {
	t.Helper()
	for name, value := range values {
		if strings.Contains(value, secret) {
			t.Errorf("%s leaks the credential value", name)
		}
	}
}

// marshalText renders a value the way durable evidence would be written.
func marshalText(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(encoded)
}

// ── Fake deploy target ──────────────────────────────────────────────────────

// testDeployWire is the documented deploy request body.
type testDeployWire struct {
	OperationID     string    `json:"operation_id"`
	Target          string    `json:"target"`
	Environment     string    `json:"environment"`
	Revision        string    `json:"revision"`
	ArtifactDigest  string    `json:"artifact_digest"`
	EvidenceDigest  string    `json:"evidence_digest"`
	Approver        string    `json:"approver"`
	PolicyDigest    string    `json:"policy_digest"`
	PriorRevision   string    `json:"prior_revision"`
	PriorGeneration int64     `json:"prior_generation"`
	RollbackClass   string    `json:"rollback_class"`
	RequestedAt     time.Time `json:"requested_at"`
}

// testRollbackWire is the documented rollback request body.
type testRollbackWire struct {
	OperationID       string    `json:"operation_id"`
	Target            string    `json:"target"`
	Environment       string    `json:"environment"`
	Revision          string    `json:"revision"`
	Generation        int64     `json:"generation"`
	FailedOperationID string    `json:"failed_operation_id"`
	FailedRevision    string    `json:"failed_revision"`
	FailedGeneration  int64     `json:"failed_generation"`
	ArtifactDigest    string    `json:"artifact_digest"`
	EvidenceDigest    string    `json:"evidence_digest"`
	PolicyDigest      string    `json:"policy_digest"`
	RollbackClass     string    `json:"rollback_class"`
	Reason            string    `json:"reason"`
	RequestedAt       time.Time `json:"requested_at"`
}

// fakeOp is one operation the fake target has recorded.
type fakeOp struct {
	OperationID  string
	Kind         string // deploy or rollback
	ExternalID   string
	State        OperationState
	Revision     string
	Generation   int64
	Health       Health
	FailureClass string
	Detail       string
}

// mutationResponse scripts one deploy or rollback dispatch response.
type mutationResponse struct {
	code       int // 0 means 200
	body       string
	hijack     bool
	sleep      time.Duration
	noEffect   bool
	externalID string
}

// statusResponse scripts one operation (or current-state) status response.
type statusResponse struct {
	code         int // 0 means 200
	body         string
	notFound     bool
	sleep        time.Duration
	repeat       bool
	state        OperationState
	revision     *string
	generation   *int64
	health       Health
	failureClass string
	detail       string
}

// fakeTarget is a stateful, idempotent deploy endpoint for adapter tests.
//
// Default behavior per operation id: the first deploy dispatch records one
// effect and moves the target to the requested revision at prior+1 generation;
// the first rollback dispatch restores the requested prior revision and
// generation. A repeated dispatch with the same operation id returns the
// already-recorded external deploy id and applies no second effect.
type fakeTarget struct {
	t     *testing.T
	token string

	mu                sync.Mutex
	currentRevision   string
	currentGeneration int64
	currentHealth     Health
	ops               map[string]*fakeOp
	deployScript      []mutationResponse
	rollbackScript    []mutationResponse
	statusScript      []statusResponse
	currentScript     []statusResponse

	deployCalls   int
	rollbackCalls int
	opStatusCalls int
	currentCalls  int
	effects       int

	lastDeploy         testDeployWire
	lastRollback       testRollbackWire
	lastDeployHeader   http.Header
	lastRollbackHeader http.Header
}

func newFakeTarget(t *testing.T, baselineRevision string, baselineGeneration int64) *fakeTarget {
	t.Helper()
	return &fakeTarget{
		t:                 t,
		token:             testToken,
		currentRevision:   baselineRevision,
		currentGeneration: baselineGeneration,
		currentHealth:     HealthHealthy,
		ops:               map[string]*fakeOp{},
	}
}

func (f *fakeTarget) server() *httptest.Server {
	f.t.Helper()
	server := httptest.NewServer(f.handler())
	f.t.Cleanup(server.Close)
	return server
}

func (f *fakeTarget) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/deploy":
			f.handleDeploy(w, r)
		case "/rollback":
			f.handleRollback(w, r)
		case "/status":
			f.handleStatus(w, r)
		default:
			f.t.Errorf("unexpected request path %q", r.URL.Path)
			http.NotFound(w, r)
		}
	}
}

func shortHash(value string) string {
	if len(value) <= 8 {
		return value
	}
	return value[len(value)-8:]
}

func (f *fakeTarget) handleDeploy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var request testDeployWire
	_ = json.Unmarshal(body, &request)

	f.mu.Lock()
	f.deployCalls++
	f.lastDeploy = request
	f.lastDeployHeader = r.Header.Clone()
	script := takeMutation(&f.deployScript)
	accepted := script.code == 0 || (script.code >= 200 && script.code < 300)
	var externalID string
	if !script.noEffect && accepted {
		if existing := f.ops[request.OperationID]; existing != nil {
			externalID = existing.ExternalID
		} else {
			externalID = script.externalID
			if externalID == "" {
				externalID = "ext-deploy-" + shortHash(request.OperationID)
			}
			f.ops[request.OperationID] = &fakeOp{
				OperationID: request.OperationID,
				Kind:        "deploy",
				ExternalID:  externalID,
				State:       OperationSucceeded,
				Revision:    request.Revision,
				Generation:  request.PriorGeneration + 1,
				Health:      HealthHealthy,
			}
			f.currentRevision = request.Revision
			f.currentGeneration = request.PriorGeneration + 1
			f.currentHealth = HealthHealthy
			f.effects++
		}
	}
	f.mu.Unlock()

	if script.sleep > 0 {
		time.Sleep(script.sleep)
	}
	if script.hijack {
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			f.t.Errorf("response writer does not support hijacking")
			return
		}
		connection, _, err := hijacker.Hijack()
		if err == nil {
			_ = connection.Close()
		}
		return
	}
	status := script.code
	if status == 0 {
		status = http.StatusOK
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if script.body != "" {
		_, _ = io.WriteString(w, script.body)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"external_deploy_id": externalID})
}

func (f *fakeTarget) handleRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var request testRollbackWire
	_ = json.Unmarshal(body, &request)

	f.mu.Lock()
	f.rollbackCalls++
	f.lastRollback = request
	f.lastRollbackHeader = r.Header.Clone()
	script := takeMutation(&f.rollbackScript)
	accepted := script.code == 0 || (script.code >= 200 && script.code < 300)
	var externalID string
	if !script.noEffect && accepted {
		if existing := f.ops[request.OperationID]; existing != nil {
			externalID = existing.ExternalID
		} else {
			externalID = script.externalID
			if externalID == "" {
				externalID = "ext-rollback-" + shortHash(request.OperationID)
			}
			f.ops[request.OperationID] = &fakeOp{
				OperationID: request.OperationID,
				Kind:        "rollback",
				ExternalID:  externalID,
				State:       OperationSucceeded,
				Revision:    request.Revision,
				Generation:  request.Generation,
				Health:      HealthHealthy,
			}
			f.currentRevision = request.Revision
			f.currentGeneration = request.Generation
			f.currentHealth = HealthHealthy
			f.effects++
		}
	}
	f.mu.Unlock()

	if script.sleep > 0 {
		time.Sleep(script.sleep)
	}
	if script.hijack {
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			f.t.Errorf("response writer does not support hijacking")
			return
		}
		connection, _, err := hijacker.Hijack()
		if err == nil {
			_ = connection.Close()
		}
		return
	}
	status := script.code
	if status == 0 {
		status = http.StatusOK
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if script.body != "" {
		_, _ = io.WriteString(w, script.body)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"external_deploy_id": externalID})
}

func takeMutation(script *[]mutationResponse) mutationResponse {
	if len(*script) == 0 {
		return mutationResponse{}
	}
	next := (*script)[0]
	*script = (*script)[1:]
	return next
}

func takeStatus(script *[]statusResponse) statusResponse {
	if len(*script) == 0 {
		return statusResponse{}
	}
	if (*script)[0].repeat {
		return (*script)[0]
	}
	next := (*script)[0]
	*script = (*script)[1:]
	return next
}

func (f *fakeTarget) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	operationID := r.URL.Query().Get("operation_id")

	f.mu.Lock()
	var (
		statusCode   int
		exists       bool
		state        = OperationSucceeded
		revision     = f.currentRevision
		generation   = f.currentGeneration
		health       = f.currentHealth
		failureClass string
		detail       string
		externalID   string
	)
	var script statusResponse
	if operationID == "" {
		f.currentCalls++
		script = takeStatus(&f.currentScript)
	} else {
		f.opStatusCalls++
		if operation, ok := f.ops[operationID]; ok {
			exists = true
			script = takeStatus(&f.statusScript)
			state = operation.State
			if operation.Revision != "" {
				revision = operation.Revision
			}
			generation = operation.Generation
			health = operation.Health
			failureClass = operation.FailureClass
			detail = operation.Detail
			externalID = operation.ExternalID
		}
	}
	f.mu.Unlock()

	if operationID != "" && !exists {
		http.NotFound(w, r)
		return
	}
	statusCode = script.code
	if statusCode == 0 {
		statusCode = http.StatusOK
	}
	if script.notFound {
		statusCode = http.StatusNotFound
	}
	if script.state != "" {
		state = script.state
	}
	if script.revision != nil {
		revision = *script.revision
	}
	if script.generation != nil {
		generation = *script.generation
	}
	if script.health != "" {
		health = script.health
	}
	if script.failureClass != "" {
		failureClass = script.failureClass
	}
	if script.detail != "" {
		detail = script.detail
	}
	if script.sleep > 0 {
		time.Sleep(script.sleep)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	if script.body != "" {
		_, _ = io.WriteString(w, script.body)
		return
	}
	response := map[string]any{
		"revision":    revision,
		"generation":  generation,
		"health":      string(health),
		"observed_at": testClock.Format(time.RFC3339Nano),
	}
	if operationID != "" {
		response["operation_id"] = operationID
		response["state"] = string(state)
		response["external_deploy_id"] = externalID
	}
	if failureClass != "" {
		response["failure_class"] = failureClass
	}
	if detail != "" {
		response["detail"] = detail
	}
	_ = json.NewEncoder(w).Encode(response)
}

// ── Construction and configuration ──────────────────────────────────────────

func TestNewHTTPConfigValidation(t *testing.T) {
	tokenFile := writeTokenFile(t, testToken)
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(server.Close)

	worldReadable := filepath.Join(t.TempDir(), "insecure.token")
	if err := os.WriteFile(worldReadable, []byte(testToken), 0o644); err != nil {
		t.Fatalf("write insecure token: %v", err)
	}
	emptyToken := filepath.Join(t.TempDir(), "empty.token")
	if err := os.WriteFile(emptyToken, nil, 0o600); err != nil {
		t.Fatalf("write empty token: %v", err)
	}

	good := baseHTTPConfig(t, server.URL, tokenFile)

	tests := []struct {
		name    string
		mutate  func(*HTTPConfig)
		wantErr string
	}{
		{name: "valid", mutate: func(*HTTPConfig) {}},
		{name: "disabled reads nothing", mutate: func(c *HTTPConfig) {
			*c = HTTPConfig{Enabled: false}
		}},
		{name: "missing endpoint", mutate: func(c *HTTPConfig) { c.Endpoint = "" }, wantErr: "endpoint"},
		{name: "non-loopback plaintext", mutate: func(c *HTTPConfig) { c.Endpoint = "http://example.com" }, wantErr: "https"},
		{name: "endpoint userinfo", mutate: func(c *HTTPConfig) { c.Endpoint = "https://user:pass@example.com" }, wantErr: "userinfo"},
		{name: "endpoint query", mutate: func(c *HTTPConfig) { c.Endpoint = "https://example.com/base?x=1" }, wantErr: "query"},
		{name: "relative token file", mutate: func(c *HTTPConfig) { c.TokenFile = "deploy.token" }, wantErr: "absolute"},
		{name: "missing token file", mutate: func(c *HTTPConfig) {
			c.TokenFile = filepath.Join(t.TempDir(), "absent.token")
		}, wantErr: "no such file"},
		{name: "world-readable token", mutate: func(c *HTTPConfig) { c.TokenFile = worldReadable }, wantErr: "readable outside its owner"},
		{name: "empty token", mutate: func(c *HTTPConfig) { c.TokenFile = emptyToken }, wantErr: "empty"},
		{name: "missing idempotency capability", mutate: func(c *HTTPConfig) { c.Capabilities.IdempotencyKey = false }, wantErr: "idempotency_key"},
		{name: "missing operation status capability", mutate: func(c *HTTPConfig) { c.Capabilities.OperationStatus = false }, wantErr: "operation_status"},
		{name: "missing verification capability", mutate: func(c *HTTPConfig) { c.Capabilities.PostDeployVerification = false }, wantErr: "post_deploy_verification"},
		{name: "rollback capability without path", mutate: func(c *HTTPConfig) { c.RollbackPath = "" }, wantErr: "rollback_path"},
		{name: "rollback path without capability", mutate: func(c *HTTPConfig) { c.Capabilities.Rollback = false }, wantErr: "capabilities.rollback"},
		{name: "unbounded deploy path", mutate: func(c *HTTPConfig) { c.DeployPath = "deploy" }, wantErr: "start with"},
		{name: "status path query", mutate: func(c *HTTPConfig) { c.StatusPath = "/status?x=1" }, wantErr: "query"},
		{name: "path traversal", mutate: func(c *HTTPConfig) { c.StatusPath = "/status/../admin" }, wantErr: "path"},
		{name: "missing deploy path", mutate: func(c *HTTPConfig) { c.DeployPath = "" }, wantErr: "deploy_path"},
		{name: "negative timeout", mutate: func(c *HTTPConfig) { c.RequestTimeout = -time.Second }, wantErr: "timeout"},
		{name: "unbounded attempts", mutate: func(c *HTTPConfig) { c.MaxAttempts = 99 }, wantErr: "attempts"},
		{name: "negative response cap", mutate: func(c *HTTPConfig) { c.MaxResponseBytes = -1 }, wantErr: "response"},
		{name: "poll timeout before interval", mutate: func(c *HTTPConfig) {
			c.PollInterval = time.Second
			c.PollTimeout = 10 * time.Millisecond
		}, wantErr: "poll"},
		{name: "header with colon", mutate: func(c *HTTPConfig) { c.AuthHeader = "Bad: Header" }, wantErr: "header"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := good
			test.mutate(&cfg)
			err := cfg.Validate()
			if test.wantErr == "" {
				requireNoError(t, err)
				return
			}
			if err == nil {
				t.Fatalf("Validate() = nil, want error containing %q", test.wantErr)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(test.wantErr)) {
				t.Fatalf("Validate() error = %q, want containing %q", err, test.wantErr)
			}
		})
	}
}

func TestNewHTTPDisabledFailsClosed(t *testing.T) {
	deployer, err := NewHTTP(HTTPConfig{Enabled: false})
	if err != nil {
		t.Fatalf("NewHTTP disabled: %v", err)
	}
	if got := deployer.Name(); got != ProviderHTTP {
		t.Fatalf("Name() = %q, want %q", got, ProviderHTTP)
	}
	if got := deployer.Capabilities(); (Capabilities{}) != got {
		t.Fatalf("Capabilities() = %+v, want none", got)
	}
	ctx := context.Background()
	if _, err := deployer.Deploy(ctx, baseDeployRequest()); !errors.Is(err, ErrCapabilityUnavailable) {
		t.Fatalf("Deploy error = %v, want ErrCapabilityUnavailable", err)
	}
	if _, err := deployer.Status(ctx, StatusQuery{Target: testTarget(), OperationID: "deploy-1"}); !errors.Is(err, ErrCapabilityUnavailable) {
		t.Fatalf("Status error = %v, want ErrCapabilityUnavailable", err)
	}
	if _, err := deployer.Rollback(ctx, baseRollbackRequest()); !errors.Is(err, ErrCapabilityUnavailable) {
		t.Fatalf("Rollback error = %v, want ErrCapabilityUnavailable", err)
	}
}

func TestRollbackCapabilitySelfCheck(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	server := fake.server()
	cfg := baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken))
	cfg.Capabilities.Rollback = false
	cfg.RollbackPath = ""
	deployer := newTestDeployer(t, cfg)

	if _, err := deployer.Rollback(context.Background(), baseRollbackRequest()); !errors.Is(err, ErrCapabilityUnavailable) {
		t.Fatalf("Rollback error = %v, want ErrCapabilityUnavailable", err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.rollbackCalls != 0 {
		t.Fatalf("rollback calls = %d, want 0", fake.rollbackCalls)
	}
}

// ── Deploy success and observation binding ──────────────────────────────────

func TestDeploySuccessRequiresObservedVerification(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	// The dispatch body asserts success fields the adapter must ignore; only
	// external_deploy_id may be read from it.
	fake.deployScript = []mutationResponse{{
		externalID: "ext-body",
		body: `{"external_deploy_id":"ext-body","status":"deployed","health":"healthy",` +
			`"revision":"` + otherRevision + `","generation":999}`,
	}}
	// The first independent status read is pending; the second observes the
	// matching deployment.
	fake.statusScript = []statusResponse{{state: OperationPending}}
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))

	request := baseDeployRequest()
	receipt, err := deployer.Deploy(context.Background(), request)
	requireNoError(t, err)

	if receipt.Status != StatusDeployed {
		t.Fatalf("receipt status = %q, want %q", receipt.Status, StatusDeployed)
	}
	if receipt.Completion != CompletionDeployedAndVerified {
		t.Fatalf("completion = %q, want %q", receipt.Completion, CompletionDeployedAndVerified)
	}
	wantObservedRevision := testRevision
	wantObservedGeneration := int64(8)
	if receipt.ObservedRevision != wantObservedRevision || receipt.ObservedGeneration != wantObservedGeneration {
		t.Fatalf("observed = (%q,%d), want (%q,%d)",
			receipt.ObservedRevision, receipt.ObservedGeneration, wantObservedRevision, wantObservedGeneration)
	}
	if receipt.ObservedHealth != HealthHealthy {
		t.Fatalf("observed health = %q, want healthy", receipt.ObservedHealth)
	}
	if receipt.ExternalDeployID != "ext-body" {
		t.Fatalf("external deploy id = %q, want ext-body", receipt.ExternalDeployID)
	}
	if receipt.PriorRevision != testPriorRevision || receipt.PriorGeneration != 7 {
		t.Fatalf("prior baseline = (%q,%d), want (%q,7)", receipt.PriorRevision, receipt.PriorGeneration, testPriorRevision)
	}
	if receipt.Revision != testRevision || receipt.ArtifactDigest != testArtifactDigest ||
		receipt.EvidenceDigest != testEvidenceDigest || receipt.PolicyDigest != testPolicyDigest {
		t.Fatalf("receipt does not bind the dispatched request: %+v", receipt)
	}
	if receipt.FailureClass != "" {
		t.Fatalf("failure class = %q, want empty for a verified deployment", receipt.FailureClass)
	}
	if err := receipt.Validate(); err != nil {
		t.Fatalf("receipt.Validate: %v", err)
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.deployCalls != 1 {
		t.Fatalf("deploy calls = %d, want 1", fake.deployCalls)
	}
	if fake.opStatusCalls < 2 {
		t.Fatalf("status calls = %d, want at least 2 (pending then deployed)", fake.opStatusCalls)
	}
	if fake.lastDeployHeader.Get("Idempotency-Key") != request.OperationID {
		t.Fatalf("Idempotency-Key = %q, want %q",
			fake.lastDeployHeader.Get("Idempotency-Key"), request.OperationID)
	}
	if fake.lastDeployHeader.Get("Authorization") != "Bearer "+testToken {
		t.Fatalf("Authorization header does not carry the operator token")
	}
	if fake.lastDeploy.Revision != request.Revision ||
		fake.lastDeploy.PriorRevision != request.Prior.Revision ||
		fake.lastDeploy.PriorGeneration != request.Prior.Generation ||
		fake.lastDeploy.ArtifactDigest != request.ArtifactDigest ||
		fake.lastDeploy.EvidenceDigest != request.EvidenceDigest ||
		fake.lastDeploy.PolicyDigest != request.PolicyDigest ||
		fake.lastDeploy.Approver != request.Approver ||
		fake.lastDeploy.RollbackClass != string(request.RollbackClass) ||
		fake.lastDeploy.Target != request.Target.Name ||
		fake.lastDeploy.Environment != request.Target.Environment {
		t.Fatalf("dispatch body does not carry the full binding: %+v", fake.lastDeploy)
	}
}

func TestDeploy2xxMismatchedRevisionIsNotSuccess(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	fake.statusScript = []statusResponse{{state: OperationSucceeded, revision: &otherRevision}}
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))

	receipt, err := deployer.Deploy(context.Background(), baseDeployRequest())
	requireErrorIs(t, err, ErrDeploymentMismatch)
	if receipt.Status != StatusMismatch {
		t.Fatalf("receipt status = %q, want %q", receipt.Status, StatusMismatch)
	}
	if receipt.Completion != "" {
		t.Fatalf("completion = %q, want empty", receipt.Completion)
	}
	if receipt.ObservedRevision != otherRevision {
		t.Fatalf("observed revision = %q, want the mismatched provider value %q", receipt.ObservedRevision, otherRevision)
	}
	if receipt.FailureClass != FailureObservedMismatch {
		t.Fatalf("failure class = %q, want %q", receipt.FailureClass, FailureObservedMismatch)
	}
	if err := receipt.Validate(); err != nil {
		t.Fatalf("receipt.Validate: %v", err)
	}
}

func TestDeploy2xxStaleGenerationIsNotSuccess(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	priorGeneration := int64(7)
	fake.statusScript = []statusResponse{{state: OperationSucceeded, generation: &priorGeneration}}
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))

	receipt, err := deployer.Deploy(context.Background(), baseDeployRequest())
	requireErrorIs(t, err, ErrDeploymentMismatch)
	if receipt.Status != StatusMismatch {
		t.Fatalf("receipt status = %q, want %q", receipt.Status, StatusMismatch)
	}
	if receipt.ObservedGeneration != priorGeneration {
		t.Fatalf("observed generation = %d, want %d", receipt.ObservedGeneration, priorGeneration)
	}
}

func TestDeployUnhealthyObservationIsNotSuccess(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	fake.statusScript = []statusResponse{{state: OperationSucceeded, health: HealthUnhealthy}}
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))

	receipt, err := deployer.Deploy(context.Background(), baseDeployRequest())
	requireErrorIs(t, err, ErrPostDeployUnhealthy)
	if receipt.Status != StatusUnhealthy {
		t.Fatalf("receipt status = %q, want %q", receipt.Status, StatusUnhealthy)
	}
	if receipt.Completion != "" {
		t.Fatalf("completion = %q, want empty", receipt.Completion)
	}
	if receipt.FailureClass != FailurePostDeployUnhealthy {
		t.Fatalf("failure class = %q, want %q", receipt.FailureClass, FailurePostDeployUnhealthy)
	}
}

func TestDeployUnknownHealthIsNotSuccess(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	fake.statusScript = []statusResponse{{state: OperationSucceeded, health: HealthUnknown}}
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))

	receipt, err := deployer.Deploy(context.Background(), baseDeployRequest())
	requireErrorIs(t, err, ErrPostDeployUnhealthy)
	if receipt.Status != StatusUnhealthy {
		t.Fatalf("receipt status = %q, want %q", receipt.Status, StatusUnhealthy)
	}
}

// ── Pending and failure status ──────────────────────────────────────────────

func TestDeployPendingThenFailed(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	fake.statusScript = []statusResponse{
		{state: OperationPending},
		{state: OperationFailed, failureClass: "migration-error"},
	}
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))

	receipt, err := deployer.Deploy(context.Background(), baseDeployRequest())
	requireErrorIs(t, err, ErrDeploymentFailed)
	if receipt.Status != StatusFailed {
		t.Fatalf("receipt status = %q, want %q", receipt.Status, StatusFailed)
	}
	if receipt.Completion != "" {
		t.Fatalf("completion = %q, want empty", receipt.Completion)
	}
	if receipt.FailureClass != "migration-error" {
		t.Fatalf("failure class = %q, want migration-error", receipt.FailureClass)
	}
	if err := receipt.Validate(); err != nil {
		t.Fatalf("receipt.Validate: %v", err)
	}
}

func TestDeployPendingTimesOutWithoutSuccess(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	fake.statusScript = []statusResponse{{state: OperationPending, repeat: true}}
	server := fake.server()
	cfg := baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken))
	cfg.PollInterval = time.Millisecond
	cfg.PollTimeout = 20 * time.Millisecond
	deployer := newTestDeployer(t, cfg)

	receipt, err := deployer.Deploy(context.Background(), baseDeployRequest())
	requireErrorIs(t, err, ErrStatusPending)
	if receipt.Status != StatusPending {
		t.Fatalf("receipt status = %q, want %q", receipt.Status, StatusPending)
	}
	if receipt.Completion != "" {
		t.Fatalf("completion = %q, want empty", receipt.Completion)
	}
}

func TestDeployUnrecordedOperationIsPendingNotSuccess(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	// The target accepts the dispatch (2xx) but records no operation, so the
	// independent status read can never confirm completion.
	fake.deployScript = []mutationResponse{{noEffect: true}}
	server := fake.server()
	cfg := baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken))
	cfg.PollTimeout = 20 * time.Millisecond
	deployer := newTestDeployer(t, cfg)

	receipt, err := deployer.Deploy(context.Background(), baseDeployRequest())
	requireErrorIs(t, err, ErrStatusPending)
	if receipt.Status != StatusPending {
		t.Fatalf("receipt status = %q, want %q", receipt.Status, StatusPending)
	}
}

// ── Idempotency, ambiguity and reconciliation ───────────────────────────────

func TestDeployIdempotentReplayConvergesOnOneEffect(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))
	request := baseDeployRequest()

	first, err := deployer.Deploy(context.Background(), request)
	requireNoError(t, err)
	second, err := deployer.Deploy(context.Background(), request)
	requireNoError(t, err)

	if second.Reconciled != true {
		t.Fatalf("replayed receipt reconciled = false, want true (read back by operation id)")
	}
	if first.ObservedRevision != second.ObservedRevision || first.ObservedGeneration != second.ObservedGeneration ||
		first.ExternalDeployID != second.ExternalDeployID {
		t.Fatalf("replay receipt = (%q,%d,%q), want (%q,%d,%q)",
			second.ObservedRevision, second.ObservedGeneration, second.ExternalDeployID,
			first.ObservedRevision, first.ObservedGeneration, first.ExternalDeployID)
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.deployCalls != 1 {
		t.Fatalf("deploy calls = %d, want 1 (replay must converge, not dispatch again)", fake.deployCalls)
	}
	if fake.effects != 1 {
		t.Fatalf("effects = %d, want 1", fake.effects)
	}
}

func TestDeployLostResponseIsAmbiguousAndReconcilable(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	// The target records the deploy, then the connection drops before a
	// response reaches the adapter: the effect is unknown to the caller.
	fake.deployScript = []mutationResponse{{hijack: true}}
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))
	request := baseDeployRequest()

	receipt, err := deployer.Deploy(context.Background(), request)
	requireErrorIs(t, err, ErrAmbiguous)
	if receipt.Status != StatusAmbiguous {
		t.Fatalf("receipt status = %q, want %q", receipt.Status, StatusAmbiguous)
	}
	if receipt.Completion != "" {
		t.Fatalf("completion = %q, want empty", receipt.Completion)
	}
	if receipt.OperationID != request.OperationID {
		t.Fatalf("ambiguous receipt operation id = %q, want %q", receipt.OperationID, request.OperationID)
	}
	if receipt.FailureClass != FailureAmbiguous {
		t.Fatalf("failure class = %q, want %q", receipt.FailureClass, FailureAmbiguous)
	}
	amb := &AmbiguousError{}
	if !errors.As(err, &amb) {
		t.Fatalf("error %v is not an AmbiguousError", err)
	}
	if amb.OperationID != request.OperationID || amb.Kind != OperationDeploy {
		t.Fatalf("ambiguous error = %+v, want deploy operation %q", amb, request.OperationID)
	}
	if err := receipt.Validate(); err != nil {
		t.Fatalf("receipt.Validate: %v", err)
	}

	fake.mu.Lock()
	dispatchCount := fake.deployCalls
	effectCount := fake.effects
	fake.mu.Unlock()
	if dispatchCount != 1 {
		t.Fatalf("deploy dispatches = %d, want 1 (ambiguous mutations are never retried)", dispatchCount)
	}
	if effectCount != 1 {
		t.Fatalf("effects = %d, want 1", effectCount)
	}

	// Reconciliation: the status read observes the accepted deployment.
	observation, err := deployer.Status(context.Background(), StatusQuery{
		Target:      request.Target,
		OperationID: request.OperationID,
	})
	requireNoError(t, err)
	if err := VerifyDeployment(deployer.Capabilities(), request, observation); err != nil {
		t.Fatalf("VerifyDeployment after reconciliation: %v", err)
	}

	// A later duplicate event returns the reconciled receipt without a second
	// dispatch.
	reconciled, err := deployer.Deploy(context.Background(), request)
	requireNoError(t, err)
	if !reconciled.Reconciled {
		t.Fatalf("replayed receipt reconciled = false, want true")
	}
	if reconciled.Status != StatusDeployed {
		t.Fatalf("replayed receipt status = %q, want deployed", reconciled.Status)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.deployCalls != 1 {
		t.Fatalf("deploy dispatches = %d, want 1 after replay", fake.deployCalls)
	}
}

func TestDeployServerErrorRetriedThenAmbiguous(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	fake.deployScript = []mutationResponse{
		{code: http.StatusServiceUnavailable, body: "busy", noEffect: true},
		{code: http.StatusServiceUnavailable, body: "busy", noEffect: true},
	}
	server := fake.server()
	cfg := baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken))
	cfg.MaxAttempts = 2
	deployer := newTestDeployer(t, cfg)

	receipt, err := deployer.Deploy(context.Background(), baseDeployRequest())
	requireErrorIs(t, err, ErrAmbiguous)
	if receipt.Status != StatusAmbiguous {
		t.Fatalf("receipt status = %q, want %q", receipt.Status, StatusAmbiguous)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.deployCalls != 2 {
		t.Fatalf("deploy attempts = %d, want 2", fake.deployCalls)
	}
}

func TestDeploy429RetriedThenSucceeds(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	fake.deployScript = []mutationResponse{
		{code: http.StatusTooManyRequests, noEffect: true},
		{code: http.StatusServiceUnavailable, noEffect: true},
	}
	server := fake.server()
	cfg := baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken))
	cfg.MaxAttempts = 3
	deployer := newTestDeployer(t, cfg)

	receipt, err := deployer.Deploy(context.Background(), baseDeployRequest())
	requireNoError(t, err)
	if receipt.Status != StatusDeployed {
		t.Fatalf("receipt status = %q, want deployed", receipt.Status)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.deployCalls != 3 {
		t.Fatalf("deploy attempts = %d, want 3", fake.deployCalls)
	}
	if fake.effects != 1 {
		t.Fatalf("effects = %d, want 1", fake.effects)
	}
}

func TestDeployTimeoutIsAmbiguous(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	fake.deployScript = []mutationResponse{{sleep: 500 * time.Millisecond}}
	server := fake.server()
	cfg := baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken))
	cfg.RequestTimeout = 30 * time.Millisecond
	deployer := newTestDeployer(t, cfg)

	receipt, err := deployer.Deploy(context.Background(), baseDeployRequest())
	requireErrorIs(t, err, ErrAmbiguous)
	requireErrorIs(t, err, ErrTimeout)
	if receipt.Status != StatusAmbiguous {
		t.Fatalf("receipt status = %q, want %q", receipt.Status, StatusAmbiguous)
	}
}

func TestDeployStatusReadTimeoutIsNotSuccess(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	// The dispatch is accepted, but the independent observation never answers
	// inside the request timeout. An unobservable deployment is a bounded
	// blocked state, never success.
	fake.statusScript = []statusResponse{{sleep: 300 * time.Millisecond, repeat: true}}
	server := fake.server()
	cfg := baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken))
	cfg.RequestTimeout = 30 * time.Millisecond
	cfg.MaxAttempts = 1
	cfg.PollTimeout = 80 * time.Millisecond
	deployer := newTestDeployer(t, cfg)

	receipt, err := deployer.Deploy(context.Background(), baseDeployRequest())
	requireErrorIs(t, err, ErrVerificationUnavailable)
	requireErrorIs(t, err, ErrTimeout)
	if receipt.Status != StatusUnverified {
		t.Fatalf("receipt status = %q, want %q", receipt.Status, StatusUnverified)
	}
	if receipt.Completion != "" {
		t.Fatalf("completion = %q, want empty", receipt.Completion)
	}
	if receipt.FailureClass != FailureTimeout {
		t.Fatalf("failure class = %q, want %q", receipt.FailureClass, FailureTimeout)
	}
}

func TestDeployUnauthorizedDoesNotRetry(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	fake.deployScript = []mutationResponse{{
		code: http.StatusUnauthorized,
		body: `{"error":"bad token: ` + testToken + `"}`,
	}}
	server := fake.server()
	cfg := baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken))
	deployer := newTestDeployer(t, cfg)

	receipt, err := deployer.Deploy(context.Background(), baseDeployRequest())
	requireErrorIs(t, err, ErrUnauthorized)
	if receipt.Status != StatusFailed {
		t.Fatalf("receipt status = %q, want %q", receipt.Status, StatusFailed)
	}
	requireNoSecret(t, testToken, map[string]string{
		"error":          err.Error(),
		"receipt json":   marshalText(t, receipt),
		"deployer fmt":   fmt.Sprintf("%v", deployer),
		"deployer gofmt": fmt.Sprintf("%#v", deployer),
	})
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.deployCalls != 1 {
		t.Fatalf("deploy attempts = %d, want 1 (401 is definitive)", fake.deployCalls)
	}
}

func TestDeployRefusedIsDefinitive(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	fake.deployScript = []mutationResponse{{
		code: http.StatusUnprocessableEntity,
		body: `{"error":"unknown environment"}`,
	}}
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))

	receipt, err := deployer.Deploy(context.Background(), baseDeployRequest())
	requireErrorIs(t, err, ErrRefused)
	if receipt.Status != StatusFailed {
		t.Fatalf("receipt status = %q, want failed", receipt.Status)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.deployCalls != 1 {
		t.Fatalf("deploy attempts = %d, want 1", fake.deployCalls)
	}
}

func TestRedirectIsRefused(t *testing.T) {
	var redirectedHits int
	var redirectMu sync.Mutex
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectMu.Lock()
		redirectedHits++
		redirectMu.Unlock()
		_, _ = io.WriteString(w, "should not be reached")
	}))
	t.Cleanup(redirectTarget.Close)

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			http.Redirect(w, r, redirectTarget.URL+r.URL.Path, http.StatusTemporaryRedirect)
			return
		}
		// Status reads answer normally so the test isolates the refused
		// credential-bearing dispatch redirect.
		if r.URL.Query().Get("operation_id") != "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"revision":   testPriorRevision,
			"generation": 7,
			"health":     "healthy",
		})
	}))
	t.Cleanup(origin.Close)

	deployer := newTestDeployer(t, baseHTTPConfig(t, origin.URL, writeTokenFile(t, testToken)))
	_, err := deployer.Deploy(context.Background(), baseDeployRequest())
	requireErrorIs(t, err, ErrRefused)

	redirectMu.Lock()
	defer redirectMu.Unlock()
	if redirectedHits != 0 {
		t.Fatalf("redirected request reached the second host %d times, want 0", redirectedHits)
	}
}

// ── Secret redaction ────────────────────────────────────────────────────────

func TestDeployRedactsOpaqueCredentialBeforeTruncation(t *testing.T) {
	secret := strings.Repeat("Z", 32)
	echo := func(limit int) string { return strings.Repeat("x", limit-16) + secret }
	fake := newFakeTarget(t, testPriorRevision, 7)
	fake.deployScript = []mutationResponse{{body: marshalText(t, mutationWireResponse{
		ExternalDeployID: echo(maxObservedStringBytes),
	})}}
	fake.statusScript = []statusResponse{{body: marshalText(t, statusWireResponse{
		State: "failed", FailureClass: secret, Detail: echo(maxDetailBytes),
	})}}
	d := newTestDeployer(t, baseHTTPConfig(t, fake.server().URL, writeTokenFile(t, secret)))
	receipt, err := d.Deploy(context.Background(), baseDeployRequest())
	requireErrorIs(t, err, ErrDeploymentFailed)
	if receipt.FailureClass != FailureTargetError {
		t.Error("a reflected credential became a provider failure class")
	}
	requireNoSecret(t, secret[:16], map[string]string{
		"dispatch id": receipt.ExternalDeployID, "detail": receipt.Detail,
		"receipt": marshalText(t, receipt), "error": err.Error(),
		"error body": d.bodySuffix([]byte(echo(maxErrorBodyBytes))),
	})
	query := StatusQuery{Target: testTarget(), OperationID: baseDeployRequest().OperationID}
	status, err := d.observationFromWire(query, statusWireResponse{
		State: "failed", ExternalDeployID: echo(maxObservedStringBytes), FailureClass: "prefix-" + secret,
	})
	requireNoError(t, err)
	requireNoSecret(t, secret[:16], map[string]string{"status": marshalText(t, status)})
	for name, wire := range map[string]statusWireResponse{
		"operation": {OperationID: secret}, "state": {State: secret},
		"operation boundary": {OperationID: echo(128)}, "state boundary": {State: echo(64)},
		"revision boundary": {State: "failed", Revision: echo(maxObservedStringBytes)},
	} {
		t.Run(name, func(t *testing.T) {
			obs, err := d.observationFromWire(query, wire)
			requireNoSecret(t, secret[:16], map[string]string{"error": fmt.Sprint(err), "status": marshalText(t, obs)})
			requireErrorIs(t, err, ErrInvalidResponse)
		})
	}
}

func TestSecretNeverReachesReceiptsOrErrors(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	fake.deployScript = []mutationResponse{{
		body: `{"external_deploy_id":"` + testToken + `"}`,
	}}
	fake.statusScript = []statusResponse{{
		state:        OperationFailed,
		failureClass: "deploy-error",
		detail:       "target rejected Authorization: Bearer " + testToken,
	}}
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))

	receipt, err := deployer.Deploy(context.Background(), baseDeployRequest())
	requireErrorIs(t, err, ErrDeploymentFailed)
	requireNoSecret(t, testToken, map[string]string{
		"error":             err.Error(),
		"receipt json":      marshalText(t, receipt),
		"receipt detail":    receipt.Detail,
		"external deploy":   receipt.ExternalDeployID,
		"deployer fmt":      fmt.Sprintf("%v", deployer),
		"deployer goformat": fmt.Sprintf("%#v", deployer),
	})
	if receipt.ExternalDeployID == testToken {
		t.Fatalf("receipt stored the credential verbatim")
	}
	if !strings.Contains(receipt.Detail, "[REDACTED]") {
		t.Fatalf("receipt detail = %q, want a redaction marker", receipt.Detail)
	}
}

// ── Pre-dispatch target observation (R42) ───────────────────────────────────

func TestDeployRefusesSupersededBaseline(t *testing.T) {
	fake := newFakeTarget(t, otherRevision, 9)
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))

	receipt, err := deployer.Deploy(context.Background(), baseDeployRequest())
	requireErrorIs(t, err, ErrSuperseded)
	if receipt.Status != StatusFailed {
		t.Fatalf("receipt status = %q, want %q", receipt.Status, StatusFailed)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.deployCalls != 0 {
		t.Fatalf("deploy dispatches = %d, want 0", fake.deployCalls)
	}
}

func TestDeployRefusesWhenCurrentStateUnobservable(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	fake.currentScript = []statusResponse{{code: http.StatusInternalServerError, body: "unavailable"}}
	server := fake.server()
	cfg := baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken))
	cfg.MaxAttempts = 1
	deployer := newTestDeployer(t, cfg)

	receipt, err := deployer.Deploy(context.Background(), baseDeployRequest())
	requireErrorIs(t, err, ErrVerificationUnavailable)
	if receipt.Status != StatusUnverified {
		t.Fatalf("receipt status = %q, want %q", receipt.Status, StatusUnverified)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.deployCalls != 0 {
		t.Fatalf("deploy dispatches = %d, want 0 (no dispatch without an observation)", fake.deployCalls)
	}
}

func TestDeployRefusesNoPriorBaselineBeforeDispatch(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))
	request := baseDeployRequest()
	request.Prior = DeploymentBaseline{}

	_, err := deployer.Deploy(context.Background(), request)
	requireErrorIs(t, err, ErrNoPriorReceipt)
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.deployCalls != 0 {
		t.Fatalf("deploy dispatches = %d, want 0", fake.deployCalls)
	}
}

func TestNoDeployTargetRefusesDeploy(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))
	request := baseDeployRequest()
	request.Target.CompletionClass = CompletionMergedNoDeploy
	request.Target.RollbackClass = ""

	_, err := deployer.Deploy(context.Background(), request)
	requireErrorIs(t, err, ErrNoDeployStep)
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.deployCalls != 0 {
		t.Fatalf("deploy dispatches = %d, want 0", fake.deployCalls)
	}
}

// ── Request validation ──────────────────────────────────────────────────────

func TestDeployRequestValidation(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))

	tests := []struct {
		name   string
		mutate func(*DeployRequest)
		want   error
	}{
		{name: "missing operation id", mutate: func(r *DeployRequest) { r.OperationID = "" }, want: ErrInvalidRequest},
		{name: "malformed operation id", mutate: func(r *DeployRequest) { r.OperationID = "bad id!" }, want: ErrInvalidRequest},
		{name: "missing revision", mutate: func(r *DeployRequest) { r.Revision = "" }, want: ErrInvalidRequest},
		{name: "bad revision", mutate: func(r *DeployRequest) { r.Revision = "not-a-commit" }, want: ErrInvalidRequest},
		{name: "missing artifact digest", mutate: func(r *DeployRequest) { r.ArtifactDigest = "" }, want: ErrInvalidRequest},
		{name: "bad artifact digest", mutate: func(r *DeployRequest) { r.ArtifactDigest = "sha256:xyz" }, want: ErrInvalidRequest},
		{name: "missing evidence digest", mutate: func(r *DeployRequest) { r.EvidenceDigest = "" }, want: ErrInvalidRequest},
		{name: "missing policy digest", mutate: func(r *DeployRequest) { r.PolicyDigest = "" }, want: ErrInvalidRequest},
		{name: "missing target name", mutate: func(r *DeployRequest) { r.Target.Name = "" }, want: ErrInvalidRequest},
		{name: "missing environment", mutate: func(r *DeployRequest) { r.Target.Environment = "" }, want: ErrInvalidRequest},
		{name: "missing prior baseline", mutate: func(r *DeployRequest) {
			r.Prior = DeploymentBaseline{}
		}, want: ErrNoPriorReceipt},
		{name: "malformed prior revision", mutate: func(r *DeployRequest) {
			r.Prior.Revision = "latest"
		}, want: ErrNoPriorReceipt},
		{name: "no deploy step", mutate: func(r *DeployRequest) {
			r.Target.CompletionClass = CompletionMergedNoDeploy
		}, want: ErrNoDeployStep},
		{name: "rollback class mismatch", mutate: func(r *DeployRequest) {
			r.Target.RollbackClass = RollbackForwardOnly
		}, want: ErrInvalidRequest},
		{name: "unknown rollback class", mutate: func(r *DeployRequest) {
			r.RollbackClass = "sometimes"
		}, want: ErrInvalidRequest},
		{name: "zero requested at", mutate: func(r *DeployRequest) { r.RequestedAt = time.Time{} }, want: ErrInvalidRequest},
		{name: "malformed approver", mutate: func(r *DeployRequest) { r.Approver = "not an account!" }, want: ErrInvalidRequest},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := baseDeployRequest()
			test.mutate(&request)
			_, err := deployer.Deploy(context.Background(), request)
			requireErrorIs(t, err, test.want)
			fake.mu.Lock()
			calls := fake.deployCalls
			fake.mu.Unlock()
			if calls != 0 {
				t.Fatalf("deploy dispatches = %d, want 0", calls)
			}
		})
	}
}

func TestStatusQueryValidation(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))

	tests := []struct {
		name  string
		query StatusQuery
		want  error
	}{
		{name: "missing target", query: StatusQuery{OperationID: "deploy-1"}, want: ErrInvalidRequest},
		{name: "malformed operation id", query: StatusQuery{Target: testTarget(), OperationID: "bad id!"}, want: ErrInvalidRequest},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := deployer.Status(context.Background(), test.query)
			requireErrorIs(t, err, test.want)
		})
	}
}

func TestStatusOperationNotFound(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))

	_, err := deployer.Status(context.Background(), StatusQuery{
		Target:      testTarget(),
		OperationID: "deploy-00000000deadbeef",
	})
	requireErrorIs(t, err, ErrOperationNotFound)
}

func TestStatusInvalidResponseFailsClosed(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	fake.ops["deploy-0123456789abcdef"] = &fakeOp{
		OperationID: "deploy-0123456789abcdef",
		Kind:        "deploy",
		State:       OperationSucceeded,
		Revision:    testRevision,
		Generation:  8,
		Health:      HealthHealthy,
	}
	fake.statusScript = []statusResponse{{body: `{"state":"teleported"}`}}
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))

	_, err := deployer.Status(context.Background(), StatusQuery{
		Target:      testTarget(),
		OperationID: "deploy-0123456789abcdef",
	})
	requireErrorIs(t, err, ErrInvalidResponse)
}

func TestStatusOversizedResponseFailsClosed(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	fake.ops["deploy-0123456789abcdef"] = &fakeOp{
		OperationID: "deploy-0123456789abcdef",
		Kind:        "deploy",
		State:       OperationSucceeded,
		Revision:    testRevision,
		Generation:  8,
		Health:      HealthHealthy,
	}
	fake.statusScript = []statusResponse{{body: `{"detail":"` + strings.Repeat("x", 4096) + `"}`}}
	server := fake.server()
	cfg := baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken))
	cfg.MaxResponseBytes = 256
	deployer := newTestDeployer(t, cfg)

	_, err := deployer.Status(context.Background(), StatusQuery{
		Target:      testTarget(),
		OperationID: "deploy-0123456789abcdef",
	})
	requireErrorIs(t, err, ErrInvalidResponse)
}

// ── Rollback ────────────────────────────────────────────────────────────────

func TestSafeRollbackRequiresObservedRestore(t *testing.T) {
	fake := newFakeTarget(t, testRevision, 8)
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))
	request := baseRollbackRequest()

	receipt, err := deployer.Rollback(context.Background(), request)
	requireNoError(t, err)

	if receipt.Status != StatusRolledBack {
		t.Fatalf("receipt status = %q, want %q", receipt.Status, StatusRolledBack)
	}
	if receipt.Completion != CompletionRolledBack {
		t.Fatalf("completion = %q, want %q", receipt.Completion, CompletionRolledBack)
	}
	if receipt.ObservedRevision != testPriorRevision || receipt.ObservedGeneration != 7 {
		t.Fatalf("observed = (%q,%d), want (%q,7)",
			receipt.ObservedRevision, receipt.ObservedGeneration, testPriorRevision)
	}
	if receipt.FailedOperationID != request.FailedOperationID || receipt.FailedRevision != request.FailedRevision {
		t.Fatalf("rollback receipt does not bind the failed deployment: %+v", receipt)
	}
	if err := receipt.Validate(); err != nil {
		t.Fatalf("receipt.Validate: %v", err)
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.rollbackCalls != 1 {
		t.Fatalf("rollback calls = %d, want 1", fake.rollbackCalls)
	}
	if fake.currentRevision != testPriorRevision || fake.currentGeneration != 7 {
		t.Fatalf("target = (%q,%d), want restored prior (%q,7)",
			fake.currentRevision, fake.currentGeneration, testPriorRevision)
	}
	if fake.lastRollback.Revision != testPriorRevision || fake.lastRollback.Generation != 7 {
		t.Fatalf("rollback wire target = (%q,%d), want (%q,7)",
			fake.lastRollback.Revision, fake.lastRollback.Generation, testPriorRevision)
	}
	if fake.lastRollback.FailedOperationID != request.FailedOperationID ||
		fake.lastRollback.FailedRevision != testRevision ||
		fake.lastRollback.FailedGeneration != 8 ||
		fake.lastRollback.RollbackClass != string(RollbackSafe) {
		t.Fatalf("rollback wire does not carry the failed deployment binding: %+v", fake.lastRollback)
	}
	if fake.lastRollbackHeader.Get("Idempotency-Key") != request.OperationID {
		t.Fatalf("rollback Idempotency-Key = %q, want %q",
			fake.lastRollbackHeader.Get("Idempotency-Key"), request.OperationID)
	}
}

func TestRollbackRefusesForwardOnlyAndUnsafe(t *testing.T) {
	for _, class := range []RollbackClass{RollbackForwardOnly, RollbackUnsafe} {
		t.Run(string(class), func(t *testing.T) {
			fake := newFakeTarget(t, testRevision, 8)
			server := fake.server()
			deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))
			request := baseRollbackRequest()
			request.Target.RollbackClass = class
			request.RollbackClass = class
			request.Reason = "forward-only migration"

			_, err := deployer.Rollback(context.Background(), request)
			requireErrorIs(t, err, ErrRollbackNotSafe)
			fake.mu.Lock()
			defer fake.mu.Unlock()
			if fake.rollbackCalls != 0 {
				t.Fatalf("rollback calls = %d, want 0", fake.rollbackCalls)
			}
		})
	}
}

func TestRollbackRefusesMissingBaseline(t *testing.T) {
	fake := newFakeTarget(t, testRevision, 8)
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))
	request := baseRollbackRequest()
	request.Prior = DeploymentBaseline{}

	_, err := deployer.Rollback(context.Background(), request)
	requireErrorIs(t, err, ErrNoPriorReceipt)
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.rollbackCalls != 0 {
		t.Fatalf("rollback calls = %d, want 0", fake.rollbackCalls)
	}
}

func TestRollbackRefusesSupersededTarget(t *testing.T) {
	// A newer deployment is live than the failed one the receipt names.
	fake := newFakeTarget(t, otherRevision, 9)
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))

	receipt, err := deployer.Rollback(context.Background(), baseRollbackRequest())
	requireErrorIs(t, err, ErrSuperseded)
	if receipt.Status != StatusFailed {
		t.Fatalf("receipt status = %q, want failed", receipt.Status)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.rollbackCalls != 0 {
		t.Fatalf("rollback calls = %d, want 0", fake.rollbackCalls)
	}
}

func TestRollbackFailureIsRecorded(t *testing.T) {
	fake := newFakeTarget(t, testRevision, 8)
	fake.statusScript = []statusResponse{{
		state:        OperationFailed,
		failureClass: "restore-error",
	}}
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))

	receipt, err := deployer.Rollback(context.Background(), baseRollbackRequest())
	requireErrorIs(t, err, ErrRollbackFailed)
	if receipt.Status != StatusFailed {
		t.Fatalf("receipt status = %q, want failed", receipt.Status)
	}
	if receipt.Completion != "" {
		t.Fatalf("completion = %q, want empty", receipt.Completion)
	}
	if receipt.FailureClass != "restore-error" {
		t.Fatalf("failure class = %q, want restore-error", receipt.FailureClass)
	}
}

func TestRollbackMismatchedObservationIsNotSuccess(t *testing.T) {
	fake := newFakeTarget(t, testRevision, 8)
	revision := testRevision
	fake.statusScript = []statusResponse{{state: OperationSucceeded, revision: &revision}}
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))

	receipt, err := deployer.Rollback(context.Background(), baseRollbackRequest())
	requireErrorIs(t, err, ErrDeploymentMismatch)
	if receipt.Status != StatusMismatch {
		t.Fatalf("receipt status = %q, want %q", receipt.Status, StatusMismatch)
	}
	if receipt.Completion != "" {
		t.Fatalf("completion = %q, want empty", receipt.Completion)
	}
}

func TestRollbackLostResponseReconciled(t *testing.T) {
	fake := newFakeTarget(t, testRevision, 8)
	fake.rollbackScript = []mutationResponse{{hijack: true}}
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))
	request := baseRollbackRequest()

	receipt, err := deployer.Rollback(context.Background(), request)
	requireErrorIs(t, err, ErrAmbiguous)
	if receipt.Status != StatusAmbiguous {
		t.Fatalf("receipt status = %q, want ambiguous", receipt.Status)
	}
	fake.mu.Lock()
	calls := fake.rollbackCalls
	fake.mu.Unlock()
	if calls != 1 {
		t.Fatalf("rollback dispatches = %d, want 1", calls)
	}

	observation, err := deployer.Status(context.Background(), StatusQuery{
		Target:      request.Target,
		OperationID: request.OperationID,
	})
	requireNoError(t, err)
	if err := VerifyRollback(deployer.Capabilities(), request, observation); err != nil {
		t.Fatalf("VerifyRollback after reconciliation: %v", err)
	}

	reconciled, err := deployer.Rollback(context.Background(), request)
	requireNoError(t, err)
	if !reconciled.Reconciled || reconciled.Status != StatusRolledBack {
		t.Fatalf("replayed rollback = %+v, want reconciled rolled-back", reconciled)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.rollbackCalls != 1 {
		t.Fatalf("rollback dispatches = %d, want 1 after replay", fake.rollbackCalls)
	}
}

func TestRollbackRequestValidation(t *testing.T) {
	fake := newFakeTarget(t, testRevision, 8)
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))

	tests := []struct {
		name   string
		mutate func(*RollbackRequest)
		want   error
	}{
		{name: "missing operation id", mutate: func(r *RollbackRequest) { r.OperationID = "" }, want: ErrInvalidRequest},
		{name: "operation id equals failed op", mutate: func(r *RollbackRequest) {
			r.OperationID = r.FailedOperationID
		}, want: ErrInvalidRequest},
		{name: "missing failed operation id", mutate: func(r *RollbackRequest) { r.FailedOperationID = "" }, want: ErrInvalidRequest},
		{name: "missing failed revision", mutate: func(r *RollbackRequest) { r.FailedRevision = "" }, want: ErrInvalidRequest},
		{name: "missing artifact digest", mutate: func(r *RollbackRequest) { r.ArtifactDigest = "" }, want: ErrInvalidRequest},
		{name: "missing evidence digest", mutate: func(r *RollbackRequest) { r.EvidenceDigest = "" }, want: ErrInvalidRequest},
		{name: "missing policy digest", mutate: func(r *RollbackRequest) { r.PolicyDigest = "" }, want: ErrInvalidRequest},
		{name: "missing target", mutate: func(r *RollbackRequest) { r.Target.Name = "" }, want: ErrInvalidRequest},
		{name: "zero requested at", mutate: func(r *RollbackRequest) { r.RequestedAt = time.Time{} }, want: ErrInvalidRequest},
		{name: "class mismatch", mutate: func(r *RollbackRequest) { r.RollbackClass = RollbackUnsafe }, want: ErrRollbackNotSafe},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := baseRollbackRequest()
			test.mutate(&request)
			_, err := deployer.Rollback(context.Background(), request)
			requireErrorIs(t, err, test.want)
			fake.mu.Lock()
			calls := fake.rollbackCalls
			fake.mu.Unlock()
			if calls != 0 {
				t.Fatalf("rollback dispatches = %d, want 0", calls)
			}
		})
	}
}

// ── Contract types and verification helpers ─────────────────────────────────

func TestCapabilityValidation(t *testing.T) {
	complete := Capabilities{
		IdempotencyKey:         true,
		OperationStatus:        true,
		PostDeployVerification: true,
		Rollback:               true,
	}
	if !complete.Enabled() {
		t.Fatalf("complete capabilities report not enabled")
	}
	if err := complete.ValidateForTarget(testTarget()); err != nil {
		t.Fatalf("ValidateForTarget: %v", err)
	}

	for _, missing := range []Capabilities{
		{OperationStatus: true, PostDeployVerification: true},
		{IdempotencyKey: true, PostDeployVerification: true},
		{IdempotencyKey: true, OperationStatus: true},
	} {
		if missing.Enabled() {
			t.Fatalf("%+v reports enabled but lacks a required capability", missing)
		}
		if err := missing.ValidateForTarget(testTarget()); !errors.Is(err, ErrCapabilityUnavailable) {
			t.Fatalf("ValidateForTarget(%+v) = %v, want ErrCapabilityUnavailable", missing, err)
		}
	}

	noDeploy := testTarget()
	noDeploy.CompletionClass = CompletionMergedNoDeploy
	noDeploy.RollbackClass = ""
	if err := (Capabilities{}).ValidateForTarget(noDeploy); err != nil {
		t.Fatalf("no-deploy target must not require deploy capabilities: %v", err)
	}
}

func TestTargetValidation(t *testing.T) {
	tests := []struct {
		name    string
		target  Target
		wantErr bool
	}{
		{name: "deploy target", target: testTarget()},
		{name: "no deploy target", target: Target{
			Name: "docs", Environment: "docs", CompletionClass: CompletionMergedNoDeploy,
		}},
		{name: "rolled back target", target: Target{
			Name: "api", Environment: "prod", CompletionClass: CompletionRolledBack,
		}},
		{name: "missing name", target: Target{
			Environment: testEnv, CompletionClass: CompletionDeployedAndVerified, RollbackClass: RollbackSafe,
		}, wantErr: true},
		{name: "missing environment", target: Target{
			Name: "api", CompletionClass: CompletionDeployedAndVerified, RollbackClass: RollbackSafe,
		}, wantErr: true},
		{name: "unknown completion class", target: Target{
			Name: "api", Environment: testEnv, CompletionClass: "shipped", RollbackClass: RollbackSafe,
		}, wantErr: true},
		{name: "deploy target missing rollback class", target: Target{
			Name: "api", Environment: testEnv, CompletionClass: CompletionDeployedAndVerified,
		}, wantErr: true},
		{name: "unknown rollback class", target: Target{
			Name: "api", Environment: testEnv, CompletionClass: CompletionDeployedAndVerified, RollbackClass: "maybe",
		}, wantErr: true},
		{name: "path unsafe name", target: Target{
			Name: "../api", Environment: testEnv, CompletionClass: CompletionDeployedAndVerified, RollbackClass: RollbackSafe,
		}, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := test.target.Validate()
			if test.wantErr && err == nil {
				t.Fatalf("Validate() = nil, want error")
			}
			if !test.wantErr && err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
		})
	}
}

func TestVerifyDeploymentContract(t *testing.T) {
	request := baseDeployRequest()
	healthy := Observation{
		OperationID: request.OperationID,
		State:       OperationSucceeded,
		Revision:    request.Revision,
		Generation:  8,
		Health:      HealthHealthy,
		ObservedAt:  testClock,
	}
	if err := VerifyDeployment(Capabilities{PostDeployVerification: true}, request, healthy); err != nil {
		t.Fatalf("VerifyDeployment matching observation: %v", err)
	}

	tests := []struct {
		name string
		caps Capabilities
		obs  func(Observation) Observation
		want error
	}{
		{name: "missing capability", caps: Capabilities{}, obs: func(o Observation) Observation { return o }, want: ErrCapabilityUnavailable},
		{name: "pending", caps: Capabilities{PostDeployVerification: true},
			obs:  func(o Observation) Observation { o.State = OperationPending; return o },
			want: ErrStatusPending},
		{name: "failed", caps: Capabilities{PostDeployVerification: true},
			obs:  func(o Observation) Observation { o.State = OperationFailed; return o },
			want: ErrDeploymentFailed},
		{name: "mismatched revision", caps: Capabilities{PostDeployVerification: true},
			obs:  func(o Observation) Observation { o.Revision = otherRevision; return o },
			want: ErrDeploymentMismatch},
		{name: "generation did not advance", caps: Capabilities{PostDeployVerification: true},
			obs:  func(o Observation) Observation { o.Generation = request.Prior.Generation; return o },
			want: ErrDeploymentMismatch},
		{name: "unhealthy", caps: Capabilities{PostDeployVerification: true},
			obs:  func(o Observation) Observation { o.Health = HealthUnhealthy; return o },
			want: ErrPostDeployUnhealthy},
		{name: "unknown health", caps: Capabilities{PostDeployVerification: true},
			obs:  func(o Observation) Observation { o.Health = HealthUnknown; return o },
			want: ErrPostDeployUnhealthy},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := VerifyDeployment(test.caps, request, test.obs(healthy))
			requireErrorIs(t, err, test.want)
		})
	}
}

func TestVerifyRollbackContract(t *testing.T) {
	request := baseRollbackRequest()
	restored := Observation{
		OperationID: request.OperationID,
		State:       OperationSucceeded,
		Revision:    request.Prior.Revision,
		Generation:  request.Prior.Generation,
		Health:      HealthHealthy,
		ObservedAt:  testClock,
	}
	if err := VerifyRollback(Capabilities{Rollback: true}, request, restored); err != nil {
		t.Fatalf("VerifyRollback restored observation: %v", err)
	}

	tests := []struct {
		name string
		caps Capabilities
		obs  func(Observation) Observation
		want error
	}{
		{name: "missing capability", caps: Capabilities{}, obs: func(o Observation) Observation { return o }, want: ErrCapabilityUnavailable},
		{name: "not restored", caps: Capabilities{Rollback: true},
			obs:  func(o Observation) Observation { o.Revision = testRevision; return o },
			want: ErrDeploymentMismatch},
		{name: "generation regressed", caps: Capabilities{Rollback: true},
			obs:  func(o Observation) Observation { o.Generation = 1; return o },
			want: ErrDeploymentMismatch},
		{name: "unhealthy", caps: Capabilities{Rollback: true},
			obs:  func(o Observation) Observation { o.Health = HealthUnhealthy; return o },
			want: ErrPostDeployUnhealthy},
		{name: "failed", caps: Capabilities{Rollback: true},
			obs:  func(o Observation) Observation { o.State = OperationFailed; return o },
			want: ErrRollbackFailed},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := VerifyRollback(test.caps, request, test.obs(restored))
			requireErrorIs(t, err, test.want)
		})
	}
}

func TestReceiptValidationRejectsUnboundEvidence(t *testing.T) {
	valid := DeploymentReceipt{
		Provider:           ProviderHTTP,
		Target:             testTarget(),
		Environment:        testEnv,
		Revision:           testRevision,
		ArtifactDigest:     testArtifactDigest,
		EvidenceDigest:     testEvidenceDigest,
		Approver:           "alice",
		PolicyDigest:       testPolicyDigest,
		OperationID:        "deploy-0123456789abcdef",
		ExternalDeployID:   "ext-1",
		PriorRevision:      testPriorRevision,
		PriorGeneration:    7,
		ObservedRevision:   testRevision,
		ObservedGeneration: 8,
		ObservedHealth:     HealthHealthy,
		RollbackClass:      RollbackSafe,
		Completion:         CompletionDeployedAndVerified,
		Status:             StatusDeployed,
		CreatedAt:          testClock,
		DispatchedAt:       testClock.Add(time.Second),
		ObservedAt:         testClock.Add(2 * time.Second),
		FinishedAt:         testClock.Add(2 * time.Second),
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid receipt rejected: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*DeploymentReceipt)
	}{
		{name: "mismatched observed revision", mutate: func(r *DeploymentReceipt) { r.ObservedRevision = otherRevision }},
		{name: "stale observed generation", mutate: func(r *DeploymentReceipt) { r.ObservedGeneration = 7 }},
		{name: "missing completion", mutate: func(r *DeploymentReceipt) { r.Completion = "" }},
		{name: "unhealthy", mutate: func(r *DeploymentReceipt) { r.ObservedHealth = HealthUnhealthy }},
		{name: "missing operation id", mutate: func(r *DeploymentReceipt) { r.OperationID = "" }},
		{name: "missing prior baseline", mutate: func(r *DeploymentReceipt) { r.PriorRevision = "" }},
		{name: "missing created at", mutate: func(r *DeploymentReceipt) { r.CreatedAt = time.Time{} }},
		{name: "unknown status", mutate: func(r *DeploymentReceipt) { r.Status = "shipped" }},
		{name: "failed without failure class", mutate: func(r *DeploymentReceipt) {
			r.Status = StatusFailed
			r.Completion = ""
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			receipt := valid
			test.mutate(&receipt)
			if err := receipt.Validate(); err == nil {
				t.Fatalf("Validate() = nil, want error")
			}
		})
	}
}

func TestRollbackReceiptValidation(t *testing.T) {
	valid := RollbackReceipt{
		Provider:           ProviderHTTP,
		Target:             testTarget(),
		Environment:        testEnv,
		OperationID:        "rollback-fedcba9876543210",
		FailedOperationID:  "deploy-0123456789abcdef",
		FailedRevision:     testRevision,
		FailedGeneration:   8,
		ExternalDeployID:   "ext-rollback-1",
		Revision:           testPriorRevision,
		ArtifactDigest:     testArtifactDigest,
		EvidenceDigest:     testEvidenceDigest,
		PolicyDigest:       testPolicyDigest,
		PriorRevision:      testPriorRevision,
		PriorGeneration:    7,
		ObservedRevision:   testPriorRevision,
		ObservedGeneration: 7,
		ObservedHealth:     HealthHealthy,
		RollbackClass:      RollbackSafe,
		Completion:         CompletionRolledBack,
		Status:             StatusRolledBack,
		CreatedAt:          testClock,
		DispatchedAt:       testClock.Add(time.Second),
		ObservedAt:         testClock.Add(2 * time.Second),
		FinishedAt:         testClock.Add(2 * time.Second),
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid rollback receipt rejected: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*RollbackReceipt)
	}{
		{name: "not restored", mutate: func(r *RollbackReceipt) { r.ObservedRevision = testRevision }},
		{name: "missing completion", mutate: func(r *RollbackReceipt) { r.Completion = "" }},
		{name: "missing failed operation", mutate: func(r *RollbackReceipt) { r.FailedOperationID = "" }},
		{name: "unsafe class", mutate: func(r *RollbackReceipt) { r.RollbackClass = RollbackUnsafe }},
		{name: "missing prior baseline", mutate: func(r *RollbackReceipt) { r.PriorRevision = "" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			receipt := valid
			test.mutate(&receipt)
			if err := receipt.Validate(); err == nil {
				t.Fatalf("Validate() = nil, want error")
			}
		})
	}
}

func TestOperationIDHelpersAreDeterministic(t *testing.T) {
	deployID := DeployOperationID(testTargetName, testRevision)
	if deployID != DeployOperationID(testTargetName, testRevision) {
		t.Fatalf("DeployOperationID is not deterministic")
	}
	if deployID == DeployOperationID(testTargetName, otherRevision) {
		t.Fatalf("DeployOperationID ignores the revision")
	}
	if err := validateOperationID(deployID); err != nil {
		t.Fatalf("generated deploy operation id is invalid: %v", err)
	}
	rollbackID := RollbackOperationID(deployID)
	if rollbackID != RollbackOperationID(deployID) {
		t.Fatalf("RollbackOperationID is not deterministic")
	}
	if rollbackID == deployID {
		t.Fatalf("rollback operation id must differ from the deploy operation id")
	}
	if err := validateOperationID(rollbackID); err != nil {
		t.Fatalf("generated rollback operation id is invalid: %v", err)
	}
}

func TestStatusCurrentStateRead(t *testing.T) {
	fake := newFakeTarget(t, testPriorRevision, 7)
	server := fake.server()
	deployer := newTestDeployer(t, baseHTTPConfig(t, server.URL, writeTokenFile(t, testToken)))

	observation, err := deployer.Status(context.Background(), StatusQuery{Target: testTarget()})
	requireNoError(t, err)
	if observation.Revision != testPriorRevision || observation.Generation != 7 {
		t.Fatalf("current state = (%q,%d), want (%q,7)",
			observation.Revision, observation.Generation, testPriorRevision)
	}
	if observation.Health != HealthHealthy {
		t.Fatalf("current health = %q, want healthy", observation.Health)
	}
	if err := observation.Validate(); err != nil {
		t.Fatalf("Observation.Validate: %v", err)
	}
}

func TestObservationValidation(t *testing.T) {
	valid := Observation{Revision: testRevision, Generation: 8, Health: HealthHealthy, ObservedAt: testClock}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid observation rejected: %v", err)
	}
	bad := []Observation{
		{Revision: testRevision, Generation: 8, Health: HealthHealthy},                         // no timestamp
		{Revision: testRevision, Generation: -1, Health: HealthHealthy, ObservedAt: testClock}, // negative generation
		{Revision: testRevision, Generation: 8, Health: "great", ObservedAt: testClock},        // unknown health
		{Revision: testRevision, Generation: 8, Health: HealthHealthy, State: "done", ObservedAt: testClock},
	}
	for i, observation := range bad {
		if err := observation.Validate(); err == nil {
			t.Fatalf("bad observation %d passed validation", i)
		}
	}
}
