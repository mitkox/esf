package forge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/tomlx"
)

// The signed HTTP merge-executor transport tests. The executor is the generic
// connector surface for a forge without a first-party adapter: the factory
// signs one request per deterministic operation id, the executor performs the
// merge and answers with a provider-verified receipt, and an ambiguous answer
// is never blindly retried.

// mergeExecutorTestServer is one executor endpoint with recorded requests.
type mergeExecutorTestServer struct {
	t      *testing.T
	server *httptest.Server
	key    []byte

	mu       sync.Mutex
	requests []SignedMergeRequest
	reads    []MergeReceiptQuery
	handler  func(w http.ResponseWriter, r *http.Request) bool
}

func newMergeExecutorTestServer(t *testing.T, key []byte) *mergeExecutorTestServer {
	t.Helper()
	s := &mergeExecutorTestServer{t: t, key: key}
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/executor/merge":
			var signed SignedMergeRequest
			if err := json.NewDecoder(r.Body).Decode(&signed); err != nil {
				writeTestJSON(w, http.StatusBadRequest, map[string]any{"message": "bad request"})
				return
			}
			if err := VerifySignedMergeRequest(s.key, signed); err != nil {
				writeTestJSON(w, http.StatusUnauthorized, map[string]any{"message": "bad signature"})
				return
			}
			s.mu.Lock()
			s.requests = append(s.requests, signed)
			handler := s.handler
			s.mu.Unlock()
			if handler != nil && handler(w, r) {
				return
			}
			writeTestJSON(w, http.StatusOK, mergeExecutorTestReceipt(signed.Request))
		case r.Method == http.MethodGet && r.URL.Path == "/executor/receipt":
			query := MergeReceiptQuery{
				OperationID: r.URL.Query().Get("operation_id"),
				PullRequest: PullRequestIdentity{
					Provider:   r.URL.Query().Get("provider"),
					Repository: r.URL.Query().Get("repository"),
					Number:     atoiOrZero(r.URL.Query().Get("number")),
					Branch:     r.URL.Query().Get("branch"),
					BaseBranch: r.URL.Query().Get("base_branch"),
					HeadSHA:    r.URL.Query().Get("head_sha"),
				},
			}
			s.mu.Lock()
			s.reads = append(s.reads, query)
			handler := s.handler
			s.mu.Unlock()
			if handler != nil && handler(w, r) {
				return
			}
			writeTestJSON(w, http.StatusNotFound, map[string]any{"message": "no receipt"})
		default:
			writeTestJSON(w, http.StatusNotFound, map[string]any{"message": "not found"})
		}
	}))
	t.Cleanup(s.server.Close)
	return s
}

func (s *mergeExecutorTestServer) recorded() []SignedMergeRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]SignedMergeRequest(nil), s.requests...)
}

func (s *mergeExecutorTestServer) recordedReads() []MergeReceiptQuery {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]MergeReceiptQuery(nil), s.reads...)
}

func atoiOrZero(value string) int {
	var number int
	_, _ = fmt.Sscanf(value, "%d", &number)
	return number
}

// mergeExecutorTestRequest is one dispatch bound to one operation id.
func mergeExecutorTestRequest(operationID string) MergeRequest {
	return MergeRequest{
		ChangeID:       "change-merge-1",
		ArtifactDigest: testDigest1,
		ApprovedHead:   testHeadA,
		PolicyDigest:   testDigest2,
		OperationID:    operationID,
		PullRequest: PullRequestIdentity{
			Provider: ProviderGitHub, Repository: "acme/app", Number: 7,
			Branch: "esf/change-merge-1", BaseBranch: "main", HeadSHA: testHeadA,
		},
		MergeMethod: "squash",
		Nonce:       "nonce-merge-1",
		IssuedAt:    time.Now().UTC(),
	}
}

// mergeExecutorTestReceipt is the provider-verified receipt an executor returns
// for one signed request.
func mergeExecutorTestReceipt(request MergeRequest) MergeReceipt {
	return MergeReceipt{
		Provider:       request.PullRequest.Provider,
		OperationID:    request.OperationID,
		ChangeID:       request.ChangeID,
		PullRequest:    request.PullRequest,
		MergeCommit:    testMerge,
		ObservedHead:   request.ApprovedHead,
		MergedAt:       request.IssuedAt.Add(time.Second),
		Verified:       true,
		Verification:   "provider-readback",
		ArtifactDigest: request.ArtifactDigest,
		PolicyDigest:   request.PolicyDigest,
	}
}

func writeMergeExecutorKey(t *testing.T) (string, []byte) {
	t.Helper()
	key := []byte(strings.Repeat("k", 40))
	path := filepath.Join(t.TempDir(), "merge-executor.key")
	if err := os.WriteFile(path, key, 0o600); err != nil {
		t.Fatalf("write signing key: %v", err)
	}
	return path, key
}

func newTestMergeExecutor(t *testing.T, endpoint, keyPath string) *HTTPMergeExecutor {
	t.Helper()
	executor, err := NewHTTPMergeExecutor(MergeExecutorConfig{
		Enabled:        true,
		Endpoint:       endpoint,
		SigningKeyFile: keyPath,
		RequestTimeout: tomlx.FromStd(5 * time.Second),
		MaxAttempts:    1,
	})
	if err != nil {
		t.Fatalf("NewHTTPMergeExecutor: %v", err)
	}
	return executor
}

// TestHTTPMergeExecutorDeliversOneSignedRequest proves the transport signs the
// request with the operator key and accepts only a receipt that binds to it.
func TestHTTPMergeExecutorDeliversOneSignedRequest(t *testing.T) {
	keyPath, key := writeMergeExecutorKey(t)
	server := newMergeExecutorTestServer(t, key)
	executor := newTestMergeExecutor(t, server.server.URL+"/executor", keyPath)

	request := mergeExecutorTestRequest("merge-op-http-1")
	signed, err := SignMergeRequest(key, request)
	if err != nil {
		t.Fatalf("SignMergeRequest: %v", err)
	}
	receipt, err := executor.RequestMerge(context.Background(), signed)
	if err != nil {
		t.Fatalf("RequestMerge: %v", err)
	}
	if !receipt.Verified || receipt.Verification == "" {
		t.Fatalf("receipt = %+v, want a provider-verified receipt", receipt)
	}
	if receipt.OperationID != request.OperationID || receipt.MergeCommit != testMerge {
		t.Fatalf("receipt = %+v, want the dispatched operation and merge commit", receipt)
	}
	if err := ValidateMergeReceipt(request, receipt); err != nil {
		t.Fatalf("ValidateMergeReceipt: %v", err)
	}
	recorded := server.recorded()
	if len(recorded) != 1 {
		t.Fatalf("executor requests = %d, want 1", len(recorded))
	}
	if recorded[0].Request.OperationID != request.OperationID {
		t.Fatalf("executor received operation %q, want %q", recorded[0].Request.OperationID, request.OperationID)
	}
	if strings.Contains(fmt.Sprintf("%+v", executor), string(key)) {
		t.Fatal("the executor value contains the signing key")
	}
}

// TestHTTPMergeExecutorRejectsUnverifiedOrMismatchedReceipts proves a bare
// acknowledgement is not a merge: only a verified receipt bound to the
// dispatched operation is accepted.
func TestHTTPMergeExecutorRejectsUnverifiedOrMismatchedReceipts(t *testing.T) {
	keyPath, key := writeMergeExecutorKey(t)
	cases := []struct {
		name    string
		mutate  func(*MergeReceipt)
		wantErr error
	}{
		{"unverified", func(r *MergeReceipt) { r.Verified = false }, ErrMergeReceiptUnverified},
		{"missing verification", func(r *MergeReceipt) { r.Verification = "" }, ErrMergeReceiptUnverified},
		{"operation id", func(r *MergeReceipt) { r.OperationID = "another-operation" }, ErrMergeReceiptMismatch},
		{"moved observed head", func(r *MergeReceipt) { r.ObservedHead = testHeadB }, ErrMergeReceiptMismatch},
		{"different merge commit", func(r *MergeReceipt) { r.MergeCommit = "" }, ErrMergeReceiptMismatch},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			server := newMergeExecutorTestServer(t, key)
			server.handler = func(w http.ResponseWriter, _ *http.Request) bool {
				recorded := server.recorded()
				if len(recorded) == 0 {
					writeTestJSON(w, http.StatusBadRequest, map[string]any{"message": "no request"})
					return true
				}
				receipt := mergeExecutorTestReceipt(recorded[len(recorded)-1].Request)
				testCase.mutate(&receipt)
				writeTestJSON(w, http.StatusOK, receipt)
				return true
			}
			executor := newTestMergeExecutor(t, server.server.URL+"/executor", keyPath)
			signed, err := SignMergeRequest(key, mergeExecutorTestRequest("merge-op-receipt"))
			if err != nil {
				t.Fatalf("SignMergeRequest: %v", err)
			}
			if _, err := executor.RequestMerge(context.Background(), signed); !errors.Is(err, testCase.wantErr) {
				t.Fatalf("RequestMerge error = %v, want %v", err, testCase.wantErr)
			}
		})
	}

	// A 2xx response with no receipt body is not a merge either.
	server := newMergeExecutorTestServer(t, key)
	server.handler = func(w http.ResponseWriter, _ *http.Request) bool {
		w.WriteHeader(http.StatusOK)
		return true
	}
	executor := newTestMergeExecutor(t, server.server.URL+"/executor", keyPath)
	signed, err := SignMergeRequest(key, mergeExecutorTestRequest("merge-op-empty"))
	if err != nil {
		t.Fatalf("SignMergeRequest: %v", err)
	}
	if _, err := executor.RequestMerge(context.Background(), signed); err == nil {
		t.Fatal("a 2xx response without a receipt was accepted as a merge")
	}
}

// TestHTTPMergeExecutorDoesNotBlindRetryAmbiguousResponse proves a lost or
// ambiguous merge answer is returned to the caller instead of being resent:
// the lifecycle reconciles the operation id before any retry.
func TestHTTPMergeExecutorDoesNotBlindRetryAmbiguousResponse(t *testing.T) {
	keyPath, key := writeMergeExecutorKey(t)
	server := newMergeExecutorTestServer(t, key)
	var handlerCalls atomic.Int64
	server.handler = func(w http.ResponseWriter, r *http.Request) bool {
		handlerCalls.Add(1)
		// Drop the connection after reading the request: the effect may or may
		// not have happened, and the transport cannot know.
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			t.Fatal("test server does not support hijacking")
		}
		connection, _, err := hijacker.Hijack()
		if err != nil {
			t.Fatalf("hijack: %v", err)
		}
		_ = connection.Close()
		return true
	}
	executor := newTestMergeExecutor(t, server.server.URL+"/executor", keyPath)
	signed, err := SignMergeRequest(key, mergeExecutorTestRequest("merge-op-ambiguous"))
	if err != nil {
		t.Fatalf("SignMergeRequest: %v", err)
	}
	if _, err := executor.RequestMerge(context.Background(), signed); err == nil {
		t.Fatal("a lost response was reported as a merge")
	}
	if got := handlerCalls.Load(); got != 1 {
		t.Fatalf("handler calls = %d, want exactly 1 (no blind retry)", got)
	}

	// A provider 5xx is not retried either: the request may have been applied.
	server = newMergeExecutorTestServer(t, key)
	handlerCalls.Store(0)
	server.handler = func(w http.ResponseWriter, _ *http.Request) bool {
		handlerCalls.Add(1)
		writeTestJSON(w, http.StatusBadGateway, map[string]any{"message": "upstream failed"})
		return true
	}
	executor = newTestMergeExecutor(t, server.server.URL+"/executor", keyPath)
	signed, err = SignMergeRequest(key, mergeExecutorTestRequest("merge-op-5xx"))
	if err != nil {
		t.Fatalf("SignMergeRequest: %v", err)
	}
	if _, err := executor.RequestMerge(context.Background(), signed); err == nil {
		t.Fatal("a 5xx response was reported as a merge")
	}
	if got := handlerCalls.Load(); got != 1 {
		t.Fatalf("handler calls after 5xx = %d, want exactly 1 (no blind retry)", got)
	}
}

// TestHTTPMergeExecutorReadsReceiptByOperationID proves the reconciling read
// exists and distinguishes "no receipt yet" from a read failure.
func TestHTTPMergeExecutorReadsReceiptByOperationID(t *testing.T) {
	keyPath, key := writeMergeExecutorKey(t)
	request := mergeExecutorTestRequest("merge-op-read")
	receipt := mergeExecutorTestReceipt(request)

	server := newMergeExecutorTestServer(t, key)
	server.handler = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodGet {
			return false
		}
		writeTestJSON(w, http.StatusOK, receipt)
		return true
	}
	executor := newTestMergeExecutor(t, server.server.URL+"/executor", keyPath)
	query := MergeReceiptQuery{OperationID: request.OperationID, PullRequest: request.PullRequest}
	read, err := executor.ReadMergeReceipt(context.Background(), query)
	if err != nil {
		t.Fatalf("ReadMergeReceipt: %v", err)
	}
	if read.MergeCommit != receipt.MergeCommit || read.OperationID != request.OperationID {
		t.Fatalf("read receipt = %+v", read)
	}
	reads := server.recordedReads()
	if len(reads) != 1 || reads[0].OperationID != request.OperationID || reads[0].PullRequest.Number != request.PullRequest.Number {
		t.Fatalf("executor receipt reads = %+v", reads)
	}

	// No receipt is a definitive answer, not a transport failure.
	server.handler = func(w http.ResponseWriter, _ *http.Request) bool {
		writeTestJSON(w, http.StatusNotFound, map[string]any{"message": "no receipt"})
		return true
	}
	if _, err := executor.ReadMergeReceipt(context.Background(), query); !errors.Is(err, ErrMergeReceiptNotFound) {
		t.Fatalf("missing receipt error = %v, want ErrMergeReceiptNotFound", err)
	}

	// A receipt that belongs to another operation is refused.
	other := receipt
	other.OperationID = "another-operation"
	server.handler = func(w http.ResponseWriter, _ *http.Request) bool {
		writeTestJSON(w, http.StatusOK, other)
		return true
	}
	if _, err := executor.ReadMergeReceipt(context.Background(), query); !errors.Is(err, ErrMergeReceiptMismatch) {
		t.Fatalf("mismatched receipt error = %v, want ErrMergeReceiptMismatch", err)
	}
}

// TestHTTPMergeExecutorRedactsProviderFailure proves a provider body that
// carries credential material is scrubbed before it can reach evidence.
func TestHTTPMergeExecutorRedactsProviderFailure(t *testing.T) {
	keyPath, key := writeMergeExecutorKey(t)
	const secret = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
	server := newMergeExecutorTestServer(t, key)
	server.handler = func(w http.ResponseWriter, _ *http.Request) bool {
		writeTestJSON(w, http.StatusForbidden, map[string]any{"message": "rejected token " + secret})
		return true
	}
	executor := newTestMergeExecutor(t, server.server.URL+"/executor", keyPath)
	signed, err := SignMergeRequest(key, mergeExecutorTestRequest("merge-op-secret"))
	if err != nil {
		t.Fatalf("SignMergeRequest: %v", err)
	}
	_, err = executor.RequestMerge(context.Background(), signed)
	if err == nil {
		t.Fatal("a provider refusal was reported as a merge")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), secret[4:20]) {
		t.Fatalf("executor error leaked credential material: %v", err)
	}
}

// TestHTTPMergeExecutorRefusesUnsafeConfiguration proves the transport cannot
// be pointed at an unauthenticated remote endpoint or built without a key.
func TestHTTPMergeExecutorRefusesUnsafeConfiguration(t *testing.T) {
	keyPath, _ := writeMergeExecutorKey(t)
	cases := []struct {
		name string
		cfg  MergeExecutorConfig
	}{
		{"plaintext remote endpoint", MergeExecutorConfig{Enabled: true, Endpoint: "http://executor.example.com/merge", SigningKeyFile: keyPath}},
		{"relative endpoint", MergeExecutorConfig{Enabled: true, Endpoint: "/merge", SigningKeyFile: keyPath}},
		{"embedded credentials", MergeExecutorConfig{Enabled: true, Endpoint: "https://user:pass@executor.example.com/merge", SigningKeyFile: keyPath}},
		{"missing key", MergeExecutorConfig{Enabled: true, Endpoint: "https://executor.example.com/merge"}},
		{"short key", MergeExecutorConfig{Enabled: true, Endpoint: "https://executor.example.com/merge", SigningKeyFile: shortKeyFile(t)}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if _, err := NewHTTPMergeExecutor(testCase.cfg); err == nil {
				t.Fatalf("NewHTTPMergeExecutor accepted %+v", testCase.cfg)
			}
		})
	}
	// A disabled section is inert and reads no key file.
	executor, err := NewHTTPMergeExecutor(MergeExecutorConfig{})
	if err != nil {
		t.Fatalf("disabled executor: %v", err)
	}
	if executor.Capabilities().RequestMerge || executor.Capabilities().ReadReceipt {
		t.Fatal("a disabled executor reported capabilities")
	}
	if _, err := executor.RequestMerge(context.Background(), SignedMergeRequest{}); !errors.Is(err, ErrCapabilityUnavailable) {
		t.Fatalf("disabled RequestMerge error = %v, want ErrCapabilityUnavailable", err)
	}
}

func shortKeyFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "short.key")
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatalf("write short key: %v", err)
	}
	return path
}

// TestGitHubReadMergeCandidate proves the first-party adapter reports the
// pre-merge state the lifecycle gate verifies, including the provider's
// mergeability answer and base revision.
func TestGitHubReadMergeCandidate(t *testing.T) {
	var response map[string]any
	openCandidate := func(mergeable any, state string) map[string]any {
		return map[string]any{
			"number": 11, "state": "open", "draft": false, "merged": false,
			"mergeable": mergeable, "mergeable_state": state,
			"head": map[string]any{"ref": "esf/change-1", "sha": testHeadA},
			"base": map[string]any{"ref": "main", "sha": testHeadB},
		}
	}
	response = openCandidate(true, "clean")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/repos/acme/app/pulls/11" {
			writeTestJSON(w, http.StatusNotFound, map[string]any{"message": "not found"})
			return
		}
		writeTestJSON(w, http.StatusOK, response)
	}))
	t.Cleanup(server.Close)

	tokenPath := filepath.Join(t.TempDir(), "github.token")
	if err := os.WriteFile(tokenPath, []byte(testGitHubToken), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}
	adapter, err := NewGitHub(GitHubConfig{Enabled: true, APIBaseURL: server.URL, TokenFile: tokenPath})
	if err != nil {
		t.Fatalf("NewGitHub: %v", err)
	}
	candidate, err := adapter.ReadMergeCandidate(context.Background(), MergeCandidateQuery{
		Repository: "acme/app", PullRequestNumber: 11, ApprovedHead: testHeadA,
	})
	if err != nil {
		t.Fatalf("ReadMergeCandidate: %v", err)
	}
	if !candidate.Verified || candidate.Verification == "" {
		t.Fatalf("candidate = %+v, want a provider-verified read", candidate)
	}
	if candidate.State != "open" || candidate.Draft {
		t.Fatalf("candidate state = %q draft = %v", candidate.State, candidate.Draft)
	}
	if candidate.HeadSHA != testHeadA || candidate.BaseBranch != "main" || candidate.BaseSHA != testHeadB {
		t.Fatalf("candidate = %+v, want the observed head and base", candidate)
	}
	if !candidate.Mergeable || candidate.MergeableState != "clean" {
		t.Fatalf("candidate mergeability = %v/%q", candidate.Mergeable, candidate.MergeableState)
	}

	// GitHub reports mergeable=null while it computes: the read must not turn
	// that into "mergeable".
	response = openCandidate(nil, "unknown")
	candidate, err = adapter.ReadMergeCandidate(context.Background(), MergeCandidateQuery{
		Repository: "acme/app", PullRequestNumber: 11, ApprovedHead: testHeadA,
	})
	if err != nil {
		t.Fatalf("ReadMergeCandidate (unknown mergeability): %v", err)
	}
	if candidate.Mergeable || candidate.MergeableState != "unknown" {
		t.Fatalf("unknown mergeability read = %+v, want mergeable=false/unknown", candidate)
	}
}

// TestClassifyMergeStatusErrorPrefersStructuredProviderFacts proves the merge
// refusal classifier reads a provider's structured error code before its prose,
// and that an unexplained 405/422 answer is "not mergeable" (reconcile), not a
// definitive provider error (L4).
func TestClassifyMergeStatusErrorPrefersStructuredProviderFacts(t *testing.T) {
	cases := []struct {
		name string
		err  *HTTPStatusError
		want MergeRefusalKind
	}{
		{
			name: "structured protected branch code",
			err: &HTTPStatusError{StatusCode: http.StatusUnprocessableEntity,
				Body: `{"message":"Validation Failed","errors":[{"resource":"PullRequest","code":"protected_branch","field":"merge"}]}`},
			want: MergeRefusalBranchProtection,
		},
		{
			name: "structured required status checks code",
			err: &HTTPStatusError{StatusCode: http.StatusMethodNotAllowed,
				Body: `{"message":"not allowed","errors":[{"code":"required_status_checks"}]}`},
			want: MergeRefusalBranchProtection,
		},
		{
			name: "structured merge conflict code",
			err: &HTTPStatusError{StatusCode: http.StatusUnprocessableEntity,
				Body: `{"message":"Validation Failed","errors":[{"code":"merge_conflict"}]}`},
			want: MergeRefusalConflict,
		},
		{
			name: "structured already merged code",
			err: &HTTPStatusError{StatusCode: http.StatusUnprocessableEntity,
				Body: `{"errors":[{"code":"already_merged"}]}`},
			want: MergeRefusalAlreadyMerged,
		},
		{
			name: "provider message not mergeable",
			err: &HTTPStatusError{StatusCode: http.StatusMethodNotAllowed,
				Body: `{"message":"Pull Request is not mergeable"}`},
			want: MergeRefusalNotMergeable,
		},
		{
			name: "unknown 405 reconciles rather than failing definitively",
			err:  &HTTPStatusError{StatusCode: http.StatusMethodNotAllowed, Body: "unexpected provider text"},
			want: MergeRefusalNotMergeable,
		},
		{
			name: "forbidden token is not a merge refusal",
			err:  &HTTPStatusError{StatusCode: http.StatusForbidden, Body: "the token may not merge"},
			want: MergeRefusalUnknown,
		},
		{
			name: "english prose fallback names branch protection",
			err:  &HTTPStatusError{StatusCode: http.StatusUnprocessableEntity, Body: "2 of 3 required status checks are expected."},
			want: MergeRefusalBranchProtection,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := ClassifyMergeStatusError(testCase.err); got != testCase.want {
				t.Fatalf("ClassifyMergeStatusError(%+v) = %q, want %q", testCase.err, got, testCase.want)
			}
		})
	}
	if got := ClassifyMergeStatusError(nil); got != MergeRefusalUnknown {
		t.Fatalf("ClassifyMergeStatusError(nil) = %q", got)
	}
}
