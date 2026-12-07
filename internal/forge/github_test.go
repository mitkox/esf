package forge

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
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/tomlx"
)

// The fake forge below is deliberately small: it serves the exact GitHub REST
// shapes the adapter uses, so a test proves the adapter's HTTP contract rather
// than a mock of our own types.

const testGitHubToken = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"

var (
	testHeadA   = strings.Repeat("a", 40)
	testHeadB   = strings.Repeat("b", 40)
	testMerge   = strings.Repeat("c", 40)
	testDigest1 = "sha256:" + strings.Repeat("1", 64)
	testDigest2 = "sha256:" + strings.Repeat("2", 64)
	testDigest3 = "sha256:" + strings.Repeat("3", 64)
)

type testPull struct {
	Number      int
	Title       string
	Body        string
	State       string
	Draft       bool
	Branch      string
	BaseBranch  string
	HeadSHA     string
	Merged      bool
	MergeCommit string
	MergedAt    time.Time
}

type testStatus struct {
	SHA         string
	State       string
	Context     string
	Description string
	TargetURL   string
}

type testComment struct {
	Number int
	Body   string
}

type testReview struct {
	ID          int
	Login       string
	AccountType string
	State       string
	CommitID    string
	SubmittedAt time.Time
}

type testPermission struct {
	Login       string
	AccountType string
	Permission  string
}

type fakeGitHub struct {
	t      *testing.T
	server *httptest.Server
	token  string

	mu          sync.Mutex
	refs        map[string]string
	pulls       []*testPull
	nextPull    int
	statuses    []testStatus
	statusID    int
	comments    []testComment
	reviews     map[int][]testReview
	permissions map[string]testPermission
	counts      map[string]int
	failModes   map[string][]int
	failBody    string
	redirects   map[string]string
	mergeCommit string
}

func newFakeGitHub(t *testing.T) *fakeGitHub {
	t.Helper()
	f := &fakeGitHub{
		t:           t,
		token:       testGitHubToken,
		refs:        map[string]string{},
		reviews:     map[int][]testReview{},
		permissions: map[string]testPermission{},
		counts:      map[string]int{},
		failModes:   map[string][]int{},
		redirects:   map[string]string{},
		mergeCommit: testMerge,
	}
	f.server = httptest.NewServer(f)
	t.Cleanup(f.server.Close)
	return f
}

func writeTestJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func (f *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	key := r.Method + " " + r.URL.Path
	f.counts[key]++

	if r.Header.Get("Authorization") != "Bearer "+f.token {
		writeTestJSON(w, http.StatusUnauthorized, map[string]any{"message": "Bad credentials"})
		return
	}
	if target, ok := f.redirects[r.URL.Path]; ok {
		w.Header().Set("Location", target)
		w.WriteHeader(http.StatusFound)
		return
	}
	if codes := f.failModes[key]; len(codes) > 0 {
		f.failModes[key] = codes[1:]
		body := f.failBody
		if body == "" {
			body = `{"message":"server error"}`
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(codes[0])
		_, _ = io.WriteString(w, body)
		return
	}

	rest := strings.TrimPrefix(r.URL.Path, "/repos/")
	segs := strings.SplitN(rest, "/", 3)
	if len(segs) < 3 {
		writeTestJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
		return
	}
	repository := segs[0] + "/" + segs[1]
	tail := segs[2]

	switch {
	case tail == "git/refs" && r.Method == http.MethodPost:
		var body struct {
			Ref string `json:"ref"`
			SHA string `json:"sha"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeTestJSON(w, http.StatusBadRequest, map[string]any{"message": "bad request"})
			return
		}
		if _, exists := f.refs[body.Ref]; exists {
			writeTestJSON(w, http.StatusUnprocessableEntity, map[string]any{"message": "Reference already exists"})
			return
		}
		f.refs[body.Ref] = body.SHA
		writeTestJSON(w, http.StatusCreated, map[string]any{
			"ref": body.Ref, "object": map[string]any{"sha": body.SHA, "type": "commit"},
		})

	case strings.HasPrefix(tail, "git/ref/heads/") && r.Method == http.MethodGet:
		ref := "refs/heads/" + strings.TrimPrefix(tail, "git/ref/heads/")
		sha, ok := f.refs[ref]
		if !ok {
			writeTestJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
			return
		}
		writeTestJSON(w, http.StatusOK, map[string]any{
			"ref": ref, "object": map[string]any{"sha": sha, "type": "commit"},
		})

	case tail == "pulls" && r.Method == http.MethodGet:
		head := r.URL.Query().Get("head")
		base := r.URL.Query().Get("base")
		state := r.URL.Query().Get("state")
		out := []map[string]any{}
		for _, pull := range f.pulls {
			if head != "" {
				parts := strings.SplitN(head, ":", 2)
				if len(parts) != 2 || parts[1] != pull.Branch {
					continue
				}
			}
			if base != "" && base != pull.BaseBranch {
				continue
			}
			if state != "" && state != "all" && state != pull.State {
				continue
			}
			out = append(out, f.pullJSON(pull))
		}
		writeTestJSON(w, http.StatusOK, out)

	case tail == "pulls" && r.Method == http.MethodPost:
		var body struct {
			Title string `json:"title"`
			Head  string `json:"head"`
			Base  string `json:"base"`
			Body  string `json:"body"`
			Draft bool   `json:"draft"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeTestJSON(w, http.StatusBadRequest, map[string]any{"message": "bad request"})
			return
		}
		sha, ok := f.refs["refs/heads/"+body.Head]
		if !ok {
			writeTestJSON(w, http.StatusUnprocessableEntity, map[string]any{"message": "head branch not found"})
			return
		}
		f.nextPull++
		pull := &testPull{
			Number: f.nextPull, Title: body.Title, Body: body.Body, State: "open",
			Draft: body.Draft, Branch: body.Head, BaseBranch: body.Base, HeadSHA: sha,
		}
		f.pulls = append(f.pulls, pull)
		writeTestJSON(w, http.StatusCreated, f.pullJSON(pull))

	case strings.HasPrefix(tail, "pulls/"):
		path := strings.TrimPrefix(tail, "pulls/")
		switch {
		case strings.HasSuffix(path, "/reviews") && r.Method == http.MethodGet:
			number, _ := strconv.Atoi(strings.TrimSuffix(path, "/reviews"))
			out := []map[string]any{}
			for _, review := range f.reviews[number] {
				out = append(out, map[string]any{
					"id": review.ID,
					"user": map[string]any{
						"login": review.Login, "type": review.AccountType,
					},
					"state":        review.State,
					"commit_id":    review.CommitID,
					"submitted_at": review.SubmittedAt.UTC().Format(time.RFC3339),
				})
			}
			writeTestJSON(w, http.StatusOK, out)
		case strings.HasSuffix(path, "/merge") && r.Method == http.MethodPut:
			number, _ := strconv.Atoi(strings.TrimSuffix(path, "/merge"))
			var body struct {
				SHA         string `json:"sha"`
				MergeMethod string `json:"merge_method"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				writeTestJSON(w, http.StatusBadRequest, map[string]any{"message": "bad request"})
				return
			}
			pull := f.pullByNumber(number)
			if pull == nil {
				writeTestJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
				return
			}
			if body.SHA != "" && body.SHA != pull.HeadSHA {
				writeTestJSON(w, http.StatusConflict, map[string]any{"message": "Head branch was modified"})
				return
			}
			pull.Merged = true
			pull.MergeCommit = f.mergeCommit
			pull.State = "closed"
			pull.MergedAt = time.Now().UTC()
			writeTestJSON(w, http.StatusOK, map[string]any{
				"sha": pull.MergeCommit, "merged": true, "message": "Pull Request successfully merged",
			})
		default:
			number, err := strconv.Atoi(path)
			if err != nil {
				writeTestJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
				return
			}
			pull := f.pullByNumber(number)
			if pull == nil {
				writeTestJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
				return
			}
			switch r.Method {
			case http.MethodGet:
				writeTestJSON(w, http.StatusOK, f.pullJSON(pull))
			case http.MethodPatch:
				var body struct {
					Body string `json:"body"`
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					writeTestJSON(w, http.StatusBadRequest, map[string]any{"message": "bad request"})
					return
				}
				pull.Body = body.Body
				writeTestJSON(w, http.StatusOK, f.pullJSON(pull))
			default:
				writeTestJSON(w, http.StatusMethodNotAllowed, map[string]any{"message": "Method Not Allowed"})
			}
		}

	case strings.HasPrefix(tail, "statuses/") && r.Method == http.MethodPost:
		var body struct {
			State       string `json:"state"`
			Context     string `json:"context"`
			Description string `json:"description"`
			TargetURL   string `json:"target_url"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeTestJSON(w, http.StatusBadRequest, map[string]any{"message": "bad request"})
			return
		}
		f.statusID++
		sha := strings.TrimPrefix(tail, "statuses/")
		f.statuses = append(f.statuses, testStatus{
			SHA: sha, State: body.State, Context: body.Context,
			Description: body.Description, TargetURL: body.TargetURL,
		})
		writeTestJSON(w, http.StatusCreated, map[string]any{
			"id": f.statusID, "sha": sha, "state": body.State, "context": body.Context,
		})

	case strings.HasPrefix(tail, "collaborators/") && strings.HasSuffix(tail, "/permission") && r.Method == http.MethodGet:
		login := strings.TrimSuffix(strings.TrimPrefix(tail, "collaborators/"), "/permission")
		permission, ok := f.permissions[login]
		if !ok {
			writeTestJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
			return
		}
		writeTestJSON(w, http.StatusOK, map[string]any{
			"permission": permission.Permission,
			"user":       map[string]any{"login": permission.Login, "type": permission.AccountType},
		})

	case strings.HasPrefix(tail, "issues/") && strings.HasSuffix(tail, "/comments") && r.Method == http.MethodPost:
		number, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(tail, "issues/"), "/comments"))
		var body struct {
			Body string `json:"body"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeTestJSON(w, http.StatusBadRequest, map[string]any{"message": "bad request"})
			return
		}
		f.comments = append(f.comments, testComment{Number: number, Body: body.Body})
		writeTestJSON(w, http.StatusCreated, map[string]any{
			"id": len(f.comments), "body": body.Body,
			"html_url": fmt.Sprintf("%s/%s/pull/%d#issuecomment-%d", f.server.URL, repository, number, len(f.comments)),
		})

	default:
		writeTestJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
	}
}

func (f *fakeGitHub) pullJSON(pull *testPull) map[string]any {
	out := map[string]any{
		"number":   pull.Number,
		"title":    pull.Title,
		"body":     pull.Body,
		"state":    pull.State,
		"draft":    pull.Draft,
		"html_url": fmt.Sprintf("%s/acme/app/pull/%d", f.server.URL, pull.Number),
		"head":     map[string]any{"ref": pull.Branch, "sha": pull.HeadSHA},
		"base":     map[string]any{"ref": pull.BaseBranch},
		"merged":   pull.Merged,
	}
	if pull.MergeCommit != "" {
		out["merge_commit_sha"] = pull.MergeCommit
	}
	if !pull.MergedAt.IsZero() {
		out["merged_at"] = pull.MergedAt.UTC().Format(time.RFC3339)
	}
	return out
}

func (f *fakeGitHub) pullByNumber(number int) *testPull {
	for _, pull := range f.pulls {
		if pull.Number == number {
			return pull
		}
	}
	return nil
}

func (f *fakeGitHub) setFail(method, path string, codes ...int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failModes[method+" "+path] = codes
}

func (f *fakeGitHub) setFailBody(body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failBody = body
}

func (f *fakeGitHub) setRedirect(path, target string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.redirects[path] = target
}

func (f *fakeGitHub) count(method, path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.counts[method+" "+path]
}

func (f *fakeGitHub) snapshot() ([]testStatus, []testComment, map[string]string, []*testPull) {
	f.mu.Lock()
	defer f.mu.Unlock()
	refs := make(map[string]string, len(f.refs))
	for ref, sha := range f.refs {
		refs[ref] = sha
	}
	pulls := make([]*testPull, 0, len(f.pulls))
	for _, pull := range f.pulls {
		copyPull := *pull
		pulls = append(pulls, &copyPull)
	}
	return append([]testStatus(nil), f.statuses...), append([]testComment(nil), f.comments...), refs, pulls
}

func newTestGitHubAdapter(t *testing.T, f *fakeGitHub) *GitHub {
	t.Helper()
	dir := t.TempDir()
	tokenPath := writeSecretFile(t, dir, "github.token", testGitHubToken)
	cfg := DefaultGitHubConfig()
	cfg.Enabled = true
	cfg.APIBaseURL = f.server.URL
	cfg.TokenFile = tokenPath
	cfg.RequestTimeout = tomlx.FromStd(2 * time.Second)
	cfg.RetryBaseBackoff = tomlx.FromStd(time.Millisecond)
	cfg.RetryMaxBackoff = tomlx.FromStd(5 * time.Millisecond)
	adapter, err := NewGitHub(cfg)
	if err != nil {
		t.Fatalf("NewGitHub: %v", err)
	}
	return adapter
}

func testPullRequestPublication() PullRequestPublication {
	return PullRequestPublication{
		Repository:        "acme/app",
		ChangeID:          "change-1",
		Revision:          "rev-1",
		BaseBranch:        "main",
		HeadSHA:           testHeadA,
		Title:             "ESF change change-1",
		ArtifactDigest:    testDigest1,
		RunEvidenceDigest: testDigest2,
		EvidenceSummary:   "Deterministic gates passed: 3 of 3.",
		Draft:             true,
	}
}

func TestGitHubConfigValidation(t *testing.T) {
	dir := t.TempDir()
	tokenPath := writeSecretFile(t, dir, "github.token", testGitHubToken)
	shortPath := writeSecretFile(t, dir, "short.token", "short")
	worldReadable := filepath.Join(dir, "world.token")
	if err := os.WriteFile(worldReadable, []byte(testGitHubToken+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		mutate  func(*GitHubConfig)
		wantErr bool
	}{
		{name: "disabled ignores settings", mutate: func(c *GitHubConfig) { c.APIBaseURL = "not a url" }},
		{name: "valid", mutate: func(c *GitHubConfig) {
			c.Enabled = true
			c.APIBaseURL = "https://api.github.com"
			c.TokenFile = tokenPath
		}},
		{name: "loopback plaintext allowed", mutate: func(c *GitHubConfig) {
			c.Enabled = true
			c.APIBaseURL = "http://127.0.0.1:9999"
			c.TokenFile = tokenPath
		}},
		{name: "remote plaintext refused", mutate: func(c *GitHubConfig) {
			c.Enabled = true
			c.APIBaseURL = "http://api.example.com"
			c.TokenFile = tokenPath
		}, wantErr: true},
		{name: "relative token path refused", mutate: func(c *GitHubConfig) {
			c.Enabled = true
			c.APIBaseURL = "https://api.github.com"
			c.TokenFile = "github.token"
		}, wantErr: true},
		{name: "world readable token refused", mutate: func(c *GitHubConfig) {
			c.Enabled = true
			c.APIBaseURL = "https://api.github.com"
			c.TokenFile = worldReadable
		}, wantErr: true},
		{name: "short token refused", mutate: func(c *GitHubConfig) {
			c.Enabled = true
			c.APIBaseURL = "https://api.github.com"
			c.TokenFile = shortPath
		}, wantErr: true},
		{name: "unknown permission refused", mutate: func(c *GitHubConfig) {
			c.Enabled = true
			c.APIBaseURL = "https://api.github.com"
			c.TokenFile = tokenPath
			c.RepositoryPermission = "root"
		}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultGitHubConfig()
			tc.mutate(&cfg)
			err := cfg.Validate()
			if tc.wantErr && err == nil {
				t.Fatalf("Validate() = nil, want error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
		})
	}
}

func TestGitHubDisabledAdapterRefusesEveryCapability(t *testing.T) {
	adapter, err := NewGitHub(GitHubConfig{})
	if err != nil {
		t.Fatalf("NewGitHub(disabled): %v", err)
	}
	if adapter.Name() != ProviderGitHub {
		t.Fatalf("Name() = %q, want %q", adapter.Name(), ProviderGitHub)
	}
	if got := adapter.Capabilities(); got != (ForgeCapabilities{}) {
		t.Fatalf("disabled capabilities = %+v, want zero", got)
	}
	_, err = adapter.PublishStatus(context.Background(), StatusPublication{})
	if !errors.Is(err, ErrCapabilityUnavailable) {
		t.Fatalf("PublishStatus error = %v, want ErrCapabilityUnavailable", err)
	}
	_, err = adapter.PublishBranch(context.Background(), BranchPublication{})
	if !errors.Is(err, ErrCapabilityUnavailable) {
		t.Fatalf("PublishBranch error = %v, want ErrCapabilityUnavailable", err)
	}
}

func TestGitHubPublishesDraftPullRequestWithDigests(t *testing.T) {
	f := newFakeGitHub(t)
	adapter := newTestGitHubAdapter(t, f)
	pub := testPullRequestPublication()

	pull, err := adapter.PublishPullRequest(context.Background(), pub)
	if err != nil {
		t.Fatalf("PublishPullRequest: %v", err)
	}
	if pull.Number <= 0 || !pull.Created || pull.Existing {
		t.Fatalf("pull = %+v, want a newly created pull request", pull)
	}
	if !pull.Draft {
		t.Fatalf("pull.Draft = false, want the draft requested before review")
	}
	if pull.Branch == "" || !strings.HasPrefix(pull.Branch, "esf/change-") {
		t.Fatalf("pull.Branch = %q, want a deterministic esf/change branch", pull.Branch)
	}
	for _, want := range []string{testDigest1, testDigest2, pub.EvidenceSummary} {
		if !strings.Contains(pull.Body, want) {
			t.Fatalf("pull request body missing %q:\n%s", want, pull.Body)
		}
	}

	statuses, comments, refs, pulls := f.snapshot()
	if len(statuses) != 0 || len(comments) != 0 {
		t.Fatalf("unexpected status or comment writes: %v %v", statuses, comments)
	}
	if got := refs["refs/heads/"+pull.Branch]; got != testHeadA {
		t.Fatalf("branch ref = %q, want %q", got, testHeadA)
	}
	if len(pulls) != 1 || pulls[0].Body != pull.Body {
		t.Fatalf("provider pull request body differs from returned body")
	}
}

func TestGitHubRetriedPublicationReturnsSamePullRequest(t *testing.T) {
	f := newFakeGitHub(t)
	adapter := newTestGitHubAdapter(t, f)
	pub := testPullRequestPublication()

	first, err := adapter.PublishPullRequest(context.Background(), pub)
	if err != nil {
		t.Fatalf("first PublishPullRequest: %v", err)
	}
	second, err := adapter.PublishPullRequest(context.Background(), pub)
	if err != nil {
		t.Fatalf("retried PublishPullRequest: %v", err)
	}
	if second.Number != first.Number {
		t.Fatalf("retry number = %d, want %d (same pull request)", second.Number, first.Number)
	}
	if first.Created != true || second.Created != false || second.Existing != true {
		t.Fatalf("created flags = %t/%t/%t, want true/false/true", first.Created, second.Created, second.Existing)
	}
	if got := f.count(http.MethodPost, "/repos/acme/app/pulls"); got != 1 {
		t.Fatalf("POST pulls count = %d, want 1 (no second pull request)", got)
	}
	if got := f.count(http.MethodPost, "/repos/acme/app/git/refs"); got != 1 {
		t.Fatalf("POST git refs count = %d, want 1 (no duplicate branch)", got)
	}
}

func TestGitHubWritebackAddsFinalBundleDigest(t *testing.T) {
	f := newFakeGitHub(t)
	adapter := newTestGitHubAdapter(t, f)
	pub := testPullRequestPublication()
	pull, err := adapter.PublishPullRequest(context.Background(), pub)
	if err != nil {
		t.Fatalf("PublishPullRequest: %v", err)
	}

	writeback := EvidenceWriteback{
		Repository:        "acme/app",
		PullRequestNumber: pull.Number,
		ChangeID:          pub.ChangeID,
		BundleDigest:      testDigest3,
	}
	updated, err := adapter.WritebackEvidence(context.Background(), writeback)
	if err != nil {
		t.Fatalf("WritebackEvidence: %v", err)
	}
	for _, want := range []string{testDigest1, testDigest2, testDigest3} {
		if !strings.Contains(updated.Body, want) {
			t.Fatalf("updated body missing %q:\n%s", want, updated.Body)
		}
	}
	if strings.Contains(updated.Body, "pending") {
		t.Fatalf("updated body still says pending:\n%s", updated.Body)
	}

	second, err := adapter.WritebackEvidence(context.Background(), writeback)
	if err != nil {
		t.Fatalf("repeated WritebackEvidence: %v", err)
	}
	if second.Body != updated.Body {
		t.Fatalf("repeated writeback changed the body")
	}
	if got := f.count(http.MethodPatch, fmt.Sprintf("/repos/acme/app/pulls/%d", pull.Number)); got != 1 {
		t.Fatalf("PATCH pulls count = %d, want 1 (idempotent writeback)", got)
	}
	_, _, _, pulls := f.snapshot()
	if len(pulls) != 1 || pulls[0].Body != updated.Body {
		t.Fatalf("provider body differs from returned body")
	}
}

func TestGitHubPublishesPendingStatusUntilCleared(t *testing.T) {
	f := newFakeGitHub(t)
	adapter := newTestGitHubAdapter(t, f)
	pending := StatusPublication{
		Repository:  "acme/app",
		CommitSHA:   testHeadA,
		Context:     "esf/change-lifecycle",
		State:       StatusPending,
		Description: "Awaiting approval",
	}
	receipt, err := adapter.PublishStatus(context.Background(), pending)
	if err != nil {
		t.Fatalf("PublishStatus(pending): %v", err)
	}
	if receipt.State != StatusPending || receipt.CommitSHA != testHeadA || receipt.Context != pending.Context {
		t.Fatalf("receipt = %+v, want the pending status echoed", receipt)
	}
	statuses, _, _, _ := f.snapshot()
	if len(statuses) != 1 || statuses[0].State != "pending" {
		t.Fatalf("provider statuses = %+v, want exactly one pending status", statuses)
	}

	cleared := pending
	cleared.State = StatusSuccess
	cleared.Description = "Approved"
	if _, err := adapter.PublishStatus(context.Background(), cleared); err != nil {
		t.Fatalf("PublishStatus(success): %v", err)
	}
	statuses, _, _, _ = f.snapshot()
	if len(statuses) != 2 || statuses[1].State != "success" || statuses[1].Context != pending.Context {
		t.Fatalf("provider statuses = %+v, want pending then success", statuses)
	}
}

func TestGitHubPublishesComment(t *testing.T) {
	f := newFakeGitHub(t)
	adapter := newTestGitHubAdapter(t, f)
	comment, err := adapter.PublishComment(context.Background(), CommentPublication{
		Repository:        "acme/app",
		PullRequestNumber: 7,
		Body:              "ESF evidence published.",
	})
	if err != nil {
		t.Fatalf("PublishComment: %v", err)
	}
	if comment.ID == "" || comment.Body != "ESF evidence published." {
		t.Fatalf("comment = %+v", comment)
	}
	_, comments, _, _ := f.snapshot()
	if len(comments) != 1 || comments[0].Number != 7 {
		t.Fatalf("provider comments = %+v", comments)
	}
}

func TestGitHubReadReviewsReportsVerifiedFactsOnly(t *testing.T) {
	f := newFakeGitHub(t)
	adapter := newTestGitHubAdapter(t, f)
	submitted := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	f.mu.Lock()
	f.reviews[12] = []testReview{
		{ID: 1, Login: "alice", AccountType: "User", State: "APPROVED", CommitID: testHeadA, SubmittedAt: submitted},
		{ID: 2, Login: "renovate[bot]", AccountType: "Bot", State: "APPROVED", CommitID: testHeadA, SubmittedAt: submitted},
		{ID: 3, Login: "readonly", AccountType: "User", State: "APPROVED", CommitID: testHeadA, SubmittedAt: submitted},
		{ID: 4, Login: "", AccountType: "", State: "APPROVED", CommitID: testHeadA, SubmittedAt: submitted},
		{ID: 5, Login: "bob", AccountType: "User", State: "APPROVED", CommitID: testHeadB, SubmittedAt: submitted},
		{ID: 6, Login: "carol", AccountType: "User", State: "COMMENTED", CommitID: testHeadA, SubmittedAt: submitted},
		{ID: 7, Login: "dave", AccountType: "User", State: "FUTURE_PROVIDER_STATE", CommitID: testHeadA, SubmittedAt: submitted},
	}
	f.permissions["alice"] = testPermission{Login: "alice", AccountType: "User", Permission: "write"}
	f.permissions["renovate[bot]"] = testPermission{Login: "renovate[bot]", AccountType: "Bot", Permission: "admin"}
	f.permissions["readonly"] = testPermission{Login: "readonly", AccountType: "User", Permission: "read"}
	f.permissions["bob"] = testPermission{Login: "bob", AccountType: "User", Permission: "write"}
	f.permissions["carol"] = testPermission{Login: "carol", AccountType: "User", Permission: "admin"}
	f.permissions["dave"] = testPermission{Login: "dave", AccountType: "User", Permission: "write"}
	f.mu.Unlock()

	reviews, err := adapter.ReadReviews(context.Background(), ReviewQuery{
		Repository:        "acme/app",
		PullRequestNumber: 12,
		ExpectedHead:      testHeadA,
		MinimumPermission: "write",
	})
	if err != nil {
		t.Fatalf("ReadReviews: %v", err)
	}
	if len(reviews) != 7 {
		t.Fatalf("len(reviews) = %d, want 7", len(reviews))
	}
	byActor := map[string]Review{}
	for _, review := range reviews {
		byActor[review.Actor] = review
	}
	if got := byActor["alice"]; !got.Verified || got.Decision != ReviewApprove || got.Permission != "write" || !got.PermissionVerified || got.HeadSHA != testHeadA {
		t.Fatalf("alice review = %+v, want a verified approve fact", got)
	}
	if got := byActor["renovate[bot]"]; got.Verified || !strings.Contains(strings.ToLower(got.UnverifiedReason), "bot") {
		t.Fatalf("bot review = %+v, want unverified bot", got)
	}
	if got := byActor["readonly"]; got.Verified || !strings.Contains(got.UnverifiedReason, "permission") {
		t.Fatalf("read-only review = %+v, want unverified permission", got)
	}
	if got := byActor[""]; got.Verified || got.UnverifiedReason == "" {
		t.Fatalf("unattributed review = %+v, want unverified with a reason", got)
	}
	if got := byActor["bob"]; got.Verified || !strings.Contains(got.UnverifiedReason, "head") {
		t.Fatalf("stale-head review = %+v, want unverified stale head", got)
	}
	if got := byActor["carol"]; !got.Verified || got.Decision != ReviewComment {
		t.Fatalf("comment review = %+v, want a verified comment (never an approval)", got)
	}
	if got := byActor["dave"]; got.Verified || got.Decision != ReviewUnknown {
		t.Fatalf("unknown-state review = %+v, want an unverified unknown decision", got)
	}
}

func TestGitHubReadPermissionFacts(t *testing.T) {
	f := newFakeGitHub(t)
	adapter := newTestGitHubAdapter(t, f)
	f.mu.Lock()
	f.permissions["alice"] = testPermission{Login: "alice", AccountType: "User", Permission: "admin"}
	f.permissions["readonly"] = testPermission{Login: "readonly", AccountType: "User", Permission: "read"}
	f.permissions["renovate[bot]"] = testPermission{Login: "renovate[bot]", AccountType: "Bot", Permission: "write"}
	f.mu.Unlock()

	alice, err := adapter.ReadPermission(context.Background(), PermissionQuery{Repository: "acme/app", Actor: "alice", MinimumPermission: "write"})
	if err != nil {
		t.Fatalf("ReadPermission(alice): %v", err)
	}
	if !alice.Verified || !alice.MeetsRequirement || alice.Permission != "admin" || alice.AccountType != "User" {
		t.Fatalf("alice fact = %+v, want verified admin", alice)
	}
	readonly, err := adapter.ReadPermission(context.Background(), PermissionQuery{Repository: "acme/app", Actor: "readonly", MinimumPermission: "write"})
	if err != nil {
		t.Fatalf("ReadPermission(readonly): %v", err)
	}
	if !readonly.Verified || readonly.MeetsRequirement {
		t.Fatalf("read-only fact = %+v, want verified but insufficient", readonly)
	}
	bot, err := adapter.ReadPermission(context.Background(), PermissionQuery{Repository: "acme/app", Actor: "renovate[bot]", MinimumPermission: "write"})
	if err != nil {
		t.Fatalf("ReadPermission(bot): %v", err)
	}
	if bot.MeetsRequirement || !strings.Contains(strings.ToLower(bot.Reason), "bot") {
		t.Fatalf("bot fact = %+v, want not human", bot)
	}
	missing, err := adapter.ReadPermission(context.Background(), PermissionQuery{Repository: "acme/app", Actor: "stranger", MinimumPermission: "write"})
	if err != nil {
		t.Fatalf("ReadPermission(stranger): %v", err)
	}
	if missing.MeetsRequirement || missing.Permission != "none" || missing.Reason == "" {
		t.Fatalf("stranger fact = %+v, want no permission with a reason", missing)
	}
}

func TestGitHubRetriesRateLimitAndServerErrors(t *testing.T) {
	f := newFakeGitHub(t)
	adapter := newTestGitHubAdapter(t, f)
	path := "/repos/acme/app/statuses/" + testHeadA
	f.setFail(http.MethodPost, path, http.StatusTooManyRequests, http.StatusBadGateway)

	pending := StatusPublication{
		Repository: "acme/app", CommitSHA: testHeadA, Context: "esf/change-lifecycle",
		State: StatusPending, Description: "Awaiting approval",
	}
	if _, err := adapter.PublishStatus(context.Background(), pending); err != nil {
		t.Fatalf("PublishStatus after retryable failures: %v", err)
	}
	if got := f.count(http.MethodPost, path); got != 3 {
		t.Fatalf("attempts = %d, want 3 after 429 and 5xx", got)
	}
}

func TestGitHubRecordsExhaustedRetriesAsError(t *testing.T) {
	f := newFakeGitHub(t)
	adapter := newTestGitHubAdapter(t, f)
	path := "/repos/acme/app/statuses/" + testHeadA
	f.setFail(http.MethodPost, path, http.StatusInternalServerError, http.StatusInternalServerError, http.StatusServiceUnavailable)

	_, err := adapter.PublishStatus(context.Background(), StatusPublication{
		Repository: "acme/app", CommitSHA: testHeadA, Context: "esf/change-lifecycle",
		State: StatusSuccess, Description: "Approved",
	})
	if err == nil {
		t.Fatal("PublishStatus error = nil, want exhausted-retry error")
	}
	if !strings.Contains(err.Error(), "503") && !strings.Contains(err.Error(), "500") {
		t.Fatalf("error %q does not record the provider status", err)
	}
	if got := f.count(http.MethodPost, path); got != 3 {
		t.Fatalf("attempts = %d, want the bounded 3", got)
	}
}

func TestGitHubRedactsTokenFromErrorsAndFormatting(t *testing.T) {
	f := newFakeGitHub(t)
	adapter := newTestGitHubAdapter(t, f)
	tokenShaped := "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	f.setFailBody(`{"message":"rejected ` + testGitHubToken + ` and ` + tokenShaped + `"}`)
	path := "/repos/acme/app/statuses/" + testHeadA
	f.setFail(http.MethodPost, path, http.StatusInternalServerError, http.StatusInternalServerError, http.StatusInternalServerError)

	_, err := adapter.PublishStatus(context.Background(), StatusPublication{
		Repository: "acme/app", CommitSHA: testHeadA, Context: "esf/change-lifecycle",
		State: StatusPending, Description: "Awaiting approval",
	})
	if err == nil {
		t.Fatal("PublishStatus error = nil, want a provider error")
	}
	if strings.Contains(err.Error(), testGitHubToken) {
		t.Fatalf("error leaked the configured token: %q", err)
	}
	if strings.Contains(err.Error(), tokenShaped) {
		t.Fatalf("error leaked a token-shaped response string: %q", err)
	}
	for _, rendered := range []string{
		fmt.Sprintf("%v", adapter),
		fmt.Sprintf("%#v", adapter),
		fmt.Sprintf("%v", *adapter),
	} {
		if strings.Contains(rendered, testGitHubToken) || strings.Contains(rendered, tokenShaped) {
			t.Fatalf("adapter formatting leaked a credential: %q", rendered)
		}
	}

	// A provider response body returned to the caller is stored as evidence.
	// A human-edited body that contains a token-shaped string is redacted
	// before the adapter hands it back.
	pull, err := adapter.PublishPullRequest(context.Background(), testPullRequestPublication())
	if err != nil {
		t.Fatalf("PublishPullRequest: %v", err)
	}
	f.mu.Lock()
	f.pullByNumber(pull.Number).Body += "\nleaked " + tokenShaped
	f.mu.Unlock()
	again, err := adapter.PublishPullRequest(context.Background(), testPullRequestPublication())
	if err != nil {
		t.Fatalf("retried PublishPullRequest: %v", err)
	}
	if strings.Contains(again.Body, tokenShaped) {
		t.Fatalf("returned pull request body leaked a token-shaped string:\n%s", again.Body)
	}
}

func TestGitHubRefusesRedirect(t *testing.T) {
	var targetHits int
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { targetHits++ }))
	t.Cleanup(target.Close)

	f := newFakeGitHub(t)
	adapter := newTestGitHubAdapter(t, f)
	path := "/repos/acme/app/collaborators/alice/permission"
	f.mu.Lock()
	f.permissions["alice"] = testPermission{Login: "alice", AccountType: "User", Permission: "write"}
	f.mu.Unlock()
	f.setRedirect(path, target.URL+"/steal")

	_, err := adapter.ReadPermission(context.Background(), PermissionQuery{Repository: "acme/app", Actor: "alice"})
	if err == nil {
		t.Fatal("ReadPermission error = nil, want a refused redirect")
	}
	if targetHits != 0 {
		t.Fatalf("redirect target was reached %d times, want 0", targetHits)
	}
}

func TestGitHubMergeReturnsVerifiedReceipt(t *testing.T) {
	f := newFakeGitHub(t)
	adapter := newTestGitHubAdapter(t, f)
	pub := testPullRequestPublication()
	pull, err := adapter.PublishPullRequest(context.Background(), pub)
	if err != nil {
		t.Fatalf("PublishPullRequest: %v", err)
	}
	request := MergeRequest{
		ChangeID:       pub.ChangeID,
		ArtifactDigest: pub.ArtifactDigest,
		ApprovedHead:   testHeadA,
		PolicyDigest:   testDigest2,
		OperationID:    "merge-op-1",
		PullRequest: PullRequestIdentity{
			Provider: ProviderGitHub, Repository: "acme/app", Number: pull.Number,
			Branch: pull.Branch, BaseBranch: "main", HeadSHA: testHeadA,
		},
		MergeMethod: "merge",
		IssuedAt:    time.Now().UTC(),
	}
	receipt, err := adapter.Merge(context.Background(), request)
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	if !receipt.Verified || receipt.Verification == "" {
		t.Fatalf("receipt = %+v, want a provider-verified receipt", receipt)
	}
	if receipt.MergeCommit != testMerge || receipt.ObservedHead != testHeadA {
		t.Fatalf("receipt = %+v, want the observed merge commit and head", receipt)
	}
	if err := ValidateMergeReceipt(request, receipt); err != nil {
		t.Fatalf("ValidateMergeReceipt: %v", err)
	}

	again, err := adapter.Merge(context.Background(), request)
	if err != nil {
		t.Fatalf("repeated Merge: %v", err)
	}
	if again.MergeCommit != receipt.MergeCommit {
		t.Fatalf("retried merge commit = %q, want %q", again.MergeCommit, receipt.MergeCommit)
	}
	if got := f.count(http.MethodPut, fmt.Sprintf("/repos/acme/app/pulls/%d/merge", pull.Number)); got != 1 {
		t.Fatalf("PUT merge count = %d, want 1", got)
	}
}

func TestGitHubMergeRejectsMovedHead(t *testing.T) {
	f := newFakeGitHub(t)
	adapter := newTestGitHubAdapter(t, f)
	pub := testPullRequestPublication()
	pull, err := adapter.PublishPullRequest(context.Background(), pub)
	if err != nil {
		t.Fatalf("PublishPullRequest: %v", err)
	}
	request := MergeRequest{
		ChangeID:       pub.ChangeID,
		ArtifactDigest: pub.ArtifactDigest,
		ApprovedHead:   testHeadB,
		PolicyDigest:   testDigest2,
		OperationID:    "merge-op-2",
		PullRequest: PullRequestIdentity{
			Provider: ProviderGitHub, Repository: "acme/app", Number: pull.Number,
			Branch: pull.Branch, BaseBranch: "main", HeadSHA: testHeadA,
		},
		MergeMethod: "merge",
		IssuedAt:    time.Now().UTC(),
	}
	if _, err := adapter.Merge(context.Background(), request); !errors.Is(err, ErrHeadMoved) {
		t.Fatalf("Merge error = %v, want ErrHeadMoved", err)
	}
	if got := f.count(http.MethodPut, fmt.Sprintf("/repos/acme/app/pulls/%d/merge", pull.Number)); got != 0 {
		t.Fatalf("PUT merge count = %d, want 0", got)
	}
}

func TestMergeRequestSignatureAndReceiptValidation(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	request := MergeRequest{
		ChangeID:       "change-1",
		ArtifactDigest: testDigest1,
		ApprovedHead:   testHeadA,
		PolicyDigest:   testDigest2,
		OperationID:    "merge-op-3",
		PullRequest: PullRequestIdentity{
			Provider: ProviderGitHub, Repository: "acme/app", Number: 4,
			Branch: "esf/change-x", BaseBranch: "main", HeadSHA: testHeadA,
		},
		MergeMethod: "squash",
		Nonce:       "nonce-1",
		IssuedAt:    time.Now().UTC(),
	}
	signed, err := SignMergeRequest(key, request)
	if err != nil {
		t.Fatalf("SignMergeRequest: %v", err)
	}
	if signed.Algorithm != MergeSignatureAlgorithm || signed.Signature == "" {
		t.Fatalf("signed request = %+v", signed)
	}
	if err := VerifySignedMergeRequest(key, signed); err != nil {
		t.Fatalf("VerifySignedMergeRequest: %v", err)
	}
	tampered := signed
	tampered.Request.ApprovedHead = testHeadB
	if err := VerifySignedMergeRequest(key, tampered); !errors.Is(err, ErrMergeRequestSignature) {
		t.Fatalf("tampered verify error = %v, want ErrMergeRequestSignature", err)
	}
	if err := VerifySignedMergeRequest([]byte(strings.Repeat("w", 32)), signed); !errors.Is(err, ErrMergeRequestSignature) {
		t.Fatalf("wrong-key verify error = %v, want ErrMergeRequestSignature", err)
	}

	receipt := MergeReceipt{
		Provider:       ProviderGitHub,
		OperationID:    request.OperationID,
		ChangeID:       request.ChangeID,
		PullRequest:    request.PullRequest,
		MergeCommit:    testMerge,
		ObservedHead:   testHeadA,
		MergedAt:       time.Now().UTC(),
		Verified:       true,
		Verification:   "provider-readback",
		ArtifactDigest: request.ArtifactDigest,
		PolicyDigest:   request.PolicyDigest,
	}
	if err := ValidateMergeReceipt(request, receipt); err != nil {
		t.Fatalf("ValidateMergeReceipt(valid): %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*MergeReceipt)
		want   error
	}{
		{"operation id", func(r *MergeReceipt) { r.OperationID = "other" }, ErrMergeReceiptMismatch},
		{"change id", func(r *MergeReceipt) { r.ChangeID = "other" }, ErrMergeReceiptMismatch},
		{"pull request", func(r *MergeReceipt) { r.PullRequest.Number++ }, ErrMergeReceiptMismatch},
		{"observed head", func(r *MergeReceipt) { r.ObservedHead = testHeadB }, ErrMergeReceiptMismatch},
		{"missing merge commit", func(r *MergeReceipt) { r.MergeCommit = "" }, ErrMergeReceiptMismatch},
		{"missing timestamp", func(r *MergeReceipt) { r.MergedAt = time.Time{} }, ErrMergeReceiptMismatch},
		{"artifact digest", func(r *MergeReceipt) { r.ArtifactDigest = testDigest3 }, ErrMergeReceiptMismatch},
		{"unverified", func(r *MergeReceipt) { r.Verified = false }, ErrMergeReceiptUnverified},
		{"missing verification", func(r *MergeReceipt) { r.Verification = "" }, ErrMergeReceiptUnverified},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			broken := receipt
			tc.mutate(&broken)
			err := ValidateMergeReceipt(request, broken)
			if !errors.Is(err, tc.want) {
				t.Fatalf("ValidateMergeReceipt error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestGitHubPublicationValidationRefusesSecretsAndBadInput(t *testing.T) {
	f := newFakeGitHub(t)
	adapter := newTestGitHubAdapter(t, f)

	cases := []struct {
		name   string
		mutate func(*PullRequestPublication)
	}{
		{"missing repository", func(p *PullRequestPublication) { p.Repository = "" }},
		{"missing change", func(p *PullRequestPublication) { p.ChangeID = "" }},
		{"missing revision", func(p *PullRequestPublication) { p.Revision = "" }},
		{"missing head", func(p *PullRequestPublication) { p.HeadSHA = "not-a-sha" }},
		{"missing artifact digest", func(p *PullRequestPublication) { p.ArtifactDigest = "" }},
		{"missing evidence digest", func(p *PullRequestPublication) { p.RunEvidenceDigest = "1234" }},
		{"token in summary", func(p *PullRequestPublication) { p.EvidenceSummary = "oops " + testGitHubToken }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pub := testPullRequestPublication()
			tc.mutate(&pub)
			if _, err := adapter.PublishPullRequest(context.Background(), pub); err == nil {
				t.Fatal("PublishPullRequest error = nil, want a refused publication")
			}
		})
	}
}

func TestGitHubRetriedPublicationPreservesBundleWriteback(t *testing.T) {
	f := newFakeGitHub(t)
	adapter := newTestGitHubAdapter(t, f)
	pub := testPullRequestPublication()
	pull, err := adapter.PublishPullRequest(context.Background(), pub)
	if err != nil {
		t.Fatalf("PublishPullRequest: %v", err)
	}
	if _, err := adapter.WritebackEvidence(context.Background(), EvidenceWriteback{
		Repository: "acme/app", PullRequestNumber: pull.Number,
		ChangeID: pub.ChangeID, BundleDigest: testDigest3,
	}); err != nil {
		t.Fatalf("WritebackEvidence: %v", err)
	}

	again, err := adapter.PublishPullRequest(context.Background(), pub)
	if err != nil {
		t.Fatalf("retried PublishPullRequest: %v", err)
	}
	if !strings.Contains(again.Body, testDigest3) {
		t.Fatalf("retried publication erased the signed bundle digest:\n%s", again.Body)
	}
	if strings.Contains(again.Body, "pending") {
		t.Fatalf("retried publication reverted the bundle digest to pending:\n%s", again.Body)
	}
	if got := f.count(http.MethodPatch, fmt.Sprintf("/repos/acme/app/pulls/%d", pull.Number)); got != 1 {
		t.Fatalf("PATCH count = %d, want only the writeback", got)
	}
}

func TestGitHubReadReviewsRequiresExpectedHead(t *testing.T) {
	f := newFakeGitHub(t)
	adapter := newTestGitHubAdapter(t, f)
	if _, err := adapter.ReadReviews(context.Background(), ReviewQuery{Repository: "acme/app", PullRequestNumber: 1}); err == nil {
		t.Fatal("ReadReviews without an expected head succeeded, want a fail-closed error")
	}
}

func TestGitHubBranchPublicationNeverMovesAPublishedBranch(t *testing.T) {
	f := newFakeGitHub(t)
	adapter := newTestGitHubAdapter(t, f)
	first := BranchPublication{
		Repository: "acme/app", ChangeID: "change-1", Revision: "rev-1",
		BaseBranch: "main", HeadSHA: testHeadA,
	}
	branch, err := adapter.PublishBranch(context.Background(), first)
	if err != nil {
		t.Fatalf("PublishBranch: %v", err)
	}
	if !branch.Created || branch.Existing {
		t.Fatalf("branch = %+v, want a newly created branch", branch)
	}
	retry, err := adapter.PublishBranch(context.Background(), first)
	if err != nil {
		t.Fatalf("retried PublishBranch: %v", err)
	}
	if retry.Created || !retry.Existing || retry.Name != branch.Name || retry.HeadSHA != testHeadA {
		t.Fatalf("retried branch = %+v", retry)
	}

	moved := first
	moved.HeadSHA = testHeadB
	if _, err := adapter.PublishBranch(context.Background(), moved); !errors.Is(err, ErrBranchConflict) {
		t.Fatalf("moved branch error = %v, want ErrBranchConflict", err)
	}
	_, _, refs, _ := f.snapshot()
	if got := refs["refs/heads/"+branch.Name]; got != testHeadA {
		t.Fatalf("published branch moved to %q, want %q", got, testHeadA)
	}
}
