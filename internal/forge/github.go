package forge

// The GitHub reference forge adapter.
//
// It publishes a review branch and a pull request idempotently per change and
// revision, promotes a draft pull request to ready-for-review, publishes the
// lifecycle status and marker-reconciled comments, reads paginated provider
// review and permission facts, writes the final signed-bundle digest back, and
// performs the merge transport with a provider-verified receipt. Review reads
// collapse the latest decision per actor and paginate under a bounded cap; an
// incomplete list is refused. The operator token is read from an absolute
// owner-only private file and never appears in an error, a formatted adapter
// value or any returned fact.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/httpsecurity"
	"github.com/mitkox/esf/internal/tomlx"
)

// GitHubConfig is the GitHub reference adapter configuration. It is disabled by
// default; a disabled section validates nothing and reads no token.
type GitHubConfig struct {
	// Enabled turns the adapter on. A disabled adapter reports no capabilities
	// and every operation fails closed.
	Enabled bool `toml:"enabled"`
	// APIBaseURL is the REST base URL. It defaults to https://api.github.com
	// and must use https unless it is an explicit loopback endpoint.
	APIBaseURL string `toml:"api_base_url"`
	// GraphQLURL is the GraphQL endpoint used to promote a draft pull request
	// to ready-for-review. Empty derives it from APIBaseURL: <base>/graphql,
	// with the GitHub Enterprise convention <host>/api/graphql when the REST
	// base ends in /api/v3. It must use https unless it is an explicit loopback
	// endpoint.
	GraphQLURL string `toml:"graphql_url"`
	// TokenFile is the absolute owner-only operator token file. The value is
	// read through the shared private-file reader and is never stored on the
	// config, printed or written to evidence.
	TokenFile string `toml:"token_file"`
	// RepositoryPermission is the minimum provider repository permission the
	// lifecycle requires for an approval. Empty defaults to write.
	RepositoryPermission string `toml:"repository_permission"`
	// StatusContext is the required status/check context the lifecycle owns.
	// Empty defaults to esf/change-lifecycle.
	StatusContext string `toml:"status_context"`
	// RequestTimeout bounds one provider request.
	RequestTimeout tomlx.Duration `toml:"request_timeout"`
	// MaxAttempts bounds retries for 429 and 5xx. Empty/zero defaults to 3.
	MaxAttempts int `toml:"max_attempts"`
	// RetryBaseBackoff and RetryMaxBackoff bound the retry delay.
	RetryBaseBackoff tomlx.Duration `toml:"retry_base_backoff"`
	RetryMaxBackoff  tomlx.Duration `toml:"retry_max_backoff"`
	// MaxResponseBytes bounds a provider response body.
	MaxResponseBytes int64 `toml:"max_response_bytes"`
}

// DefaultGitHubConfig returns the disabled GitHub adapter defaults.
func DefaultGitHubConfig() GitHubConfig {
	return GitHubConfig{
		Enabled:              false,
		APIBaseURL:           "https://api.github.com",
		RepositoryPermission: PermissionWrite,
		StatusContext:        "esf/change-lifecycle",
		RequestTimeout:       tomlx.FromStd(defaultRequestTimeout),
		MaxAttempts:          defaultMaxAttempts,
		RetryBaseBackoff:     tomlx.FromStd(defaultRetryBaseBackoff),
		RetryMaxBackoff:      tomlx.FromStd(defaultRetryMaxBackoff),
		MaxResponseBytes:     defaultMaxResponseBytes,
	}
}

// Validate checks an enabled GitHub section. A disabled section is always valid
// and reads no token file, so an upgrade that leaves the adapter off cannot fail
// on settings it does not use.
func (c GitHubConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	var problems []string
	if _, err := c.baseURL(); err != nil {
		problems = append(problems, "api_base_url: "+err.Error())
	}
	if _, err := c.graphqlURL(); err != nil {
		problems = append(problems, "graphql_url: "+err.Error())
	}
	if _, err := ParseRepositoryPermission(c.RepositoryPermission); err != nil {
		problems = append(problems, err.Error())
	}
	if context := strings.TrimSpace(c.StatusContext); context != "" {
		if _, err := ValidateSelectorValue("status_context", context); err != nil {
			problems = append(problems, "status_context: "+err.Error())
		}
	}
	if _, err := readGitHubToken(c.TokenFile); err != nil {
		problems = append(problems, "token_file: "+err.Error())
	}
	if err := c.httpPolicy().validate(); err != nil {
		problems = append(problems, err.Error())
	}
	if len(problems) > 0 {
		return errors.New("forge: github: " + strings.Join(problems, "; "))
	}
	return nil
}

// baseURL parses and validates the configured REST base URL.
func (c GitHubConfig) baseURL() (*url.URL, error) {
	raw := strings.TrimSpace(c.APIBaseURL)
	if raw == "" {
		raw = "https://api.github.com"
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid url: %w", err)
	}
	if parsed.Scheme == "" || parsed.Host == "" {
		return nil, errors.New("must be an absolute http(s) URL")
	}
	if parsed.User != nil {
		return nil, errors.New("must not embed credentials")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("must not carry a query or fragment")
	}
	if parsed.Scheme != "https" && !(parsed.Scheme == "http" && httpsecurity.Loopback(parsed.Host)) {
		return nil, errors.New("must use https unless the host is an explicit loopback endpoint")
	}
	parsed.Path = strings.TrimSuffix(parsed.Path, "/")
	return parsed, nil
}

// graphqlURL parses and validates the configured GraphQL endpoint. An empty
// setting derives the documented GitHub endpoint from the REST base.
func (c GitHubConfig) graphqlURL() (*url.URL, error) {
	if raw := strings.TrimSpace(c.GraphQLURL); raw != "" {
		parsed, err := url.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid url: %w", err)
		}
		if parsed.Scheme == "" || parsed.Host == "" {
			return nil, errors.New("must be an absolute http(s) URL")
		}
		if parsed.User != nil {
			return nil, errors.New("must not embed credentials")
		}
		if parsed.RawQuery != "" || parsed.Fragment != "" {
			return nil, errors.New("must not carry a query or fragment")
		}
		if parsed.Scheme != "https" && !(parsed.Scheme == "http" && httpsecurity.Loopback(parsed.Host)) {
			return nil, errors.New("must use https unless the host is an explicit loopback endpoint")
		}
		return parsed, nil
	}
	base, err := c.baseURL()
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(base.Path, "/api/v3") {
		base.Path = strings.TrimSuffix(base.Path, "/api/v3") + "/api/graphql"
	} else {
		base.Path = strings.TrimSuffix(base.Path, "/") + "/graphql"
	}
	return base, nil
}

func (c GitHubConfig) httpPolicy() httpPolicy {
	timeout := c.RequestTimeout.Std()
	if timeout == 0 {
		timeout = defaultRequestTimeout
	}
	attempts := c.MaxAttempts
	if attempts == 0 {
		attempts = defaultMaxAttempts
	}
	base := c.RetryBaseBackoff.Std()
	if base == 0 {
		base = defaultRetryBaseBackoff
	}
	max := c.RetryMaxBackoff.Std()
	if max == 0 {
		max = defaultRetryMaxBackoff
	}
	maxBytes := c.MaxResponseBytes
	if maxBytes == 0 {
		maxBytes = defaultMaxResponseBytes
	}
	return httpPolicy{
		timeout: timeout, maxAttempts: attempts,
		baseBackoff: base, maxBackoff: max, maxResponseBytes: maxBytes,
	}
}

func (c GitHubConfig) effectiveStatusContext() string {
	if context := strings.TrimSpace(c.StatusContext); context != "" {
		return context
	}
	return "esf/change-lifecycle"
}

// GitHub is the GitHub reference forge adapter.
type GitHub struct {
	baseURL       *url.URL
	graphqlURL    *url.URL
	token         []byte
	permission    string
	statusContext string
	caps          ForgeCapabilities
	client        *boundedClient
	redactor      *redactor
	now           func() time.Time
	// pageCap bounds how many pages one provider list read follows. Tests lower
	// it; production uses defaultListPageCap.
	pageCap int
}

// NewGitHub validates the configuration, reads the operator token through the
// shared private-file reader, and returns the adapter. A disabled configuration
// returns an inert adapter that reports no capabilities.
func NewGitHub(cfg GitHubConfig) (*GitHub, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if !cfg.Enabled {
		return &GitHub{now: func() time.Time { return time.Now().UTC() }}, nil
	}
	token, err := readGitHubToken(cfg.TokenFile)
	if err != nil {
		return nil, fmt.Errorf("forge: github: %w", err)
	}
	base, err := cfg.baseURL()
	if err != nil {
		return nil, fmt.Errorf("forge: github: %w", err)
	}
	graphql, err := cfg.graphqlURL()
	if err != nil {
		return nil, fmt.Errorf("forge: github: %w", err)
	}
	client, err := newBoundedClient(cfg.httpPolicy(), token)
	if err != nil {
		return nil, fmt.Errorf("forge: github: %w", err)
	}
	permission, err := ParseRepositoryPermission(cfg.RepositoryPermission)
	if err != nil {
		return nil, fmt.Errorf("forge: github: %w", err)
	}
	return &GitHub{
		baseURL:       base,
		graphqlURL:    graphql,
		token:         []byte(token),
		permission:    permission,
		statusContext: cfg.effectiveStatusContext(),
		caps: ForgeCapabilities{
			PublishBranch:      true,
			PublishPullRequest: true,
			ReadyForReview:     true,
			PublishStatus:      true,
			PublishComment:     true,
			ReadReviews:        true,
			ReadPermission:     true,
			WritebackEvidence:  true,
			Merge:              true,
		},
		client:   client,
		redactor: client.redactor,
		now:      func() time.Time { return time.Now().UTC() },
		pageCap:  defaultListPageCap,
	}, nil
}

// defaultListPageCap bounds the provider list pages one read follows (100
// entries per page). A list that is still paginated at the cap is refused with
// ErrPaginationLimit: a truncated fact list must never be reported as complete.
const defaultListPageCap = 10

// readGitHubToken loads the operator token through the shared bounded,
// owner-only private-file reader and enforces the service-credential grammar.
func readGitHubToken(path string) (string, error) {
	body, err := readForgeSecret(path, "github operator token")
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(body))
	if !httpsecurity.ValidServiceToken(token) {
		return "", fmt.Errorf("github operator token must be at least %d ASCII characters", httpsecurity.ServiceTokenMinLength)
	}
	return token, nil
}

// Name returns the provider name recorded with every provider fact.
func (g *GitHub) Name() string { return ProviderGitHub }

// Capabilities reports what this adapter supports.
func (g *GitHub) Capabilities() ForgeCapabilities {
	if g == nil {
		return ForgeCapabilities{}
	}
	return g.caps
}

// RepositoryPermission returns the minimum provider repository permission the
// lifecycle requires for an approval.
func (g *GitHub) RepositoryPermission() string {
	if g == nil {
		return PermissionWrite
	}
	if g.permission == "" {
		return PermissionWrite
	}
	return g.permission
}

// StatusContext returns the required status/check context owned by the
// lifecycle.
func (g *GitHub) StatusContext() string {
	if g == nil || g.statusContext == "" {
		return "esf/change-lifecycle"
	}
	return g.statusContext
}

// String redacts the adapter's credential in %v output.
func (g GitHub) String() string {
	return fmt.Sprintf("forge.GitHub{configured:%t, api_base:%s}", g.client != nil, safeBaseURL(g.baseURL))
}

// GoString redacts the adapter's credential in %#v output.
func (g GitHub) GoString() string { return g.String() }

// safeBaseURL renders only the configured scheme and host.
func safeBaseURL(base *url.URL) string {
	if base == nil {
		return ""
	}
	return base.Scheme + "://" + base.Host
}

// require enforces one declared capability before a call touches the provider.
func (g *GitHub) require(operation string, available bool) error {
	if g == nil || g.client == nil {
		return fmt.Errorf("%w: github adapter is not configured", ErrCapabilityUnavailable)
	}
	if !available {
		return fmt.Errorf("%w: github %s", ErrCapabilityUnavailable, operation)
	}
	return nil
}

// apiURL joins the configured base URL and one API path.
func (g *GitHub) apiURL(path string, query url.Values) string {
	joined := *g.baseURL
	joined.Path = strings.TrimSuffix(g.baseURL.Path, "/") + path
	if query != nil {
		joined.RawQuery = query.Encode()
	}
	return joined.String()
}

// repoPath builds "/repos/<owner>/<name><suffix>" with each identifier encoded
// as an individual path segment.
func (g *GitHub) repoPath(repository, suffix string) (string, error) {
	owner, name, err := splitRepository(repository)
	if err != nil {
		return "", err
	}
	return "/repos/" + owner + "/" + name + suffix, nil
}

// pageLimit returns the bounded page cap for provider list reads.
func (g *GitHub) pageLimit() int {
	if g == nil || g.pageCap <= 0 {
		return defaultListPageCap
	}
	return g.pageCap
}

// getPagedJSON reads every page of one provider list, following the Link
// rel="next" header up to the bounded page cap. It refuses a continuation link
// outside the configured provider origin (the credential must never be replayed
// to an unconfigured host) and a list that is still paginated at the cap.
func (g *GitHub) getPagedJSON(ctx context.Context, endpoint string) ([]json.RawMessage, error) {
	current, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("forge: github: invalid list endpoint: %w", err)
	}
	var items []json.RawMessage
	for page := 1; ; page++ {
		if page > g.pageLimit() {
			return nil, fmt.Errorf("%w: provider list is still paginated after %d pages", ErrPaginationLimit, g.pageLimit())
		}
		var batch []json.RawMessage
		headers, err := g.client.doJSONResponse(ctx, http.MethodGet, current.String(), g.headers(), nil, &batch, true, true)
		if err != nil {
			return nil, err
		}
		if batch == nil {
			return nil, errors.New("forge: github: provider did not return a list")
		}
		items = append(items, batch...)
		next, err := g.nextPage(current, headers.Get("Link"))
		if err != nil {
			return nil, err
		}
		if next == nil {
			return items, nil
		}
		current = next
	}
}

// nextPage resolves a provider continuation link. A continuation must stay on
// the configured provider origin and scheme; anything else fails closed.
func (g *GitHub) nextPage(current *url.URL, linkHeader string) (*url.URL, error) {
	next := parseNextLink(linkHeader)
	if next == "" {
		return nil, nil
	}
	target, err := url.Parse(next)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed continuation link", ErrPaginationUnsafe)
	}
	if !target.IsAbs() {
		target = current.ResolveReference(target)
	}
	if !strings.EqualFold(target.Scheme, g.baseURL.Scheme) || !strings.EqualFold(target.Host, g.baseURL.Host) {
		return nil, fmt.Errorf("%w: continuation host does not match the configured provider", ErrPaginationUnsafe)
	}
	return target, nil
}

// headers builds the authenticated provider headers. The token stays in memory
// and is never logged.
func (g *GitHub) headers() http.Header {
	header := http.Header{}
	header.Set("Authorization", "Bearer "+string(g.token))
	header.Set("X-GitHub-Api-Version", "2022-11-28")
	return header
}

// PublishBranch publishes the exact review head on the deterministic branch for
// the change and revision. A retry converges on the existing branch; a branch
// that already exists at another commit is refused rather than moved.
func (g *GitHub) PublishBranch(ctx context.Context, publication BranchPublication) (Branch, error) {
	if err := g.require("branch publication", g.Capabilities().PublishBranch); err != nil {
		return Branch{}, err
	}
	if err := publication.Validate(); err != nil {
		return Branch{}, err
	}
	branch, err := deterministicBranchName(publication.ChangeID, publication.Revision)
	if err != nil {
		return Branch{}, err
	}
	state, err := g.ensureBranch(ctx, publication.Repository, branch, publication.HeadSHA)
	if err != nil {
		return Branch{}, err
	}
	return Branch{
		Provider: ProviderGitHub, Repository: publication.Repository, Name: branch,
		HeadSHA: state.sha, BaseBranch: publication.BaseBranch,
		Created: state.created, Existing: !state.created,
	}, nil
}

// branchState is the observable state of one review branch.
type branchState struct {
	sha     string
	created bool
}

// ensureBranch creates the branch at headSHA when it does not exist and
// verifies the existing ref otherwise.
func (g *GitHub) ensureBranch(ctx context.Context, repository, branch, headSHA string) (branchState, error) {
	path, err := g.repoPath(repository, "/git/ref/heads/"+branch)
	if err != nil {
		return branchState{}, err
	}
	var ref ghRef
	err = g.client.doJSON(ctx, http.MethodGet, g.apiURL(path, nil), g.headers(), nil, &ref, true)
	if err == nil {
		if ref.Object.SHA != headSHA {
			return branchState{}, fmt.Errorf("%w: branch %q is at %s, not %s", ErrBranchConflict, branch, ref.Object.SHA, headSHA)
		}
		return branchState{sha: ref.Object.SHA}, nil
	}
	if status, ok := providerStatus(err); !ok || status != http.StatusNotFound {
		return branchState{}, fmt.Errorf("forge: github: read branch %q: %w", branch, err)
	}

	refsPath, err := g.repoPath(repository, "/git/refs")
	if err != nil {
		return branchState{}, err
	}
	create := struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	}{Ref: "refs/heads/" + branch, SHA: headSHA}
	var created ghRef
	createErr := g.client.doJSON(ctx, http.MethodPost, g.apiURL(refsPath, nil), g.headers(), create, &created, false)
	if createErr == nil {
		return branchState{sha: headSHA, created: true}, nil
	}
	// A concurrent publisher may have created the same deterministic branch.
	// Re-read it and converge; never move the published branch.
	if status, ok := providerStatus(createErr); ok && status == http.StatusUnprocessableEntity {
		var current ghRef
		if readErr := g.client.doJSON(ctx, http.MethodGet, g.apiURL(path, nil), g.headers(), nil, &current, true); readErr != nil {
			return branchState{}, fmt.Errorf("forge: github: create branch %q: %w", branch, createErr)
		}
		if current.Object.SHA != headSHA {
			return branchState{}, fmt.Errorf("%w: branch %q is at %s, not %s", ErrBranchConflict, branch, current.Object.SHA, headSHA)
		}
		return branchState{sha: current.Object.SHA}, nil
	}
	return branchState{}, fmt.Errorf("forge: github: create branch %q: %w", branch, createErr)
}

// PublishPullRequest publishes the pull request for the exact review head. It
// ensures the deterministic branch first and converges on an existing pull
// request for the same branch and base, so a retry creates no second one. An
// existing draft is promoted when this publication is not a draft, so a retried
// non-draft publication never leaves a draft a merge would refuse.
func (g *GitHub) PublishPullRequest(ctx context.Context, publication PullRequestPublication) (PullRequest, error) {
	if err := g.require("pull request publication", g.Capabilities().PublishPullRequest); err != nil {
		return PullRequest{}, err
	}
	if err := publication.Validate(); err != nil {
		return PullRequest{}, err
	}
	if g.redactor.ContainsSecret(publication.Title) || g.redactor.ContainsSecret(publication.EvidenceSummary) {
		return PullRequest{}, ErrSecretInPayload
	}
	branch, err := deterministicBranchName(publication.ChangeID, publication.Revision)
	if err != nil {
		return PullRequest{}, err
	}
	if !g.Capabilities().PublishBranch {
		return PullRequest{}, fmt.Errorf("%w: github pull request publication requires branch publication", ErrCapabilityUnavailable)
	}
	if _, err := g.ensureBranch(ctx, publication.Repository, branch, publication.HeadSHA); err != nil {
		return PullRequest{}, err
	}

	body := buildEvidenceBlock(publication.ChangeID, publication.ArtifactDigest, publication.RunEvidenceDigest, "", publication.EvidenceSummary)
	title := strings.TrimSpace(publication.Title)
	if title == "" {
		title = "ESF change " + publication.ChangeID
	}

	existing, err := g.findPullRequest(ctx, publication.Repository, branch, publication.BaseBranch)
	if err != nil {
		return PullRequest{}, err
	}
	if existing != nil {
		if err := existingPublicationState(*existing); err != nil {
			return PullRequest{}, err
		}
		if existing.Head.SHA != publication.HeadSHA {
			return PullRequest{}, fmt.Errorf("%w: existing pull request head is %s", ErrHeadMoved, existing.Head.SHA)
		}
		current := *existing
		if !publication.Draft && current.Draft {
			promoted, promoteErr := g.markPullRequestReady(ctx, publication.Repository, current)
			if promoteErr != nil {
				return PullRequest{}, promoteErr
			}
			current = promoted
		}
		if !evidenceBindingMatches(current.Body, publication.ChangeID, publication.ArtifactDigest, publication.RunEvidenceDigest) {
			patched, patchErr := g.patchPullRequestBody(ctx, publication.Repository, current.Number, mergeEvidenceBlock(current.Body, body))
			if patchErr != nil {
				return PullRequest{}, patchErr
			}
			return g.pullResult(patched, publication.Repository, false, true), nil
		}
		return g.pullResult(current, publication.Repository, false, true), nil
	}

	pullsPath, err := g.repoPath(publication.Repository, "/pulls")
	if err != nil {
		return PullRequest{}, err
	}
	create := struct {
		Title string `json:"title"`
		Head  string `json:"head"`
		Base  string `json:"base"`
		Body  string `json:"body"`
		Draft bool   `json:"draft"`
	}{Title: title, Head: branch, Base: publication.BaseBranch, Body: body, Draft: publication.Draft}
	var created ghPull
	createErr := g.client.doJSON(ctx, http.MethodPost, g.apiURL(pullsPath, nil), g.headers(), create, &created, false)
	if createErr != nil {
		// A lost create response may have created the pull request. Reconcile
		// by the deterministic identity before reporting an error; a second
		// pull request is never created.
		if status, ok := providerStatus(createErr); ok && (status == http.StatusUnprocessableEntity || status >= http.StatusInternalServerError) {
			if reconciled, findErr := g.findPullRequest(ctx, publication.Repository, branch, publication.BaseBranch); findErr == nil && reconciled != nil {
				if stateErr := existingPublicationState(*reconciled); stateErr != nil {
					return PullRequest{}, stateErr
				}
				if reconciled.Head.SHA != publication.HeadSHA {
					return PullRequest{}, fmt.Errorf("%w: existing pull request head is %s", ErrHeadMoved, reconciled.Head.SHA)
				}
				current := *reconciled
				if !publication.Draft && current.Draft {
					current, err = g.markPullRequestReady(ctx, publication.Repository, current)
					if err != nil {
						return PullRequest{}, err
					}
				}
				return g.pullResult(current, publication.Repository, false, true), nil
			}
		}
		return PullRequest{}, fmt.Errorf("forge: github: create pull request: %w", createErr)
	}
	if created.Head.SHA != publication.HeadSHA {
		return PullRequest{}, fmt.Errorf("%w: provider created the pull request at %s", ErrHeadMoved, created.Head.SHA)
	}
	if !publication.Draft && created.Draft {
		created, err = g.markPullRequestReady(ctx, publication.Repository, created)
		if err != nil {
			return PullRequest{}, err
		}
	}
	return g.pullResult(created, publication.Repository, true, false), nil
}

// existingPublicationState refuses a pull request a publication retry found in
// a dead state. A closed or already-merged pull request is a publication
// failure, never a converged success.
func existingPublicationState(pull ghPull) error {
	if pull.Merged || pull.State != "open" {
		state := strings.TrimSpace(pull.State)
		if pull.Merged {
			state = "merged"
		}
		if state == "" {
			state = "unknown"
		}
		return fmt.Errorf("%w: pull request %d is %s", ErrPullRequestNotOpen, pull.Number, state)
	}
	return nil
}

// findPullRequest finds the pull requests for one deterministic branch and base.
func (g *GitHub) findPullRequest(ctx context.Context, repository, branch, baseBranch string) (*ghPull, error) {
	owner, _, err := splitRepository(repository)
	if err != nil {
		return nil, err
	}
	path, err := g.repoPath(repository, "/pulls")
	if err != nil {
		return nil, err
	}
	query := url.Values{}
	query.Set("state", "all")
	query.Set("head", owner+":"+branch)
	query.Set("base", baseBranch)
	query.Set("per_page", "100")
	var pulls []ghPull
	if err := g.client.doJSON(ctx, http.MethodGet, g.apiURL(path, query), g.headers(), nil, &pulls, true); err != nil {
		return nil, fmt.Errorf("forge: github: list pull requests: %w", err)
	}
	var best *ghPull
	for i := range pulls {
		candidate := &pulls[i]
		if candidate.Head.Ref != branch || candidate.Base.Ref != baseBranch {
			continue
		}
		if best == nil {
			best = candidate
			continue
		}
		// Prefer an open pull request, then the most recent number, so a retry
		// converges on the publication that is still live.
		bestOpen := best.State == "open"
		candidateOpen := candidate.State == "open"
		if candidateOpen && !bestOpen || candidateOpen == bestOpen && candidate.Number > best.Number {
			best = candidate
		}
	}
	return best, nil
}

// patchPullRequestBody replaces the pull request body.
func (g *GitHub) patchPullRequestBody(ctx context.Context, repository string, number int, body string) (ghPull, error) {
	path, err := g.repoPath(repository, "/pulls/"+strconv.Itoa(number))
	if err != nil {
		return ghPull{}, err
	}
	patch := struct {
		Body string `json:"body"`
	}{Body: body}
	var updated ghPull
	if err := g.client.doJSON(ctx, http.MethodPatch, g.apiURL(path, nil), g.headers(), patch, &updated, true); err != nil {
		return ghPull{}, fmt.Errorf("forge: github: update pull request body: %w", err)
	}
	return updated, nil
}

// pullResult converts a provider pull request into the public fact, redacting
// provider-supplied text before the caller can persist it.
func (g *GitHub) pullResult(pull ghPull, repository string, created, existing bool) PullRequest {
	return PullRequest{
		Provider: ProviderGitHub, Repository: repository, Number: pull.Number,
		URL: pull.HTMLURL, Branch: pull.Head.Ref, BaseBranch: pull.Base.Ref,
		HeadSHA: pull.Head.SHA, State: pull.State, Draft: pull.Draft,
		Body: g.redactor.Redact(pull.Body), Created: created, Existing: existing,
	}
}

// ReadyForReview promotes one draft pull request to ready-for-review. It is
// idempotent: a pull request that is already ready is returned unchanged, and a
// promoted pull request is read back from the provider so the caller receives
// the provider-observed state rather than its own request echo.
func (g *GitHub) ReadyForReview(ctx context.Context, request ReadyForReviewRequest) (PullRequest, error) {
	if err := g.require("ready-for-review", g.Capabilities().ReadyForReview); err != nil {
		return PullRequest{}, err
	}
	if err := request.Validate(); err != nil {
		return PullRequest{}, err
	}
	path, err := g.repoPath(request.Repository, "/pulls/"+strconv.Itoa(request.PullRequestNumber))
	if err != nil {
		return PullRequest{}, err
	}
	var current ghPull
	if err := g.client.doJSON(ctx, http.MethodGet, g.apiURL(path, nil), g.headers(), nil, &current, true); err != nil {
		return PullRequest{}, fmt.Errorf("forge: github: read pull request before ready-for-review: %w", err)
	}
	if err := existingPublicationState(current); err != nil {
		return PullRequest{}, err
	}
	if !current.Draft {
		return g.pullResult(current, request.Repository, false, true), nil
	}
	promoted, err := g.markPullRequestReady(ctx, request.Repository, current)
	if err != nil {
		return PullRequest{}, err
	}
	return g.pullResult(promoted, request.Repository, false, true), nil
}

// markPullRequestReady dispatches the provider's ready-for-review mutation and
// verifies the result by reading the pull request back. GitHub has no REST
// operation for this transition, so the adapter uses the GraphQL mutation with
// the pull request node id.
func (g *GitHub) markPullRequestReady(ctx context.Context, repository string, pull ghPull) (ghPull, error) {
	if err := g.require("ready-for-review", g.Capabilities().ReadyForReview); err != nil {
		return ghPull{}, err
	}
	if strings.TrimSpace(pull.NodeID) == "" {
		return ghPull{}, fmt.Errorf("forge: github: pull request %d does not report a provider node id", pull.Number)
	}
	request := struct {
		Query     string            `json:"query"`
		Variables map[string]string `json:"variables"`
	}{
		Query:     "mutation MarkReady($id: ID!) { markPullRequestReadyForReview(input: {pullRequestId: $id}) { pullRequest { id isDraft } } }",
		Variables: map[string]string{"id": pull.NodeID},
	}
	var response ghGraphQLResponse
	if err := g.client.doJSON(ctx, http.MethodPost, g.graphqlURL.String(), g.headers(), request, &response, true); err != nil {
		return ghPull{}, fmt.Errorf("forge: github: mark pull request ready: %w", err)
	}
	if len(response.Errors) > 0 {
		message := strings.TrimSpace(response.Errors[0].Message)
		if message == "" {
			message = "provider returned an error"
		}
		return ghPull{}, fmt.Errorf("forge: github: mark pull request ready: %s", g.redactor.Redact(truncateText(message, maxErrorBodyBytes)))
	}
	confirmed := response.Data.MarkPullRequestReadyForReview.PullRequest
	if strings.TrimSpace(confirmed.ID) == "" {
		return ghPull{}, fmt.Errorf("forge: github: provider did not confirm the ready-for-review transition")
	}
	if confirmed.IsDraft {
		return ghPull{}, fmt.Errorf("%w: provider still reports pull request %d as a draft", ErrPullRequestDraft, pull.Number)
	}
	// Read the pull request back so every returned fact is provider-observed.
	path, err := g.repoPath(repository, "/pulls/"+strconv.Itoa(pull.Number))
	if err != nil {
		return ghPull{}, err
	}
	var updated ghPull
	if err := g.client.doJSON(ctx, http.MethodGet, g.apiURL(path, nil), g.headers(), nil, &updated, true); err != nil {
		return ghPull{}, fmt.Errorf("forge: github: read pull request after ready-for-review: %w", err)
	}
	if updated.Draft {
		return ghPull{}, fmt.Errorf("%w: provider still reports pull request %d as a draft", ErrPullRequestDraft, pull.Number)
	}
	return updated, nil
}

// PublishStatus writes one required status/check exactly as the lifecycle
// requests it. GitHub appends each POST, so check the current status before
// sending (including after a restart) and reconcile any ambiguous response.
func (g *GitHub) PublishStatus(ctx context.Context, publication StatusPublication) (StatusReceipt, error) {
	if err := g.require("status publication", g.Capabilities().PublishStatus); err != nil {
		return StatusReceipt{}, err
	}
	contextName := strings.TrimSpace(publication.Context)
	if contextName == "" {
		contextName = g.statusContext
	}
	publication.Context = contextName
	if err := publication.Validate(); err != nil {
		return StatusReceipt{}, err
	}
	if g.redactor.ContainsSecret(publication.Description) {
		return StatusReceipt{}, ErrSecretInPayload
	}
	if receipt, found, err := g.currentStatus(ctx, publication); err != nil || found {
		return receipt, err
	}
	path, err := g.repoPath(publication.Repository, "/statuses/"+publication.CommitSHA)
	if err != nil {
		return StatusReceipt{}, err
	}
	body := struct {
		State       string `json:"state"`
		Context     string `json:"context"`
		Description string `json:"description,omitempty"`
		TargetURL   string `json:"target_url,omitempty"`
	}{State: string(publication.State), Context: publication.Context, Description: publication.Description, TargetURL: publication.TargetURL}
	var status ghStatus
	_, postErr := g.client.doJSONResponse(ctx, http.MethodPost, g.apiURL(path, nil), g.headers(), body, &status, false, false)
	if postErr == nil {
		if receipt, ok := g.statusReceipt(publication, status); ok {
			return receipt, nil
		}
		postErr = errors.New("provider response did not confirm the requested status")
	}
	receipt, found, readErr := g.currentStatus(ctx, publication)
	if found {
		return receipt, nil
	}
	return StatusReceipt{}, fmt.Errorf("forge: github: publish status: %w", errors.Join(postErr, readErr))
}

// GitHub lists statuses newest first. An older identical result behind a
// different state for this context cannot confirm the current write.
func (g *GitHub) currentStatus(ctx context.Context, publication StatusPublication) (StatusReceipt, bool, error) {
	path, err := g.repoPath(publication.Repository, "/commits/"+publication.CommitSHA+"/statuses")
	if err != nil {
		return StatusReceipt{}, false, err
	}
	items, err := g.getPagedJSON(ctx, g.apiURL(path, url.Values{"per_page": []string{"100"}}))
	if err != nil {
		return StatusReceipt{}, false, fmt.Errorf("forge: github: list statuses: %w", err)
	}
	for _, item := range items {
		var status ghStatus
		if err := json.Unmarshal(item, &status); err != nil || status.Context == "" {
			return StatusReceipt{}, false, errors.New("forge: github: malformed provider status")
		}
		if strings.EqualFold(status.Context, publication.Context) {
			if status.ID <= 0 || !StatusState(status.State).Valid() || (status.SHA != "" && status.SHA != publication.CommitSHA) {
				return StatusReceipt{}, false, errors.New("forge: github: cannot verify current provider status")
			}
			receipt, ok := g.statusReceipt(publication, status)
			return receipt, ok, nil
		}
	}
	return StatusReceipt{}, false, nil
}

func (g *GitHub) statusReceipt(publication StatusPublication, status ghStatus) (StatusReceipt, bool) {
	// The endpoint binds the commit even when GitHub omits sha in the body.
	if status.ID <= 0 || (status.SHA != "" && status.SHA != publication.CommitSHA) ||
		!strings.EqualFold(status.Context, publication.Context) || status.State != string(publication.State) ||
		status.Description != publication.Description || status.TargetURL != publication.TargetURL {
		return StatusReceipt{}, false
	}
	return StatusReceipt{
		Provider: ProviderGitHub, Repository: publication.Repository,
		CommitSHA: publication.CommitSHA, Context: publication.Context,
		State: publication.State, ID: strconv.FormatInt(status.ID, 10), ObservedAt: g.now(),
	}, true
}

// PublishComment writes one bounded comment onto the pull request.
//
// A comment is not idempotent at the provider, so the adapter embeds a
// deterministic marker in the body and reconciles an existing comment carrying
// that marker before posting. A 5xx response is not retried blindly: it may mean
// the comment was created, so the adapter reconciles again and only reports a
// failure when no marked comment exists. A retry therefore converges on one
// comment, and the returned Existing flag records which call created it.
func (g *GitHub) PublishComment(ctx context.Context, publication CommentPublication) (Comment, error) {
	if err := g.require("comment publication", g.Capabilities().PublishComment); err != nil {
		return Comment{}, err
	}
	if err := publication.Validate(); err != nil {
		return Comment{}, err
	}
	if g.redactor.ContainsSecret(publication.Body) {
		return Comment{}, ErrSecretInPayload
	}
	marker := commentMarker(ProviderGitHub, publication.Repository, publication.PullRequestNumber, publication.OperationID, publication.Body)
	if existing, err := g.findComment(ctx, publication.Repository, publication.PullRequestNumber, marker); err != nil {
		return Comment{}, err
	} else if existing != nil {
		return g.commentResult(*existing, publication.Repository, publication.PullRequestNumber, marker, true), nil
	}
	path, err := g.repoPath(publication.Repository, "/issues/"+strconv.Itoa(publication.PullRequestNumber)+"/comments")
	if err != nil {
		return Comment{}, err
	}
	body := struct {
		Body string `json:"body"`
	}{Body: publication.Body + "\n\n" + marker}
	var comment ghComment
	if _, err := g.client.doJSONResponse(ctx, http.MethodPost, g.apiURL(path, nil), g.headers(), body, &comment, false, false); err != nil {
		// The write may have reached the provider even though the response did
		// not. Reconcile by the deterministic marker before reporting failure.
		if reconciled, findErr := g.findComment(ctx, publication.Repository, publication.PullRequestNumber, marker); findErr == nil && reconciled != nil {
			return g.commentResult(*reconciled, publication.Repository, publication.PullRequestNumber, marker, true), nil
		}
		return Comment{}, fmt.Errorf("forge: github: publish comment: %w", err)
	}
	return g.commentResult(comment, publication.Repository, publication.PullRequestNumber, marker, false), nil
}

// commentResult converts a provider comment into the public fact. The internal
// idempotency marker is removed so callers see the comment body they wrote.
func (g *GitHub) commentResult(comment ghComment, repository string, number int, marker string, existing bool) Comment {
	body := strings.TrimRight(strings.Replace(comment.Body, marker, "", 1), "\n ")
	return Comment{
		Provider: ProviderGitHub, Repository: repository,
		ID: strconv.FormatInt(comment.ID, 10), PullRequestNumber: number,
		Body: g.redactor.Redact(body), URL: comment.HTMLURL, Existing: existing,
	}
}

// commentMarker is the deterministic idempotency marker of one comment write.
// It is derived from the provider, pull request, optional operation id and body,
// so a retried publication of the same write converges on the first comment.
func commentMarker(provider, repository string, number int, operationID, body string) string {
	sum := sha256.Sum256([]byte("esf-forge-comment\x00" + provider + "\x00" + repository + "\x00" +
		strconv.Itoa(number) + "\x00" + operationID + "\x00" + body))
	return "<!-- esf:comment:" + hex.EncodeToString(sum[:16]) + " -->"
}

// findComment returns the first provider comment carrying marker, or nil when
// none exists. It reads every page so a marker on a later page is not missed.
func (g *GitHub) findComment(ctx context.Context, repository string, number int, marker string) (*ghComment, error) {
	path, err := g.repoPath(repository, "/issues/"+strconv.Itoa(number)+"/comments")
	if err != nil {
		return nil, err
	}
	items, err := g.getPagedJSON(ctx, g.apiURL(path, url.Values{"per_page": []string{"100"}}))
	if err != nil {
		return nil, fmt.Errorf("forge: github: list comments: %w", err)
	}
	for _, item := range items {
		var comment ghComment
		if err := json.Unmarshal(item, &comment); err != nil {
			return nil, fmt.Errorf("forge: github: decode comment: %w", err)
		}
		if strings.Contains(comment.Body, marker) {
			return &comment, nil
		}
	}
	return nil, nil
}

// ReadReviews reads provider review facts for one pull request. A review is
// reported as verified only when the provider attributed it to a human account,
// reported the actor's repository permission at or above the required minimum,
// and the review binds to the expected head. It follows Link pagination with a
// bounded page cap (an incomplete list is refused, never reported as complete)
// and collapses the latest decision per actor: an approval a later
// changes-requested review superseded is returned with Superseded set and
// Verified false.
func (g *GitHub) ReadReviews(ctx context.Context, query ReviewQuery) ([]Review, error) {
	if err := g.require("review reads", g.Capabilities().ReadReviews); err != nil {
		return nil, err
	}
	if err := query.Validate(); err != nil {
		return nil, err
	}
	minimum, err := ParseRepositoryPermission(query.MinimumPermission)
	if err != nil {
		return nil, err
	}
	path, err := g.repoPath(query.Repository, "/pulls/"+strconv.Itoa(query.PullRequestNumber)+"/reviews")
	if err != nil {
		return nil, err
	}
	requestURL := g.apiURL(path, url.Values{"per_page": []string{"100"}})
	items, err := g.getPagedJSON(ctx, requestURL)
	if err != nil {
		return nil, fmt.Errorf("forge: github: read reviews: %w", err)
	}
	raw := make([]ghReview, 0, len(items))
	for _, item := range items {
		var review ghReview
		if err := json.Unmarshal(item, &review); err != nil {
			return nil, fmt.Errorf("forge: github: decode review: %w", err)
		}
		raw = append(raw, review)
	}

	permissions := map[string]PermissionFact{}
	reviews := make([]Review, 0, len(raw))
	for _, review := range raw {
		submitted, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(review.SubmittedAt))
		fact := Review{
			Provider: ProviderGitHub, Repository: query.Repository,
			PullRequestNumber: query.PullRequestNumber,
			ReviewID:          strconv.FormatInt(review.ID, 10),
			Actor:             strings.TrimSpace(review.User.Login),
			AccountType:       strings.TrimSpace(review.User.Type),
			HeadSHA:           strings.TrimSpace(review.CommitID),
			Decision:          mapReviewState(review.State),
			SubmittedAt:       submitted,
		}
		reason := ""
		switch {
		case fact.Actor == "":
			reason = "provider did not attribute the review to an actor"
		case fact.AccountType != "User":
			reason = fmt.Sprintf("provider account type %q is not a human user", fact.AccountType)
		}
		if fact.Actor != "" {
			permission, ok := permissions[fact.Actor]
			if !ok {
				permission, err = g.ReadPermission(ctx, PermissionQuery{
					Repository: query.Repository, Actor: fact.Actor, MinimumPermission: minimum,
				})
				if err != nil {
					return nil, err
				}
				permissions[fact.Actor] = permission
			}
			fact.Permission = permission.Permission
			fact.PermissionVerified = permission.Verified
			if reason == "" && !permission.Verified {
				reason = "provider did not report the actor's repository permission"
			}
			if reason == "" && !MeetsRepositoryPermission(permission.Permission, minimum) {
				reason = fmt.Sprintf("repository permission %q is below the required %q", permission.Permission, minimum)
			}
		}
		if reason == "" && query.ExpectedHead != "" && fact.HeadSHA != query.ExpectedHead {
			reason = "review is for another head"
		}
		if reason == "" && parseErr != nil {
			reason = "provider did not report a submission time"
		}
		if reason == "" && (!fact.Decision.Valid() || fact.Decision == ReviewUnknown) {
			reason = "provider decision is not recognized"
		}
		if reason == "" && (fact.Decision == ReviewPending || fact.Decision == ReviewDismissed) {
			reason = "review is not a submitted decision"
		}
		fact.Verified = reason == ""
		fact.UnverifiedReason = reason
		reviews = append(reviews, fact)
	}
	supersedeReviews(reviews, query.ExpectedHead)
	return reviews, nil
}

// supersedeReviews collapses the decisions per actor: only the newest decision
// for the expected head may remain Verified. A provider returns reviews in
// ascending order, but the submitted time (then the review id) decides, so a
// page boundary cannot flip authority. Comments and pending reviews do not
// supersede a decision; a dismissed review is already unverified on its own.
func supersedeReviews(reviews []Review, expectedHead string) {
	latest := map[string]int{}
	for i := range reviews {
		fact := reviews[i]
		if fact.Actor == "" || !fact.Decision.Decides() {
			continue
		}
		if expectedHead != "" && fact.HeadSHA != expectedHead {
			continue
		}
		if current, ok := latest[fact.Actor]; !ok || reviewAfter(fact, reviews[current]) {
			latest[fact.Actor] = i
		}
	}
	for actor, latestIndex := range latest {
		for i := range reviews {
			if i == latestIndex || reviews[i].Actor != actor || !reviews[i].Decision.Decides() {
				continue
			}
			if expectedHead != "" && reviews[i].HeadSHA != expectedHead {
				continue
			}
			reviews[i].Superseded = true
			if reviews[i].Verified {
				reviews[i].Verified = false
				reviews[i].UnverifiedReason = "superseded by a later review from the same actor"
			}
		}
	}
}

// reviewAfter reports whether a is a later review than b. Submitted time is the
// provider's ordering fact; the review id breaks a tie, and list order breaks a
// further tie (a later page is later).
func reviewAfter(a, b Review) bool {
	if !a.SubmittedAt.Equal(b.SubmittedAt) {
		return a.SubmittedAt.After(b.SubmittedAt)
	}
	aID, aErr := strconv.ParseInt(a.ReviewID, 10, 64)
	bID, bErr := strconv.ParseInt(b.ReviewID, 10, 64)
	if aErr == nil && bErr == nil && aID != bID {
		return aID > bID
	}
	return false
}

// ReadPermission reads one actor's provider repository permission. A provider
// 404 is the provider's answer that the actor has no permission; it is not
// turned into a transient error and never into an assumed permission.
func (g *GitHub) ReadPermission(ctx context.Context, query PermissionQuery) (PermissionFact, error) {
	if err := g.require("permission reads", g.Capabilities().ReadPermission); err != nil {
		return PermissionFact{}, err
	}
	if err := query.Validate(); err != nil {
		return PermissionFact{}, err
	}
	minimum, err := ParseRepositoryPermission(query.MinimumPermission)
	if err != nil {
		return PermissionFact{}, err
	}
	path, err := g.repoPath(query.Repository, "/collaborators/"+query.Actor+"/permission")
	if err != nil {
		return PermissionFact{}, err
	}
	var raw ghPermission
	readErr := g.client.doJSON(ctx, http.MethodGet, g.apiURL(path, nil), g.headers(), nil, &raw, true)
	if readErr != nil {
		if status, ok := providerStatus(readErr); ok && status == http.StatusNotFound {
			return PermissionFact{
				Provider: ProviderGitHub, Repository: query.Repository, Actor: query.Actor,
				Permission: PermissionNone, Verified: true,
				Reason: "actor is not a repository collaborator",
			}, nil
		}
		return PermissionFact{}, fmt.Errorf("forge: github: read permission: %w", readErr)
	}
	if !strings.EqualFold(raw.User.Login, query.Actor) {
		return PermissionFact{}, errors.New("forge: github: permission response does not identify the requested login")
	}
	permission := strings.ToLower(strings.TrimSpace(raw.Permission))
	if !ValidRepositoryPermission(permission) {
		return PermissionFact{}, fmt.Errorf("forge: github: provider reported unknown repository permission %q", permission)
	}
	fact := PermissionFact{
		Provider: ProviderGitHub, Repository: query.Repository, Actor: query.Actor,
		AccountType: strings.TrimSpace(raw.User.Type), Permission: permission, Verified: true,
	}
	switch {
	case fact.AccountType != "User":
		fact.Reason = fmt.Sprintf("provider account type %q is not a human user", fact.AccountType)
	case !MeetsRepositoryPermission(permission, minimum):
		fact.Reason = fmt.Sprintf("repository permission %q is below the required %q", permission, minimum)
	default:
		fact.MeetsRequirement = true
	}
	return fact, nil
}

// WritebackEvidence adds the final signed-bundle digest to the pull request
// evidence block, preserving the artifact and run-evidence digests written at
// publication. A repeated writeback is a no-op.
func (g *GitHub) WritebackEvidence(ctx context.Context, writeback EvidenceWriteback) (PullRequest, error) {
	if err := g.require("evidence writeback", g.Capabilities().WritebackEvidence); err != nil {
		return PullRequest{}, err
	}
	if err := writeback.Validate(); err != nil {
		return PullRequest{}, err
	}
	path, err := g.repoPath(writeback.Repository, "/pulls/"+strconv.Itoa(writeback.PullRequestNumber))
	if err != nil {
		return PullRequest{}, err
	}
	var pull ghPull
	if err := g.client.doJSON(ctx, http.MethodGet, g.apiURL(path, nil), g.headers(), nil, &pull, true); err != nil {
		return PullRequest{}, fmt.Errorf("forge: github: read pull request: %w", err)
	}
	block := extractEvidenceBlock(pull.Body)
	if block == "" {
		return PullRequest{}, fmt.Errorf("%w: no evidence block in the pull request body", ErrEvidenceBlockMissing)
	}
	if !strings.Contains(block, "- Change: `"+writeback.ChangeID+"`\n") {
		// The pull request belongs to another change. Refuse rather than
		// writing one change's bundle digest into another change's evidence.
		return PullRequest{}, fmt.Errorf("%w: pull request %d does not record change %q", ErrEvidenceChangeMismatch, writeback.PullRequestNumber, writeback.ChangeID)
	}
	updatedBody, err := replaceEvidenceBundle(pull.Body, writeback.BundleDigest)
	if err != nil {
		return PullRequest{}, err
	}
	if updatedBody == pull.Body {
		return g.pullResult(pull, writeback.Repository, false, true), nil
	}
	if g.redactor.ContainsSecret(updatedBody) {
		// The provider body already carried credential material outside the
		// evidence block. Scrub it before writing the body back so a writeback
		// neither propagates the secret nor stores it as evidence.
		updatedBody = g.redactor.Redact(updatedBody)
	}
	patched, err := g.patchPullRequestBody(ctx, writeback.Repository, writeback.PullRequestNumber, updatedBody)
	if err != nil {
		return PullRequest{}, err
	}
	return g.pullResult(patched, writeback.Repository, false, true), nil
}

// Merge merges the approved head and returns a provider-verified receipt. It
// checks the final provider read against the approved target before dispatch
// and reads the merged state back before reporting success.
func (g *GitHub) Merge(ctx context.Context, request MergeRequest) (MergeReceipt, error) {
	if err := g.require("merge", g.Capabilities().Merge); err != nil {
		return MergeReceipt{}, err
	}
	if err := request.Validate(); err != nil {
		return MergeReceipt{}, err
	}
	path, err := g.repoPath(request.PullRequest.Repository, "/pulls/"+strconv.Itoa(request.PullRequest.Number))
	if err != nil {
		return MergeReceipt{}, err
	}
	var current ghPull
	if err := g.client.doJSON(ctx, http.MethodGet, g.apiURL(path, nil), g.headers(), nil, &current, true); err != nil {
		return MergeReceipt{}, fmt.Errorf("forge: github: read pull request before merge: %w", err)
	}
	if current.Head.SHA != request.ApprovedHead || request.PullRequest.HeadSHA != request.ApprovedHead {
		return MergeReceipt{}, ErrHeadMoved
	}
	if !current.matchesTarget(request.PullRequest) {
		return MergeReceipt{}, fmt.Errorf("%w: provider pull request or branch binding changed", ErrMergeReceiptMismatch)
	}
	if current.Merged {
		// The provider reports the pull request as already merged: this was not
		// the lifecycle's dispatch. Expose the facts so U7 can require its own
		// dispatch record instead of accepting an external merge as its own.
		receipt := g.mergeReceipt(request, current, true)
		if err := ValidateMergeReceipt(request, receipt); err != nil {
			return MergeReceipt{}, err
		}
		return receipt, nil
	}
	if current.State != "open" {
		return MergeReceipt{}, ErrPullRequestClosed
	}
	if _, err := validateCommitSHA("base sha", request.BaseSHA); err != nil || current.Base.SHA != request.BaseSHA {
		return MergeReceipt{}, fmt.Errorf("%w: provider base does not match the merge gate", ErrMergeReceiptMismatch)
	}
	if current.Draft {
		return MergeReceipt{}, fmt.Errorf("%w: pull request %d must be promoted to ready-for-review first", ErrPullRequestDraft, current.Number)
	}
	method := request.MergeMethod
	if method == "" {
		method = "merge"
	}
	mergePath, err := g.repoPath(request.PullRequest.Repository, "/pulls/"+strconv.Itoa(request.PullRequest.Number)+"/merge")
	if err != nil {
		return MergeReceipt{}, err
	}
	dispatch := struct {
		SHA         string `json:"sha"`
		MergeMethod string `json:"merge_method"`
	}{SHA: request.ApprovedHead, MergeMethod: method}
	var response ghMergeResponse
	// A transport or server failure may hide a successful merge. Leave the
	// operation ambiguous for the lifecycle's reconciliation read.
	if _, err := g.client.doJSONResponse(ctx, http.MethodPut, g.apiURL(mergePath, nil), g.headers(), dispatch, &response, false, false); err != nil {
		return MergeReceipt{}, fmt.Errorf("forge: github: merge pull request: %w", err)
	}
	if response.Merged == nil {
		return MergeReceipt{}, ErrMergeReceiptUnverified
	}
	if !*response.Merged {
		return MergeReceipt{}, fmt.Errorf("%w: %s", ErrMergeNotConfirmed, g.redactor.Redact(truncateText(response.Message, maxErrorBodyBytes)))
	}

	var merged ghPull
	if err := g.client.doJSON(ctx, http.MethodGet, g.apiURL(path, nil), g.headers(), nil, &merged, true); err != nil {
		return MergeReceipt{}, fmt.Errorf("%w: read merged pull request: %w", ErrMergeReceiptUnverified, err)
	}
	if !merged.Merged || merged.MergeCommitSHA == "" {
		return MergeReceipt{}, fmt.Errorf("%w: provider did not report a merged pull request", ErrMergeReceiptUnverified)
	}
	if !merged.matchesTarget(request.PullRequest) || merged.MergeCommitSHA != response.SHA {
		return MergeReceipt{}, fmt.Errorf("%w: provider merge readback changed target or merge commit", ErrMergeReceiptMismatch)
	}
	receipt := g.mergeReceipt(request, merged, false)
	if err := ValidateMergeReceipt(request, receipt); err != nil {
		return MergeReceipt{}, err
	}
	return receipt, nil
}

func (p ghPull) matchesTarget(target PullRequestIdentity) bool {
	return target.Provider == ProviderGitHub && p.Number == target.Number &&
		p.Head.Ref != "" && p.Head.Ref == target.Branch && p.Head.SHA == target.HeadSHA &&
		p.Base.Ref != "" && p.Base.Ref == target.BaseBranch
}

// mergeReceipt maps a provider-read pull request onto the receipt shape.
func (g *GitHub) mergeReceipt(request MergeRequest, pull ghPull, preExisting bool) MergeReceipt {
	var mergedAt time.Time
	if pull.MergedAt != nil {
		mergedAt = pull.MergedAt.UTC()
	}
	identity := PullRequestIdentity{
		Provider: ProviderGitHub, Repository: request.PullRequest.Repository, Number: pull.Number,
		Branch: pull.Head.Ref, BaseBranch: pull.Base.Ref, HeadSHA: pull.Head.SHA,
	}
	return MergeReceipt{
		Provider: ProviderGitHub, OperationID: request.OperationID, ChangeID: request.ChangeID,
		PullRequest: identity, MergeCommit: pull.MergeCommitSHA, ObservedHead: pull.Head.SHA,
		MergedAt: mergedAt, Verified: true, Verification: "provider-readback",
		PreExisting: preExisting, MergedBy: strings.TrimSpace(pull.MergedBy.Login),
		ArtifactDigest: request.ArtifactDigest, PolicyDigest: request.PolicyDigest,
	}
}

// Evidence block markers. The block is the one machine-readable region of the
// pull request body; human prose outside the markers is preserved.
const (
	evidenceBlockStart = "<!-- esf:evidence:start -->"
	evidenceBlockEnd   = "<!-- esf:evidence:end -->"
)

// buildEvidenceBlock renders the publication evidence block. An empty
// bundleDigest renders the signed bundle as pending.
func buildEvidenceBlock(changeID, artifactDigest, runEvidenceDigest, bundleDigest, summary string) string {
	bundle := "pending"
	if bundleDigest != "" {
		bundle = "`" + bundleDigest + "`"
	}
	var builder strings.Builder
	builder.WriteString(evidenceBlockStart)
	builder.WriteString("\n### ESF change evidence\n\n")
	builder.WriteString("- Change: `" + changeID + "`\n")
	builder.WriteString("- Artifact digest: `" + artifactDigest + "`\n")
	builder.WriteString("- Run evidence digest: `" + runEvidenceDigest + "`\n")
	builder.WriteString("- Signed bundle digest: " + bundle + "\n")
	if summary := strings.TrimSpace(summary); summary != "" {
		builder.WriteString("- Summary: " + strings.ReplaceAll(summary, "\n", " ") + "\n")
	}
	builder.WriteString(evidenceBlockEnd)
	return builder.String()
}

// extractEvidenceBlock returns the marked block, or "" when it is absent.
func extractEvidenceBlock(body string) string {
	start := strings.Index(body, evidenceBlockStart)
	if start < 0 {
		return ""
	}
	end := strings.Index(body[start:], evidenceBlockEnd)
	if end < 0 {
		return ""
	}
	return body[start : start+end+len(evidenceBlockEnd)]
}

// evidenceBindingMatches reports whether the marked block still names the same
// change, artifact digest and run-evidence digest. The signed-bundle digest is
// deliberately excluded: a retried publication must not erase a completed
// writeback.
func evidenceBindingMatches(body, changeID, artifactDigest, runEvidenceDigest string) bool {
	block := extractEvidenceBlock(body)
	if block == "" {
		return false
	}
	return strings.Contains(block, "- Change: `"+changeID+"`\n") &&
		strings.Contains(block, "- Artifact digest: `"+artifactDigest+"`\n") &&
		strings.Contains(block, "- Run evidence digest: `"+runEvidenceDigest+"`\n")
}

// mergeEvidenceBlock replaces the marked block in an existing body, preserving
// human prose outside it. When no block exists the block is prepended.
func mergeEvidenceBlock(existing, block string) string {
	if current := extractEvidenceBlock(existing); current != "" {
		return strings.Replace(existing, current, block, 1)
	}
	trimmed := strings.TrimSpace(existing)
	if trimmed == "" {
		return block
	}
	return block + "\n\n" + trimmed
}

// replaceEvidenceBundle rewrites the signed-bundle digest line in the marked
// block. A missing block or line is refused: the adapter never fabricates
// evidence.
func replaceEvidenceBundle(body, bundleDigest string) (string, error) {
	block := extractEvidenceBlock(body)
	if block == "" {
		return "", fmt.Errorf("%w: no evidence block in the pull request body", ErrEvidenceBlockMissing)
	}
	lines := strings.Split(block, "\n")
	found := false
	for i, line := range lines {
		if strings.HasPrefix(line, "- Signed bundle digest: ") {
			lines[i] = "- Signed bundle digest: `" + bundleDigest + "`"
			found = true
			break
		}
	}
	if !found {
		return "", fmt.Errorf("%w: no signed bundle digest line in the evidence block", ErrEvidenceBlockMissing)
	}
	return strings.Replace(body, block, strings.Join(lines, "\n"), 1), nil
}

// mapReviewState maps a provider review state onto the decision facts. An
// unrecognized state maps to ReviewUnknown and is reported, never guessed.
func mapReviewState(state string) ReviewDecision {
	switch strings.ToUpper(strings.TrimSpace(state)) {
	case "APPROVED":
		return ReviewApprove
	case "CHANGES_REQUESTED":
		return ReviewReject
	case "COMMENTED":
		return ReviewComment
	case "PENDING":
		return ReviewPending
	case "DISMISSED":
		return ReviewDismissed
	default:
		return ReviewUnknown
	}
}

// providerStatus extracts a provider HTTP status from an error chain.
func providerStatus(err error) (int, bool) {
	var statusErr *HTTPStatusError
	if errors.As(err, &statusErr) {
		return statusErr.StatusCode, true
	}
	return 0, false
}

// splitRepository parses and validates an owner/name repository identifier.
func splitRepository(repository string) (string, string, error) {
	validated, err := validateRepository(repository)
	if err != nil {
		return "", "", err
	}
	parts := strings.SplitN(validated, "/", 2)
	return parts[0], parts[1], nil
}

// GitHub REST response shapes. They carry only the fields the adapter uses.
type ghRef struct {
	Ref    string `json:"ref"`
	Object struct {
		SHA string `json:"sha"`
	} `json:"object"`
}

type ghPull struct {
	Number         int        `json:"number"`
	NodeID         string     `json:"node_id"`
	HTMLURL        string     `json:"html_url"`
	State          string     `json:"state"`
	Draft          bool       `json:"draft"`
	Body           string     `json:"body"`
	Merged         bool       `json:"merged"`
	MergeCommitSHA string     `json:"merge_commit_sha"`
	MergedAt       *time.Time `json:"merged_at"`
	MergedBy       struct {
		Login string `json:"login"`
	} `json:"merged_by"`
	Head struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"head"`
	Base struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"base"`
}

type ghReview struct {
	ID   int64 `json:"id"`
	User struct {
		Login string `json:"login"`
		Type  string `json:"type"`
	} `json:"user"`
	State       string `json:"state"`
	CommitID    string `json:"commit_id"`
	SubmittedAt string `json:"submitted_at"`
}

type ghPermission struct {
	Permission string `json:"permission"`
	User       struct {
		Login string `json:"login"`
		Type  string `json:"type"`
	} `json:"user"`
}

type ghStatus struct {
	ID          int64  `json:"id"`
	SHA         string `json:"sha"`
	State       string `json:"state"`
	Context     string `json:"context"`
	Description string `json:"description"`
	TargetURL   string `json:"target_url"`
}

type ghComment struct {
	ID      int64  `json:"id"`
	Body    string `json:"body"`
	HTMLURL string `json:"html_url"`
}

type ghMergeResponse struct {
	SHA     string `json:"sha"`
	Merged  *bool  `json:"merged"`
	Message string `json:"message"`
}

type ghGraphQLResponse struct {
	Data struct {
		MarkPullRequestReadyForReview struct {
			PullRequest struct {
				ID      string `json:"id"`
				IsDraft bool   `json:"isDraft"`
			} `json:"pullRequest"`
		} `json:"markPullRequestReadyForReview"`
	} `json:"data"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}
