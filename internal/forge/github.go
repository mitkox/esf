package forge

// The GitHub reference forge adapter.
//
// It publishes a review branch and a draft pull request idempotently per change
// and revision, publishes the lifecycle status and comments, reads provider
// review and permission facts, writes the final signed-bundle digest back, and
// performs the merge transport with a provider-verified receipt. The operator
// token is read from an absolute owner-only private file and never appears in
// an error, a formatted adapter value or any returned fact.

import (
	"context"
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
	token         []byte
	permission    string
	statusContext string
	caps          ForgeCapabilities
	client        *boundedClient
	redactor      *redactor
	now           func() time.Time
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
		token:         []byte(token),
		permission:    permission,
		statusContext: cfg.effectiveStatusContext(),
		caps: ForgeCapabilities{
			PublishBranch:      true,
			PublishPullRequest: true,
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
	}, nil
}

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

// PublishPullRequest publishes the draft pull request for the exact review
// head. It ensures the deterministic branch first and converges on an existing
// pull request for the same branch and base, so a retry creates no second one.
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
		if existing.Head.SHA != publication.HeadSHA {
			return PullRequest{}, fmt.Errorf("%w: existing pull request head is %s", ErrHeadMoved, existing.Head.SHA)
		}
		if !evidenceBindingMatches(existing.Body, publication.ChangeID, publication.ArtifactDigest, publication.RunEvidenceDigest) {
			patched, patchErr := g.patchPullRequestBody(ctx, publication.Repository, existing.Number, mergeEvidenceBlock(existing.Body, body))
			if patchErr != nil {
				return PullRequest{}, patchErr
			}
			return g.pullResult(patched, publication.Repository, false, true), nil
		}
		return g.pullResult(*existing, publication.Repository, false, true), nil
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
				if reconciled.Head.SHA != publication.HeadSHA {
					return PullRequest{}, fmt.Errorf("%w: existing pull request head is %s", ErrHeadMoved, reconciled.Head.SHA)
				}
				return g.pullResult(*reconciled, publication.Repository, false, true), nil
			}
		}
		return PullRequest{}, fmt.Errorf("forge: github: create pull request: %w", createErr)
	}
	if created.Head.SHA != publication.HeadSHA {
		return PullRequest{}, fmt.Errorf("%w: provider created the pull request at %s", ErrHeadMoved, created.Head.SHA)
	}
	return g.pullResult(created, publication.Repository, true, false), nil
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

// PublishStatus writes one required status/check exactly as the lifecycle
// requests it. It never clears a pending status on its own.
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
	if err := g.client.doJSON(ctx, http.MethodPost, g.apiURL(path, nil), g.headers(), body, &status, false); err != nil {
		return StatusReceipt{}, fmt.Errorf("forge: github: publish status: %w", err)
	}
	return StatusReceipt{
		Provider: ProviderGitHub, Repository: publication.Repository,
		CommitSHA: publication.CommitSHA, Context: publication.Context,
		State: publication.State, ID: strconv.FormatInt(status.ID, 10), ObservedAt: g.now(),
	}, nil
}

// PublishComment writes one bounded comment onto the pull request.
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
	path, err := g.repoPath(publication.Repository, "/issues/"+strconv.Itoa(publication.PullRequestNumber)+"/comments")
	if err != nil {
		return Comment{}, err
	}
	body := struct {
		Body string `json:"body"`
	}{Body: publication.Body}
	var comment ghComment
	if err := g.client.doJSON(ctx, http.MethodPost, g.apiURL(path, nil), g.headers(), body, &comment, false); err != nil {
		return Comment{}, fmt.Errorf("forge: github: publish comment: %w", err)
	}
	return Comment{
		Provider: ProviderGitHub, Repository: publication.Repository,
		ID: strconv.FormatInt(comment.ID, 10), PullRequestNumber: publication.PullRequestNumber,
		Body: g.redactor.Redact(comment.Body), URL: comment.HTMLURL,
	}, nil
}

// ReadReviews reads provider review facts for one pull request. A review is
// reported as verified only when the provider attributed it to a human account,
// reported the actor's repository permission at or above the required minimum,
// and the review binds to the expected head.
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
	var raw []ghReview
	if err := g.client.doJSON(ctx, http.MethodGet, requestURL, g.headers(), nil, &raw, true); err != nil {
		return nil, fmt.Errorf("forge: github: read reviews: %w", err)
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
	return reviews, nil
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
// refuses a moved head before dispatch and reads the merged state back before
// reporting success. U7's lifecycle merge gate decides whether to dispatch.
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
	if current.Merged && current.MergeCommitSHA != "" {
		if current.Head.SHA != request.ApprovedHead {
			return MergeReceipt{}, fmt.Errorf("%w: provider merged head %s", ErrHeadMoved, current.Head.SHA)
		}
		receipt := g.mergeReceipt(request, current)
		if err := ValidateMergeReceipt(request, receipt); err != nil {
			return MergeReceipt{}, err
		}
		return receipt, nil
	}
	if current.State == "closed" {
		return MergeReceipt{}, ErrPullRequestClosed
	}
	if current.Head.SHA != request.ApprovedHead {
		return MergeReceipt{}, fmt.Errorf("%w: provider head is %s, approved head is %s", ErrHeadMoved, current.Head.SHA, request.ApprovedHead)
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
	if err := g.client.doJSON(ctx, http.MethodPut, g.apiURL(mergePath, nil), g.headers(), dispatch, &response, true); err != nil {
		return MergeReceipt{}, fmt.Errorf("forge: github: merge pull request: %w", err)
	}
	if !response.Merged {
		return MergeReceipt{}, fmt.Errorf("%w: %s", ErrMergeNotConfirmed, g.redactor.Redact(truncateText(response.Message, maxErrorBodyBytes)))
	}

	var merged ghPull
	if err := g.client.doJSON(ctx, http.MethodGet, g.apiURL(path, nil), g.headers(), nil, &merged, true); err != nil {
		return MergeReceipt{}, fmt.Errorf("forge: github: read merged pull request: %w", err)
	}
	if !merged.Merged || merged.MergeCommitSHA == "" {
		return MergeReceipt{}, fmt.Errorf("%w: provider did not report a merged pull request", ErrMergeNotConfirmed)
	}
	if merged.Head.SHA != request.ApprovedHead {
		return MergeReceipt{}, fmt.Errorf("%w: provider merged head %s", ErrHeadMoved, merged.Head.SHA)
	}
	receipt := g.mergeReceipt(request, merged)
	if err := ValidateMergeReceipt(request, receipt); err != nil {
		return MergeReceipt{}, err
	}
	return receipt, nil
}

// mergeReceipt maps a provider-read pull request onto the receipt shape.
func (g *GitHub) mergeReceipt(request MergeRequest, pull ghPull) MergeReceipt {
	mergedAt := g.now()
	if pull.MergedAt != nil {
		mergedAt = pull.MergedAt.UTC()
	}
	identity := request.PullRequest
	identity.Provider = ProviderGitHub
	if pull.Head.Ref != "" {
		identity.Branch = pull.Head.Ref
	}
	if pull.Base.Ref != "" {
		identity.BaseBranch = pull.Base.Ref
	}
	identity.HeadSHA = pull.Head.SHA
	return MergeReceipt{
		Provider: ProviderGitHub, OperationID: request.OperationID, ChangeID: request.ChangeID,
		PullRequest: identity, MergeCommit: pull.MergeCommitSHA, ObservedHead: pull.Head.SHA,
		MergedAt: mergedAt, Verified: true, Verification: "provider-readback",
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
	HTMLURL        string     `json:"html_url"`
	State          string     `json:"state"`
	Draft          bool       `json:"draft"`
	Body           string     `json:"body"`
	Merged         bool       `json:"merged"`
	MergeCommitSHA string     `json:"merge_commit_sha"`
	MergedAt       *time.Time `json:"merged_at"`
	Head           struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"head"`
	Base struct {
		Ref string `json:"ref"`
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
	ID      int64  `json:"id"`
	SHA     string `json:"sha"`
	State   string `json:"state"`
	Context string `json:"context"`
}

type ghComment struct {
	ID      int64  `json:"id"`
	Body    string `json:"body"`
	HTMLURL string `json:"html_url"`
}

type ghMergeResponse struct {
	SHA     string `json:"sha"`
	Merged  bool   `json:"merged"`
	Message string `json:"message"`
}
