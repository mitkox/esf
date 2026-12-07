package forge

// The signed HTTP merge-executor transport and the first-party forge candidate
// readback.
//
// A forge without a first-party adapter still has to merge under the lifecycle's
// gate. The factory signs one MergeRequest with an operator-held HMAC key and
// sends it to an operator-configured executor endpoint; the executor performs
// the merge and answers with a provider-verified MergeReceipt. The transport
// never infers success from a 2xx response, refuses a receipt that does not
// bind to the dispatched operation, and never blindly resends an ambiguous
// merge: the lifecycle reconciles the deterministic operation id first.
//
// The same file adds the pre-merge provider read the lifecycle gate needs to
// the GitHub reference adapter. It reports facts only; the gate decides.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/mitkox/esf/internal/httpsecurity"
	"github.com/mitkox/esf/internal/tomlx"
)

// MergeExecutorConfig configures the generic signed merge-executor transport.
// It is disabled by default; a disabled executor reports no capabilities and
// reads no signing key.
type MergeExecutorConfig struct {
	// Enabled turns the transport on.
	Enabled bool `toml:"enabled"`
	// Provider is the executor name reported by Name. Receipts still carry the
	// forge provider the dispatched request named.
	Provider string `toml:"provider"`
	// Endpoint is the absolute executor base URL. It must use https unless it
	// is an explicit loopback endpoint. The transport POSTs to <endpoint>/merge
	// and GETs <endpoint>/receipt.
	Endpoint string `toml:"endpoint"`
	// SigningKeyFile is the absolute owner-only HMAC key file. The value is
	// read through the shared private-file reader and never stored on the
	// config, printed, or written to evidence.
	SigningKeyFile string `toml:"signing_key_file"`
	// RequestTimeout bounds one executor request.
	RequestTimeout tomlx.Duration `toml:"request_timeout"`
	// MaxAttempts bounds retries for an idempotent receipt read. A merge
	// dispatch is never retried by the transport.
	MaxAttempts int `toml:"max_attempts"`
	// RetryBaseBackoff and RetryMaxBackoff bound the retry delay.
	RetryBaseBackoff tomlx.Duration `toml:"retry_base_backoff"`
	RetryMaxBackoff  tomlx.Duration `toml:"retry_max_backoff"`
	// MaxResponseBytes bounds an executor response body.
	MaxResponseBytes int64 `toml:"max_response_bytes"`
}

// DefaultMergeExecutorConfig returns the disabled operator defaults.
func DefaultMergeExecutorConfig() MergeExecutorConfig {
	return MergeExecutorConfig{
		Enabled:          false,
		Provider:         "external-merge-executor",
		RequestTimeout:   tomlx.FromStd(defaultRequestTimeout),
		MaxAttempts:      defaultMaxAttempts,
		RetryBaseBackoff: tomlx.FromStd(defaultRetryBaseBackoff),
		RetryMaxBackoff:  tomlx.FromStd(defaultRetryMaxBackoff),
		MaxResponseBytes: defaultMaxResponseBytes,
	}
}

// httpPolicy returns the bounded request policy with defaults filled in.
func (c MergeExecutorConfig) httpPolicy() httpPolicy {
	policy := httpPolicy{
		timeout:          c.RequestTimeout.Std(),
		maxAttempts:      c.MaxAttempts,
		baseBackoff:      c.RetryBaseBackoff.Std(),
		maxBackoff:       c.RetryMaxBackoff.Std(),
		maxResponseBytes: c.MaxResponseBytes,
	}
	if policy.timeout == 0 {
		policy.timeout = defaultRequestTimeout
	}
	if policy.maxAttempts == 0 {
		policy.maxAttempts = defaultMaxAttempts
	}
	if policy.baseBackoff == 0 {
		policy.baseBackoff = defaultRetryBaseBackoff
	}
	if policy.maxBackoff == 0 {
		policy.maxBackoff = defaultRetryMaxBackoff
	}
	if policy.maxResponseBytes == 0 {
		policy.maxResponseBytes = defaultMaxResponseBytes
	}
	return policy
}

// endpointURL parses and validates the configured executor base URL.
func (c MergeExecutorConfig) endpointURL() (*url.URL, error) {
	raw := strings.TrimSpace(c.Endpoint)
	if raw == "" {
		return nil, errors.New("endpoint is required")
	}
	if _, err := validateHTTPURL("endpoint", raw); err != nil {
		return nil, err
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid endpoint: %w", err)
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("endpoint must not carry a query or fragment")
	}
	if parsed.Scheme != "https" && !(parsed.Scheme == "http" && httpsecurity.Loopback(parsed.Host)) {
		return nil, errors.New("endpoint must use https unless the host is an explicit loopback endpoint")
	}
	parsed.Path = strings.TrimSuffix(parsed.Path, "/")
	return parsed, nil
}

// Validate checks an enabled executor section. A disabled section is always
// valid and reads no key file.
func (c MergeExecutorConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	var problems []string
	provider := strings.TrimSpace(c.Provider)
	if provider == "" {
		provider = "external-merge-executor"
	}
	if _, err := ValidateSelectorValue("provider", provider); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := c.endpointURL(); err != nil {
		problems = append(problems, "endpoint: "+err.Error())
	}
	if _, err := LoadMergeSigningKey(c.SigningKeyFile); err != nil {
		problems = append(problems, "signing_key_file: "+err.Error())
	}
	if err := c.httpPolicy().validate(); err != nil {
		problems = append(problems, err.Error())
	}
	if len(problems) > 0 {
		return errors.New("forge: merge executor: " + strings.Join(problems, "; "))
	}
	return nil
}

// HTTPMergeExecutor is the generic signed HTTP merge-executor transport.
type HTTPMergeExecutor struct {
	provider string
	endpoint *url.URL
	key      []byte
	client   *boundedClient
	caps     MergeExecutorCapabilities
}

// NewHTTPMergeExecutor validates the configuration, reads the signing key
// through the shared private-file reader, and returns the transport. A disabled
// configuration returns an inert executor that reports no capabilities.
func NewHTTPMergeExecutor(cfg MergeExecutorConfig) (*HTTPMergeExecutor, error) {
	if !cfg.Enabled {
		return &HTTPMergeExecutor{}, nil
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	endpoint, err := cfg.endpointURL()
	if err != nil {
		return nil, fmt.Errorf("forge: merge executor: %w", err)
	}
	key, err := LoadMergeSigningKey(cfg.SigningKeyFile)
	if err != nil {
		return nil, err
	}
	client, err := newBoundedClient(cfg.httpPolicy(), string(key))
	if err != nil {
		return nil, fmt.Errorf("forge: merge executor: %w", err)
	}
	provider := strings.TrimSpace(cfg.Provider)
	if provider == "" {
		provider = "external-merge-executor"
	}
	return &HTTPMergeExecutor{
		provider: provider,
		endpoint: endpoint,
		key:      key,
		client:   client,
		caps:     MergeExecutorCapabilities{RequestMerge: true, ReadReceipt: true},
	}, nil
}

// Name reports the configured executor name.
func (e *HTTPMergeExecutor) Name() string {
	if e == nil {
		return ""
	}
	return e.provider
}

// Capabilities reports which executor operations this transport implements.
func (e *HTTPMergeExecutor) Capabilities() MergeExecutorCapabilities {
	if e == nil {
		return MergeExecutorCapabilities{}
	}
	return e.caps
}

// require fails closed for an operation the executor does not implement.
func (e *HTTPMergeExecutor) require(operation string, available bool) error {
	if e == nil || e.client == nil || len(e.key) == 0 {
		return fmt.Errorf("%w: merge executor is not configured", ErrCapabilityUnavailable)
	}
	if !available {
		return fmt.Errorf("%w: merge executor %s", ErrCapabilityUnavailable, operation)
	}
	return nil
}

// RequestMerge delivers one signed merge request and accepts only a receipt
// that binds to it. The merge dispatch is not retried: a transport failure or a
// provider 5xx may mean the executor already merged, so the caller reconciles
// the operation id with ReadMergeReceipt before dispatching again.
func (e *HTTPMergeExecutor) RequestMerge(ctx context.Context, request SignedMergeRequest) (MergeReceipt, error) {
	if err := e.require("request merge", e.Capabilities().RequestMerge); err != nil {
		return MergeReceipt{}, err
	}
	if err := VerifySignedMergeRequest(e.key, request); err != nil {
		return MergeReceipt{}, err
	}
	var receipt MergeReceipt
	_, err := e.client.doJSONResponse(ctx, http.MethodPost, e.endpoint.String()+"/merge", nil, request, &receipt, false, false)
	if err != nil {
		return MergeReceipt{}, fmt.Errorf("forge: merge executor: request merge: %w", err)
	}
	if err := ValidateMergeReceipt(request.Request, receipt); err != nil {
		return MergeReceipt{}, err
	}
	return receipt, nil
}

// ReadMergeReceipt reads the executor's receipt for one operation. A missing
// receipt is a definitive answer (ErrMergeReceiptNotFound); a read failure is
// reported as an error and never turned into "not merged".
func (e *HTTPMergeExecutor) ReadMergeReceipt(ctx context.Context, query MergeReceiptQuery) (MergeReceipt, error) {
	if err := e.require("read receipt", e.Capabilities().ReadReceipt); err != nil {
		return MergeReceipt{}, err
	}
	if err := query.Validate(); err != nil {
		return MergeReceipt{}, err
	}
	parameters := url.Values{}
	parameters.Set("operation_id", query.OperationID)
	parameters.Set("provider", query.PullRequest.Provider)
	parameters.Set("repository", query.PullRequest.Repository)
	parameters.Set("number", strconv.Itoa(query.PullRequest.Number))
	parameters.Set("branch", query.PullRequest.Branch)
	parameters.Set("base_branch", query.PullRequest.BaseBranch)
	parameters.Set("head_sha", query.PullRequest.HeadSHA)
	endpoint := e.endpoint.String() + "/receipt?" + parameters.Encode()
	var receipt MergeReceipt
	_, err := e.client.doJSONResponse(ctx, http.MethodGet, endpoint, nil, nil, &receipt, true, true)
	if err != nil {
		var statusErr *HTTPStatusError
		if errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusNotFound {
			return MergeReceipt{}, ErrMergeReceiptNotFound
		}
		return MergeReceipt{}, fmt.Errorf("forge: merge executor: read receipt: %w", err)
	}
	if err := validateMergeReceiptBinding(query, receipt); err != nil {
		return MergeReceipt{}, err
	}
	return receipt, nil
}

// validateMergeReceiptBinding checks a receipt read by operation id against the
// query. The original request is not available during reconciliation, so the
// query's operation and pull-request identity are the binding the executor must
// echo.
func validateMergeReceiptBinding(query MergeReceiptQuery, receipt MergeReceipt) error {
	var problems []string
	if receipt.OperationID != query.OperationID {
		problems = append(problems, fmt.Sprintf("operation id %q does not match %q", receipt.OperationID, query.OperationID))
	}
	if !samePullRequestIdentity(receipt.PullRequest, query.PullRequest) {
		problems = append(problems, "pull request identity does not match")
	}
	if _, err := validateCommitSHA("merge commit", receipt.MergeCommit); err != nil {
		problems = append(problems, err.Error())
	}
	if receipt.MergedAt.IsZero() {
		problems = append(problems, "merged_at is required")
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrMergeReceiptMismatch, strings.Join(problems, "; "))
	}
	if !receipt.Verified || strings.TrimSpace(receipt.Verification) == "" {
		return fmt.Errorf("%w: provider verification is missing", ErrMergeReceiptUnverified)
	}
	return nil
}

// ── GitHub pre-merge candidate readback ─────────────────────────────────────

// ghMergeCandidatePull is the provider pull-request shape the candidate read
// decodes. It deliberately narrows the provider document to the facts the merge
// gate verifies.
type ghMergeCandidatePull struct {
	Number         int    `json:"number"`
	State          string `json:"state"`
	Draft          bool   `json:"draft"`
	Merged         bool   `json:"merged"`
	MergeCommitSHA string `json:"merge_commit_sha"`
	Mergeable      *bool  `json:"mergeable"`
	MergeableState string `json:"mergeable_state"`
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

// ReadMergeCandidate reads the pull request's pre-merge state from the provider
// so the lifecycle merge gate can verify the approved head against the current
// base and the provider's mergeability answer. It reports facts only; it never
// merges, and an unreadable or unverifiable answer is an error rather than an
// assumed "mergeable".
func (g *GitHub) ReadMergeCandidate(ctx context.Context, query MergeCandidateQuery) (MergeCandidate, error) {
	if err := g.require("merge candidate read", true); err != nil {
		return MergeCandidate{}, err
	}
	if err := query.Validate(); err != nil {
		return MergeCandidate{}, err
	}
	path, err := g.repoPath(query.Repository, "/pulls/"+strconv.Itoa(query.PullRequestNumber))
	if err != nil {
		return MergeCandidate{}, err
	}
	var pull ghMergeCandidatePull
	if err := g.client.doJSON(ctx, http.MethodGet, g.apiURL(path, nil), g.headers(), nil, &pull, true); err != nil {
		return MergeCandidate{}, fmt.Errorf("forge: github: read merge candidate: %w", err)
	}
	state := strings.ToLower(strings.TrimSpace(pull.State))
	if pull.Merged {
		// "merged" is the lifecycle's vocabulary for a pull request that can no
		// longer be merged; the provider reports it as closed with merged=true.
		state = "merged"
	}
	candidate := MergeCandidate{
		Provider:       ProviderGitHub,
		Repository:     query.Repository,
		Number:         pull.Number,
		State:          state,
		Draft:          pull.Draft,
		HeadSHA:        strings.TrimSpace(pull.Head.SHA),
		BaseBranch:     strings.TrimSpace(pull.Base.Ref),
		BaseSHA:        strings.TrimSpace(pull.Base.SHA),
		MergeableState: strings.ToLower(strings.TrimSpace(pull.MergeableState)),
		Merged:         pull.Merged,
		MergeCommit:    strings.TrimSpace(pull.MergeCommitSHA),
		MergedBy:       strings.TrimSpace(pull.MergedBy.Login),
		ObservedAt:     g.now(),
		Verified:       true,
		Verification:   "provider-readback",
	}
	// GitHub reports mergeable=null while it computes. That is not a "yes".
	if pull.Mergeable != nil {
		candidate.Mergeable = *pull.Mergeable
	} else if candidate.MergeableState == "" {
		candidate.MergeableState = "unknown"
	}
	if candidate.Number <= 0 {
		candidate.Number = query.PullRequestNumber
	}
	return candidate, nil
}
