package deploy

// Generic HTTP deploy adapter.
//
// The adapter talks to one operator-configured endpoint over bounded HTTP. It
// follows the transport rules used by the forge adapters: the configured host
// only, no redirect following (a credential-bearing request is never replayed
// to another host), a whole-request timeout, a bounded response body, bounded
// retry/backoff for 429/408/5xx, and redaction of every provider string that
// can reach an error, a receipt or evidence.
//
// The wire protocol is deliberately small and documented here because another
// team's deploy target implements it:
//
//	POST <endpoint><deploy_path>      (Idempotency-Key: <operation id>)
//	POST <endpoint><rollback_path>    (Idempotency-Key: <operation id>)
//	GET  <endpoint><status_path>?target=...&environment=[&operation_id=...]
//
// A deploy/rollback dispatch response needs only an external_deploy_id; every
// other field in it is ignored. Completion always comes from the independent
// status read, never from the dispatch response.
//
// The status response is:
//
//	{
//	  "operation_id": "...",            // echo when the query named an operation
//	  "external_deploy_id": "...",
//	  "state": "pending|succeeded|failed|rolled-back",
//	  "revision": "<target-reported revision>",
//	  "generation": 12,
//	  "health": "healthy|unhealthy|unknown",
//	  "failure_class": "bounded-identifier",
//	  "detail": "bounded redacted diagnostic",
//	  "observed_at": "RFC3339 timestamp"
//	}
//
// A query without operation_id asks for the target's current deployment state;
// state may be omitted there. The adapter compares the observed revision and
// generation with the recorded baseline and never infers success from absence.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/httpsecurity"
	"github.com/mitkox/esf/internal/secretfile"
)

const (
	defaultAuthHeader = "Authorization"
	defaultAuthScheme = "Bearer"

	defaultRequestTimeout         = 15 * time.Second
	defaultMaxAttempts            = 3
	defaultRetryBaseBackoff       = 500 * time.Millisecond
	defaultRetryMaxBackoff        = 5 * time.Second
	defaultMaxResponseBytes int64 = 1 << 20
	defaultPollInterval           = 2 * time.Second
	defaultPollTimeout            = 2 * time.Minute

	// maxResponseLimit is the largest response body an operator may allow. It
	// bounds memory even when the target is misconfigured.
	maxResponseLimit int64 = 16 << 20
	// maxTokenBytes bounds the private credential file.
	maxTokenBytes int64 = 4096
	// minTokenBytes refuses a placeholder credential.
	minTokenBytes = 16
	// maxErrorBodyBytes bounds a provider error snippet kept for diagnostics.
	maxErrorBodyBytes = 512
	// maxDetailBytes bounds a receipt/observation detail field.
	maxDetailBytes = 512
	// maxObservedStringBytes bounds any provider-supplied string stored in a
	// receipt.
	maxObservedStringBytes = 200

	redactionMask = "[REDACTED]"

	observedAtLayout = time.RFC3339Nano
)

// HTTPConfig configures the generic HTTP deploy adapter.
//
// The generic adapter cannot infer provider semantics, so the operator must
// declare the guarantees of the configured endpoint in Capabilities. An enabled
// adapter requires idempotency-key acceptance, operation-status query and
// independent post-deploy verification; a target with a safe rollback class
// also requires the rollback capability and its path.
type HTTPConfig struct {
	// Enabled turns the adapter on. A disabled adapter validates nothing,
	// reads no credential file and fails every call closed.
	Enabled bool
	// Endpoint is the operator-configured base URL. It must be https unless
	// the host is an explicit loopback address. It must not embed credentials,
	// a query or a fragment.
	Endpoint string
	// DeployPath is the deploy dispatch path below Endpoint. Required.
	DeployPath string
	// StatusPath is the independent status/health read path. Required.
	StatusPath string
	// RollbackPath is the rollback dispatch path. Required when the rollback
	// capability is declared, and refused when it is not.
	RollbackPath string
	// TokenFile is the absolute owner-only credential file. It is read through
	// the shared private-file reader and is never stored on this type.
	TokenFile string
	// AuthHeader is the header that carries the credential. Empty defaults to
	// Authorization. A custom header sends the token verbatim unless AuthScheme
	// is also set.
	AuthHeader string
	// AuthScheme is the credential scheme prefixed to the token. It defaults to
	// Bearer for the Authorization header and to no scheme for a custom header.
	AuthScheme string
	// RequestTimeout bounds one HTTP attempt.
	RequestTimeout time.Duration
	// MaxAttempts bounds retries for 429/408/5xx. Zero defaults to 3.
	MaxAttempts int
	// RetryBaseBackoff and RetryMaxBackoff bound the retry delay.
	RetryBaseBackoff time.Duration
	RetryMaxBackoff  time.Duration
	// MaxResponseBytes bounds one response body.
	MaxResponseBytes int64
	// PollInterval is the delay between independent status reads.
	PollInterval time.Duration
	// PollTimeout is the bounded observation window after a dispatch. A target
	// still pending at the deadline ends in a blocked state, not success.
	PollTimeout time.Duration
	// Capabilities declares what the configured endpoint guarantees.
	Capabilities Capabilities
}

// Validate checks an enabled HTTP adapter section. A disabled section is always
// valid and reads no credential file, so an upgrade that leaves deploy off
// cannot fail on settings it does not use.
func (c HTTPConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	effective := c.withDefaults()
	var problems []string

	if _, err := effective.endpointURL(); err != nil {
		problems = append(problems, "endpoint: "+err.Error())
	}
	if err := effective.validateAuth(); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := effective.loadToken(); err != nil {
		problems = append(problems, "token_file: "+err.Error())
	}

	var missing []string
	if !effective.Capabilities.IdempotencyKey {
		missing = append(missing, "idempotency_key")
	}
	if !effective.Capabilities.OperationStatus {
		missing = append(missing, "operation_status")
	}
	if !effective.Capabilities.PostDeployVerification {
		missing = append(missing, "post_deploy_verification")
	}
	if len(missing) > 0 {
		problems = append(problems, "capabilities: an enabled deploy target requires "+
			strings.Join(missing, ", ")+" (R13/R34)")
	}

	if err := validateOperationPath("deploy_path", effective.DeployPath); err != nil {
		problems = append(problems, err.Error())
	}
	if err := validateOperationPath("status_path", effective.StatusPath); err != nil {
		problems = append(problems, err.Error())
	}
	if effective.Capabilities.Rollback {
		if err := validateOperationPath("rollback_path", effective.RollbackPath); err != nil {
			problems = append(problems, err.Error())
		}
	} else if strings.TrimSpace(effective.RollbackPath) != "" {
		problems = append(problems, "rollback_path requires capabilities.rollback = true")
	}

	if err := effective.policy().validate(); err != nil {
		problems = append(problems, err.Error())
	}
	if effective.PollInterval <= 0 {
		problems = append(problems, "poll_interval must be positive")
	}
	if effective.PollTimeout <= 0 {
		problems = append(problems, "poll_timeout must be positive")
	} else if effective.PollTimeout < effective.PollInterval {
		problems = append(problems, "poll_timeout must be at least poll_interval")
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidRequest, strings.Join(problems, "; "))
	}
	return nil
}

// withDefaults returns a copy with documented defaults applied. It never
// rewrites a negative or otherwise explicitly invalid value, so validation
// still refuses it.
func (c HTTPConfig) withDefaults() HTTPConfig {
	if c.RequestTimeout == 0 {
		c.RequestTimeout = defaultRequestTimeout
	}
	if c.MaxAttempts == 0 {
		c.MaxAttempts = defaultMaxAttempts
	}
	if c.RetryBaseBackoff == 0 {
		c.RetryBaseBackoff = defaultRetryBaseBackoff
	}
	if c.RetryMaxBackoff == 0 {
		c.RetryMaxBackoff = defaultRetryMaxBackoff
	}
	if c.MaxResponseBytes == 0 {
		c.MaxResponseBytes = defaultMaxResponseBytes
	}
	if c.PollInterval == 0 {
		c.PollInterval = defaultPollInterval
	}
	if c.PollTimeout == 0 {
		c.PollTimeout = defaultPollTimeout
	}
	if strings.TrimSpace(c.AuthHeader) == "" {
		c.AuthHeader = defaultAuthHeader
	}
	if strings.TrimSpace(c.AuthScheme) == "" && strings.EqualFold(c.AuthHeader, defaultAuthHeader) {
		c.AuthScheme = defaultAuthScheme
	}
	return c
}

// endpointURL parses and validates the configured base URL.
func (c HTTPConfig) endpointURL() (*url.URL, error) {
	raw := strings.TrimSpace(c.Endpoint)
	if raw == "" {
		return nil, errors.New("endpoint is required")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid url: %w", err)
	}
	if parsed.Scheme == "" || parsed.Host == "" {
		return nil, errors.New("endpoint must be an absolute http(s) URL")
	}
	if parsed.User != nil {
		return nil, errors.New("endpoint must not contain userinfo (user:pass@); use token_file")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("endpoint must not carry a query or a fragment")
	}
	if parsed.Scheme != "https" && !(parsed.Scheme == "http" && httpsecurity.Loopback(parsed.Host)) {
		return nil, errors.New("endpoint must use https unless the host is an explicit loopback endpoint")
	}
	parsed.Path = strings.TrimSuffix(parsed.Path, "/")
	return parsed, nil
}

// validateAuth checks the credential header shape.
func (c HTTPConfig) validateAuth() error {
	if !headerNamePattern.MatchString(c.AuthHeader) {
		return fmt.Errorf("auth header %q is not a valid HTTP header name", c.AuthHeader)
	}
	if c.AuthScheme != "" && !schemePattern.MatchString(c.AuthScheme) {
		return fmt.Errorf("auth scheme %q is not a valid credential scheme", c.AuthScheme)
	}
	return nil
}

// loadToken reads the credential through the shared private-file reader. The
// value is returned to the caller and never stored on the config.
func (c HTTPConfig) loadToken() (string, error) {
	path := strings.TrimSpace(c.TokenFile)
	if path == "" {
		return "", errors.New("token file path is required")
	}
	if !filepath.IsAbs(path) {
		return "", errors.New("token file path must be absolute")
	}
	body, err := secretfile.Read(path, maxTokenBytes)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(body))
	if len(token) < minTokenBytes {
		return "", fmt.Errorf("token file must contain at least %d bytes", minTokenBytes)
	}
	for _, character := range token {
		if character < 0x21 || character > 0x7e {
			return "", errors.New("token must be printable ASCII without whitespace")
		}
	}
	return token, nil
}

// policy returns the bounded request policy after defaults.
func (c HTTPConfig) policy() httpPolicy {
	return httpPolicy{
		timeout:          c.RequestTimeout,
		maxAttempts:      c.MaxAttempts,
		baseBackoff:      c.RetryBaseBackoff,
		maxBackoff:       c.RetryMaxBackoff,
		maxResponseBytes: c.MaxResponseBytes,
	}
}

// httpPolicy bounds one adapter's outbound requests.
type httpPolicy struct {
	timeout          time.Duration
	maxAttempts      int
	baseBackoff      time.Duration
	maxBackoff       time.Duration
	maxResponseBytes int64
}

func (p httpPolicy) validate() error {
	var problems []string
	if p.timeout <= 0 {
		problems = append(problems, "request timeout must be positive")
	}
	if p.maxAttempts < 1 || p.maxAttempts > 10 {
		problems = append(problems, "max attempts must be between 1 and 10")
	}
	if p.baseBackoff < 0 || p.maxBackoff < 0 {
		problems = append(problems, "retry backoff must not be negative")
	}
	if p.baseBackoff > 0 && p.maxBackoff < p.baseBackoff {
		problems = append(problems, "max retry backoff must be at least the base backoff")
	}
	if p.maxResponseBytes <= 0 {
		problems = append(problems, "max response bytes must be positive")
	} else if p.maxResponseBytes > maxResponseLimit {
		problems = append(problems, fmt.Sprintf("max response bytes must not exceed %d", maxResponseLimit))
	}
	if len(problems) > 0 {
		return fmt.Errorf("http policy: %s", strings.Join(problems, "; "))
	}
	return nil
}

// HTTPDeployer is the generic HTTP deploy adapter. It is immutable after
// construction and safe for concurrent use. Single-flight per target is the
// lifecycle's responsibility; this adapter does not serialize callers.
type HTTPDeployer struct {
	name string

	endpoint     *url.URL
	deployPath   string
	statusPath   string
	rollbackPath string

	token      string
	authHeader string
	authScheme string

	caps         Capabilities
	client       *http.Client
	policy       httpPolicy
	pollInterval time.Duration
	pollTimeout  time.Duration
	redactor     *textRedactor

	now func() time.Time
}

// NewHTTP validates cfg, reads the operator credential through the shared
// private-file reader, and returns the adapter. A disabled configuration
// returns an inert adapter that declares no capabilities and fails closed; it
// reads no credential file.
func NewHTTP(cfg HTTPConfig) (*HTTPDeployer, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	effective := cfg.withDefaults()
	deployer := &HTTPDeployer{
		name: ProviderHTTP,
		now:  func() time.Time { return time.Now().UTC() },
	}
	if !effective.Enabled {
		return deployer, nil
	}

	endpoint, err := effective.endpointURL()
	if err != nil {
		return nil, err
	}
	token, err := effective.loadToken()
	if err != nil {
		return nil, fmt.Errorf("deploy: token file: %w", err)
	}

	deployer.endpoint = endpoint
	deployer.deployPath = effective.DeployPath
	deployer.statusPath = effective.StatusPath
	deployer.rollbackPath = effective.RollbackPath
	deployer.token = token
	deployer.authHeader = effective.AuthHeader
	deployer.authScheme = effective.AuthScheme
	deployer.caps = effective.Capabilities
	deployer.policy = effective.policy()
	deployer.pollInterval = effective.PollInterval
	deployer.pollTimeout = effective.PollTimeout
	deployer.redactor = newTextRedactor(token)
	deployer.client = &http.Client{
		Timeout: effective.RequestTimeout,
		// A credential-bearing request must never follow a redirect to a
		// target the operator did not configure. The 3xx response is refused
		// by the exchange instead of being followed.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return deployer, nil
}

// Name is the provider name recorded on every receipt.
func (d *HTTPDeployer) Name() string {
	if d == nil {
		return ""
	}
	return d.name
}

// Capabilities reports what this adapter declared.
func (d *HTTPDeployer) Capabilities() Capabilities {
	if d == nil {
		return Capabilities{}
	}
	return d.caps
}

// String redacts the credential and never renders request state.
func (d *HTTPDeployer) String() string {
	if d == nil {
		return "deploy.HTTPDeployer<nil>"
	}
	host := ""
	if d.endpoint != nil {
		host = d.endpoint.Host
	}
	return fmt.Sprintf("deploy.HTTPDeployer{provider:%q, host:%q, capabilities:%+v}", d.name, host, d.caps)
}

// GoString redacts the credential in %#v output.
func (d *HTTPDeployer) GoString() string { return d.String() }

// Deploy dispatches one deploy and observes the result. A 2xx dispatch
// response is not success.
//
// The operation id is checked first: an operation the target already recorded
// (a duplicate event, a workflow replay or a reconciliation after a lost
// response) is read back and reconciled instead of dispatched again. A target
// whose observed current state contradicts the recorded prior baseline is
// refused before dispatch. After a dispatch, the adapter polls the independent
// status read until the operation is terminal or the bounded observation window
// closes; only a matching revision, an advanced generation and healthy state
// complete the deployment.
func (d *HTTPDeployer) Deploy(ctx context.Context, request DeployRequest) (DeploymentReceipt, error) {
	if err := d.requireDeployCapabilities(); err != nil {
		return DeploymentReceipt{}, err
	}
	if err := request.Validate(); err != nil {
		return DeploymentReceipt{}, err
	}
	receipt := d.newDeploymentReceipt(request)

	// Reconcile an operation the target already recorded. This makes a
	// duplicate event converge and makes a lost response recoverable by
	// operation id without a second effect.
	existing, err := d.readStatus(ctx, StatusQuery{Target: request.Target, OperationID: request.OperationID})
	switch {
	case err == nil:
		receipt.Reconciled = true
		if existing.State == OperationPending {
			observation, observeErr := d.observe(ctx, StatusQuery{Target: request.Target, OperationID: request.OperationID})
			if observeErr != nil {
				return d.refuseDeployment(&receipt, statusForObserveFailure(observeErr), failureClassForObserveFailure(observeErr), observeErr)
			}
			return d.finishDeployment(&receipt, request, observation)
		}
		return d.finishDeployment(&receipt, request, existing)
	case errors.Is(err, ErrOperationNotFound):
		// No record of this operation: observe the current state and dispatch.
	default:
		return d.refuseDeployment(&receipt, StatusUnverified, FailureVerificationUnavailable,
			fmt.Errorf("%w: operation %q could not be checked before dispatch: %v",
				ErrVerificationUnavailable, request.OperationID, err))
	}

	current, err := d.readStatus(ctx, StatusQuery{Target: request.Target})
	if err != nil {
		return d.refuseDeployment(&receipt, StatusUnverified, FailureVerificationUnavailable,
			fmt.Errorf("%w: current target state could not be observed before dispatch: %v",
				ErrVerificationUnavailable, err))
	}
	if err := verifyDeployBaseline(request, current); err != nil {
		return d.refuseDeployment(&receipt, StatusFailed, FailureSuperseded, err)
	}

	receipt.DispatchedAt = d.now()
	payload, err := deployPayload(request)
	if err != nil {
		return d.refuseDeployment(&receipt, StatusFailed, FailureRequestRejected, err)
	}
	accepted, err := d.doMutation(ctx, d.operationURL(d.deployPath, nil), payload, request.OperationID, OperationDeploy)
	if err != nil {
		if errors.Is(err, ErrAmbiguous) {
			return d.refuseDeployment(&receipt, StatusAmbiguous, FailureAmbiguous, err)
		}
		return d.refuseDeployment(&receipt, StatusFailed, failureClassForMutation(err), err)
	}
	receipt.ExternalDeployID = accepted.externalDeployID

	observation, observeErr := d.observe(ctx, StatusQuery{Target: request.Target, OperationID: request.OperationID})
	if observeErr != nil {
		return d.refuseDeployment(&receipt, statusForObserveFailure(observeErr), failureClassForObserveFailure(observeErr), observeErr)
	}
	return d.finishDeployment(&receipt, request, observation)
}

// Status reads one operation, or the target's current deployment state when
// query.OperationID is empty. It requires the operation-status query and the
// independent-observation capabilities.
func (d *HTTPDeployer) Status(ctx context.Context, query StatusQuery) (Observation, error) {
	if err := d.requireStatusCapabilities(); err != nil {
		return Observation{}, err
	}
	if err := query.Validate(); err != nil {
		return Observation{}, err
	}
	return d.readStatus(ctx, query)
}

// Rollback dispatches one safe rollback and observes the restored state.
//
// A forward-only or unsafe rollback class is refused before dispatch; old code
// is never restored over a changed migration state. The recorded prior
// revision and generation are mandatory. The target's current state is observed
// first: a newer deployment supersedes the receipt and the rollback is refused
// rather than overwriting it. Success requires an independent observation of
// the restored prior revision and a generation no older than the baseline,
// plus healthy state.
func (d *HTTPDeployer) Rollback(ctx context.Context, request RollbackRequest) (RollbackReceipt, error) {
	if err := d.requireRollbackCapabilities(); err != nil {
		return RollbackReceipt{}, err
	}
	if err := request.Validate(); err != nil {
		return RollbackReceipt{}, err
	}
	receipt := d.newRollbackReceipt(request)

	existing, err := d.readStatus(ctx, StatusQuery{Target: request.Target, OperationID: request.OperationID})
	switch {
	case err == nil:
		receipt.Reconciled = true
		if existing.State == OperationPending {
			observation, observeErr := d.observe(ctx, StatusQuery{Target: request.Target, OperationID: request.OperationID})
			if observeErr != nil {
				return d.refuseRollback(&receipt, statusForObserveFailure(observeErr), failureClassForObserveFailure(observeErr), observeErr)
			}
			return d.finishRollback(&receipt, request, observation)
		}
		return d.finishRollback(&receipt, request, existing)
	case errors.Is(err, ErrOperationNotFound):
		// No record: observe the superseded state and dispatch.
	default:
		return d.refuseRollback(&receipt, StatusUnverified, FailureVerificationUnavailable,
			fmt.Errorf("%w: rollback operation %q could not be checked before dispatch: %v",
				ErrVerificationUnavailable, request.OperationID, err))
	}

	current, err := d.readStatus(ctx, StatusQuery{Target: request.Target})
	if err != nil {
		return d.refuseRollback(&receipt, StatusUnverified, FailureVerificationUnavailable,
			fmt.Errorf("%w: current target state could not be observed before rollback: %v",
				ErrVerificationUnavailable, err))
	}
	if err := verifyRollbackBaseline(request, current); err != nil {
		return d.refuseRollback(&receipt, StatusFailed, FailureSuperseded, err)
	}

	receipt.DispatchedAt = d.now()
	payload, err := rollbackPayload(request)
	if err != nil {
		return d.refuseRollback(&receipt, StatusFailed, FailureRequestRejected, err)
	}
	accepted, err := d.doMutation(ctx, d.operationURL(d.rollbackPath, nil), payload, request.OperationID, OperationRollback)
	if err != nil {
		if errors.Is(err, ErrAmbiguous) {
			return d.refuseRollback(&receipt, StatusAmbiguous, FailureAmbiguous, err)
		}
		return d.refuseRollback(&receipt, StatusFailed, failureClassForMutation(err), err)
	}
	receipt.ExternalDeployID = accepted.externalDeployID

	observation, observeErr := d.observe(ctx, StatusQuery{Target: request.Target, OperationID: request.OperationID})
	if observeErr != nil {
		return d.refuseRollback(&receipt, statusForObserveFailure(observeErr), failureClassForObserveFailure(observeErr), observeErr)
	}
	return d.finishRollback(&receipt, request, observation)
}

// ── Capability self-checks ──────────────────────────────────────────────────

func (d *HTTPDeployer) requireDeployCapabilities() error {
	if d == nil {
		return fmt.Errorf("%w: nil deployer", ErrCapabilityUnavailable)
	}
	var missing []string
	if !d.caps.IdempotencyKey {
		missing = append(missing, "idempotency_key")
	}
	if !d.caps.OperationStatus {
		missing = append(missing, "operation_status")
	}
	if !d.caps.PostDeployVerification {
		missing = append(missing, "post_deploy_verification")
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: deploy requires %s", ErrCapabilityUnavailable, strings.Join(missing, ", "))
	}
	return nil
}

func (d *HTTPDeployer) requireStatusCapabilities() error {
	if d == nil {
		return fmt.Errorf("%w: nil deployer", ErrCapabilityUnavailable)
	}
	var missing []string
	if !d.caps.OperationStatus {
		missing = append(missing, "operation_status")
	}
	if !d.caps.PostDeployVerification {
		missing = append(missing, "post_deploy_verification")
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: status requires %s", ErrCapabilityUnavailable, strings.Join(missing, ", "))
	}
	return nil
}

func (d *HTTPDeployer) requireRollbackCapabilities() error {
	if d == nil {
		return fmt.Errorf("%w: nil deployer", ErrCapabilityUnavailable)
	}
	var missing []string
	if !d.caps.Rollback {
		missing = append(missing, "rollback")
	}
	if !d.caps.IdempotencyKey {
		missing = append(missing, "idempotency_key")
	}
	if !d.caps.OperationStatus {
		missing = append(missing, "operation_status")
	}
	if !d.caps.PostDeployVerification {
		missing = append(missing, "post_deploy_verification")
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: rollback requires %s", ErrCapabilityUnavailable, strings.Join(missing, ", "))
	}
	return nil
}

// ── Receipt construction and outcomes ───────────────────────────────────────

func (d *HTTPDeployer) newDeploymentReceipt(request DeployRequest) DeploymentReceipt {
	return DeploymentReceipt{
		Provider:        d.Name(),
		Target:          request.Target,
		Environment:     request.Target.Environment,
		Revision:        request.Revision,
		ArtifactDigest:  request.ArtifactDigest,
		EvidenceDigest:  request.EvidenceDigest,
		Approver:        request.Approver,
		PolicyDigest:    request.PolicyDigest,
		OperationID:     request.OperationID,
		PriorRevision:   request.Prior.Revision,
		PriorGeneration: request.Prior.Generation,
		RollbackClass:   request.RollbackClass,
		Status:          StatusPending,
		CreatedAt:       d.now(),
	}
}

func (d *HTTPDeployer) newRollbackReceipt(request RollbackRequest) RollbackReceipt {
	return RollbackReceipt{
		Provider:          d.Name(),
		Target:            request.Target,
		Environment:       request.Target.Environment,
		OperationID:       request.OperationID,
		FailedOperationID: request.FailedOperationID,
		FailedRevision:    request.FailedRevision,
		FailedGeneration:  request.FailedGeneration,
		Revision:          request.Prior.Revision,
		ArtifactDigest:    request.ArtifactDigest,
		EvidenceDigest:    request.EvidenceDigest,
		PolicyDigest:      request.PolicyDigest,
		PriorRevision:     request.Prior.Revision,
		PriorGeneration:   request.Prior.Generation,
		RollbackClass:     request.RollbackClass,
		Status:            StatusPending,
		CreatedAt:         d.now(),
	}
}

// refuseDeployment records a pre-completion refusal on the receipt and returns
// the same error to the caller.
func (d *HTTPDeployer) refuseDeployment(receipt *DeploymentReceipt, status Status, failureClass string, cause error) (DeploymentReceipt, error) {
	receipt.Status = status
	receipt.Completion = ""
	receipt.FailureClass = failureClass
	if cause != nil {
		receipt.Detail = d.redactor.bounded(cause.Error(), maxDetailBytes)
	}
	if receipt.FinishedAt.IsZero() {
		receipt.FinishedAt = d.now()
	}
	return *receipt, cause
}

func (d *HTTPDeployer) refuseRollback(receipt *RollbackReceipt, status Status, failureClass string, cause error) (RollbackReceipt, error) {
	receipt.Status = status
	receipt.Completion = ""
	receipt.FailureClass = failureClass
	if cause != nil {
		receipt.Detail = d.redactor.bounded(cause.Error(), maxDetailBytes)
	}
	if receipt.FinishedAt.IsZero() {
		receipt.FinishedAt = d.now()
	}
	return *receipt, cause
}

// finishDeployment decides the deploy outcome from an independent observation.
func (d *HTTPDeployer) finishDeployment(receipt *DeploymentReceipt, request DeployRequest, observation Observation) (DeploymentReceipt, error) {
	d.applyDeploymentObservation(receipt, observation)

	if observation.State == OperationFailed {
		receipt.Status = StatusFailed
		if receipt.FailureClass == "" {
			receipt.FailureClass = FailureTargetError
		}
		return *receipt, fmt.Errorf("%w: operation %q", ErrDeploymentFailed, request.OperationID)
	}
	if err := VerifyDeployment(d.caps, request, observation); err != nil {
		switch {
		case errors.Is(err, ErrDeploymentMismatch):
			receipt.Status = StatusMismatch
			receipt.FailureClass = FailureObservedMismatch
		case errors.Is(err, ErrPostDeployUnhealthy):
			receipt.Status = StatusUnhealthy
			receipt.FailureClass = FailurePostDeployUnhealthy
		case errors.Is(err, ErrStatusPending):
			receipt.Status = StatusPending
			receipt.FailureClass = FailureStatusPending
		case errors.Is(err, ErrDeploymentFailed):
			receipt.Status = StatusFailed
			if receipt.FailureClass == "" {
				receipt.FailureClass = FailureTargetError
			}
		default:
			receipt.Status = StatusFailed
			receipt.FailureClass = FailureTargetError
		}
		receipt.Detail = d.redactor.bounded(err.Error(), maxDetailBytes)
		return *receipt, err
	}
	receipt.Status = StatusDeployed
	receipt.Completion = CompletionDeployedAndVerified
	receipt.FailureClass = ""
	return *receipt, nil
}

// finishRollback decides the rollback outcome from an independent observation.
func (d *HTTPDeployer) finishRollback(receipt *RollbackReceipt, request RollbackRequest, observation Observation) (RollbackReceipt, error) {
	d.applyRollbackObservation(receipt, observation)

	if observation.State == OperationFailed {
		receipt.Status = StatusFailed
		if receipt.FailureClass == "" {
			receipt.FailureClass = FailureRollbackFailed
		}
		return *receipt, fmt.Errorf("%w: operation %q", ErrRollbackFailed, request.OperationID)
	}
	if err := VerifyRollback(d.caps, request, observation); err != nil {
		switch {
		case errors.Is(err, ErrDeploymentMismatch):
			receipt.Status = StatusMismatch
			receipt.FailureClass = FailureObservedMismatch
		case errors.Is(err, ErrPostDeployUnhealthy):
			receipt.Status = StatusUnhealthy
			receipt.FailureClass = FailurePostDeployUnhealthy
		case errors.Is(err, ErrStatusPending):
			receipt.Status = StatusPending
			receipt.FailureClass = FailureStatusPending
		case errors.Is(err, ErrRollbackFailed):
			receipt.Status = StatusFailed
			if receipt.FailureClass == "" {
				receipt.FailureClass = FailureRollbackFailed
			}
		default:
			receipt.Status = StatusFailed
			receipt.FailureClass = FailureTargetError
		}
		receipt.Detail = d.redactor.bounded(err.Error(), maxDetailBytes)
		return *receipt, err
	}
	receipt.Status = StatusRolledBack
	receipt.Completion = CompletionRolledBack
	receipt.FailureClass = ""
	return *receipt, nil
}

func (d *HTTPDeployer) applyDeploymentObservation(receipt *DeploymentReceipt, observation Observation) {
	if observation.ExternalDeployID != "" {
		receipt.ExternalDeployID = observation.ExternalDeployID
	}
	receipt.ObservedRevision = observation.Revision
	receipt.ObservedGeneration = observation.Generation
	receipt.ObservedHealth = observation.Health
	if !observation.ObservedAt.IsZero() {
		receipt.ObservedAt = observation.ObservedAt
	}
	receipt.FailureClass = observation.FailureClass
	receipt.Detail = observation.Detail
	receipt.FinishedAt = d.now()
}

func (d *HTTPDeployer) applyRollbackObservation(receipt *RollbackReceipt, observation Observation) {
	if observation.ExternalDeployID != "" {
		receipt.ExternalDeployID = observation.ExternalDeployID
	}
	receipt.ObservedRevision = observation.Revision
	receipt.ObservedGeneration = observation.Generation
	receipt.ObservedHealth = observation.Health
	if !observation.ObservedAt.IsZero() {
		receipt.ObservedAt = observation.ObservedAt
	}
	receipt.FailureClass = observation.FailureClass
	receipt.Detail = observation.Detail
	receipt.FinishedAt = d.now()
}

// verifyDeployBaseline refuses a deploy whose recorded prior baseline
// contradicts the target's observed current state. Absence is not a
// contradiction: the first deploy of a target may describe a baseline the
// status endpoint does not yet report.
func verifyDeployBaseline(request DeployRequest, current Observation) error {
	if current.Revision != "" && current.Revision != request.Prior.Revision {
		return fmt.Errorf("%w: current revision %q is not the recorded prior revision %q",
			ErrSuperseded, current.Revision, request.Prior.Revision)
	}
	if current.Generation != 0 && current.Generation != request.Prior.Generation {
		return fmt.Errorf("%w: current generation %d is not the recorded prior generation %d",
			ErrSuperseded, current.Generation, request.Prior.Generation)
	}
	return nil
}

// verifyRollbackBaseline refuses a rollback when a newer deployment superseded
// the failed deployment the receipt names (R42). A target already at the prior
// baseline is the desired end state; an idempotent dispatch of the same
// operation id converges there without a second effect.
func verifyRollbackBaseline(request RollbackRequest, current Observation) error {
	if current.Revision == "" {
		return nil
	}
	if current.Revision == request.Prior.Revision {
		return nil
	}
	if current.Revision != request.FailedRevision {
		return fmt.Errorf("%w: current revision %q is neither the failed deployment %q nor the prior baseline %q",
			ErrSuperseded, current.Revision, request.FailedRevision, request.Prior.Revision)
	}
	if current.Generation > request.FailedGeneration {
		return fmt.Errorf("%w: current generation %d is newer than the failed deployment generation %d",
			ErrSuperseded, current.Generation, request.FailedGeneration)
	}
	return nil
}

func statusForObserveFailure(err error) Status {
	switch {
	case errors.Is(err, ErrStatusPending):
		return StatusPending
	default:
		return StatusUnverified
	}
}

func failureClassForObserveFailure(err error) string {
	switch {
	case errors.Is(err, ErrStatusPending):
		return FailureStatusPending
	case errors.Is(err, ErrTimeout):
		return FailureTimeout
	default:
		return FailureVerificationUnavailable
	}
}

func failureClassForMutation(err error) string {
	switch {
	case errors.Is(err, ErrUnauthorized):
		return FailureUnauthorized
	case errors.Is(err, ErrRefused):
		return FailureRefused
	case errors.Is(err, ErrTimeout):
		return FailureTimeout
	case errors.Is(err, ErrAmbiguous):
		return FailureAmbiguous
	default:
		return FailureTargetError
	}
}

// ── Observation loop ────────────────────────────────────────────────────────

// observe polls the independent status read until the operation is terminal or
// the bounded observation window closes. A pending or unreadable target never
// becomes success.
func (d *HTTPDeployer) observe(ctx context.Context, query StatusQuery) (Observation, error) {
	deadline := time.Now().Add(d.pollTimeout)
	var (
		last    Observation
		lastErr error
	)
	for {
		observation, err := d.readStatus(ctx, query)
		if err == nil {
			last = observation
			lastErr = nil
			switch observation.State {
			case OperationSucceeded, OperationFailed, OperationRolledBack:
				return observation, nil
			case OperationPending:
				// Keep waiting within the bounded window.
			default:
				return observation, fmt.Errorf("%w: operation state %q cannot prove a deployment",
					ErrInvalidResponse, observation.State)
			}
		} else {
			switch {
			case errors.Is(err, ErrOperationNotFound), errors.Is(err, ErrTimeout), errors.Is(err, ErrVerificationUnavailable):
				lastErr = err
			default:
				// A definitive read failure (bad credential, malformed
				// response, redirected endpoint) does not become pending.
				return last, err
			}
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			if lastErr != nil && !errors.Is(lastErr, ErrOperationNotFound) {
				return last, fmt.Errorf("%w: %w", ErrVerificationUnavailable, lastErr)
			}
			return last, fmt.Errorf("%w: operation %q", ErrStatusPending, query.OperationID)
		}
		wait := d.pollInterval
		if wait > remaining {
			wait = remaining
		}
		if err := sleepContext(ctx, wait); err != nil {
			return last, err
		}
	}
}

// readStatus performs the independent status read without a capability check.
func (d *HTTPDeployer) readStatus(ctx context.Context, query StatusQuery) (Observation, error) {
	if err := query.Validate(); err != nil {
		return Observation{}, err
	}
	values := url.Values{}
	values.Set("target", query.Target.Name)
	values.Set("environment", query.Target.Environment)
	if query.OperationID != "" {
		values.Set("operation_id", query.OperationID)
	}
	var wire statusWireResponse
	if err := d.doRead(ctx, d.operationURL(d.statusPath, values), &wire); err != nil {
		return Observation{}, err
	}
	return d.observationFromWire(query, wire)
}

func (d *HTTPDeployer) observationFromWire(query StatusQuery, wire statusWireResponse) (Observation, error) {
	observation := Observation{
		OperationID:      query.OperationID,
		ExternalDeployID: d.redactor.bounded(strings.TrimSpace(wire.ExternalDeployID), maxObservedStringBytes),
		Revision:         d.redactor.bounded(strings.TrimSpace(wire.Revision), maxObservedStringBytes),
		Generation:       wire.Generation,
		Health:           mapHealth(wire.Health),
		FailureClass:     sanitizeFailureClass(d.redactor.redact(wire.FailureClass)),
		Detail:           d.redactor.bounded(wire.Detail, maxDetailBytes),
		ObservedAt:       d.now(),
	}
	if raw := strings.TrimSpace(wire.ObservedAt); raw != "" {
		if parsed, err := time.Parse(observedAtLayout, raw); err == nil {
			observation.ObservedAt = parsed
		}
	}
	if query.OperationID != "" {
		if wire.OperationID != "" && wire.OperationID != query.OperationID {
			return Observation{}, fmt.Errorf("%w: response operation id does not match the query", ErrInvalidResponse)
		}
		state, err := mapOperationState(wire.State)
		if err != nil {
			return Observation{}, err
		}
		observation.State = state
	}
	if err := observation.Validate(); err != nil {
		return Observation{}, fmt.Errorf("%w: %v", ErrInvalidResponse, err)
	}
	return observation, nil
}

func mapOperationState(value string) (OperationState, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "pending":
		return OperationPending, nil
	case "succeeded", "success", "deployed", "completed", "complete":
		return OperationSucceeded, nil
	case "failed", "failure", "error":
		return OperationFailed, nil
	case "rolled-back", "rolled_back", "rolledback":
		return OperationRolledBack, nil
	default:
		return "", fmt.Errorf("%w: unknown operation state", ErrInvalidResponse)
	}
}

func mapHealth(value string) Health {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "healthy", "ok", "ready":
		return HealthHealthy
	case "unhealthy", "degraded", "failed", "error":
		return HealthUnhealthy
	default:
		// Unknown, absent or unrecognized health fails closed.
		return HealthUnknown
	}
}

func sanitizeFailureClass(value string) string {
	candidate := strings.TrimSpace(value)
	if candidate == "" {
		return ""
	}
	if failureClassPattern.MatchString(candidate) {
		return candidate
	}
	return FailureTargetError
}

// ── Wire types ──────────────────────────────────────────────────────────────

type deployWireRequest struct {
	OperationID     string    `json:"operation_id"`
	Target          string    `json:"target"`
	Environment     string    `json:"environment"`
	Revision        string    `json:"revision"`
	ArtifactDigest  string    `json:"artifact_digest"`
	EvidenceDigest  string    `json:"evidence_digest"`
	Approver        string    `json:"approver,omitempty"`
	PolicyDigest    string    `json:"policy_digest"`
	PriorRevision   string    `json:"prior_revision"`
	PriorGeneration int64     `json:"prior_generation"`
	RollbackClass   string    `json:"rollback_class"`
	RequestedAt     time.Time `json:"requested_at"`
}

type rollbackWireRequest struct {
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
	Reason            string    `json:"reason,omitempty"`
	RequestedAt       time.Time `json:"requested_at"`
}

type mutationWireResponse struct {
	ExternalDeployID string `json:"external_deploy_id"`
}

type statusWireResponse struct {
	OperationID      string `json:"operation_id"`
	ExternalDeployID string `json:"external_deploy_id"`
	State            string `json:"state"`
	Revision         string `json:"revision"`
	Generation       int64  `json:"generation"`
	Health           string `json:"health"`
	FailureClass     string `json:"failure_class"`
	Detail           string `json:"detail"`
	ObservedAt       string `json:"observed_at"`
}

func deployPayload(request DeployRequest) ([]byte, error) {
	payload, err := json.Marshal(deployWireRequest{
		OperationID:     request.OperationID,
		Target:          request.Target.Name,
		Environment:     request.Target.Environment,
		Revision:        request.Revision,
		ArtifactDigest:  request.ArtifactDigest,
		EvidenceDigest:  request.EvidenceDigest,
		Approver:        request.Approver,
		PolicyDigest:    request.PolicyDigest,
		PriorRevision:   request.Prior.Revision,
		PriorGeneration: request.Prior.Generation,
		RollbackClass:   string(request.RollbackClass),
		RequestedAt:     request.RequestedAt,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: encode deploy request: %v", ErrInvalidRequest, err)
	}
	return payload, nil
}

func rollbackPayload(request RollbackRequest) ([]byte, error) {
	payload, err := json.Marshal(rollbackWireRequest{
		OperationID:       request.OperationID,
		Target:            request.Target.Name,
		Environment:       request.Target.Environment,
		Revision:          request.Prior.Revision,
		Generation:        request.Prior.Generation,
		FailedOperationID: request.FailedOperationID,
		FailedRevision:    request.FailedRevision,
		FailedGeneration:  request.FailedGeneration,
		ArtifactDigest:    request.ArtifactDigest,
		EvidenceDigest:    request.EvidenceDigest,
		PolicyDigest:      request.PolicyDigest,
		RollbackClass:     string(request.RollbackClass),
		Reason:            request.Reason,
		RequestedAt:       request.RequestedAt,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: encode rollback request: %v", ErrInvalidRequest, err)
	}
	return payload, nil
}

// ── HTTP exchange ───────────────────────────────────────────────────────────

// attemptResult is one bounded HTTP attempt.
type attemptResult struct {
	statusCode int
	header     http.Header
	body       []byte
	err        error
	// transport reports that no HTTP response was received. A mutation in
	// this state may still have been applied.
	transport bool
	// retryable reports a transient status (429/408/5xx) or transport failure.
	retryable bool
}

// doRead performs one idempotent GET with bounded retries.
func (d *HTTPDeployer) doRead(ctx context.Context, endpoint string, out any) error {
	var last attemptResult
	for attempt := 1; attempt <= d.policy.maxAttempts; attempt++ {
		last = d.doAttempt(ctx, http.MethodGet, endpoint, nil, "")
		if last.err == nil {
			if len(last.body) == 0 {
				return fmt.Errorf("%w: status response is empty", ErrInvalidResponse)
			}
			if err := json.Unmarshal(last.body, out); err != nil {
				return fmt.Errorf("%w: decode status response: %s", ErrInvalidResponse, d.redactor.bounded(err.Error(), maxDetailBytes))
			}
			return nil
		}
		if !last.retryable || attempt == d.policy.maxAttempts {
			break
		}
		if err := sleepContext(ctx, d.backoff(attempt, retryAfter(last.header))); err != nil {
			return err
		}
	}
	return d.readFailure(last)
}

// readFailure classifies the final read attempt. A definitive answer keeps its
// sentinel; a transient or transport failure becomes a bounded
// verification-unavailable so a caller never mistakes it for success.
func (d *HTTPDeployer) readFailure(last attemptResult) error {
	switch {
	case last.err == nil:
		return nil
	case errors.Is(last.err, ErrOperationNotFound),
		errors.Is(last.err, ErrUnauthorized),
		errors.Is(last.err, ErrRefused),
		errors.Is(last.err, ErrInvalidResponse),
		errors.Is(last.err, ErrInvalidRequest):
		return last.err
	default:
		return fmt.Errorf("%w: %w", ErrVerificationUnavailable, last.err)
	}
}

// doMutation performs one POST carrying the operation id as the idempotency
// key. 429/408/5xx are retried with backoff; a lost response is ambiguous
// immediately and is never retried by this adapter. Exhausted transient
// failures are ambiguous because the effect may have been applied.
func (d *HTTPDeployer) doMutation(ctx context.Context, endpoint string, payload []byte, operationID string, kind OperationKind) (mutationAccepted, error) {
	var last attemptResult
	for attempt := 1; attempt <= d.policy.maxAttempts; attempt++ {
		last = d.doAttempt(ctx, http.MethodPost, endpoint, payload, operationID)
		if last.err == nil || (last.statusCode >= 200 && last.statusCode < 300) {
			accepted := mutationAccepted{}
			if len(last.body) > 0 {
				var wire mutationWireResponse
				if err := json.Unmarshal(last.body, &wire); err == nil {
					accepted.externalDeployID = d.redactor.bounded(strings.TrimSpace(wire.ExternalDeployID), maxObservedStringBytes)
				}
			}
			return accepted, nil
		}
		if last.transport {
			return mutationAccepted{}, &AmbiguousError{
				OperationID: operationID,
				Kind:        kind,
				Cause:       last.err,
			}
		}
		if !last.retryable || attempt == d.policy.maxAttempts {
			break
		}
		if err := sleepContext(ctx, d.backoff(attempt, retryAfter(last.header))); err != nil {
			return mutationAccepted{}, &AmbiguousError{OperationID: operationID, Kind: kind, Cause: err}
		}
	}

	// A definitive refusal means the target did not apply the request. A 404
	// on a dispatch path is a configuration refusal, not an unknown operation.
	if errors.Is(last.err, ErrOperationNotFound) {
		return mutationAccepted{}, fmt.Errorf("%w: dispatch path is not configured on the target", ErrRefused)
	}
	if errors.Is(last.err, ErrUnauthorized) || errors.Is(last.err, ErrRefused) {
		return mutationAccepted{}, last.err
	}
	// Exhausted 429/408/5xx: the target may have applied the effect before
	// answering, so the caller reconciles by operation id before retrying.
	return mutationAccepted{}, &AmbiguousError{OperationID: operationID, Kind: kind, Cause: last.err}
}

// mutationAccepted is a 2xx dispatch answer. Only the provider's external id is
// read; every other field is ignored because completion comes from the status
// read.
type mutationAccepted struct {
	externalDeployID string
}

// doAttempt performs one HTTP exchange with the configured bounds and
// credential. It never renders the credential or an unbounded body.
func (d *HTTPDeployer) doAttempt(ctx context.Context, method, endpoint string, payload []byte, idempotencyKey string) attemptResult {
	requestPath := endpointPath(endpoint)
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return attemptResult{err: fmt.Errorf("%w: build %s request: %v", ErrInvalidRequest, method, err)}
	}
	// Take retry policy away from net/http's transport. It treats any request
	// carrying Idempotency-Key as replayable and silently retries a reused
	// connection's failed POST, which would turn this adapter's deliberate
	// ambiguous classification into an invisible second dispatch. Clearing
	// GetBody makes the request non-replayable to the transport; this package
	// retries reads explicitly and never retries an ambiguous mutation.
	request.GetBody = nil
	request.Header.Set("Accept", "application/json")
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if d.authHeader != "" {
		value := d.token
		if d.authScheme != "" {
			value = d.authScheme + " " + d.token
		}
		request.Header.Set(d.authHeader, value)
	}
	if idempotencyKey != "" {
		request.Header.Set("Idempotency-Key", idempotencyKey)
	}

	response, err := d.client.Do(request)
	if err != nil {
		cause := d.redactor.redact(err.Error())
		if ctxErr := ctx.Err(); ctxErr != nil {
			if errors.Is(ctxErr, context.DeadlineExceeded) {
				return attemptResult{
					err:       fmt.Errorf("%w: %s %s: %v", ErrTimeout, method, requestPath, cause),
					transport: true,
					retryable: true,
				}
			}
			return attemptResult{err: fmt.Errorf("%s %s: %v", method, requestPath, ctxErr), transport: true}
		}
		if isTimeoutError(err) {
			return attemptResult{
				err:       fmt.Errorf("%w: %s %s: request timed out", ErrTimeout, method, requestPath),
				transport: true,
				retryable: true,
			}
		}
		return attemptResult{
			err:       fmt.Errorf("%s %s: transport error: %s", method, requestPath, cause),
			transport: true,
			retryable: true,
		}
	}
	defer response.Body.Close()

	result := attemptResult{statusCode: response.StatusCode, header: response.Header.Clone()}
	bodyBytes, readErr := io.ReadAll(io.LimitReader(response.Body, d.policy.maxResponseBytes+1))
	switch {
	case readErr != nil:
		result.err = fmt.Errorf("%w: read %s %s response: %s",
			ErrInvalidResponse, method, requestPath, d.redactor.redact(readErr.Error()))
	case int64(len(bodyBytes)) > d.policy.maxResponseBytes:
		result.err = fmt.Errorf("%w: %s %s response exceeds the %d byte cap",
			ErrInvalidResponse, method, requestPath, d.policy.maxResponseBytes)
	default:
		result.body = bodyBytes
		return d.classifyStatus(result, method, requestPath)
	}
	return result
}

// classifyStatus maps one HTTP status to a classified attempt result.
func (d *HTTPDeployer) classifyStatus(result attemptResult, method, requestPath string) attemptResult {
	status := result.statusCode
	switch {
	case status >= 200 && status < 300:
		return result
	case status >= 300 && status < 400:
		result.err = fmt.Errorf("%w: %s %s: target redirect refused (status %d)",
			ErrRefused, method, requestPath, status)
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		result.err = fmt.Errorf("%w: %s %s: target status %d%s",
			ErrUnauthorized, method, requestPath, status, d.bodySuffix(result.body))
	case status == http.StatusNotFound:
		result.err = fmt.Errorf("%w: %s %s", ErrOperationNotFound, method, requestPath)
	case status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || status >= 500:
		result.err = fmt.Errorf("%s %s: target status %d%s",
			method, requestPath, status, d.bodySuffix(result.body))
		result.retryable = true
	default:
		result.err = fmt.Errorf("%w: %s %s: target status %d%s",
			ErrRefused, method, requestPath, status, d.bodySuffix(result.body))
	}
	return result
}

// bodySuffix renders a bounded, redacted provider error snippet.
func (d *HTTPDeployer) bodySuffix(body []byte) string {
	snippet := d.redactor.bounded(strings.TrimSpace(string(body)), maxErrorBodyBytes)
	if snippet == "" {
		return ""
	}
	return ": " + snippet
}

func (d *HTTPDeployer) operationURL(path string, query url.Values) string {
	target := *d.endpoint
	target.Path = strings.TrimSuffix(target.Path, "/") + path
	if query != nil {
		target.RawQuery = query.Encode()
	}
	return target.String()
}

func (d *HTTPDeployer) backoff(attempt int, retryAfter time.Duration) time.Duration {
	delay := d.policy.baseBackoff
	for step := 1; step < attempt; step++ {
		if delay <= 0 || (d.policy.maxBackoff > 0 && delay >= d.policy.maxBackoff/2) {
			break
		}
		delay *= 2
	}
	if d.policy.maxBackoff > 0 && delay > d.policy.maxBackoff {
		delay = d.policy.maxBackoff
	}
	if retryAfter > delay {
		delay = retryAfter
	}
	if d.policy.maxBackoff > 0 && delay > d.policy.maxBackoff {
		delay = d.policy.maxBackoff
	}
	return delay
}

// ── Small helpers ───────────────────────────────────────────────────────────

var (
	headerNamePattern = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
	schemePattern     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]*$`)
)

func validateOperationPath(field, value string) error {
	path := strings.TrimSpace(value)
	if path == "" {
		return fmt.Errorf("%s is required", field)
	}
	if !strings.HasPrefix(path, "/") {
		return fmt.Errorf("%s must start with /", field)
	}
	if strings.ContainsAny(path, "?#") {
		return fmt.Errorf("%s must not carry a query or fragment", field)
	}
	if strings.ContainsAny(path, " \t\r\n") {
		return fmt.Errorf("%s must not contain whitespace", field)
	}
	if len(path) > 200 {
		return fmt.Errorf("%s must be at most 200 bytes", field)
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == "." || segment == ".." {
			return fmt.Errorf("%s must not contain . or .. path segments", field)
		}
	}
	return nil
}

func endpointPath(endpoint string) string {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return "/"
	}
	if parsed.Path == "" {
		return "/"
	}
	return parsed.Path
}

func retryAfter(header http.Header) time.Duration {
	if header == nil {
		return 0
	}
	value := strings.TrimSpace(header.Get("Retry-After"))
	if value == "" {
		return 0
	}
	if seconds, err := time.ParseDuration(value + "s"); err == nil && seconds >= 0 {
		return seconds
	}
	if when, err := http.ParseTime(value); err == nil {
		if delay := time.Until(when); delay > 0 {
			return delay
		}
	}
	return 0
}

func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func sleepContext(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// truncateText bounds stored text without splitting a multi-byte rune.
func truncateText(text string, max int) string {
	if max <= 0 || len(text) <= max {
		return text
	}
	cut := max
	for cut > 0 && cut < len(text) && text[cut]&0xC0 == 0x80 {
		cut--
	}
	return text[:cut]
}

// ── Redaction ───────────────────────────────────────────────────────────────

// redactionRule masks a credential-shaped substring.
type redactionRule struct {
	pattern *regexp.Regexp
	replace string
}

// redactionRules cover credential shapes that can appear in a provider error
// body, a response field or a target diagnostic. The exact configured secret is
// additionally scrubbed by textRedactor.redact.
var redactionRules = []redactionRule{
	{regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}`), "${1} " + redactionMask},
	{regexp.MustCompile(`(?i)\b(authorization\s*[:=]\s*)(\S+)`), "${1}" + redactionMask},
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{16,}\b`), redactionMask},
	{regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{16,}\b`), redactionMask},
	{regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}\b`), redactionMask},
	{regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`), redactionMask},
	{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@`), "${1}" + redactionMask + "@"},
	{regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*)\s*[:=]\s*["']?[^\s"']{4,}`), "${1}=" + redactionMask},
}

// textRedactor scrubs known secret values and credential-shaped substrings.
// The zero value is usable and applies only the pattern rules.
type textRedactor struct {
	values []string
}

func newTextRedactor(secrets ...string) *textRedactor {
	redactor := &textRedactor{}
	for _, secret := range secrets {
		trimmed := strings.TrimSpace(secret)
		if len(trimmed) < 4 {
			continue
		}
		redactor.values = append(redactor.values, trimmed)
	}
	return redactor
}

// Redact the whole input so a length boundary cannot expose part of a secret.
func (r *textRedactor) bounded(text string, limit int) string {
	return truncateText(r.redact(text), limit)
}

// redact masks every registered secret and credential-shaped substring. It is
// nil-safe.
func (r *textRedactor) redact(text string) string {
	if text == "" {
		return text
	}
	redacted := text
	if r != nil {
		for _, secret := range r.values {
			redacted = strings.ReplaceAll(redacted, secret, redactionMask)
		}
	}
	for _, rule := range redactionRules {
		redacted = rule.pattern.ReplaceAllString(redacted, rule.replace)
	}
	return redacted
}
