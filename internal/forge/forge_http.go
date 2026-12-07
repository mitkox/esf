package forge

// Bounded outbound HTTP and redaction shared by the delivery adapters.
//
// The rules mirror internal/notify and internal/chat: a configured endpoint
// only, no redirect following (a credential-bearing request must never be
// replayed to a host the operator did not configure), a whole-request timeout,
// a bounded response body, and bounded retry/backoff for 429 and 5xx. Every
// provider string that can reach an error, an audit entry or evidence is
// redacted first.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// RedactionMask keeps evidence readable while making a scrubbed value
// unrecoverable.
const RedactionMask = "[REDACTED]"

const (
	defaultRequestTimeout         = 15 * time.Second
	defaultMaxAttempts            = 3
	defaultRetryBaseBackoff       = 500 * time.Millisecond
	defaultRetryMaxBackoff        = 5 * time.Second
	defaultMaxResponseBytes int64 = 1 << 20
	maxErrorBodyBytes             = 512
	maxErrorTextBytes             = 1024
)

// redactionRule masks a credential-shaped substring. The replacement keeps
// whatever part of the match is diagnostically useful.
type redactionRule struct {
	pattern *regexp.Regexp
	replace string
}

// redactionRules cover credential shapes that can appear in a provider error
// body, a response field or a publisher error. The exact configured secret is
// additionally scrubbed by redactor.Redact.
var redactionRules = []redactionRule{
	{regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}`), "${1} " + RedactionMask},
	{regexp.MustCompile(`(?i)\b(authorization\s*[:=]\s*)(\S+)`), "${1}" + RedactionMask},
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{16,}\b`), RedactionMask},
	{regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{16,}\b`), RedactionMask},
	{regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}\b`), RedactionMask},
	{regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`), RedactionMask},
	{regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`), RedactionMask},
	{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@`), "${1}" + RedactionMask + "@"},
	{regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*)\s*[:=]\s*["']?[^\s"']{4,}`), "${1}=" + RedactionMask},
}

// redactor scrubs known secret values and credential-shaped substrings. The
// zero value is usable and applies only the pattern rules.
type redactor struct {
	values []string
}

// newRedactor registers the exact secret values an adapter holds. Values
// shorter than four characters are ignored because masking them would corrupt
// unrelated text.
func newRedactor(secrets ...string) *redactor {
	r := &redactor{}
	r.Add(secrets...)
	return r
}

// Add registers more exact secret values.
func (r *redactor) Add(secrets ...string) {
	if r == nil {
		return
	}
	for _, secret := range secrets {
		trimmed := strings.TrimSpace(secret)
		if len(trimmed) < 4 {
			continue
		}
		r.values = append(r.values, trimmed)
	}
}

// Redact masks every registered secret and credential-shaped substring. It is
// nil-safe.
func (r *redactor) Redact(text string) string {
	if text == "" {
		return text
	}
	redacted := text
	if r != nil {
		for _, secret := range r.values {
			redacted = strings.ReplaceAll(redacted, secret, RedactionMask)
		}
	}
	for _, rule := range redactionRules {
		redacted = rule.pattern.ReplaceAllString(redacted, rule.replace)
	}
	return redacted
}

// ContainsSecret reports whether text carries a registered secret or a
// credential-shaped value. It is used to refuse an outbound payload before it
// reaches a provider or evidence.
func (r *redactor) ContainsSecret(text string) bool {
	if text == "" {
		return false
	}
	if r != nil {
		for _, secret := range r.values {
			if strings.Contains(text, secret) {
				return true
			}
		}
	}
	for _, rule := range redactionRules {
		if rule.pattern.MatchString(text) {
			return true
		}
	}
	return false
}

// patternRedactor applies the credential shapes without any registered value.
var patternRedactor = newRedactor()

// redactText scrubs credential shapes from text that will be persisted as
// evidence.
func redactText(text string) string {
	return patternRedactor.Redact(text)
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

// httpPolicy bounds one adapter's outbound requests.
type httpPolicy struct {
	timeout          time.Duration
	maxAttempts      int
	baseBackoff      time.Duration
	maxBackoff       time.Duration
	maxResponseBytes int64
}

// validate rejects a policy that could make retry unbounded.
func (p httpPolicy) validate() error {
	var problems []string
	if p.timeout <= 0 {
		problems = append(problems, "timeout must be positive")
	}
	if p.maxAttempts < 1 || p.maxAttempts > 10 {
		problems = append(problems, "max attempts must be between 1 and 10")
	}
	if p.baseBackoff < 0 || p.maxBackoff < 0 {
		problems = append(problems, "backoff must not be negative")
	}
	if p.baseBackoff > 0 && p.maxBackoff < p.baseBackoff {
		problems = append(problems, "max backoff must be at least the base backoff")
	}
	if p.maxResponseBytes <= 0 {
		problems = append(problems, "max response bytes must be positive")
	}
	if len(problems) > 0 {
		return errors.New("forge: http policy: " + strings.Join(problems, "; "))
	}
	return nil
}

// HTTPStatusError is a provider response outside 2xx. Body is a bounded,
// redacted snippet; it never contains the configured credential. Callers
// classify a failure with errors.As and inspect StatusCode.
type HTTPStatusError struct {
	Method     string
	Path       string
	StatusCode int
	Body       string
}

// Error renders the bounded, redacted provider failure.
func (e *HTTPStatusError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("forge: %s %s: provider status %d", e.Method, e.Path, e.StatusCode)
	}
	return fmt.Sprintf("forge: %s %s: provider status %d: %s", e.Method, e.Path, e.StatusCode, e.Body)
}

// boundedClient performs one bounded, retrying HTTP exchange. The
// Authorization header is supplied by the adapter and is never logged.
type boundedClient struct {
	client   *http.Client
	policy   httpPolicy
	redactor *redactor
}

// newBoundedClient builds a client that refuses redirects and holds the
// configured secrets for redaction.
func newBoundedClient(policy httpPolicy, secrets ...string) (*boundedClient, error) {
	if err := policy.validate(); err != nil {
		return nil, err
	}
	return &boundedClient{
		client: &http.Client{
			Timeout: policy.timeout,
			// A credential-bearing request must never follow a redirect to a
			// target the operator did not configure. The 3xx response is
			// refused by do instead of being followed.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		policy:   policy,
		redactor: newRedactor(secrets...),
	}, nil
}

// doJSON performs one JSON exchange. in may be nil for a bodyless request; out
// may be nil when the response body is not needed. retryNetwork allows a
// retry after a transport error, for requests that are idempotent by
// construction (read, deterministic create, digest writeback, guarded merge).
func (c *boundedClient) doJSON(ctx context.Context, method, endpoint string, header http.Header, in, out any, retryNetwork bool) error {
	_, err := c.doJSONResponse(ctx, method, endpoint, header, in, out, retryNetwork, true)
	return err
}

// doJSONResponse performs one JSON exchange and returns the response headers.
//
// retryServerErrors controls whether a 5xx response is retried. A request whose
// external effect may already have happened (posting a comment) passes false:
// the caller reconciles the effect by its deterministic marker before retrying.
// A 429 is always retried because the provider did not accept the request.
func (c *boundedClient) doJSONResponse(ctx context.Context, method, endpoint string, header http.Header, in, out any, retryNetwork, retryServerErrors bool) (http.Header, error) {
	var payload []byte
	if in != nil {
		encoded, err := json.Marshal(in)
		if err != nil {
			return nil, fmt.Errorf("forge: encode %s request: %w", method, err)
		}
		payload = encoded
	}
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("forge: invalid provider endpoint: %w", err)
	}
	path := parsed.Path
	if path == "" {
		path = "/"
	}

	attempts := c.policy.maxAttempts
	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		request, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(payload))
		if err != nil {
			return nil, fmt.Errorf("forge: build %s request: %w", method, err)
		}
		request.Header.Set("Accept", "application/json")
		if in != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		for name, values := range header {
			for _, value := range values {
				request.Header.Add(name, value)
			}
		}

		response, err := c.client.Do(request)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, fmt.Errorf("forge: %s %s: %w", method, path, ctxErr)
			}
			lastErr = fmt.Errorf("forge: %s %s: transport error: %s", method, path, c.redactor.Redact(err.Error()))
			if !retryNetwork || attempt == attempts {
				return nil, lastErr
			}
			if err := sleepContext(ctx, c.backoff(attempt, 0)); err != nil {
				return nil, err
			}
			continue
		}
		responseHeader := response.Header.Clone()

		body, readErr := readBoundedResponse(response, c.policy.maxResponseBytes)
		if readErr != nil {
			return responseHeader, fmt.Errorf("forge: %s %s: %w", method, path, readErr)
		}

		switch {
		case response.StatusCode >= 200 && response.StatusCode < 300:
			if out == nil || len(body) == 0 {
				return responseHeader, nil
			}
			if err := json.Unmarshal(body, out); err != nil {
				return responseHeader, fmt.Errorf("forge: %s %s: decode response: %w", method, path, err)
			}
			return responseHeader, nil
		case response.StatusCode >= 300 && response.StatusCode < 400:
			return responseHeader, fmt.Errorf("forge: %s %s: provider redirect refused (status %d)", method, path, response.StatusCode)
		case retryableStatus(response.StatusCode) && attempt < attempts &&
			(retryServerErrors || response.StatusCode == http.StatusTooManyRequests):
			lastErr = &HTTPStatusError{
				Method: method, Path: path, StatusCode: response.StatusCode,
				Body: c.redactor.Redact(truncateText(string(body), maxErrorBodyBytes)),
			}
			if err := sleepContext(ctx, c.backoff(attempt, retryAfter(response.Header))); err != nil {
				return responseHeader, err
			}
			continue
		default:
			return responseHeader, &HTTPStatusError{
				Method: method, Path: path, StatusCode: response.StatusCode,
				Body: c.redactor.Redact(truncateText(string(body), maxErrorBodyBytes)),
			}
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("forge: %s %s: request failed", method, path)
	}
	return nil, lastErr
}

// parseNextLink returns the URL of the rel="next" entry of an RFC 8288 Link
// header, or "" when there is no next page. A malformed header is ignored: the
// caller then treats the current page as the last one rather than following an
// attacker-controlled or truncated link.
func parseNextLink(header string) string {
	for _, part := range strings.Split(header, ",") {
		sections := strings.Split(part, ";")
		if len(sections) < 2 {
			continue
		}
		reference := strings.TrimSpace(sections[0])
		if !strings.HasPrefix(reference, "<") || !strings.HasSuffix(reference, ">") {
			continue
		}
		for _, attribute := range sections[1:] {
			keyValue := strings.SplitN(attribute, "=", 2)
			if len(keyValue) != 2 || !strings.EqualFold(strings.TrimSpace(keyValue[0]), "rel") {
				continue
			}
			for _, rel := range strings.Fields(strings.Trim(strings.TrimSpace(keyValue[1]), `"`)) {
				if rel == "next" {
					return strings.TrimSuffix(strings.TrimPrefix(reference, "<"), ">")
				}
			}
		}
	}
	return ""
}

func retryableStatus(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusInternalServerError,
		http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

// backoff returns the bounded exponential delay after a completed attempt.
func (c *boundedClient) backoff(attempt int, retryAfter time.Duration) time.Duration {
	delay := c.policy.baseBackoff
	for i := 1; i < attempt; i++ {
		if delay <= 0 || (c.policy.maxBackoff > 0 && delay >= c.policy.maxBackoff/2) {
			break
		}
		delay *= 2
	}
	if c.policy.maxBackoff > 0 && delay > c.policy.maxBackoff {
		delay = c.policy.maxBackoff
	}
	if retryAfter > 0 {
		if retryAfter > delay {
			delay = retryAfter
		}
		if c.policy.maxBackoff > 0 && delay > c.policy.maxBackoff {
			delay = c.policy.maxBackoff
		}
	}
	return delay
}

// retryAfter parses a provider Retry-After header, bounded by the policy.
func retryAfter(header http.Header) time.Duration {
	value := strings.TrimSpace(header.Get("Retry-After"))
	if value == "" {
		return 0
	}
	if seconds, err := strconv.Atoi(value); err == nil && seconds >= 0 {
		return time.Duration(seconds) * time.Second
	}
	if when, err := http.ParseTime(value); err == nil {
		if delay := time.Until(when); delay > 0 {
			return delay
		}
	}
	return 0
}

// readBoundedResponse reads at most max bytes and refuses a larger response.
func readBoundedResponse(response *http.Response, max int64) ([]byte, error) {
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, max+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if int64(len(body)) > max {
		return nil, fmt.Errorf("response exceeds %d bytes", max)
	}
	return body, nil
}

// sleepContext waits for delay or until the context is done.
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
