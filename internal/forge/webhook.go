package forge

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mitkox/esf/internal/httpsecurity"
)

// Webhook header names. A provider adapter maps its own headers onto these.
const (
	WebhookTimestampHeader = "X-ESF-Timestamp"
	WebhookSignatureHeader = "X-ESF-Signature"
	WebhookDeliveryHeader  = "X-ESF-Delivery-ID"
)

// Webhook defaults. They are also the operator-configuration defaults.
const (
	DefaultWebhookReplayWindow   = 5 * time.Minute
	DefaultWebhookMaxBodyBytes   = 1 << 20
	DefaultWebhookRequestsPerMin = 60
	// MaxWebhookBodyBytes bounds the operator-configurable body cap.
	MaxWebhookBodyBytes int64 = 1 << 20
)

// SignWebhook returns the signature header value for a canonical
// "<timestamp>.<delivery id>.<raw body>" string.
//
// Both the timestamp and the delivery id are covered by the MAC: a refreshed
// timestamp on an old body does not verify, and neither does a rewritten
// delivery-id header on a genuine body.
func SignWebhook(secret []byte, timestamp, deliveryID string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write([]byte(deliveryID))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyWebhook reports whether signature is a valid MAC for the canonical
// string. The comparison is constant time and an empty secret never verifies.
func VerifyWebhook(secret []byte, timestamp, deliveryID string, body []byte, signature string) bool {
	if len(secret) == 0 {
		return false
	}
	provided := strings.TrimSpace(signature)
	provided = strings.TrimPrefix(strings.ToLower(provided), "sha256=")
	expected := strings.TrimPrefix(SignWebhook(secret, timestamp, deliveryID, body), "sha256=")
	return hmac.Equal([]byte(expected), []byte(provided))
}

// ValidateWebhookListen applies the shared TLS-or-loopback rule to the webhook
// bind address. A non-loopback plaintext listener is refused.
func ValidateWebhookListen(bind string, tlsEnabled bool) error {
	return httpsecurity.ValidateListen(bind, tlsEnabled)
}

// WebhookOptions wires one signed webhook listener.
type WebhookOptions struct {
	// Source is the adapter for the configured source key. The source key is
	// never read from the request.
	Source Source
	// Service is the shared intake core.
	Service *Service
	// Auditor records accepted and refused deliveries.
	Auditor Auditor
	// Secret is the HMAC key loaded from the operator secret file. It is never
	// logged or serialized.
	Secret []byte
	// ReplayWindow bounds how old or future-dated a timestamp may be.
	ReplayWindow time.Duration
	// MaxBodyBytes caps the raw request body before it is decoded.
	MaxBodyBytes int64
	// RequestsPerMinute bounds one source's accepted request rate.
	RequestsPerMinute int
	// Now is the clock. Tests inject it; production leaves it nil.
	Now func() time.Time
}

// WebhookHandler is the narrow signed ingress. It verifies the transport and
// then delegates every authority decision to the shared intake core.
type WebhookHandler struct {
	source       Source
	service      *Service
	auditor      Auditor
	secret       []byte
	replayWindow time.Duration
	maxBody      int64
	limiter      *rateWindow
	now          func() time.Time
}

// NewWebhookHandler validates and returns the ingress handler.
func NewWebhookHandler(opts WebhookOptions) (*WebhookHandler, error) {
	if opts.Source == nil {
		return nil, errors.New("forge webhook: source is required")
	}
	if opts.Service == nil {
		return nil, errors.New("forge webhook: intake service is required")
	}
	if len(opts.Secret) == 0 {
		return nil, errors.New("forge webhook: HMAC secret is required")
	}
	replayWindow := opts.ReplayWindow
	if replayWindow <= 0 {
		replayWindow = DefaultWebhookReplayWindow
	}
	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultWebhookMaxBodyBytes
	}
	rate := opts.RequestsPerMinute
	if rate <= 0 {
		rate = DefaultWebhookRequestsPerMin
	}
	auditor := opts.Auditor
	if auditor == nil {
		auditor = NopAuditor{}
	}
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &WebhookHandler{
		source:       opts.Source,
		service:      opts.Service,
		auditor:      auditor,
		secret:       append([]byte(nil), opts.Secret...),
		replayWindow: replayWindow,
		maxBody:      maxBody,
		limiter:      &rateWindow{limit: rate, window: time.Minute},
		now:          now,
	}, nil
}

// ServeHTTP handles one webhook request.
func (h *WebhookHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	now := h.now().UTC()
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		// A method rejection is still a request: consume the rate budget first
		// so an unauthenticated flood cannot write one audit line per request.
		if !h.limiter.allow(now) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "request rate bound exceeded"})
			return
		}
		h.reject(w, Entry{At: now, Action: ActionWebhook, Channel: "webhook", Outcome: OutcomeFailed, Error: "method not allowed"}, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !h.limiter.allow(now) {
		// Rate-limit refusals are deliberately not audited: the rate bound is
		// the only thing that caps an unauthenticated rejection flood, and an
		// audit write per refused request would turn that bound into a disk
		// write bound instead.
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "request rate bound exceeded"})
		return
	}

	entry := Entry{At: now, Action: ActionWebhook, Source: h.source.Name(), Channel: "webhook"}
	deliveryID := strings.TrimSpace(r.Header.Get(WebhookDeliveryHeader))
	entry.DeliveryID = deliveryID

	// The body cap is enforced before any decode: an oversized request is
	// refused with a fixed status even when its bytes are not JSON.
	if r.ContentLength > h.maxBody {
		h.reject(w, entry.withError("request body exceeds the configured cap"), http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	body, err := readBounded(r.Body, h.maxBody)
	if err != nil {
		h.reject(w, entry.withError("request body exceeds the configured cap"), http.StatusRequestEntityTooLarge, "request body too large")
		return
	}

	timestamp := strings.TrimSpace(r.Header.Get(WebhookTimestampHeader))
	signature := strings.TrimSpace(r.Header.Get(WebhookSignatureHeader))
	if timestamp == "" || signature == "" {
		h.reject(w, entry.withError("missing timestamp or signature header"), http.StatusUnauthorized, "unauthorized")
		return
	}
	unixSeconds, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		h.reject(w, entry.withError("malformed timestamp header"), http.StatusUnauthorized, "unauthorized")
		return
	}
	age := now.Sub(time.Unix(unixSeconds, 0))
	if age > h.replayWindow || age < -h.replayWindow {
		h.reject(w, entry.withError("timestamp is outside the replay window"), http.StatusUnauthorized, "unauthorized")
		return
	}
	// The canonical string includes the timestamp and the delivery id, so this
	// one check rejects a body replayed with a refreshed timestamp and a body
	// presented under a different delivery id.
	if !VerifyWebhook(h.secret, timestamp, deliveryID, body, signature) {
		h.reject(w, entry.withError("HMAC signature verification failed"), http.StatusUnauthorized, "unauthorized")
		return
	}

	if deliveryID == "" {
		h.reject(w, entry.withError("delivery id header is required"), http.StatusBadRequest, "invalid request")
		return
	}
	var raw RawWorkItem
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	if err := decoder.Decode(&raw); err != nil {
		h.reject(w, entry.withError("invalid JSON payload"), http.StatusBadRequest, "invalid request")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		h.reject(w, entry.withError("payload must contain one JSON object"), http.StatusBadRequest, "invalid request")
		return
	}
	raw.DeliveryID = deliveryID

	// The intake service audits every outcome it decides; the listener only
	// audits transport refusals it decided itself, so one delivery produces one
	// authoritative entry.
	outcome, err := h.service.SubmitWebhook(r.Context(), raw)
	if err != nil {
		writeJSON(w, webhookErrorStatus(err), map[string]string{"error": webhookErrorMessage(err)})
		return
	}
	status := http.StatusAccepted
	if outcome.Duplicate {
		status = http.StatusOK
	}
	writeJSON(w, status, map[string]string{
		"status":    map[bool]string{true: "duplicate", false: "accepted"}[outcome.Duplicate],
		"change_id": outcome.ChangeID,
	})
}

// reject records and answers one refused request. The response body never
// contains a secret or a raw payload value.
func (h *WebhookHandler) reject(w http.ResponseWriter, entry Entry, status int, message string) {
	_ = audit(h.auditor, entry)
	writeJSON(w, status, map[string]string{"error": message})
}

// withError returns a copy of the entry carrying an error and a failed outcome.
func (e Entry) withError(message string) Entry {
	e.Outcome = OutcomeFailed
	e.Error = message
	return e
}

// webhookErrorStatus maps an intake refusal onto the HTTP status the provider
// sees. A bad payload is the provider's problem; a missing grant is the
// requester's; an operator misconfiguration is the listener's.
func webhookErrorStatus(err error) int {
	var selector *SelectorError
	var validation *ValidationError
	switch {
	case errors.As(err, &selector):
		return http.StatusBadRequest
	case errors.As(err, &validation):
		return http.StatusBadRequest
	case errors.Is(err, ErrActorNotWritable):
		return http.StatusForbidden
	case errors.Is(err, ErrActorUnverified):
		return http.StatusForbidden
	case errors.Is(err, ErrDuplicateDelivery), errors.Is(err, ErrDeliveryReplay):
		return http.StatusConflict
	case errors.Is(err, ErrSponsorRequired):
		return http.StatusInternalServerError
	default:
		// Submission is retryable when Temporal or the change store is
		// unavailable; the provider should retry, not lose the work item.
		return http.StatusServiceUnavailable
	}
}

// webhookErrorMessage is the bounded, non-secret error text returned to the
// provider. A selector error names only field names.
func webhookErrorMessage(err error) string {
	var selector *SelectorError
	var validation *ValidationError
	switch {
	case errors.As(err, &selector):
		return selector.Error()
	case errors.As(err, &validation):
		// The typed validation text names the field and rule only; it never
		// echoes a payload value.
		return validation.Error()
	case errors.Is(err, ErrActorNotWritable):
		return "requester has no write permission on the mapped repository"
	case errors.Is(err, ErrActorUnverified):
		return "requester is not a provider-verified account"
	case errors.Is(err, ErrDuplicateDelivery), errors.Is(err, ErrDeliveryReplay):
		return "delivery was already accepted"
	case errors.Is(err, ErrSponsorRequired):
		return "intake is not configured"
	default:
		return "intake unavailable"
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// readBounded reads at most limit bytes and refuses a body that exceeds it.
func readBounded(reader io.Reader, limit int64) ([]byte, error) {
	if limit <= 0 {
		return nil, errors.New("body limit must be positive")
	}
	body, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, errors.New("body exceeds limit")
	}
	return body, nil
}

// rateWindow is a fixed-window request bound. It is deliberately per-listener
// (one configured source) and resets on the window boundary.
type rateWindow struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	start  time.Time
	count  int
}

func (r *rateWindow) allow(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.limit <= 0 {
		return false
	}
	if r.start.IsZero() || now.Sub(r.start) >= r.window || now.Before(r.start) {
		r.start = now
		r.count = 0
	}
	if r.count >= r.limit {
		return false
	}
	r.count++
	return true
}
