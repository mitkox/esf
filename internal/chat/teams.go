package chat

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/httpsecurity"
	"github.com/mitkox/esf/internal/identity"
)

// Teams is the Microsoft Teams chat-approval adapter.
type Teams struct {
	tenantID     string
	endpoint     *url.URL
	botToken     []byte
	ingressToken []byte
	signingKey   []byte
	links        map[string]UserLink
	caps         Capabilities
	nonces       NonceStore
	client       *http.Client
	replayWindow time.Duration
	cardExpiry   time.Duration
	now          func() time.Time
}

// NewTeams validates the configuration, reads the private credential, signing
// key and link files through the shared private-file reader, and returns the
// adapter.
func NewTeams(cfg TeamsConfig) (*Teams, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("chat: teams: %w", err)
	}
	if !cfg.Enabled {
		// A disabled section stays inert rather than failing startup: every
		// operation reports ErrCapabilityUnavailable.
		return &Teams{caps: Capabilities{}, now: func() time.Time { return time.Now().UTC() }}, nil
	}
	caps := cfg.EffectiveCapabilities()
	adapter := &Teams{
		tenantID:     strings.TrimSpace(cfg.TenantID),
		caps:         caps,
		replayWindow: cfg.EffectiveReplayWindow(),
		cardExpiry:   cfg.EffectiveCardExpiry(),
		now:          func() time.Time { return time.Now().UTC() },
	}
	signingKey, err := readPrivateValue(cfg.SigningKeyFile, "signing_key_file", maxChatSecretBytes)
	if err != nil {
		return nil, fmt.Errorf("chat: teams: %w", err)
	}
	adapter.signingKey = []byte(signingKey)
	if caps.SendApprovalRequest {
		endpoint, err := url.Parse(strings.TrimSpace(cfg.Endpoint))
		if err != nil {
			return nil, fmt.Errorf("chat: teams: endpoint: %w", err)
		}
		adapter.endpoint = endpoint
		token, err := readPrivateValue(cfg.CredentialFile, "credential_file", maxChatSecretBytes)
		if err != nil {
			return nil, fmt.Errorf("chat: teams: %w", err)
		}
		adapter.botToken = []byte(token)
		adapter.client = &http.Client{
			Timeout: defaultRequestTime,
			// A credential-bearing request must never follow a redirect to a
			// target the operator did not configure.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	if caps.ReadDecision {
		ingress, err := readPrivateValue(cfg.InboundCredentialFile, "inbound_credential_file", maxChatSecretBytes)
		if err != nil {
			return nil, fmt.Errorf("chat: teams: %w", err)
		}
		adapter.ingressToken = []byte(ingress)
		links, err := LoadLinksFile(cfg.LinksFile)
		if err != nil {
			return nil, err
		}
		adapter.links = make(map[string]UserLink, len(links))
		for _, link := range links {
			if !strings.EqualFold(strings.TrimSpace(link.TenantID), adapter.tenantID) {
				continue
			}
			adapter.links[linkKey(link.TenantID, link.UserID)] = link
		}
		retention := adapter.cardExpiry + adapter.replayWindow + time.Minute
		if dir := strings.TrimSpace(cfg.NonceStoreDir); dir != "" {
			store, err := NewFileNonceStore(dir, retention)
			if err != nil {
				return nil, err
			}
			adapter.nonces = store
		} else {
			// Process-local replay protection. The caller must still make the
			// durable approval record id deterministic from the nonce.
			adapter.nonces = NewMemoryNonceStore(retention)
		}
	}
	return adapter, nil
}

// Name returns the provider name recorded as the approval channel.
func (t *Teams) Name() string { return ChannelTeams }

// Capabilities reports what this adapter supports.
func (t *Teams) Capabilities() Capabilities {
	if t == nil {
		return Capabilities{}
	}
	return t.caps
}

// HTTPStatusError reports a bot-connector response outside 2xx. Body is a
// bounded, redacted snippet; it never contains the credential.
type HTTPStatusError struct {
	StatusCode int
	Body       string
}

// Error renders the status and redacted body.
func (e *HTTPStatusError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("chat: teams request failed with status %d", e.StatusCode)
	}
	return fmt.Sprintf("chat: teams request failed with status %d: %s", e.StatusCode, e.Body)
}

// SendApprovalRequest publishes one Adaptive Card with one signed action per
// decision. Both actions share the request nonce and expiry, so at most one
// decision can ever be consumed from the card.
func (t *Teams) SendApprovalRequest(ctx context.Context, req ApprovalRequest) (SentRequest, error) {
	if t == nil {
		return SentRequest{}, errors.New("chat: teams: adapter is required")
	}
	if !t.caps.SendApprovalRequest {
		return SentRequest{}, fmt.Errorf("%w: send approval request", ErrCapabilityUnavailable)
	}
	if t.endpoint == nil || t.client == nil || len(t.botToken) == 0 {
		return SentRequest{}, errors.New("chat: teams: the send capability is not configured")
	}
	if err := req.Binding.Validate(); err != nil {
		return SentRequest{}, err
	}
	conversationID := strings.TrimSpace(req.ConversationID)
	if conversationID == "" {
		return SentRequest{}, errors.New("chat: teams: conversation_id is required")
	}
	if len(conversationID) > maxBindingBytes {
		return SentRequest{}, fmt.Errorf("chat: teams: conversation_id exceeds %d bytes", maxBindingBytes)
	}
	if containsControl(conversationID) {
		return SentRequest{}, errors.New("chat: teams: conversation_id must not contain control characters")
	}

	now := t.clock()
	issuedAt := now
	expiresAt := req.ExpiresAt.UTC()
	if req.ExpiresAt.IsZero() {
		expiresAt = now.Add(t.cardExpiry)
	} else {
		if !expiresAt.After(now) {
			return SentRequest{}, errors.New("chat: teams: expires_at must be in the future")
		}
		if expiresAt.Sub(now) > t.cardExpiry {
			return SentRequest{}, fmt.Errorf("chat: teams: expires_at exceeds the configured card_expiry %s", t.cardExpiry)
		}
	}

	nonce := strings.TrimSpace(req.Nonce)
	if nonce == "" {
		generated, err := randomNonce()
		if err != nil {
			return SentRequest{}, fmt.Errorf("chat: teams: generate nonce: %w", err)
		}
		nonce = generated
	} else if !validNonce(nonce) {
		return SentRequest{}, errors.New("chat: teams: nonce is malformed")
	}

	approve := CardAction{
		Version:   ActionVersion,
		Binding:   req.Binding,
		Decision:  DecisionApprove,
		Nonce:     nonce,
		IssuedAt:  issuedAt,
		ExpiresAt: expiresAt,
	}
	approveSignature, err := SignAction(t.signingKey, approve)
	if err != nil {
		return SentRequest{}, fmt.Errorf("chat: teams: sign approval action: %w", err)
	}
	approve.Signature = approveSignature
	reject := approve
	reject.Decision = DecisionReject
	rejectSignature, err := SignAction(t.signingKey, reject)
	if err != nil {
		return SentRequest{}, fmt.Errorf("chat: teams: sign reject action: %w", err)
	}
	reject.Signature = rejectSignature

	body, err := json.Marshal(approvalCard(req, expiresAt, approve, reject))
	if err != nil {
		return SentRequest{}, fmt.Errorf("chat: teams: encode approval card: %w", err)
	}

	target := strings.TrimRight(t.endpoint.String(), "/") +
		"/v3/conversations/" + url.PathEscape(conversationID) + "/activities"
	request, err := http.NewRequestWithContext(ctxOrBackground(ctx), http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return SentRequest{}, fmt.Errorf("chat: teams: build send request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+string(t.botToken))

	response, err := t.client.Do(request)
	if err != nil {
		return SentRequest{}, fmt.Errorf("chat: teams: send approval request: %w", redactError(err, t.botToken, t.signingKey, t.ingressToken))
	}
	defer response.Body.Close()
	responseBody, readErr := io.ReadAll(io.LimitReader(response.Body, 4096))
	if readErr != nil {
		return SentRequest{}, fmt.Errorf("chat: teams: read provider response: %w", readErr)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		snippet := redactSecrets(strings.TrimSpace(string(responseBody)), t.botToken, t.signingKey, t.ingressToken)
		if len(snippet) > 512 {
			snippet = snippet[:512]
		}
		return SentRequest{}, &HTTPStatusError{StatusCode: response.StatusCode, Body: snippet}
	}

	var decoded struct {
		ID string `json:"id"`
	}
	// The provider already accepted the request; a body this adapter cannot
	// parse costs the message id, not the send.
	_ = json.Unmarshal(responseBody, &decoded)
	return SentRequest{
		Channel:        ChannelTeams,
		ConversationID: conversationID,
		MessageID:      strings.TrimSpace(decoded.ID),
		Nonce:          nonce,
		IssuedAt:       issuedAt,
		ExpiresAt:      expiresAt,
	}, nil
}

// VerifyAction verifies and consumes a card action in a single call.
func (t *Teams) VerifyAction(r *http.Request, expected Binding) (VerifiedDecision, error) {
	return t.VerifyAndRecordAction(r, expected, nil)
}

// VerifyAndRecordAction authenticates a card and marks its nonce used only
// after recording succeeds. The recorder must claim the nonce atomically in
// durable storage, since concurrent requests can both pass the replay check.
func (t *Teams) VerifyAndRecordAction(r *http.Request, expected Binding, record func(VerifiedDecision) error) (VerifiedDecision, error) {
	if t == nil {
		return VerifiedDecision{}, errors.New("chat: teams: adapter is required")
	}
	if !t.caps.ReadDecision || !t.caps.VerifyCardAction {
		return VerifiedDecision{}, fmt.Errorf("%w: verify card action", ErrCapabilityUnavailable)
	}
	if r == nil {
		return VerifiedDecision{}, fmt.Errorf("%w: request is required", ErrMalformedAction)
	}
	if err := expected.Validate(); err != nil {
		return VerifiedDecision{}, fmt.Errorf("chat: teams: expected binding is not usable: %w", err)
	}
	if r.Method != http.MethodPost {
		return VerifiedDecision{}, fmt.Errorf("%w: method %s is not allowed", ErrMalformedAction, r.Method)
	}
	if !isJSONContentType(r.Header.Get("Content-Type")) {
		return VerifiedDecision{}, fmt.Errorf("%w: the request content type must be application/json", ErrMalformedAction)
	}
	if !httpsecurity.Authenticated(r, string(t.ingressToken)) {
		return VerifiedDecision{}, ErrUnverifiedTransport
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxActionBodyBytes+1))
	if err != nil {
		return VerifiedDecision{}, fmt.Errorf("%w: the request body could not be read", ErrMalformedAction)
	}
	if int64(len(body)) > maxActionBodyBytes {
		return VerifiedDecision{}, fmt.Errorf("%w: the request body exceeds %d bytes", ErrMalformedAction, maxActionBodyBytes)
	}
	envelope, err := decodeInboundAction(body)
	if err != nil {
		return VerifiedDecision{}, err
	}
	switch envelope.Type {
	case "card_action":
	case "message", "":
		return VerifiedDecision{}, ErrBareMessage
	default:
		return VerifiedDecision{}, fmt.Errorf("%w: unsupported activity type", ErrMalformedAction)
	}
	if strings.TrimSpace(envelope.TenantID) == "" || !strings.EqualFold(strings.TrimSpace(envelope.TenantID), t.tenantID) {
		return VerifiedDecision{}, ErrWrongTenant
	}
	if !strings.EqualFold(strings.TrimSpace(envelope.From.AccountType), AccountTypeUser) {
		return VerifiedDecision{}, ErrNonHumanActor
	}
	userID := strings.TrimSpace(envelope.From.ID)
	if userID == "" {
		return VerifiedDecision{}, ErrUnlinkedUser
	}
	link, linked := t.links[linkKey(envelope.TenantID, userID)]
	if !linked {
		return VerifiedDecision{}, ErrUnlinkedUser
	}

	action := envelope.Action.Data
	if err := validateCardAction(action); err != nil {
		return VerifiedDecision{}, err
	}
	if !VerifyActionSignature(t.signingKey, action, action.Signature) {
		return VerifiedDecision{}, ErrInvalidSignature
	}
	now := t.clock()
	if err := checkActionTimes(action, now, t.replayWindow, t.cardExpiry); err != nil {
		return VerifiedDecision{}, err
	}
	if !strings.EqualFold(strings.TrimSpace(envelope.Action.Verb), string(action.Decision)) {
		return VerifiedDecision{}, fmt.Errorf("%w: the action verb does not match the signed decision", ErrMalformedAction)
	}
	if action.Binding != expected {
		return VerifiedDecision{}, fmt.Errorf("%w: the card judged a different change, artifact, head, spec, policy or target", ErrBindingMismatch)
	}
	if t.nonces == nil {
		return VerifiedDecision{}, errors.New("chat: teams: the nonce store is not configured")
	}
	userPrincipalName := strings.TrimSpace(envelope.From.UserPrincipalName)
	if userPrincipalName == "" {
		userPrincipalName = link.UserPrincipalName
	}
	decision := VerifiedDecision{
		Channel:                ChannelTeams,
		Decision:               action.Decision,
		Binding:                action.Binding,
		Nonce:                  action.Nonce,
		Actor:                  identity.Actor{ID: link.GitHubLogin, Source: identity.SourceForge, Verified: true},
		AccountType:            AccountTypeUser,
		TeamsTenantID:          strings.TrimSpace(envelope.TenantID),
		TeamsUserID:            userID,
		TeamsUserName:          strings.TrimSpace(envelope.From.Name),
		TeamsUserPrincipalName: userPrincipalName,
		ConversationID:         strings.TrimSpace(envelope.Conversation.ID),
		MessageID:              strings.TrimSpace(envelope.MessageID),
		IssuedAt:               action.IssuedAt.UTC(),
		ExpiresAt:              action.ExpiresAt.UTC(),
		VerifiedAt:             now,
	}
	if record != nil {
		if err := t.checkReplay(action.Nonce, now); err != nil {
			return VerifiedDecision{}, err
		}
		if err := record(decision); err != nil {
			return VerifiedDecision{}, err
		}
	}
	if err := t.nonces.Consume(action.Nonce, now); err != nil {
		return VerifiedDecision{}, err
	}
	return decision, nil
}

// checkReplay avoids re-delivering a completed action. It never reserves a
// nonce across permission or storage I/O, so an interrupted call can retry.
func (t *Teams) checkReplay(nonce string, now time.Time) error {
	switch store := t.nonces.(type) {
	case *FileNonceStore:
		store.prune(now)
		_, err := os.Stat(filepath.Join(store.dir, nonceFileName(nonce)))
		if err == nil {
			return ErrActionReplay
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("chat: check nonce: %w", err)
		}
	case *MemoryNonceStore:
		store.mu.Lock()
		defer store.mu.Unlock()
		if at, ok := store.seen[nonce]; ok && now.Sub(at) <= store.retention {
			return ErrActionReplay
		}
	default:
		return errors.New("chat: unsupported Teams nonce store")
	}
	return nil
}

// inboundActionEnvelope is the trusted-ingress contract. The ingress verifies
// the Bot Framework activity, forwards the provider identity facts and the
// exact card action data, and presents the operator credential. The payload's
// identity facts are only trusted after the transport credential, tenant and
// link checks below, and the action fields are only trusted after the HMAC.
type inboundActionEnvelope struct {
	Type         string              `json:"type"`
	TenantID     string              `json:"tenant_id"`
	From         inboundActor        `json:"from"`
	Conversation inboundConversation `json:"conversation"`
	MessageID    string              `json:"message_id"`
	Action       inboundAction       `json:"action"`
}

type inboundActor struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	UserPrincipalName string `json:"user_principal_name"`
	AccountType       string `json:"account_type"`
}

type inboundConversation struct {
	ID string `json:"id"`
}

type inboundAction struct {
	Verb string     `json:"verb"`
	Data CardAction `json:"data"`
}

// adaptiveCardEnvelope and its members are the bot-connector message shape.
type adaptiveCardEnvelope struct {
	Type        string               `json:"type"`
	Attachments []adaptiveAttachment `json:"attachments"`
}

type adaptiveAttachment struct {
	ContentType string       `json:"contentType"`
	Content     adaptiveCard `json:"content"`
}

type adaptiveCard struct {
	Schema  string            `json:"$schema"`
	Type    string            `json:"type"`
	Version string            `json:"version"`
	Body    []adaptiveElement `json:"body"`
	Actions []adaptiveAction  `json:"actions"`
}

type adaptiveElement struct {
	Type  string         `json:"type"`
	Text  string         `json:"text,omitempty"`
	Facts []adaptiveFact `json:"facts,omitempty"`
}

type adaptiveFact struct {
	Title string `json:"title"`
	Value string `json:"value"`
}

type adaptiveAction struct {
	Type  string     `json:"type"`
	Title string     `json:"title"`
	Data  CardAction `json:"data"`
}

// approvalCard builds the message sent to the bot connector.
func approvalCard(req ApprovalRequest, expiresAt time.Time, approve, reject CardAction) adaptiveCardEnvelope {
	facts := []adaptiveFact{
		{Title: "Change", Value: req.Binding.ChangeID},
		{Title: "Artifact", Value: req.Binding.ArtifactDigest},
		{Title: "Approved head", Value: req.Binding.ApprovedHead},
	}
	if req.Binding.SpecHash != "" {
		facts = append(facts, adaptiveFact{Title: "Spec", Value: req.Binding.SpecHash})
	}
	facts = append(facts, adaptiveFact{Title: "Policy", Value: req.Binding.PolicyDigest})
	target := req.Binding.DeploymentTarget
	if target == "" {
		target = "none (no deploy target)"
	}
	facts = append(facts,
		adaptiveFact{Title: "Deployment target", Value: target},
		adaptiveFact{Title: "Expires", Value: expiresAt.UTC().Format(time.RFC3339)},
	)
	body := make([]adaptiveElement, 0, 3)
	body = append(body, adaptiveElement{Type: "TextBlock", Text: "Change approval required"})
	if summary := boundedSummary(req.Summary); summary != "" {
		body = append(body, adaptiveElement{Type: "TextBlock", Text: summary})
	}
	body = append(body, adaptiveElement{Type: "FactSet", Facts: facts})
	return adaptiveCardEnvelope{
		Type: "message",
		Attachments: []adaptiveAttachment{{
			ContentType: "application/vnd.microsoft.card.adaptive",
			Content: adaptiveCard{
				Schema:  "http://adaptivecards.io/schemas/adaptive-card.json",
				Type:    "AdaptiveCard",
				Version: "1.4",
				Body:    body,
				Actions: []adaptiveAction{
					{Type: "Action.Submit", Title: "Approve", Data: approve},
					{Type: "Action.Submit", Title: "Reject", Data: reject},
				},
			},
		}},
	}
}

// decodeInboundAction decodes the one-object envelope strictly. Decoder text is
// never returned: a malformed body must not echo attacker-controlled bytes.
func decodeInboundAction(body []byte) (inboundActionEnvelope, error) {
	// A Teams message activity is a distinct refusal from a malformed signed
	// envelope: it carries no card action at all, so recognize it before the
	// strict envelope decode rejects its unrelated fields.
	var header struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(body, &header); err == nil && header.Type == "message" {
		return inboundActionEnvelope{}, ErrBareMessage
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var envelope inboundActionEnvelope
	if err := decoder.Decode(&envelope); err != nil {
		return inboundActionEnvelope{}, fmt.Errorf("%w: the body is not the card-action envelope", ErrMalformedAction)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return inboundActionEnvelope{}, fmt.Errorf("%w: the body must contain one JSON object", ErrMalformedAction)
	}
	return envelope, nil
}

// validateCardAction checks the signed payload's structure before the HMAC and
// the time checks.
func validateCardAction(action CardAction) error {
	if action.Version != ActionVersion {
		return fmt.Errorf("%w: unsupported action version %d", ErrMalformedAction, action.Version)
	}
	if err := action.Binding.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrMalformedAction, err)
	}
	if !action.Decision.Valid() {
		return fmt.Errorf("%w: unknown decision %q", ErrMalformedAction, action.Decision)
	}
	if !validNonce(action.Nonce) {
		return fmt.Errorf("%w: the action nonce is missing or malformed", ErrMalformedAction)
	}
	if action.IssuedAt.IsZero() || action.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: the action times are required", ErrMalformedAction)
	}
	if !action.ExpiresAt.After(action.IssuedAt) {
		return fmt.Errorf("%w: expires_at must be after issued_at", ErrMalformedAction)
	}
	if strings.TrimSpace(action.Signature) == "" {
		return fmt.Errorf("%w: the card action is not signed", ErrMalformedAction)
	}
	return nil
}

// checkActionTimes enforces the signed expiry and replay window. Expiry is
// checked first so an expired card is classified as expired even when its
// issuance is also outside the replay window.
func checkActionTimes(action CardAction, now time.Time, replayWindow, cardExpiry time.Duration) error {
	lifetime := action.ExpiresAt.Sub(action.IssuedAt)
	if lifetime <= 0 {
		return fmt.Errorf("%w: expires_at must be after issued_at", ErrMalformedAction)
	}
	if lifetime > cardExpiry {
		return fmt.Errorf("%w: the card lifetime exceeds the configured card expiry", ErrMalformedAction)
	}
	if !now.Before(action.ExpiresAt) {
		return ErrExpiredCard
	}
	age := now.Sub(action.IssuedAt)
	if age > replayWindow || age < -replayWindow {
		return ErrStaleAction
	}
	return nil
}

// isJSONContentType reports whether the header names JSON.
func isJSONContentType(value string) bool {
	mediaType, _, err := mime.ParseMediaType(strings.TrimSpace(value))
	if err != nil {
		return false
	}
	return strings.EqualFold(mediaType, "application/json")
}

// clock returns the current time, UTC.
func (t *Teams) clock() time.Time {
	if t.now == nil {
		return time.Now().UTC()
	}
	return t.now().UTC()
}

// ctxOrBackground supplies a context when a caller passes nil.
func ctxOrBackground(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// redactSecrets removes every configured secret from operator-visible text.
func redactSecrets(text string, secrets ...[]byte) string {
	for _, secret := range secrets {
		if len(secret) == 0 {
			continue
		}
		text = strings.ReplaceAll(text, string(secret), "[REDACTED]")
	}
	return text
}

// redactError removes configured secrets from a transport error message.
func redactError(err error, secrets ...[]byte) error {
	if err == nil {
		return nil
	}
	redacted := redactSecrets(err.Error(), secrets...)
	if redacted == err.Error() {
		return err
	}
	return errors.New(redacted)
}

// boundedSummary sanitizes and bounds operator-provided card context.
func boundedSummary(summary string) string {
	cleaned := strings.Map(func(r rune) rune {
		switch r {
		case '\n', '\r', '\t':
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, summary)
	cleaned = strings.TrimSpace(cleaned)
	runes := []rune(cleaned)
	if len(runes) > maxSummaryBytes {
		runes = runes[:maxSummaryBytes]
	}
	return string(runes)
}

var _ ChatApproval = (*Teams)(nil)
