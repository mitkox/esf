package main

// The Teams decision ingress command.
//
// `factory teams decision` accepts one signed Adaptive Card action request as
// the trusted Teams ingress received it (method, path, headers and body, or a
// compact card-action envelope), verifies it through the configured Teams
// adapter against the change's durable review binding, and records the verified
// decision through the lifecycle activity that owns approval authority.
//
// The Teams adapter never grants authority by itself. It verifies the transport
// credential, the configured tenant, a human account type, the operator-managed
// Teams-to-GitHub link, the card signature, the replay window, the card expiry,
// the single-use nonce and the exact artifact binding. The lifecycle activity
// then resolves the linked GitHub login's repository permission through the
// configured forge adapter before a durable approval record exists.
//
// The command prints the recorded decision's key and status only. It never
// prints the signing key, the inbound credential or the bot credential.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/factory"
)

// Teams decision ingress bounds. The request body bound matches the Teams
// adapter's own limit.
const (
	maxTeamsRequestBytes = 2 << 20
	defaultTeamsPath     = "/api/teams/action"
	maxTeamsHeaders      = 32
	maxHeaderNameBytes   = 128
	maxHeaderValueBytes  = 4096
)

// teamsDecisionOptions is the untrusted input of one card decision.
type teamsDecisionOptions struct {
	ChangeID    string
	RequestFile string
	// Signal wakes the lifecycle workflow after the durable approval record
	// exists. The record is durable either way; the workflow also polls.
	Signal bool
	JSON   bool
}

// newTeamsCommand is the `factory teams` command group.
func newTeamsCommand(configPath *string) *cobra.Command {
	command := &cobra.Command{
		Use:   "teams",
		Short: "Ingest verified Microsoft Teams approval decisions",
		Long: `Accept human decisions from Microsoft Teams.

A decision is accepted only as a signed Adaptive Card action delivered through
the trusted Teams ingress: the request must carry the inbound credential, the
configured tenant, a human account, an operator-linked Teams-to-GitHub user, a
valid card signature, a fresh single-use card and the exact review binding of
the change. The lifecycle then resolves the linked GitHub login's repository
permission through the configured forge adapter before it records a durable
approval.

Refused decisions are never recorded as authority. The command prints the
decision key and status only; it never prints a signing key or credential. The
lifecycle stays disabled unless [lifecycle] enabled = true.`,
		SilenceUsage: true,
	}
	command.AddCommand(newTeamsDecisionCommand(configPath))
	return command
}

// newTeamsDecisionCommand builds `factory teams decision`.
func newTeamsDecisionCommand(configPath *string) *cobra.Command {
	opts := teamsDecisionOptions{Signal: true}

	command := &cobra.Command{
		Use:   "decision",
		Short: "Record one verified Teams card decision for a change",
		Long: `Record one verified Teams card decision for a lifecycle change.

--request accepts the trusted ingress request as JSON: an object with method,
path, headers and body (the body is the card-action envelope), or the compact
card-action envelope itself. Use - to read stdin. The request must carry the
headers the ingress received, including Content-Type: application/json and the
inbound Authorization credential; without them the decision is refused as an
unverified transport.

The expected review target comes from the change's durable record, captured
triage record and published review surface, never from the request. The
verified decision is recorded as a durable approval bound to the same artifact,
head, spec and policy a forge review is bound to.

The request document carries the inbound credential the trusted ingress
presented, so keep it owner-only and delete it after use. A replayed card
converges on the same durable approval id rather than creating a second
authorization; configure [chat.teams] nonce_store_dir for durable single-use
nonce accounting across processes.

--signal (default true) wakes the lifecycle workflow after the durable record
is written; --signal=false records the approval only and relies on the
workflow's durable poll. This command carries no merge or deploy authority and
prints no secret.`,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(*configPath)
			if err != nil {
				return err
			}
			return executeTeamsDecision(cmd.Context(), cfg, opts, cmd.OutOrStdout())
		},
	}

	command.Flags().StringVar(&opts.ChangeID, "change", "", "lifecycle change id the card judges (required)")
	command.Flags().StringVar(&opts.RequestFile, "request", "", "trusted ingress request JSON document, or - for stdin (required)")
	command.Flags().BoolVar(&opts.Signal, "signal", true, "wake the lifecycle workflow after the durable record is written")
	command.Flags().BoolVar(&opts.JSON, "json", false, "emit the recorded decision key and status as JSON")
	return command
}

// teamsDecisionRecorder is the lifecycle seam the command calls. The production
// implementation is the lifecycle activity set; a test supplies a fake so the
// command's own verification path can be exercised without Temporal.
type teamsDecisionRecorder interface {
	RecordChatDecision(ctx context.Context, in factory.LifecycleChatDecisionInput) (factory.LifecycleChatDecisionOutput, error)
}

// Test seams. They exist for the same reason `newIntakeStarter` does: the
// command must be exercisable without a live forge, Teams endpoint or Temporal
// cluster without changing the production path.
var (
	newTeamsAdapter             = chat.NewTeams
	buildLifecycleIngress       = factory.NewLifecycleIngress
	loadIngressBinding          = factory.LoadLifecycleIngressBinding
	newTeamsDecisionRecorderFor = buildTeamsDecisionRecorder
)

// buildTeamsDecisionRecorder wires the lifecycle activity set, optionally with
// a Temporal signaler. The durable record is written before the signal, and a
// failed signal is reported, never retried as a second authorization.
func buildTeamsDecisionRecorder(ctx context.Context, cfg factory.Config, signal bool) (teamsDecisionRecorder, func(), error) {
	var signaler factory.LifecycleSignaler
	closeSignaler := func() {}
	if signal {
		temporalClient, err := factory.NewTemporalClient(cfg, nil)
		if err != nil {
			return nil, func() {}, fmt.Errorf("connect Temporal to wake the lifecycle workflow (use --signal=false to record the durable approval only): %w", err)
		}
		signaler = temporalClient
		closeSignaler = temporalClient.Close
	}
	ingress, err := buildLifecycleIngress(ctx, cfg, signaler)
	if err != nil {
		closeSignaler()
		return nil, func() {}, err
	}
	return ingress.Activities(), func() {
		_ = ingress.Close(context.Background())
		closeSignaler()
	}, nil
}

// executeTeamsDecision validates configuration, loads the durable review
// binding, verifies the request through the configured Teams adapter and records
// the verified decision through the lifecycle activity set.
func executeTeamsDecision(ctx context.Context, cfg factory.Config, opts teamsDecisionOptions, out io.Writer) error {
	if !cfg.Lifecycle.Enabled {
		return fmt.Errorf("Teams decisions require the lifecycle: %w", factory.ErrLifecycleDisabled)
	}
	if !cfg.Chat.Teams.Enabled {
		return errors.New("Teams decisions are disabled ([chat.teams] enabled = false)")
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	changeID := strings.TrimSpace(opts.ChangeID)
	if changeID == "" {
		return errors.New("--change is required: a card decision is bound to one lifecycle change")
	}
	raw, err := readIngressInput(opts.RequestFile, maxTeamsRequestBytes)
	if err != nil {
		return err
	}
	binding, err := loadIngressBinding(cfg.Storage.DataDir, changeID)
	if err != nil {
		return err
	}
	if !binding.Published {
		return errors.New("the change has no published review surface: a Teams card decision cannot bind to it")
	}
	expected := binding.ChatBinding()
	if err := expected.Validate(); err != nil {
		return fmt.Errorf("the change has no complete review binding: %w", err)
	}
	adapter, err := newTeamsAdapter(cfg.Chat.Teams.TeamsConfig)
	if err != nil {
		return err
	}
	caps := adapter.Capabilities()
	if !caps.ReadDecision || !caps.VerifyCardAction {
		return errors.New("the configured Teams adapter does not verify signed card actions")
	}
	recorder, closeRecorder, err := newTeamsDecisionRecorderFor(ctx, cfg, opts.Signal)
	if err != nil {
		return err
	}
	defer closeRecorder()

	recorded, decision, err := verifyTeamsDecision(ctx, raw, adapter, expected, recorder)
	if err != nil {
		return err
	}
	return printTeamsDecision(out, opts.JSON, recorded, decision)
}

// teamsDecisionOutcome is the safe projection printed after a recorded
// decision. It contains no nonce, credential or request payload.
type teamsDecisionOutcome struct {
	Status     string `json:"status"`
	ChangeID   string `json:"change_id"`
	Decision   string `json:"decision"`
	Actor      string `json:"actor"`
	Channel    string `json:"channel"`
	ApprovalID string `json:"approval_id"`
}

// verifyTeamsDecision decodes the trusted-ingress request, verifies it through
// the chat adapter against the expected binding and records the verified
// decision. It is the command's whole authority boundary.
func verifyTeamsDecision(
	ctx context.Context,
	raw []byte,
	adapter chat.ChatApproval,
	expected chat.Binding,
	recorder teamsDecisionRecorder,
) (factory.LifecycleChatDecisionOutput, chat.VerifiedDecision, error) {
	var none factory.LifecycleChatDecisionOutput
	var noDecision chat.VerifiedDecision
	if adapter == nil {
		return none, noDecision, errors.New("the Teams adapter is required")
	}
	if recorder == nil {
		return none, noDecision, errors.New("the lifecycle recorder is required")
	}
	request, err := decodeTeamsInboundRequest(raw)
	if err != nil {
		return none, noDecision, err
	}
	httpRequest, err := request.httpRequest(ctx)
	if err != nil {
		return none, noDecision, err
	}
	decision, err := adapter.VerifyAction(httpRequest, expected)
	if err != nil {
		return none, noDecision, err
	}
	// The verified decision names the change it judged. The command's own
	// expected binding is the same value (the adapter compared them exactly), so
	// the lifecycle input cannot drift from what was verified.
	changeID := strings.TrimSpace(expected.ChangeID)
	if changeID == "" {
		changeID = strings.TrimSpace(decision.Binding.ChangeID)
	}
	recorded, err := recorder.RecordChatDecision(ctx, factory.LifecycleChatDecisionInput{
		ChangeID: changeID,
		Decision: decision,
	})
	if err != nil {
		// A signal transport failure leaves the durable record in place; the
		// activity's error says so without exposing a secret.
		return recorded, decision, err
	}
	if recorded.Refused || !recorded.Recorded {
		reason := strings.TrimSpace(recorded.Reason)
		if reason == "" {
			reason = "the lifecycle did not record the decision"
		}
		return recorded, decision, fmt.Errorf("Teams decision was not recorded: %s", reason)
	}
	return recorded, decision, nil
}

// printTeamsDecision writes the recorded decision's key and status.
func printTeamsDecision(out io.Writer, asJSON bool, recorded factory.LifecycleChatDecisionOutput, decision chat.VerifiedDecision) error {
	view := teamsDecisionOutcome{
		Status:     "recorded",
		ChangeID:   decision.Binding.ChangeID,
		Decision:   string(decision.Decision),
		Actor:      decision.Actor.ID,
		Channel:    decision.Channel,
		ApprovalID: recorded.ApprovalID,
	}
	if asJSON {
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		return encoder.Encode(view)
	}
	fmt.Fprintf(out, "Teams decision: recorded\n")
	fmt.Fprintf(out, "Change:         %s\n", view.ChangeID)
	fmt.Fprintf(out, "Decision:       %s\n", view.Decision)
	fmt.Fprintf(out, "Actor:          %s (%s-verified human)\n", view.Actor, view.Channel)
	fmt.Fprintf(out, "Approval:       %s\n", view.ApprovalID)
	return nil
}

// teamsInboundRequest is the trusted-ingress request an operator supplies. The
// body is the exact card-action envelope the ingress authenticated; the
// adapter verifies it, so the command forwards it unchanged.
type teamsInboundRequest struct {
	Method  string            `json:"method,omitempty"`
	Path    string            `json:"path,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    json.RawMessage   `json:"body,omitempty"`
}

// teamsInboundEnvelopeKeys are the fields that mark the full request form. Their
// absence means the document is the compact card-action envelope itself.
var teamsInboundEnvelopeKeys = []string{"method", "path", "headers", "body"}

// decodeTeamsInboundRequest accepts either the full request form or the compact
// card-action envelope. Errors are deliberately generic: a malformed body must
// not echo attacker-controlled text.
func decodeTeamsInboundRequest(data []byte) (teamsInboundRequest, error) {
	if len(data) == 0 {
		return teamsInboundRequest{}, errors.New("the Teams request input is empty")
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(data, &probe); err != nil {
		return teamsInboundRequest{}, errors.New("the Teams request input is not a JSON object")
	}
	for _, key := range teamsInboundEnvelopeKeys {
		if _, ok := probe[key]; !ok {
			continue
		}
		var envelope teamsInboundRequest
		if err := decodeStrictJSON(data, &envelope); err != nil {
			return teamsInboundRequest{}, errors.New("the Teams request envelope is not valid")
		}
		if len(envelope.Body) == 0 || string(envelope.Body) == "null" {
			return teamsInboundRequest{}, errors.New("the Teams request envelope has no body")
		}
		return envelope, nil
	}
	// Compact form: the document is the card-action envelope itself. It still
	// needs the transport facts from the trusted ingress, so it defaults only to
	// the method and path the ingress uses; without headers it is refused as a
	// malformed request rather than accepted.
	return teamsInboundRequest{
		Method: http.MethodPost,
		Path:   defaultTeamsPath,
		Body:   json.RawMessage(data),
	}, nil
}

// httpRequest reconstructs the *http.Request the Teams adapter verifies. The
// request is never sent over a network; it is the adapter's verification input.
func (r teamsInboundRequest) httpRequest(ctx context.Context) (*http.Request, error) {
	if len(r.Body) == 0 {
		return nil, errors.New("the Teams request has no body")
	}
	if !json.Valid(r.Body) {
		return nil, errors.New("the Teams request body is not valid JSON")
	}
	method := strings.TrimSpace(r.Method)
	if method == "" {
		method = http.MethodPost
	}
	if len(method) > 16 || !isHTTPToken(method) {
		return nil, errors.New("the Teams request method is not usable")
	}
	path := strings.TrimSpace(r.Path)
	if path == "" {
		path = defaultTeamsPath
	}
	if len(path) > 2048 || !strings.HasPrefix(path, "/") || containsControlText(path) {
		return nil, errors.New("the Teams request path must be an absolute path")
	}
	if len(r.Headers) > maxTeamsHeaders {
		return nil, fmt.Errorf("the Teams request carries more than %d headers", maxTeamsHeaders)
	}
	request, err := http.NewRequestWithContext(ctx, method, "http://teams-ingress.invalid"+path, bytes.NewReader(r.Body))
	if err != nil {
		return nil, errors.New("the Teams request method or path is not usable")
	}
	seen := make(map[string]struct{}, len(r.Headers))
	for name, value := range r.Headers {
		if !validIngressHeaderName(name) {
			// The name is not echoed: an operator could put anything,
			// including a credential, in the wrong field.
			return nil, errors.New("the Teams request has an unusable header name")
		}
		if !validIngressHeaderValue(value) {
			return nil, fmt.Errorf("the Teams request header %q has an unusable value", name)
		}
		canonical := strings.ToLower(name)
		if _, duplicate := seen[canonical]; duplicate {
			return nil, fmt.Errorf("the Teams request repeats the header %q", name)
		}
		seen[canonical] = struct{}{}
		request.Header.Set(name, value)
	}
	return request, nil
}

// isHTTPToken reports whether value is a non-empty RFC 7230 token.
func isHTTPToken(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' {
			continue
		}
		switch character {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		}
		return false
	}
	return true
}

// validIngressHeaderName refuses an unusable header name rather than letting the
// header API silently drop or rewrite it.
func validIngressHeaderName(name string) bool {
	if name == "" || len(name) > maxHeaderNameBytes {
		return false
	}
	for _, character := range name {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' || character == '-' {
			continue
		}
		return false
	}
	return true
}

// validIngressHeaderValue bounds one header value and refuses control text.
func validIngressHeaderValue(value string) bool {
	if len(value) > maxHeaderValueBytes {
		return false
	}
	for _, character := range value {
		if character < 0x20 || character == 0x7f || character == '\uFFFD' || unicode.IsSpace(character) && character != ' ' {
			return false
		}
	}
	return true
}

// containsControlText reports whether value carries an ASCII control character.
func containsControlText(value string) bool {
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return true
		}
	}
	return false
}
