package operator

// Reviewer trial gateway operations and the coordinator trial RPC client side.
// The gateway authenticates the local principal, signs a trial begin/end
// action with its decision key and calls the coordinator's private trial
// socket. The CLI never reads a gateway private key or the journal key.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mitkox/esf/internal/factory"
)

const (
	OperatorActionTrialBegin = "trial-begin"
	OperatorActionTrialEnd   = "trial-end"

	TrialGatewayResultSchema = "esf/operator/trial/v1"
	trialViewerTicketTTL     = 15 * time.Minute
)

// TrialBeginResult is the reviewer-bound session material printed by the
// gateway CLI. The viewer URL is bound to the authenticated reviewer and
// exact order/assignment/candidate; the grant and viewer assertion are
// coordinator-signed.
type TrialBeginResult struct {
	Schema             string                         `json:"schema"`
	ViewerURL          string                         `json:"viewer_url"`
	Order              string                         `json:"order"`
	Session            string                         `json:"session"`
	Assignment         string                         `json:"assignment"`
	Reviewer           string                         `json:"reviewer"`
	Role               string                         `json:"role"`
	CandidateDigest    string                         `json:"candidate_digest"`
	Generation         uint64                         `json:"generation"`
	PackageDigest      string                         `json:"package_digest"`
	InstructionsDigest string                         `json:"instructions_digest"`
	EvidenceDigest     string                         `json:"evidence_digest"`
	Relay              string                         `json:"relay"`
	Origin             string                         `json:"origin"`
	JobID              string                         `json:"job_id"`
	ManifestDigest     string                         `json:"manifest_digest"`
	Grant              factory.V2TrialGrant           `json:"grant"`
	ViewerAssertion    factory.V2TrialViewerAssertion `json:"viewer_assertion"`
	ExpiresAt          time.Time                      `json:"expires_at"`
	AbsoluteDeadline   time.Time                      `json:"absolute_deadline"`
}

// TrialEndResult reports the orderly reviewer end outcome.
type TrialEndResult struct {
	Schema         string    `json:"schema"`
	Order          string    `json:"order"`
	Session        string    `json:"session"`
	Reviewer       string    `json:"reviewer"`
	State          string    `json:"state"`
	EndRequestedAt time.Time `json:"end_requested_at,omitempty"`
	Retired        bool      `json:"retired,omitempty"`
	ExpiresAt      time.Time `json:"expires_at,omitempty"`
}

// TrialBegin asks the gateway to prepare one reviewer-bound trial session for
// the exact order, assignment and candidate. The gateway derives the reviewer
// from kernel peer credentials; a non-assigned or expired principal is
// refused by the coordinator.
func (c *Client) TrialBegin(ctx context.Context, order, assignment, candidateDigest, requestID string) (TrialBeginResult, error) {
	var out TrialBeginResult
	result, err := c.Act(ctx, ActionRequest{
		Action: OperatorActionTrialBegin, Order: order, Assignment: assignment,
		CandidateDigest: candidateDigest, RequestID: requestID,
	})
	if err != nil {
		return out, err
	}
	if result.Trial == nil {
		return out, errors.New("operator gateway returned no trial session")
	}
	return *result.Trial, nil
}

// TrialEnd asks the gateway to end one reviewer trial session owned by the
// authenticated principal.
func (c *Client) TrialEnd(ctx context.Context, order, session, requestID string) (TrialEndResult, error) {
	var out TrialEndResult
	result, err := c.Act(ctx, ActionRequest{
		Action: OperatorActionTrialEnd, Order: order, Session: session, RequestID: requestID,
	})
	if err != nil {
		return out, err
	}
	if result.TrialEnd == nil {
		return out, errors.New("operator gateway returned no trial end result")
	}
	return *result.TrialEnd, nil
}

type trialViewerState struct {
	result     TrialBeginResult
	reviewer   string
	project    string
	expires    time.Time
	mu         sync.Mutex
	closed     bool
	sessionKey string
	bridge     *trialBridge
}

func (g *Gateway) trialClient() (*factory.V2TrialClient, error) {
	if strings.TrimSpace(g.cfg.TrialSocket) == "" {
		return nil, actionRefuse("unavailable", errors.New("operator gateway trial socket is not configured"))
	}
	client, err := factory.NewV2TrialClient(g.cfg.TrialSocket)
	if err != nil {
		return nil, actionRefuse("unavailable", err)
	}
	return client, nil
}

func trialGateError(err error) error {
	if err == nil {
		return nil
	}
	var rpc *factory.V2TrialRPCError
	if errors.As(err, &rpc) {
		switch rpc.Class {
		case "expired":
			return actionRefuse("expired", err)
		case "revoked":
			return actionRefuse("revoked", err)
		case "activation-refused":
			return actionRefuse("refused", err)
		default:
			return actionRefuse("refused", err)
		}
	}
	return actionRefuse("unavailable", errors.New("trial service is unavailable"))
}

func (g *Gateway) trialActionDefaults(principal OperatorPrincipal, purpose string, request ActionRequest, requestID string) (factory.V2TrialGatewayAction, error) {
	if principal.Project != g.cfg.Project || !validPerson(principal.Person) {
		return factory.V2TrialGatewayAction{}, actionRefuse("refused", errors.New("operator principal is not enrolled for this project"))
	}
	role := ""
	for _, candidate := range principal.Roles {
		if candidate == "trial" {
			role = "trial"
			break
		}
		if candidate == "reviewer" {
			role = "reviewer"
		}
	}
	if role == "" {
		return factory.V2TrialGatewayAction{}, actionRefuse("role-not-allowed", errors.New("operator has no enrolled trial or reviewer role"))
	}
	now := g.now().UTC()
	return factory.V2TrialGatewayAction{
		Version: factory.V2TrialGatewayActionVersion, Purpose: purpose, Project: g.cfg.Project,
		TenantID: g.cfg.TenantID, Person: principal.Person, TeamsUserID: principal.TeamsUserID,
		Role: role, Order: request.Order, Assignment: request.Assignment, CandidateDigest: request.CandidateDigest,
		Session: request.Session, RequestID: requestID, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}, nil
}

func (g *Gateway) performTrialAction(ctx context.Context, principal OperatorPrincipal, request ActionRequest) (ActionResult, error) {
	var result ActionResult
	client, err := g.trialClient()
	if err != nil {
		return result, err
	}
	requestID, err := g.resolveActionRequestID(request, "trial")
	if err != nil {
		return result, err
	}
	switch request.Action {
	case OperatorActionTrialBegin:
		if !gatewayOrderIDPattern.MatchString(request.Order) || !gatewayOrderIDPattern.MatchString(request.Assignment) {
			return result, actionRefuse("malformed", errors.New("trial begin needs an order and assignment"))
		}
		if request.Session != "" || request.Text != "" {
			return result, actionRefuse("malformed", errors.New("trial begin carries unexpected fields"))
		}
		if request.CandidateDigest != "" && !gatewayDigestPattern.MatchString(request.CandidateDigest) {
			return result, actionRefuse("malformed", errors.New("invalid candidate digest"))
		}
		action, err := g.trialActionDefaults(principal, factory.V2TrialPurposeBegin, request, requestID)
		if err != nil {
			return result, err
		}
		if err = factory.SignV2TrialGatewayAction(&action, g.cfg.decisionKey); err != nil {
			return result, actionRefuse("wrong-key", err)
		}
		begin, err := client.Begin(ctx, action)
		if err != nil {
			return result, trialGateError(err)
		}
		now := g.now().UTC()
		if begin.Order != request.Order || begin.Assignment != request.Assignment ||
			begin.Reviewer != principal.Person || begin.Project == "" || begin.Project != g.cfg.Project ||
			begin.Session == "" || begin.Grant.Session != begin.Session ||
			begin.Grant.Principal != begin.Reviewer || begin.Grant.Assignment != begin.Assignment ||
			begin.ViewerAssertion.Session != begin.Session || begin.ViewerAssertion.Reviewer != begin.Reviewer ||
			begin.ViewerAssertion.Assignment != begin.Assignment ||
			request.CandidateDigest != "" && begin.CandidateDigest != request.CandidateDigest {
			return result, actionRefuse("refused", errors.New("trial service returned a session for another reviewer or candidate"))
		}
		if !now.Before(begin.ExpiresAt) || !now.Before(begin.Grant.ExpiresAt) || !now.Before(begin.ViewerAssertion.ExpiresAt) {
			return result, actionRefuse("expired", errors.New("trial session grant is already expired"))
		}
		if len(g.cfg.coordinatorPub) != ed25519.PublicKeySize {
			return result, actionRefuse("wrong-key", errors.New("coordinator public key is required for trial operations"))
		}
		if err = factory.VerifyV2TrialGrant(begin.Grant, g.cfg.coordinatorPub, now); err != nil {
			return result, actionRefuse("wrong-key", err)
		}
		if err = factory.VerifyV2TrialViewerAssertion(begin.ViewerAssertion, g.cfg.coordinatorPub, now); err != nil {
			return result, actionRefuse("wrong-key", err)
		}
		base, err := g.sessionBaseURL()
		if err != nil {
			return result, actionRefuse("unavailable", err)
		}
		parsed, err := url.Parse(base)
		if err != nil {
			return result, actionRefuse("unavailable", err)
		}
		ticket, err := randomToken()
		if err != nil {
			return result, actionRefuse("unavailable", err)
		}
		parsed.Path = "/gateway/trial/viewer"
		parsed.RawQuery = url.Values{"ticket": []string{ticket}}.Encode()
		expires := begin.ExpiresAt
		if begin.ViewerAssertion.ExpiresAt.Before(expires) {
			expires = begin.ViewerAssertion.ExpiresAt
		}
		if ttl := now.Add(trialViewerTicketTTL); ttl.Before(expires) {
			expires = ttl
		}
		viewerURL := parsed.String()
		resultBegin := TrialBeginResult{
			Schema: begin.Schema, ViewerURL: viewerURL, Order: begin.Order, Session: begin.Session,
			Assignment: begin.Assignment, Reviewer: begin.Reviewer, Role: begin.Role,
			CandidateDigest: begin.CandidateDigest, Generation: begin.Generation,
			PackageDigest: begin.PackageDigest, InstructionsDigest: begin.InstructionsDigest,
			EvidenceDigest: begin.EvidenceDigest, Relay: begin.Relay, Origin: begin.Origin,
			JobID: begin.JobID, ManifestDigest: begin.ManifestDigest, Grant: begin.Grant,
			ViewerAssertion: begin.ViewerAssertion, ExpiresAt: begin.ExpiresAt,
			AbsoluteDeadline: begin.AbsoluteDeadline,
		}
		state := &trialViewerState{
			result: resultBegin, reviewer: principal.Person, project: g.cfg.Project, expires: expires,
		}
		g.trialMu.Lock()
		if g.trialViewers == nil {
			g.trialViewers = map[string]*trialViewerState{}
		}
		for key, existing := range g.trialViewers {
			if !now.Before(existing.expires) || existing.closed {
				delete(g.trialViewers, key)
			}
		}
		if len(g.trialViewers) >= 64 {
			g.trialMu.Unlock()
			return result, actionRefuse("unavailable", errors.New("too many pending trial viewers"))
		}
		g.trialViewers[tokenHash(ticket)] = state
		g.trialMu.Unlock()
		result.Trial = &state.result
		return result, nil
	case OperatorActionTrialEnd:
		if !gatewayOrderIDPattern.MatchString(request.Order) || !gatewayOrderIDPattern.MatchString(request.Session) {
			return result, actionRefuse("malformed", errors.New("trial end needs an order and session"))
		}
		if request.Assignment != "" || request.CandidateDigest != "" || request.Text != "" {
			return result, actionRefuse("malformed", errors.New("trial end carries unexpected fields"))
		}
		action, err := g.trialActionDefaults(principal, factory.V2TrialPurposeEnd, request, requestID)
		if err != nil {
			return result, err
		}
		if err = factory.SignV2TrialGatewayAction(&action, g.cfg.decisionKey); err != nil {
			return result, actionRefuse("wrong-key", err)
		}
		lease, err := client.End(ctx, action)
		if err != nil {
			return result, trialGateError(err)
		}
		g.closeTrialViewers(request.Order, request.Session)
		result.TrialEnd = &TrialEndResult{
			Schema: TrialGatewayResultSchema, Order: request.Order, Session: lease.Session,
			Reviewer: lease.Reviewer, State: lease.State, EndRequestedAt: lease.EndRequestedAt,
			Retired: lease.Retired, ExpiresAt: lease.ExpiresAt,
		}
		return result, nil
	default:
		return result, actionRefuse("malformed", errors.New("unknown trial action"))
	}
}

func (g *Gateway) closeTrialViewers(order, session string) {
	g.trialMu.Lock()
	var states []*trialViewerState
	for _, state := range g.trialViewers {
		if state.result.Order == order && state.result.Session == session {
			states = append(states, state)
		}
	}
	g.trialMu.Unlock()
	for _, state := range states {
		state.mu.Lock()
		state.closed = true
		bridge := state.bridge
		state.mu.Unlock()
		if bridge != nil {
			bridge.close("reviewer ended the trial session")
		}
	}
}

func (g *Gateway) trialViewerFor(ticket string) (*trialViewerState, error) {
	if strings.TrimSpace(ticket) == "" || len(ticket) > 256 {
		return nil, errors.New("trial viewer ticket is invalid")
	}
	now := g.now().UTC()
	g.trialMu.Lock()
	state, ok := g.trialViewers[tokenHash(ticket)]
	g.trialMu.Unlock()
	if !ok || state == nil {
		return nil, errors.New("trial viewer ticket is unknown or expired")
	}
	if !now.Before(state.expires) || !now.Before(state.result.Grant.ExpiresAt) ||
		!now.Before(state.result.ViewerAssertion.ExpiresAt) {
		return nil, errors.New("trial viewer grant has expired")
	}
	state.mu.Lock()
	closed := state.closed
	state.mu.Unlock()
	if closed {
		return nil, errors.New("trial viewer session is closed")
	}
	return state, nil
}

// verifyTrialViewerSession binds one gateway browser session to the exact
// reviewer, project, role class and grant session.
func (g *Gateway) verifyTrialViewerSession(r *http.Request, state *trialViewerState) (browserSession, int, string) {
	session, ok := g.sessionForRequest(r)
	if !ok {
		return browserSession{}, 401, "session_required"
	}
	if hasInboundIdentityHeaders(r) {
		return browserSession{}, 403, "forged_headers"
	}
	if session.Person != state.reviewer || session.Project != state.project || state.result.Reviewer != session.Person {
		return browserSession{}, 403, "wrong_reviewer"
	}
	if session.Role != "reviewer" && session.Role != "trial" {
		return browserSession{}, 403, "role_not_allowed"
	}
	if g.now().UTC().After(state.result.Grant.ExpiresAt) {
		return browserSession{}, 403, "grant_expired"
	}
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return browserSession{}, 401, "session_required"
	}
	key := tokenHash(cookie.Value)
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed {
		return browserSession{}, 403, "session_closed"
	}
	if state.sessionKey == "" {
		state.sessionKey = key
	} else if state.sessionKey != key {
		return browserSession{}, 403, "ticket_already_redeemed"
	}
	return session, 0, ""
}

func (g *Gateway) trialViewerResponse(state *trialViewerState) trialViewerBinding {
	return trialViewerBinding{
		Schema: "esf/operator/trial-viewer/v1", Order: state.result.Order, Session: state.result.Session,
		Assignment: state.result.Assignment, Reviewer: state.result.Reviewer,
		CandidateDigest: state.result.CandidateDigest, PackageDigest: state.result.PackageDigest,
		Fixture: state.result.Grant.Fixtures[0], Origin: state.result.Origin,
		ExpiresAt: state.expires, StreamURL: "/gateway/trial/stream", InputURL: "/gateway/trial/input",
		EndURL: "/gateway/trial/end",
	}
}

func (g *Gateway) logTrialRefusal(action, person, reason string) {
	if g.log != nil {
		g.log.Info("operator gateway: trial action refused", "action", action, "person", person, "reason", reason)
	}
}
