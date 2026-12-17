package operator

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/factory"
)

// Operator action names on the private operator socket. The gateway derives
// the person, project, team identity and role from the kernel-authenticated
// local principal; the CLI never sends or reads those identity fields, and it
// never holds a gateway private key.
const (
	OperatorActionSubmit        = "submit"
	OperatorActionContribute    = "contribute"
	OperatorActionInspect       = "inspect"
	OperatorActionInbox         = "inbox"
	OperatorActionAck           = "ack"
	OperatorActionPickup        = "pickup"
	OperatorActionConfirm       = "confirm"
	OperatorActionPackageRoute  = "package-route"
	OperatorActionPackageStatus = "package-status"
	OperatorActionFeedback      = "feedback"
	OperatorActionFeedbackAsk   = "feedback-ask"
	OperatorActionResolve       = "resolve"
	OperatorActionExport        = "export"
)

// ActionRequest is one CLI action sent to the local operator gateway over the
// group-owned private socket. It intentionally has no person, project, team,
// Teams identity or role field: those are derived server-side from the
// authenticated local principal on every invocation.
type ActionRequest struct {
	Action          string                        `json:"action"`
	Order           string                        `json:"order,omitempty"`
	Text            string                        `json:"text,omitempty"`
	RequestID       string                        `json:"request_id,omitempty"`
	Revision        uint64                        `json:"revision,omitempty"`
	Parent          string                        `json:"parent,omitempty"`
	CandidateDigest string                        `json:"candidate_digest,omitempty"`
	Generation      uint64                        `json:"generation,omitempty"`
	Delivery        string                        `json:"delivery,omitempty"`
	Assignment      string                        `json:"assignment,omitempty"`
	Decision        *factory.V2DecisionAnswer     `json:"decision,omitempty"`
	Package         *factory.V2PackageAnswer      `json:"package,omitempty"`
	Challenge       *chat.V2DecisionChallenge     `json:"challenge,omitempty"`
	ConfirmVerdict  string                        `json:"confirm_verdict,omitempty"`
	Claim           *factory.V2FeedbackClaim      `json:"claim,omitempty"`
	Advice          *factory.V2FeedbackAdvice     `json:"advice,omitempty"`
	Report          string                        `json:"report,omitempty"`
	Resolution      *factory.V2FeedbackResolution `json:"resolution,omitempty"`
	Digest          string                        `json:"digest,omitempty"`
	Session         string                        `json:"session,omitempty"`
}

// ActionResult is the gateway's typed response for one authenticated action.
// Only the fields for the requested action are populated.
type ActionResult struct {
	Result        *factory.V2GatewayResult       `json:"result,omitempty"`
	View          *factory.V2GatewayView         `json:"view,omitempty"`
	Inbox         []factory.V2Delivery           `json:"inbox,omitempty"`
	Delivery      *factory.V2Delivery            `json:"delivery,omitempty"`
	Receipt       *factory.V2Receipt             `json:"receipt,omitempty"`
	Pickup        *factory.V2GatewayPickupResult `json:"pickup,omitempty"`
	Confirmation  *factory.V2GatewayConfirmation `json:"confirmation,omitempty"`
	PackageRoute  *factory.V2PackageRoute        `json:"package_route,omitempty"`
	PackageStatus *factory.V2PackageStatus       `json:"package_status,omitempty"`
	DecisionRoute *factory.V2DecisionRoute       `json:"decision_route,omitempty"`
	Feedback      *factory.V2FeedbackOutcome     `json:"feedback,omitempty"`
	Export        *evidence.OrderV2Bundle        `json:"export,omitempty"`
	Trial         *TrialBeginResult              `json:"trial,omitempty"`
	TrialEnd      *TrialEndResult                `json:"trial_end,omitempty"`
}

// Client is the CLI-side local operator gateway client. It carries no private
// keys and no console bearer; every invocation authenticates by the kernel
// peer credentials of its new connection.
type Client struct {
	socket string
	now    func() time.Time
}

// NewClient validates the private operator socket path.
func NewClient(socket string) (*Client, error) {
	if socket == "" || !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return nil, errors.New("operator socket must be an absolute canonical path")
	}
	return &Client{socket: socket, now: time.Now}, nil
}

// Act performs one authenticated action exchange. Each connection carries one
// frame so there is no reusable bearer or shared session.
func (c *Client) Act(ctx context.Context, request ActionRequest) (ActionResult, error) {
	var result ActionResult
	if c == nil || !filepath.IsAbs(c.socket) {
		return result, errors.New("operator client is not configured")
	}
	if request.Action == "" {
		return result, errors.New("operator action is required")
	}
	dialCtx, cancel := context.WithTimeout(ctx, operatorSocketTimeout)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(dialCtx, "unix", c.socket)
	if err != nil {
		return result, err
	}
	defer conn.Close()
	stop := context.AfterFunc(dialCtx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(operatorSocketTimeout))
	if err = writeOperatorFrame(conn, OperatorRequest{
		Version: OperatorGatewayVersion, Operation: "action", Action: &request,
	}); err != nil {
		return result, err
	}
	var response OperatorResponse
	if err = readOperatorResponseFrame(conn, &response); err != nil {
		return result, err
	}
	if response.Version != OperatorGatewayVersion {
		return result, errors.New("operator gateway response version mismatch")
	}
	if !response.OK {
		class := response.Error
		if class == "" {
			class = "refused"
		}
		return result, &OperatorRefusalError{Class: class}
	}
	if response.Action == nil {
		return result, errors.New("operator gateway returned no action result")
	}
	return *response.Action, nil
}

// Submit asks the gateway to sign and submit one ordinary-language request.
func (c *Client) Submit(ctx context.Context, text, requestID string) (factory.V2GatewayResult, error) {
	var out factory.V2GatewayResult
	result, err := c.Act(ctx, ActionRequest{Action: OperatorActionSubmit, Text: text, RequestID: requestID})
	if err != nil {
		return out, err
	}
	if result.Result == nil {
		return out, errors.New("operator gateway returned no intake result")
	}
	return *result.Result, nil
}

// Contribute asks the gateway to sign and record one contribution against an
// order and revision, preserving parent and candidate references.
func (c *Client) Contribute(ctx context.Context, order, text, requestID string, revision uint64, parent, candidateDigest string, generation uint64) (factory.V2GatewayResult, error) {
	var out factory.V2GatewayResult
	result, err := c.Act(ctx, ActionRequest{
		Action: OperatorActionContribute, Order: order, Text: text, RequestID: requestID,
		Revision: revision, Parent: parent, CandidateDigest: candidateDigest, Generation: generation,
	})
	if err != nil {
		return out, err
	}
	if result.Result == nil {
		return out, errors.New("operator gateway returned no contribution result")
	}
	return *result.Result, nil
}

// Inspect returns one role-filtered V2 view for the authenticated operator.
func (c *Client) Inspect(ctx context.Context, order string) (factory.V2GatewayView, error) {
	var out factory.V2GatewayView
	result, err := c.Act(ctx, ActionRequest{Action: OperatorActionInspect, Order: order})
	if err != nil {
		return out, err
	}
	if result.View == nil {
		return out, errors.New("operator gateway returned no order view")
	}
	return *result.View, nil
}

// Inbox returns the pending deliveries addressed to the authenticated person.
func (c *Client) Inbox(ctx context.Context, order string) ([]factory.V2Delivery, error) {
	result, err := c.Act(ctx, ActionRequest{Action: OperatorActionInbox, Order: order})
	if err != nil {
		return nil, err
	}
	if result.Inbox == nil {
		return []factory.V2Delivery{}, nil
	}
	return result.Inbox, nil
}

// Ack durably acknowledges one delivery addressed to the authenticated person.
func (c *Client) Ack(ctx context.Context, order, deliveryID string) (factory.V2Delivery, factory.V2Receipt, error) {
	return c.AckWithRequest(ctx, order, deliveryID, "")
}

// AckWithRequest acknowledges one delivery with an explicit request identity
// so an exact retry returns the recorded outcome.
func (c *Client) AckWithRequest(ctx context.Context, order, deliveryID, requestID string) (factory.V2Delivery, factory.V2Receipt, error) {
	var delivery factory.V2Delivery
	var receipt factory.V2Receipt
	result, err := c.Act(ctx, ActionRequest{Action: OperatorActionAck, Order: order, Delivery: deliveryID, RequestID: requestID})
	if err != nil {
		return delivery, receipt, err
	}
	if result.Delivery == nil || result.Receipt == nil {
		return delivery, receipt, errors.New("operator gateway returned no acknowledgement result")
	}
	return *result.Delivery, *result.Receipt, nil
}

// Pickup asks the coordinator to issue a fresh factory-signed challenge for
// one eligible assignment and frozen answer. It records no vote.
func (c *Client) Pickup(ctx context.Context, order, assignment string, decision *factory.V2DecisionAnswer, pkg *factory.V2PackageAnswer, requestID string) (factory.V2GatewayPickupResult, error) {
	var out factory.V2GatewayPickupResult
	result, err := c.Act(ctx, ActionRequest{
		Action: OperatorActionPickup, Order: order, Assignment: assignment,
		Decision: decision, Package: pkg, RequestID: requestID,
	})
	if err != nil {
		return out, err
	}
	if result.Pickup == nil {
		return out, errors.New("operator gateway returned no decision pickup")
	}
	return *result.Pickup, nil
}

// Confirm sends one explicitly confirmed frozen answer against its
// factory-signed challenge. The gateway signs the response; the coordinator
// rechecks current authority and records at most one vote or disposition.
func (c *Client) Confirm(ctx context.Context, order string, challenge chat.V2DecisionChallenge, decision *factory.V2DecisionAnswer, pkg *factory.V2PackageAnswer, confirmVerdict string) (factory.V2GatewayConfirmation, error) {
	var out factory.V2GatewayConfirmation
	result, err := c.Act(ctx, ActionRequest{
		Action: OperatorActionConfirm, Order: order, Challenge: &challenge,
		Decision: decision, Package: pkg, ConfirmVerdict: confirmVerdict,
	})
	if err != nil {
		return out, err
	}
	if result.Confirmation == nil {
		return out, errors.New("operator gateway returned no decision confirmation")
	}
	return *result.Confirmation, nil
}

// PackageRoute routes the current candidate to its required review seats.
func (c *Client) PackageRoute(ctx context.Context, order, requestID string) (factory.V2PackageRoute, error) {
	var out factory.V2PackageRoute
	result, err := c.Act(ctx, ActionRequest{Action: OperatorActionPackageRoute, Order: order, RequestID: requestID})
	if err != nil {
		return out, err
	}
	if result.PackageRoute == nil {
		return out, errors.New("operator gateway returned no package route")
	}
	return *result.PackageRoute, nil
}

// PackageStatus reports package obligations for the authenticated viewer.
func (c *Client) PackageStatus(ctx context.Context, order string) (factory.V2PackageStatus, error) {
	var out factory.V2PackageStatus
	result, err := c.Act(ctx, ActionRequest{Action: OperatorActionPackageStatus, Order: order})
	if err != nil {
		return out, err
	}
	if result.PackageStatus == nil {
		return out, errors.New("operator gateway returned no package status")
	}
	return *result.PackageStatus, nil
}

// Feedback submits one feedback claim for classification and durable
// reconciliation.
func (c *Client) Feedback(ctx context.Context, order string, claim factory.V2FeedbackClaim, advice *factory.V2FeedbackAdvice, requestID string) (factory.V2FeedbackOutcome, error) {
	var out factory.V2FeedbackOutcome
	result, err := c.Act(ctx, ActionRequest{
		Action: OperatorActionFeedback, Order: order, Claim: &claim, Advice: advice, RequestID: requestID,
	})
	if err != nil {
		return out, err
	}
	if result.Feedback == nil {
		return out, errors.New("operator gateway returned no feedback outcome")
	}
	return *result.Feedback, nil
}

// AskOwner routes the dispute for one recorded competing interpretation to its
// mapped owner.
func (c *Client) AskOwner(ctx context.Context, order, report, requestID string) (factory.V2DecisionRoute, error) {
	var out factory.V2DecisionRoute
	result, err := c.Act(ctx, ActionRequest{Action: OperatorActionFeedbackAsk, Order: order, Report: report, RequestID: requestID})
	if err != nil {
		return out, err
	}
	if result.DecisionRoute == nil {
		return out, errors.New("operator gateway returned no decision route")
	}
	return *result.DecisionRoute, nil
}

// Resolve applies one mapped owner's durable resolution for a feedback report.
func (c *Client) Resolve(ctx context.Context, order string, resolution factory.V2FeedbackResolution, requestID string) (factory.V2FeedbackOutcome, error) {
	var out factory.V2FeedbackOutcome
	result, err := c.Act(ctx, ActionRequest{
		Action: OperatorActionResolve, Order: order, Report: resolution.Report,
		Resolution: &resolution, RequestID: requestID,
	})
	if err != nil {
		return out, err
	}
	if result.Feedback == nil {
		return out, errors.New("operator gateway returned no feedback resolution")
	}
	return *result.Feedback, nil
}

// Export returns the authenticated candidate evidence export. Verification
// remains a separate offline command over the bundle and trusted keys.
func (c *Client) Export(ctx context.Context, order, candidateDigest string) (evidence.OrderV2Bundle, error) {
	var out evidence.OrderV2Bundle
	result, err := c.Act(ctx, ActionRequest{Action: OperatorActionExport, Order: order, Digest: candidateDigest})
	if err != nil {
		return out, err
	}
	if result.Export == nil {
		return out, errors.New("operator gateway returned no export bundle")
	}
	return *result.Export, nil
}
