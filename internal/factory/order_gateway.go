package factory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/forge"
)

// V2 intake is one private, signed exchange between the operator gateway and
// the coordinator. The gateway derives the person from a provider activity it
// verified; ESF maps that person onto the enrolled project, records the exact
// text and returns a durable outcome. Text is hostile data: it is bounded,
// never interpreted and never echoed back in an error.
const (
	// V2GatewayVersion pins the request/response frame version.
	V2GatewayVersion = "esf/order/gateway/v2"

	V2GatewaySubmit     = "submit"
	V2GatewayContribute = "contribute"
	V2GatewayInspect    = "inspect"
	V2GatewayTeamImport = "team-import"
	// U4 signed operator actions share the private command socket. Each action
	// carries a gateway-signed, purpose-bound operation frame; the coordinator
	// rechecks the enrolled principal, current role, proof access and policy.
	V2GatewayActionInspect      = "action-inspect"
	V2GatewayInbox              = "inbox"
	V2GatewayAck                = "ack"
	V2GatewayPickup             = "pickup"
	V2GatewayConfirm            = "confirm"
	V2GatewayPackageRoute       = "package-route"
	V2GatewayPackageStatus      = "package-status"
	V2GatewayFeedback           = "feedback"
	V2GatewayFeedbackAsk        = "feedback-ask"
	V2GatewayResolve            = "resolve"
	V2GatewayExport             = "export"
	V2GatewayActionVersion      = "esf/order/gateway-action/v2"
	v2GatewayActionDomain       = "esf.order.gateway.action.v2\x00"
	v2GatewayActionMaxText      = 8 << 10
	V2GatewayActionMaxRequestID = 256
	v2GatewayActionMaxResponse  = 384 << 20

	// Team exports travel base64 encoded, so the frame bound is larger than
	// forge.MaxTeamInputBytes to keep one legal export inside one frame.
	v2GatewayFrameMax    = 2 << 20
	v2GatewayConnTimeout = 10 * time.Second
	v2GatewayMaxLines    = 64
	v2GatewayServeLimit  = 8

	// Unit keys owned by this component. Trial and closure units publish the
	// candidate references; U3 only reads them and keeps their history.
	v2UnitCandidate        = "candidate"
	v2UnitCandidateHistory = "candidate_history"
	v2UnitTeamInputs       = "team_inputs"
	v2CandidateHistoryMax  = 256
)

// Refusal classes. The socket never returns the raw error, only a stable
// class, so no private content or probe result crosses the connection.
var (
	errV2GatewayStaleRevision    = errors.New("V2 contribution saw a future order revision")
	errV2GatewayUnknownParent    = errors.New("V2 contribution references an unknown parent")
	errV2GatewayUnknownCandidate = errors.New("V2 comment references an unrecorded candidate")
	errV2GatewayUnregistered     = errors.New("gateway identity is not enrolled for this project")
	errV2GatewayDrain            = errors.New("V2 drain refuses new requests")
	errV2GatewayWrongOperation   = errors.New("signed envelope purpose does not match the operation")
	errV2GatewayOrdinary         = errors.New("new request is not ordinary language")
	errV2GatewayFrame            = errors.New("invalid V2 gateway frame")
	errV2GatewayPeer             = errors.New("V2 gateway peer is not permitted")
	errV2GatewayPeerUnavailable  = errors.New("V2 gateway peer credentials are unavailable")
	errV2GatewayCandidate        = errors.New("invalid V2 candidate reference")
	errV2GatewayActionVersion    = errors.New("V2 gateway action version is unsupported")
	errV2GatewayActionMalformed  = errors.New("V2 gateway action is malformed")
	errV2GatewayActionPurpose    = errors.New("V2 gateway action purpose does not match the operation")
	errV2GatewayActionWrongKey   = errors.New("V2 gateway action is signed by another gateway key")
	errV2GatewayActionSignature  = errors.New("V2 gateway action signature is invalid")
	errV2GatewayActionStale      = errors.New("V2 gateway action is stale")
	errV2GatewayActionExpired    = errors.New("V2 gateway action has expired")
	errV2GatewayActionActor      = errors.New("gateway actor is not enrolled for this project")
	errV2GatewayWrongPerson      = errors.New("gateway action names another local principal")
	errV2GatewayClosed           = errors.New("V2 subject is closed")
)

// The peer policy authenticates the connecting process before any frame is
// read. Linux installs a SO_PEERCRED same-user check at init (see
// order_gateway_peer_linux.go). Other platforms deny by default, so a test or
// operator must install an explicit policy instead of silently accepting any
// local connection.
var (
	orderGatewayPeerMu    sync.RWMutex
	orderGatewayPeerCheck = func(net.Conn) error { return errV2GatewayPeerUnavailable }
)

// setOrderGatewayPeerCheck replaces the peer policy and returns a restore
// function. Tests use it as the explicit seam on platforms without
// SO_PEERCRED; nothing in ESF calls it at runtime.
func setOrderGatewayPeerCheck(check func(net.Conn) error) (restore func()) {
	orderGatewayPeerMu.Lock()
	previous := orderGatewayPeerCheck
	if check == nil {
		check = func(net.Conn) error { return errV2GatewayPeerUnavailable }
	}
	orderGatewayPeerCheck = check
	orderGatewayPeerMu.Unlock()
	return func() {
		orderGatewayPeerMu.Lock()
		orderGatewayPeerCheck = previous
		orderGatewayPeerMu.Unlock()
	}
}

func checkOrderGatewayPeer(conn net.Conn) error {
	orderGatewayPeerMu.RLock()
	check := orderGatewayPeerCheck
	orderGatewayPeerMu.RUnlock()
	return check(conn)
}

// V2GatewayKeysFromPolicy reads the operator-pinned gateway public keys. Keys
// are public material; the gateway's private keys never enter ESF.
func V2GatewayKeysFromPolicy(p OrderPolicy) (chat.OrderPurposeKeys, error) {
	keys := chat.OrderPurposeKeys{}
	for purpose, raw := range p.V2IntakeKeys {
		parsed := chat.OrderPurpose(purpose)
		switch parsed {
		case chat.OrderPurposeRequest, chat.OrderPurposeContribute, chat.OrderPurposeInspect:
		default:
			return nil, errors.New("unknown V2 intake purpose in policy")
		}
		if len(raw) != ed25519.PublicKeySize {
			return nil, errors.New("V2 intake key has the wrong size")
		}
		keys[parsed] = ed25519.PublicKey(slices.Clone(raw))
	}
	return keys, nil
}

// V2Gateway accepts authenticated V2 request and contribution intake.
type V2Gateway struct {
	desk         *V2Desk
	keys         chat.OrderPurposeKeys
	authority    OrderAuthority
	tenant       string
	replayWindow time.Duration
	now          func() time.Time
}

// NewV2Gateway pins the purpose-bound keyring and the enrolled project facts.
// The desk must be able to sign: intake is a coordinator write.
func NewV2Gateway(desk *V2Desk, keys chat.OrderPurposeKeys) (*V2Gateway, error) {
	return NewV2GatewayWithAuthority(desk, keys, nil)
}

// NewV2GatewayWithAuthority pins the gateway keyring and the read-only
// permission authority used to recheck decision eligibility. The authority
// never signs and never holds a gateway key; a nil authority keeps intake
// available while every decision or package action fails closed.
func NewV2GatewayWithAuthority(desk *V2Desk, keys chat.OrderPurposeKeys, authority OrderAuthority) (*V2Gateway, error) {
	if desk == nil || len(desk.journal.key) != ed25519.PrivateKeySize {
		return nil, errors.New("V2 gateway needs the coordinator signing key")
	}
	if desk.policy.Project == "" || desk.policy.Approvals.Tenant == "" || len(desk.policy.Approvals.People) == 0 {
		return nil, errors.New("V2 gateway needs a project, tenant and person registry")
	}
	for _, purpose := range []chat.OrderPurpose{chat.OrderPurposeRequest, chat.OrderPurposeContribute} {
		if len(keys[purpose]) != ed25519.PublicKeySize {
			return nil, errors.New("V2 gateway needs a request and a contribution key")
		}
	}
	if read, ok := keys[chat.OrderPurposeInspect]; ok {
		if len(read) != ed25519.PublicKeySize {
			return nil, errors.New("V2 gateway read key has the wrong size")
		}
		for _, command := range []chat.OrderPurpose{chat.OrderPurposeRequest, chat.OrderPurposeContribute} {
			if bytes.Equal(keys[command], read) {
				return nil, errors.New("V2 gateway read key must differ from every command key")
			}
		}
	}
	return &V2Gateway{
		desk: desk, keys: keys, authority: authority, tenant: desk.policy.Approvals.Tenant,
		replayWindow: chat.DefaultReplayWindow, now: desk.Now,
	}, nil
}

// V2Request is the recorded original request: ordinary language plus the
// verified author. It is stored under the order's create unit key.
type V2Request struct {
	Text         string    `json:"text"`
	Author       string    `json:"author"`
	Team         string    `json:"team"`
	Role         string    `json:"role"`
	Sponsor      string    `json:"sponsor"`
	Tenant       string    `json:"tenant"`
	Conversation string    `json:"conversation"`
	RequestID    string    `json:"request_id"`
	MessageID    string    `json:"message_id"`
	IntakeDigest string    `json:"intake_digest"`
	At           time.Time `json:"at"`
}

// Request returns the recorded original request from an order.
func (o V2Order) Request() (V2Request, bool, error) {
	var request V2Request
	err := o.Unit("create", &request)
	if errors.Is(err, os.ErrNotExist) {
		return request, false, nil
	}
	if err != nil {
		return request, false, err
	}
	if strings.TrimSpace(request.Text) == "" || strings.TrimSpace(request.Author) == "" {
		return V2Request{}, false, errors.New("invalid recorded V2 request")
	}
	return request, true, nil
}

// V2CandidateRef identifies one sealed candidate generation and its recorded
// disposition. Trial and closure units publish it; comments bind to it.
type V2CandidateRef struct {
	Digest      string    `json:"digest"`
	Generation  uint64    `json:"generation"`
	Disposition string    `json:"disposition,omitempty"`
	At          time.Time `json:"at,omitempty"`
}

var v2CandidateDispositions = []string{"", "accepted", "returned", "rejected", "withdrawn", "superseded"}

func (r V2CandidateRef) validate() error {
	if !evidenceDigestShapePattern.MatchString(r.Digest) || !slices.Contains(v2CandidateDispositions, r.Disposition) {
		return errV2GatewayCandidate
	}
	return nil
}

// PublishCandidate records one candidate generation and appends it to the
// immutable candidate history. A replacement must still be publishable after a
// covered return; the prior reference keeps its recorded disposition.
func (d *V2Desk) PublishCandidate(orderID string, ev V2Event, ref V2CandidateRef) (V2Receipt, error) {
	if err := ref.validate(); err != nil {
		return V2Receipt{}, err
	}
	return d.Update(orderID, ev, func(o *V2Order) (string, error) {
		history, err := o.CandidateHistory()
		if err != nil {
			return "", err
		}
		if len(history) >= v2CandidateHistoryMax {
			return "", errors.New("V2 candidate history exceeds the bound")
		}
		if ref.At.IsZero() {
			ref.At = ev.At.UTC()
		}
		if err = o.PutUnit(v2UnitCandidate, ref); err != nil {
			return "", err
		}
		if err = o.PutUnit(v2UnitCandidateHistory, append(history, ref)); err != nil {
			return "", err
		}
		o.Generation = ref.Generation
		return "candidate-recorded", nil
	})
}

// CurrentCandidate returns the candidate currently shown for trial or review.
func (o V2Order) CurrentCandidate() (V2CandidateRef, bool, error) {
	var ref V2CandidateRef
	err := o.Unit(v2UnitCandidate, &ref)
	if errors.Is(err, os.ErrNotExist) {
		return ref, false, nil
	}
	if err != nil {
		return ref, false, err
	}
	if err = ref.validate(); err != nil {
		return V2CandidateRef{}, false, err
	}
	return ref, true, nil
}

// CandidateHistory returns every recorded candidate reference in publication
// order. The current candidate is the last matching entry.
func (o V2Order) CandidateHistory() ([]V2CandidateRef, error) {
	var history []V2CandidateRef
	err := o.Unit(v2UnitCandidateHistory, &history)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	for _, ref := range history {
		if err = ref.validate(); err != nil {
			return nil, err
		}
	}
	return history, nil
}

func (o V2Order) candidateDisposition(digest string, generation uint64) (string, error) {
	history, err := o.CandidateHistory()
	if err != nil {
		return "", err
	}
	for i := len(history) - 1; i >= 0; i-- {
		if history[i].Digest != digest || history[i].Generation != generation {
			continue
		}
		if history[i].Disposition == "" {
			return "", errV2GatewayUnknownCandidate
		}
		return history[i].Disposition, nil
	}
	return "", errV2GatewayUnknownCandidate
}

func (o V2Order) teamInputs() (map[string]forge.TeamInput, error) {
	inputs := map[string]forge.TeamInput{}
	err := o.Unit(v2UnitTeamInputs, &inputs)
	if errors.Is(err, os.ErrNotExist) {
		return inputs, nil
	}
	if err != nil {
		return nil, err
	}
	return inputs, nil
}

// V2GatewayResult is the durable outcome of one accepted or refused intake.
type V2GatewayResult struct {
	Order          string    `json:"order"`
	Stage          string    `json:"stage"`
	Revision       uint64    `json:"revision"`
	Generation     uint64    `json:"generation,omitempty"`
	Receipt        V2Receipt `json:"receipt"`
	Outcome        string    `json:"outcome"`
	Closed         bool      `json:"closed,omitempty"`
	StaleCandidate bool      `json:"stale_candidate,omitempty"`
	Historical     string    `json:"historical,omitempty"`
	Missing        []string  `json:"missing,omitempty"`
}

type v2ContributionPayload struct {
	Order           string         `json:"order"`
	SeenRevision    uint64         `json:"seen_revision"`
	CandidateDigest string         `json:"candidate_digest,omitempty"`
	Generation      uint64         `json:"generation,omitempty"`
	Parent          string         `json:"parent,omitempty"`
	IntakeDigest    string         `json:"intake_digest"`
	Contribution    V2Contribution `json:"contribution"`
}

type v2TeamImportPayload struct {
	Order      string `json:"order"`
	Team       string `json:"team"`
	Digest     string `json:"digest"`
	Revision   uint64 `json:"revision"`
	Supersedes uint64 `json:"supersedes"`
	Author     string `json:"author"`
	Text       string `json:"text"`
}

func v2GatewayEventID(project, requestID string) string {
	sum := sha256.Sum256([]byte("esf/order/gateway/v2\x00" + project + "\x00" + requestID))
	return "g2-" + hex.EncodeToString(sum[:12])
}

func v2ClosedStage(stage string) bool {
	return slices.Contains([]string{V2StageAccepted, V2StageRejected, V2StageCancelled}, stage)
}

// event builds the signed coordinator event for one verified envelope. The
// caller-supplied request ID becomes a stable, bounded event identity.
func (g *V2Gateway) event(principal, action string, at time.Time, requestID string, payload any) (V2Event, error) {
	ev, err := NewV2Event(action, principal, g.desk.Project(), at, payload)
	if err != nil {
		return V2Event{}, err
	}
	if err = ev.WithEventID(v2GatewayEventID(g.desk.Project(), requestID)); err != nil {
		return V2Event{}, err
	}
	return ev, nil
}

// gatewayMember maps the gateway-verified person onto the enrolled team. A
// gateway signature proves the operator asserted the person; it does not
// enroll them, so the current policy is the final word on membership.
func (g *V2Gateway) gatewayMember(person, team, sponsor, teamsUserID string) (v2GatewayMember, error) {
	var member v2GatewayMember
	registered, ok := g.desk.policy.Approvals.People[person]
	if !ok || registered.Teams == "" || registered.Teams != teamsUserID {
		return member, errV2GatewayUnregistered
	}
	policy, ok := g.desk.policy.Teams[team]
	if !ok {
		return member, errV2GatewayUnregistered
	}
	switch person {
	case policy.Owner:
		member.Role = "owner"
	case policy.Requester:
		member.Role = "requester"
	case policy.Sponsor:
		member.Role = "sponsor"
	default:
		return member, errV2GatewayUnregistered
	}
	if sponsor != "" && sponsor != policy.Sponsor {
		return member, errV2GatewayUnregistered
	}
	member.Person, member.Team, member.Sponsor = person, team, policy.Sponsor
	return member, nil
}

type v2GatewayMember struct {
	Person, Team, Role, Sponsor string
}

// Submit creates one V2 order from ordinary language. The original text, its
// author and the verified aliases are recorded; no task list, file path or
// agent prompt is accepted.
func (g *V2Gateway) Submit(in chat.OrderIntake) (V2GatewayResult, error) {
	var result V2GatewayResult
	if err := chat.VerifyOrderIntake(in, g.keys, g.desk.Project(), g.tenant, g.now(), g.replayWindow); err != nil {
		return result, err
	}
	if in.Purpose != chat.OrderPurposeRequest {
		return result, fmt.Errorf("%w: submit needs a request envelope", errV2GatewayWrongOperation)
	}
	if g.desk.cfg.Orders.V2Mode == V2Drain {
		// Drain refuses only genuinely new orders. A retry of an already
		// recorded request envelope still resolves its order below and returns
		// the recorded receipt (or a conflict for differing bytes).
		orderID := V2OrderID(g.desk.Project(), v2GatewayEventID(g.desk.Project(), in.RequestID))
		if _, _, loadErr := g.desk.Load(orderID); errors.Is(loadErr, os.ErrNotExist) {
			return result, errV2GatewayDrain
		} else if loadErr != nil {
			return result, loadErr
		}
	}
	member, err := g.gatewayMember(in.Person, in.Team, in.Sponsor, in.TeamsUserID)
	if err != nil {
		return result, err
	}
	if err = validateV2GatewayRequestText(in.Text); err != nil {
		return result, err
	}
	payload := V2Request{
		Text: in.Text, Author: member.Person, Team: member.Team, Role: member.Role,
		Sponsor: member.Sponsor, Tenant: in.TenantID, Conversation: in.ConversationID,
		RequestID: in.RequestID, MessageID: in.MessageID, IntakeDigest: in.Digest, At: in.IssuedAt.UTC(),
	}
	// A local gateway re-signs an identical CLI submission with a fresh
	// IssuedAt. The stable request identity is the idempotency key: the same
	// attributed content recovers the recorded order and receipt without a
	// second order, while changed content under the same request ID conflicts.
	orderID := V2OrderID(g.desk.Project(), v2GatewayEventID(g.desk.Project(), in.RequestID))
	if existing, _, loadErr := g.desk.Load(orderID); loadErr == nil {
		recorded, ok, requestErr := existing.Request()
		if requestErr != nil {
			return result, requestErr
		}
		if !ok || !v2RequestSemanticMatch(recorded, payload) {
			return result, errV2Conflict
		}
		got, ok := existing.Actions[v2GatewayEventID(g.desk.Project(), in.RequestID)]
		if !ok || got.Action != "create" {
			return result, errV2Conflict
		}
		result = v2Result(existing, got)
		result.Outcome = "created"
		if result.Missing, err = g.missingTeams(existing); err != nil {
			return result, err
		}
		return result, nil
	} else if !errors.Is(loadErr, os.ErrNotExist) {
		return result, loadErr
	}
	ev, err := g.event(member.Person, "create", in.IssuedAt, in.RequestID, payload)
	if err != nil {
		return result, err
	}
	order, receipt, err := g.desk.Create(ev)
	if err != nil {
		return result, err
	}
	result = v2Result(order, receipt)
	result.Outcome = "created"
	if result.Missing, err = g.missingTeams(order); err != nil {
		return result, err
	}
	return result, nil
}

// Contribute records one follow-up against an existing order. The envelope
// binds the order, the revision its author saw and, for a trial comment, the
// displayed candidate digest and generation.
func (g *V2Gateway) Contribute(in chat.OrderIntake) (V2GatewayResult, error) {
	var result V2GatewayResult
	if err := chat.VerifyOrderIntake(in, g.keys, g.desk.Project(), g.tenant, g.now(), g.replayWindow); err != nil {
		return result, err
	}
	if in.Purpose != chat.OrderPurposeContribute {
		return result, fmt.Errorf("%w: contribute needs a contribution envelope", errV2GatewayWrongOperation)
	}
	member, err := g.gatewayMember(in.Person, in.Team, in.Sponsor, in.TeamsUserID)
	if err != nil {
		return result, err
	}
	order, _, err := g.desk.Load(in.Order)
	if err != nil {
		return result, err
	}
	parent := ""
	if in.Parent != "" {
		parent = v2GatewayEventID(g.desk.Project(), in.Parent)
	}
	payload := v2ContributionPayload{
		Order: in.Order, SeenRevision: in.Revision, CandidateDigest: in.CandidateDigest,
		Generation: in.Generation, Parent: parent, IntakeDigest: in.Digest,
		Contribution: V2Contribution{
			ID: v2GatewayEventID(g.desk.Project(), in.RequestID), Parent: parent,
			Author: member.Person, Team: member.Team, Role: member.Role, Kind: "comment",
			Text: in.Text, Digest: in.Digest, CandidateDigest: in.CandidateDigest,
			Generation: in.Generation, At: in.IssuedAt.UTC(),
		},
	}
	ev, err := g.event(member.Person, "contribute", in.IssuedAt, in.RequestID, payload)
	if err != nil {
		return result, err
	}
	result = v2Result(order, V2Receipt{})
	if got, ok := order.Actions[ev.ID]; ok {
		if got.EventDigest != ev.Digest {
			recorded, exists := order.Contribution(ev.ID)
			if exists && v2ContributionSemanticMatch(recorded, payload) {
				result = v2Outcome(order, got)
				if result.Missing, err = g.missingTeams(order); err != nil {
					return result, err
				}
				return result, nil
			}
			return result, errV2Conflict
		}
		result = v2Outcome(order, got)
		if result.Missing, err = g.missingTeams(order); err != nil {
			return result, err
		}
		return result, nil
	}
	if v2ClosedStage(order.Stage) {
		return v2ClosedResult(order), nil
	}
	receipt, err := g.desk.Update(in.Order, ev, func(o *V2Order) (string, error) {
		if v2ClosedStage(o.Stage) {
			return "closed:" + o.Stage, nil
		}
		if payload.SeenRevision > o.Revision {
			return "", errV2GatewayStaleRevision
		}
		if payload.CandidateDigest != "" {
			current, ok, err := o.CurrentCandidate()
			if err != nil {
				return "", err
			}
			if !ok || current.Digest != payload.CandidateDigest || current.Generation != payload.Generation {
				historical, err := o.candidateDisposition(payload.CandidateDigest, payload.Generation)
				if err != nil {
					return "", err
				}
				return "stale-candidate:" + historical, nil
			}
		}
		if payload.Parent != "" && !o.hasParent(payload.Parent) {
			return "", errV2GatewayUnknownParent
		}
		contribution := payload.Contribution
		contribution.Revision = o.Revision
		if err := o.AddContribution(contribution); err != nil {
			return "", err
		}
		return "recorded", nil
	})
	if err != nil {
		return result, err
	}
	if result, err = v2OutcomeFromReceipt(in.Order, receipt); err != nil {
		return result, err
	}
	if result.Generation == 0 {
		if current, ok, _ := order.CurrentCandidate(); ok {
			result.Generation = current.Generation
		}
	}
	return result, nil
}

func v2RequestSemanticMatch(recorded, incoming V2Request) bool {
	return recorded.Text == incoming.Text &&
		recorded.Author == incoming.Author &&
		recorded.Team == incoming.Team &&
		recorded.Role == incoming.Role &&
		recorded.Sponsor == incoming.Sponsor &&
		recorded.Tenant == incoming.Tenant &&
		recorded.Conversation == incoming.Conversation &&
		recorded.RequestID == incoming.RequestID &&
		recorded.MessageID == incoming.MessageID
}

func v2ContributionSemanticMatch(recorded V2Contribution, payload v2ContributionPayload) bool {
	incoming := payload.Contribution
	return recorded.ID == incoming.ID &&
		recorded.Parent == incoming.Parent &&
		recorded.Author == incoming.Author &&
		recorded.Team == incoming.Team &&
		recorded.Role == incoming.Role &&
		recorded.Kind == incoming.Kind &&
		recorded.Text == incoming.Text &&
		recorded.CandidateDigest == incoming.CandidateDigest &&
		recorded.Generation == incoming.Generation &&
		payload.SeenRevision <= recorded.Revision
}

// hasParent reports whether a reply names an existing contribution or the
// recorded original request event.
func (o V2Order) hasParent(parent string) bool {
	if _, ok := o.Contribution(parent); ok {
		return true
	}
	for _, receipt := range o.Actions {
		if receipt.EventID == parent && receipt.Action == "create" {
			return true
		}
	}
	return false
}

// validateV2CommandSocket validates the private coordinator command socket
// path from orders.v2_command_socket. An empty value keeps coordinator startup
// unchanged. A configured path must be absolute and canonical, live in an
// owner-only canonical directory, and not already exist (the listener refuses
// to reuse a stale socket path).
func validateV2CommandSocket(socket string) error {
	if socket == "" {
		return nil
	}
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return errors.New("V2 command socket must be an absolute canonical path")
	}
	dir := filepath.Dir(socket)
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir {
		return errors.New("V2 command socket needs a canonical directory")
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("V2 command socket needs a private directory")
	}
	if _, err = os.Lstat(socket); !errors.Is(err, os.ErrNotExist) {
		return errors.New("V2 command socket path already exists")
	}
	return nil
}

// startV2CommandSocket starts the existing V2 gateway server on the
// coordinator's private command socket with the service peer restriction.
// The returned stop function cancels the listener and waits for it to remove
// the socket. It never authenticates human operators: callers must present a
// signature from a gateway key pinned in the operator policy.
func startV2CommandSocket(ctx context.Context, cfg Config, desk *V2Desk) (func(), error) {
	if cfg.Orders.V2CommandSocket == "" {
		return func() {}, nil
	}
	if err := validateV2CommandSocket(cfg.Orders.V2CommandSocket); err != nil {
		return nil, err
	}
	keys, err := V2GatewayKeysFromPolicy(desk.Policy())
	if err != nil {
		return nil, err
	}
	authority, err := v2FlowAuthority(cfg)
	if err != nil {
		return nil, err
	}
	gateway, err := NewV2GatewayWithAuthority(desk, keys, authority)
	if err != nil {
		return nil, err
	}
	gatewayCtx, cancel := context.WithCancel(ctx)
	ready := make(chan struct{})
	done := make(chan error, 1)
	var readyOnce sync.Once
	go func() {
		done <- gateway.serve(gatewayCtx, cfg.Orders.V2CommandSocket, func() {
			readyOnce.Do(func() { close(ready) })
		})
	}()
	select {
	case <-ready:
	case err = <-done:
		cancel()
		if err == nil {
			return nil, errors.New("V2 command socket stopped before serving")
		}
		return nil, err
	case <-ctx.Done():
		cancel()
		<-done
		return nil, errors.New("V2 command socket was cancelled before serving")
	}
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			cancel()
			<-done
		})
	}
	return stop, nil
}

// SubmitTeam imports one signed team statement and records it under the team
// principal. It never invents an individual author and never satisfies a
// personal action.
func (g *V2Gateway) SubmitTeam(orderID string, data []byte) (V2GatewayResult, error) {
	var result V2GatewayResult
	if !orderName.MatchString(orderID) {
		return result, errors.New("invalid V2 order id")
	}
	order, _, err := g.desk.Load(orderID)
	if err != nil {
		return result, err
	}
	previous, err := order.teamInputs()
	if err != nil {
		return result, err
	}
	input, err := forge.ImportTeam(data, orderID, g.desk.Project(), g.desk.policy.Teams, previous, g.now())
	if err != nil {
		return result, err
	}
	principal, err := input.TeamPrincipal()
	if err != nil {
		return result, err
	}
	text, err := input.IntakeText()
	if err != nil {
		return result, err
	}
	payload := v2TeamImportPayload{
		Order: orderID, Team: input.Team, Digest: input.Digest, Revision: input.Revision,
		Supersedes: input.Supersedes, Author: principal, Text: text,
	}
	ev, err := g.event(principal, "team_import", input.SignedAt, "team:"+input.Team+":"+input.Digest, payload)
	if err != nil {
		return result, err
	}
	result = v2Result(order, V2Receipt{})
	if got, ok := order.Actions[ev.ID]; ok {
		if got.EventDigest != ev.Digest {
			return result, errV2Conflict
		}
		result = v2Outcome(order, got)
		if result.Missing, err = g.missingTeams(order); err != nil {
			return result, err
		}
		return result, nil
	}
	if v2ClosedStage(order.Stage) {
		return v2ClosedResult(order), nil
	}
	receipt, err := g.desk.Update(orderID, ev, func(o *V2Order) (string, error) {
		if v2ClosedStage(o.Stage) {
			return "closed:" + o.Stage, nil
		}
		stored, err := o.teamInputs()
		if err != nil {
			return "", err
		}
		verified, err := forge.ImportTeam(data, orderID, g.desk.Project(), g.desk.policy.Teams, stored, g.now())
		if err != nil {
			return "", err
		}
		if verified.Digest != input.Digest || verified.Team != input.Team {
			return "", errV2Conflict
		}
		contribution := V2Contribution{
			ID: ev.ID, Author: principal, Team: verified.Team, Role: "team", Kind: "team-statement",
			Text: text, Digest: verified.Digest, Revision: o.Revision, At: ev.At.UTC(),
		}
		if err = o.AddContribution(contribution); err != nil {
			return "", err
		}
		stored[verified.Team] = verified
		if err = o.PutUnit(v2UnitTeamInputs, stored); err != nil {
			return "", err
		}
		return "team-recorded", nil
	})
	if err != nil {
		return result, err
	}
	result, err = v2OutcomeFromReceipt(orderID, receipt)
	if err != nil {
		return result, err
	}
	updated, _, err := g.desk.Load(orderID)
	if err != nil {
		return result, err
	}
	if result.Missing, err = g.missingTeams(updated); err != nil {
		return result, err
	}
	return result, nil
}

func (g *V2Gateway) missingTeams(order V2Order) ([]string, error) {
	inputs, err := order.teamInputs()
	if err != nil {
		return nil, err
	}
	missing := make([]string, 0, len(g.desk.policy.Teams))
	for team := range g.desk.policy.Teams {
		if _, ok := inputs[team]; !ok {
			missing = append(missing, team)
		}
	}
	slices.Sort(missing)
	return missing, nil
}

// V2GatewayView is the role-filtered private read returned for one signed
// read assertion. A stale head or revision asks the reader to reload instead
// of showing a stale projection as current.
type V2GatewayView struct {
	Version       string          `json:"version"`
	Project       string          `json:"project"`
	Order         string          `json:"order"`
	Stage         string          `json:"stage"`
	Revision      uint64          `json:"revision"`
	Generation    uint64          `json:"generation"`
	Head          string          `json:"head"`
	Updated       time.Time       `json:"updated"`
	Person        string          `json:"person"`
	Role          string          `json:"role"`
	Reload        bool            `json:"reload,omitempty"`
	Closed        bool            `json:"closed,omitempty"`
	Candidate     *V2CandidateRef `json:"candidate,omitempty"`
	Contributions int             `json:"contributions"`
	Missing       []string        `json:"missing,omitempty"`
}

// Inspect authenticates one short-lived read assertion and returns the current
// signed state. It never accepts a command.
func (g *V2Gateway) Inspect(a chat.OrderReadAssertion) (V2GatewayView, error) {
	var view V2GatewayView
	if err := chat.VerifyOrderReadAssertion(a, g.keys, g.desk.Project(), g.tenant, g.now(), g.replayWindow); err != nil {
		return view, err
	}
	member, err := g.gatewayMember(a.Person, a.Team, "", a.TeamsUserID)
	if err != nil {
		return view, err
	}
	role := a.Role
	switch role {
	case "owner", "requester", "sponsor":
		if role != member.Role {
			return view, errV2GatewayUnregistered
		}
	case "contributor", "reader", "reviewer", "trial":
	default:
		return view, errV2GatewayUnregistered
	}
	if _, err = g.desk.Locate(a.Order); err != nil {
		return view, err
	}
	order, _, err := g.desk.Load(a.Order)
	if err != nil {
		return view, err
	}
	_, head, err := g.desk.journal.head(a.Order)
	if err != nil {
		return view, err
	}
	view, err = g.gatewayViewFor(order, head, member.Person, role)
	if err != nil {
		return view, err
	}
	view.Reload = a.Revision != order.Revision || a.Generation != order.Generation || a.Head != head
	return view, nil
}

func (g *V2Gateway) gatewayViewFor(order V2Order, head, person, role string) (V2GatewayView, error) {
	var view V2GatewayView
	view = V2GatewayView{
		Version: V2GatewayVersion, Project: g.desk.Project(), Order: order.ID, Stage: order.Stage,
		Revision: order.Revision, Generation: order.Generation, Head: head, Updated: order.Updated,
		Person: person, Role: role, Closed: v2ClosedStage(order.Stage),
		Contributions: len(order.Inputs),
	}
	if role != "reader" {
		if current, ok, err := order.CurrentCandidate(); err != nil {
			return view, err
		} else if ok {
			view.Candidate = &current
		}
	}
	var err error
	if view.Missing, err = g.missingTeams(order); err != nil {
		return view, err
	}
	return view, nil
}

func v2Result(order V2Order, receipt V2Receipt) V2GatewayResult {
	return V2GatewayResult{
		Order: order.ID, Stage: order.Stage, Revision: order.Revision,
		Generation: order.Generation, Receipt: receipt, Outcome: receipt.Outcome,
		Closed: v2ClosedStage(order.Stage),
	}
}

func v2ClosedResult(order V2Order) V2GatewayResult {
	return V2GatewayResult{
		Order: order.ID, Stage: order.Stage, Revision: order.Revision,
		Generation: order.Generation, Outcome: "closed", Closed: true,
	}
}

func v2OutcomeFromReceipt(orderID string, receipt V2Receipt) (V2GatewayResult, error) {
	result := V2GatewayResult{
		Order: orderID, Stage: receipt.Stage, Revision: receipt.Revision,
		Receipt: receipt, Outcome: receipt.Outcome,
	}
	switch {
	case strings.HasPrefix(receipt.Outcome, "closed:"):
		result.Outcome, result.Closed, result.Stage = "closed", true, strings.TrimPrefix(receipt.Outcome, "closed:")
	case strings.HasPrefix(receipt.Outcome, "stale-candidate:"):
		result.Outcome, result.StaleCandidate = "stale-candidate", true
		result.Historical = strings.TrimPrefix(receipt.Outcome, "stale-candidate:")
	}
	return result, nil
}

func v2Outcome(order V2Order, receipt V2Receipt) V2GatewayResult {
	result, err := v2OutcomeFromReceipt(order.ID, receipt)
	if err != nil {
		return v2ClosedResult(order)
	}
	result.Generation = order.Generation
	result.Closed = v2ClosedStage(receipt.Stage)
	return result
}

// validateV2GatewayRequestText enforces R1: the initial request is ordinary
// language, not a pre-split task list, file path, link or agent prompt. The
// check is deterministic and refuses rather than guessing.
func validateV2GatewayRequestText(text string) error {
	lines := strings.Split(text, "\n")
	if len(lines) > v2GatewayMaxLines {
		return fmt.Errorf("%w: request has too many lines", errV2GatewayOrdinary)
	}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if v2GatewayTaskLine.MatchString(trimmed) {
			return fmt.Errorf("%w: request contains a task list", errV2GatewayOrdinary)
		}
	}
	if strings.ContainsAny(text, "`") {
		return fmt.Errorf("%w: request contains code or a quoted selector", errV2GatewayOrdinary)
	}
	if v2GatewayAgentPrompt.MatchString(strings.ToLower(text)) {
		return fmt.Errorf("%w: request contains an agent instruction", errV2GatewayOrdinary)
	}
	if v2GatewayFilePath.MatchString(text) || v2GatewayFileToken.MatchString(text) || v2GatewayURL.MatchString(text) {
		return fmt.Errorf("%w: request contains a path or link", errV2GatewayOrdinary)
	}
	for _, marker := range []string{"pytest", "playwright", "jest", "go test", "npm test", "docker ", "kubectl "} {
		if strings.Contains(strings.ToLower(text), marker) {
			return fmt.Errorf("%w: request contains an execution selector", errV2GatewayOrdinary)
		}
	}
	return nil
}

var (
	v2GatewayTaskLine    = regexp.MustCompile(`^(?:[-*+]|\d+[.)])\s+\S`)
	v2GatewayAgentPrompt = regexp.MustCompile(`(?:^|\n)\s*(?:you are|system:|assistant:|developer:)\b|\b(?:system prompt|agent prompt|ignore (?:all |any |the )?(?:previous|prior|above) (?:instructions|prompts?)|act as (?:an? )?(?:ai|agent|assistant)|as an ai)\b`)
	v2GatewayFilePath    = regexp.MustCompile(`(?:^|[\s"'(])(?:\.{1,2}|~)?/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+(?:\.[A-Za-z0-9]+)?`)
	v2GatewayFileToken   = regexp.MustCompile(`(?i)\b[A-Za-z0-9_-]+\.(?:go|py|js|ts|tsx|jsx|json|toml|yaml|yml|md|sql|sh|rb|rs|java|kt|c|h|cc|cpp)\b`)
	v2GatewayURL         = regexp.MustCompile(`(?i)\b(?:https?|ssh|git)://\S+`)
)

// ── U4 signed gateway operator actions ─────────────────────────────────────

// V2GatewayActionPurpose names one authenticated operator action. Purposes
// bound to reads are verified with the gateway read key; command purposes are
// verified with the gateway decision key pinned in the order policy. The
// coordinator signs challenges and never trusts a client-supplied person,
// team, role or key.
type V2GatewayActionPurpose string

const (
	V2GatewayActionPurposeInspect       V2GatewayActionPurpose = "inspect"
	V2GatewayActionPurposeInbox         V2GatewayActionPurpose = "inbox"
	V2GatewayActionPurposeAck           V2GatewayActionPurpose = "ack"
	V2GatewayActionPurposePickup        V2GatewayActionPurpose = "pickup"
	V2GatewayActionPurposeConfirm       V2GatewayActionPurpose = "confirm"
	V2GatewayActionPurposePackageRoute  V2GatewayActionPurpose = "package-route"
	V2GatewayActionPurposePackageStatus V2GatewayActionPurpose = "package-status"
	V2GatewayActionPurposeFeedback      V2GatewayActionPurpose = "feedback"
	V2GatewayActionPurposeFeedbackAsk   V2GatewayActionPurpose = "feedback-ask"
	V2GatewayActionPurposeResolve       V2GatewayActionPurpose = "resolve"
	V2GatewayActionPurposeExport        V2GatewayActionPurpose = "export"
)

// V2GatewayActionReadOnly reports whether purpose is signed by the gateway
// read key. Every other gateway action is signed by the decision key.
func V2GatewayActionReadOnly(purpose V2GatewayActionPurpose) bool {
	switch purpose {
	case V2GatewayActionPurposeInspect, V2GatewayActionPurposeInbox,
		V2GatewayActionPurposePackageStatus, V2GatewayActionPurposeExport:
		return true
	default:
		return false
	}
}

func v2GatewayActionValidPurpose(purpose V2GatewayActionPurpose) bool {
	switch purpose {
	case V2GatewayActionPurposeInspect, V2GatewayActionPurposeInbox,
		V2GatewayActionPurposeAck, V2GatewayActionPurposePickup,
		V2GatewayActionPurposeConfirm, V2GatewayActionPurposePackageRoute,
		V2GatewayActionPurposePackageStatus, V2GatewayActionPurposeFeedback,
		V2GatewayActionPurposeFeedbackAsk, V2GatewayActionPurposeResolve,
		V2GatewayActionPurposeExport:
		return true
	default:
		return false
	}
}

// V2GatewayAction is one gateway-signed, purpose-bound operator operation
// addressed to the coordinator's private command socket. The gateway derives
// Person, TeamsUserID, Project and Role from its kernel-authenticated local
// principal; the coordinator recomputes enrollment, role, permission, proof
// access and the frozen subject before acting.
type V2GatewayAction struct {
	Version         string                 `json:"version"`
	Purpose         V2GatewayActionPurpose `json:"purpose"`
	Project         string                 `json:"project"`
	TenantID        string                 `json:"tenant_id"`
	ConversationID  string                 `json:"conversation_id,omitempty"`
	Person          string                 `json:"person"`
	TeamsUserID     string                 `json:"teams_user_id"`
	Role            string                 `json:"role,omitempty"`
	Team            string                 `json:"team,omitempty"`
	Sponsor         string                 `json:"sponsor,omitempty"`
	Order           string                 `json:"order,omitempty"`
	RequestID       string                 `json:"request_id"`
	IssuedAt        time.Time              `json:"issued_at"`
	ExpiresAt       time.Time              `json:"expires_at"`
	Delivery        string                 `json:"delivery,omitempty"`
	Assignment      string                 `json:"assignment,omitempty"`
	Decision        *V2DecisionAnswer      `json:"decision,omitempty"`
	Package         *V2PackageAnswer       `json:"package,omitempty"`
	Claim           *V2FeedbackClaim       `json:"claim,omitempty"`
	Advice          *V2FeedbackAdvice      `json:"advice,omitempty"`
	Report          string                 `json:"report,omitempty"`
	Resolution      *V2FeedbackResolution  `json:"resolution,omitempty"`
	CandidateDigest string                 `json:"candidate_digest,omitempty"`
	Event           *chat.V2DecisionEvent  `json:"event,omitempty"`
	Digest          string                 `json:"digest,omitempty"`
	Signature       string                 `json:"signature,omitempty"`
}

type v2GatewayActionContent struct {
	Version         string                 `json:"version"`
	Purpose         V2GatewayActionPurpose `json:"purpose"`
	Project         string                 `json:"project"`
	TenantID        string                 `json:"tenant_id"`
	ConversationID  string                 `json:"conversation_id,omitempty"`
	Person          string                 `json:"person"`
	TeamsUserID     string                 `json:"teams_user_id"`
	Role            string                 `json:"role,omitempty"`
	Team            string                 `json:"team,omitempty"`
	Sponsor         string                 `json:"sponsor,omitempty"`
	Order           string                 `json:"order,omitempty"`
	RequestID       string                 `json:"request_id"`
	IssuedAt        time.Time              `json:"issued_at"`
	ExpiresAt       time.Time              `json:"expires_at"`
	Delivery        string                 `json:"delivery,omitempty"`
	Assignment      string                 `json:"assignment,omitempty"`
	Decision        *V2DecisionAnswer      `json:"decision,omitempty"`
	Package         *V2PackageAnswer       `json:"package,omitempty"`
	Claim           *V2FeedbackClaim       `json:"claim,omitempty"`
	Advice          *V2FeedbackAdvice      `json:"advice,omitempty"`
	Report          string                 `json:"report,omitempty"`
	Resolution      *V2FeedbackResolution  `json:"resolution,omitempty"`
	CandidateDigest string                 `json:"candidate_digest,omitempty"`
	Event           *chat.V2DecisionEvent  `json:"event,omitempty"`
}

func (a V2GatewayAction) content() v2GatewayActionContent {
	return v2GatewayActionContent{
		Version: a.Version, Purpose: a.Purpose, Project: a.Project, TenantID: a.TenantID,
		ConversationID: a.ConversationID, Person: a.Person, TeamsUserID: a.TeamsUserID,
		Role: a.Role, Team: a.Team, Sponsor: a.Sponsor, Order: a.Order, RequestID: a.RequestID,
		IssuedAt: a.IssuedAt.UTC(), ExpiresAt: a.ExpiresAt.UTC(), Delivery: a.Delivery,
		Assignment: a.Assignment, Decision: a.Decision, Package: a.Package,
		Claim: a.Claim, Advice: a.Advice, Report: a.Report, Resolution: a.Resolution,
		CandidateDigest: a.CandidateDigest, Event: a.Event,
	}
}

// ContentDigest returns the canonical digest covering every action field
// except the digest and signature themselves.
func (a V2GatewayAction) ContentDigest() (string, error) {
	raw, err := json.Marshal(a.content())
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// SignV2GatewayAction seals one gateway action with the purpose key held by
// the operator gateway. The private key never enters the CLI or coordinator.
func SignV2GatewayAction(a *V2GatewayAction, key ed25519.PrivateKey) error {
	if a == nil || len(key) != ed25519.PrivateKeySize {
		return errV2GatewayActionSignature
	}
	digest, err := a.ContentDigest()
	if err != nil {
		return err
	}
	a.Digest = digest
	a.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte(v2GatewayActionDomain), []byte(digest)...)))
	return nil
}

func validGatewayActionText(field, value string) bool {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 512 {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func v2GatewayActionVerificationKey(a V2GatewayAction, keys chat.OrderPurposeKeys, decisionKey ed25519.PublicKey) (ed25519.PublicKey, error) {
	if !v2GatewayActionValidPurpose(a.Purpose) {
		return nil, errV2GatewayActionPurpose
	}
	if V2GatewayActionReadOnly(a.Purpose) {
		key := keys[chat.OrderPurposeInspect]
		if len(key) != ed25519.PublicKeySize {
			return nil, errV2GatewayActionWrongKey
		}
		return key, nil
	}
	if len(decisionKey) != ed25519.PublicKeySize {
		return nil, errV2GatewayActionWrongKey
	}
	return decisionKey, nil
}

// VerifyV2GatewayAction authenticates one gateway-signed, purpose-bound
// operation against the coordinator's pinned gateway keys and project facts.
// It classifies wrong-purpose, wrong-key, stale, expired and malformed
// requests distinctly before any semantic field is consumed.
func VerifyV2GatewayAction(a V2GatewayAction, keys chat.OrderPurposeKeys, decisionKey ed25519.PublicKey, project, tenant string, now time.Time, replayWindow time.Duration) error {
	if a.Version != V2GatewayActionVersion {
		return errV2GatewayActionVersion
	}
	if !v2GatewayActionValidPurpose(a.Purpose) {
		return errV2GatewayActionPurpose
	}
	key, err := v2GatewayActionVerificationKey(a, keys, decisionKey)
	if err != nil {
		return err
	}
	want, err := a.ContentDigest()
	if err != nil || want != a.Digest {
		return errV2GatewayActionSignature
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(a.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errV2GatewayActionSignature
	}
	payload := append([]byte(v2GatewayActionDomain), []byte(a.Digest)...)
	if !ed25519.Verify(key, payload, sig) {
		otherKeys := []ed25519.PublicKey{decisionKey, keys[chat.OrderPurposeInspect], keys[chat.OrderPurposeRequest], keys[chat.OrderPurposeContribute]}
		for _, other := range otherKeys {
			if len(other) == ed25519.PublicKeySize && !other.Equal(key) && ed25519.Verify(other, payload, sig) {
				return errV2GatewayActionWrongKey
			}
		}
		return errV2GatewayActionSignature
	}
	if project == "" || a.Project != project {
		return fmt.Errorf("%w: gateway action names another project", chat.ErrWrongProject)
	}
	if !validGatewayProjectTenant(tenant) || a.TenantID != tenant {
		return chat.ErrWrongTenant
	}
	if !validGatewayActionText("person", a.Person) || !validGatewayActionText("teams_user_id", a.TeamsUserID) ||
		!validGatewayActionText("request_id", a.RequestID) || len(a.RequestID) > V2GatewayActionMaxRequestID ||
		(a.Role != "" && !validGatewayActionText("role", a.Role)) ||
		(a.Team != "" && !validGatewayActionText("team", a.Team)) ||
		(a.Sponsor != "" && !validGatewayActionText("sponsor", a.Sponsor)) ||
		(a.ConversationID != "" && !validGatewayActionText("conversation_id", a.ConversationID)) {
		return errV2GatewayActionMalformed
	}
	if a.Order != "" && !orderName.MatchString(a.Order) {
		return errV2GatewayActionMalformed
	}
	if a.IssuedAt.IsZero() || a.ExpiresAt.IsZero() || !a.ExpiresAt.After(a.IssuedAt) ||
		a.ExpiresAt.Sub(a.IssuedAt) > chat.MaxCardExpiry {
		return errV2GatewayActionMalformed
	}
	if replayWindow < chat.MinReplayWindow || replayWindow > chat.MaxReplayWindow {
		return errV2GatewayActionMalformed
	}
	if a.IssuedAt.After(now) || now.Sub(a.IssuedAt) > replayWindow {
		return errV2GatewayActionStale
	}
	if !now.Before(a.ExpiresAt) {
		return errV2GatewayActionExpired
	}
	return nil
}

func validGatewayProjectTenant(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 256 {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// V2GatewayPickup is returned by pickup before any vote is counted. It shows
// the exact presentation and subject consequences and carries a fresh
// factory-signed challenge bound to the frozen answer.
type V2GatewayPickupResult struct {
	Order                string                   `json:"order"`
	Assignment           V2Assignment             `json:"assignment"`
	Presentation         V2DecisionPresentation   `json:"presentation"`
	Challenge            chat.V2DecisionChallenge `json:"challenge"`
	Delivery             V2Delivery               `json:"delivery"`
	Decision             *V2DecisionAnswer        `json:"decision,omitempty"`
	Package              *V2PackageAnswer         `json:"package,omitempty"`
	RequiresConfirmation bool                     `json:"requires_confirmation"`
	Confirmed            bool                     `json:"confirmed"`
}

// V2GatewayConfirmation is the durable outcome of one gateway-signed decision
// or package response. Exactly one of Decision or Package is populated.
type V2GatewayConfirmation struct {
	Order      string                 `json:"order"`
	Purpose    chat.V2DecisionPurpose `json:"purpose"`
	Assignment string                 `json:"assignment,omitempty"`
	Decision   *V2DecisionOutcome     `json:"decision,omitempty"`
	Package    *V2PackageOutcome      `json:"package,omitempty"`
}

// V2GatewayRequest is one bounded request frame. The envelope or read
// assertion is already signed by the operator gateway; no bearer credential
// travels on this connection.
type V2GatewayRequest struct {
	Version   string                   `json:"version"`
	Operation string                   `json:"operation"`
	Intake    *chat.OrderIntake        `json:"intake,omitempty"`
	Read      *chat.OrderReadAssertion `json:"read,omitempty"`
	Order     string                   `json:"order,omitempty"`
	TeamInput []byte                   `json:"team_input,omitempty"`
	Action    *V2GatewayAction         `json:"action,omitempty"`
}

// V2GatewayResponse is one bounded response frame. Error carries only a
// stable class, never text, identity or a probe result.
type V2GatewayResponse struct {
	Version         string                  `json:"version"`
	OK              bool                    `json:"ok"`
	Error           string                  `json:"error,omitempty"`
	Result          *V2GatewayResult        `json:"result,omitempty"`
	View            *V2GatewayView          `json:"view,omitempty"`
	Inbox           []V2Delivery            `json:"inbox,omitempty"`
	Delivery        *V2Delivery             `json:"delivery,omitempty"`
	Receipt         *V2Receipt              `json:"receipt,omitempty"`
	Pickup          *V2GatewayPickupResult  `json:"pickup,omitempty"`
	Confirmation    *V2GatewayConfirmation  `json:"confirmation,omitempty"`
	PackageRoute    *V2PackageRoute         `json:"package_route,omitempty"`
	PackageStatus   *V2PackageStatus        `json:"package_status,omitempty"`
	DecisionRoute   *V2DecisionRoute        `json:"decision_route,omitempty"`
	FeedbackOutcome *V2FeedbackOutcome      `json:"feedback_outcome,omitempty"`
	Bundle          *evidence.OrderV2Bundle `json:"bundle,omitempty"`
}

// V2GatewayCallError reports a classified refusal from the gateway socket.
type V2GatewayCallError struct{ Class string }

func (e *V2GatewayCallError) Error() string {
	return "V2 gateway refused the request: " + e.Class
}

// Serve accepts private local gateway connections until the context ends. The
// socket lives in a private canonical directory, is created owner-only and
// every peer is checked before a frame is read.
func (g *V2Gateway) Serve(ctx context.Context, socket string) error {
	return g.serve(ctx, socket, nil)
}

// serve is the internal listener used by Serve and by the coordinator worker's
// private command-socket startup. ready runs once after the socket is bound,
// chmodded and verified; startup errors return before ready is called.
func (g *V2Gateway) serve(ctx context.Context, socket string, ready func()) error {
	if !filepath.IsAbs(socket) {
		return errors.New("V2 gateway socket must be an absolute path")
	}
	dir := filepath.Dir(socket)
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir {
		return errors.New("V2 gateway socket needs a canonical directory")
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("V2 gateway socket needs a private directory")
	}
	if _, err = os.Lstat(socket); !errors.Is(err, os.ErrNotExist) {
		return errors.New("V2 gateway socket path already exists")
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer func() {
		_ = listener.Close()
		_ = os.Remove(socket)
	}()
	if err = os.Chmod(socket, 0600); err != nil {
		return err
	}
	if info, err = os.Lstat(socket); err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm()&0077 != 0 {
		return errors.New("V2 gateway socket is not private")
	}
	if ready != nil {
		ready()
	}
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	var pending sync.WaitGroup
	limit := make(chan struct{}, v2GatewayServeLimit)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				pending.Wait()
				return nil
			}
			return err
		}
		select {
		case limit <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		pending.Add(1)
		go func() {
			defer pending.Done()
			defer func() { <-limit }()
			g.handleConn(conn)
		}()
	}
}

func (g *V2Gateway) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(v2GatewayConnTimeout))
	if err := checkOrderGatewayPeer(conn); err != nil {
		return
	}
	var request V2GatewayRequest
	if err := readV2GatewayFrame(conn, &request); err != nil {
		writeV2GatewayResponseFrame(conn, V2GatewayResponse{Version: V2GatewayVersion, Error: v2GatewayErrorClass(err)})
		return
	}
	response := g.dispatch(request)
	if err := writeV2GatewayResponseFrame(conn, response); err != nil {
		return
	}
}

func (g *V2Gateway) dispatch(request V2GatewayRequest) V2GatewayResponse {
	response := V2GatewayResponse{Version: V2GatewayVersion}
	if request.Version != V2GatewayVersion {
		response.Error = "wrong-version"
		return response
	}
	switch request.Operation {
	case V2GatewaySubmit:
		if request.Intake == nil || request.Read != nil || len(request.TeamInput) != 0 || request.Action != nil {
			response.Error = "malformed"
			return response
		}
		result, err := g.Submit(*request.Intake)
		return finishV2GatewayResponse(response, result, V2GatewayView{}, err)
	case V2GatewayContribute:
		if request.Intake == nil || request.Read != nil || len(request.TeamInput) != 0 || request.Action != nil {
			response.Error = "malformed"
			return response
		}
		result, err := g.Contribute(*request.Intake)
		return finishV2GatewayResponse(response, result, V2GatewayView{}, err)
	case V2GatewayInspect:
		if request.Read == nil || request.Intake != nil || len(request.TeamInput) != 0 || request.Action != nil {
			response.Error = "malformed"
			return response
		}
		view, err := g.Inspect(*request.Read)
		return finishV2GatewayResponse(response, V2GatewayResult{}, view, err)
	case V2GatewayTeamImport:
		if request.Intake != nil || request.Read != nil || len(request.TeamInput) == 0 || request.Action != nil {
			response.Error = "malformed"
			return response
		}
		result, err := g.SubmitTeam(request.Order, request.TeamInput)
		return finishV2GatewayResponse(response, result, V2GatewayView{}, err)
	case V2GatewayActionInspect, V2GatewayInbox, V2GatewayAck, V2GatewayPickup,
		V2GatewayConfirm, V2GatewayPackageRoute, V2GatewayPackageStatus,
		V2GatewayFeedback, V2GatewayFeedbackAsk, V2GatewayResolve, V2GatewayExport:
		return g.dispatchAction(request)
	default:
		response.Error = "unknown-operation"
		return response
	}
}

// ── U4 coordinator action handlers ─────────────────────────────────────────

func v2GatewayActionPurposeForOperation(operation string) (V2GatewayActionPurpose, bool) {
	switch operation {
	case V2GatewayActionInspect:
		return V2GatewayActionPurposeInspect, true
	case V2GatewayInbox:
		return V2GatewayActionPurposeInbox, true
	case V2GatewayAck:
		return V2GatewayActionPurposeAck, true
	case V2GatewayPickup:
		return V2GatewayActionPurposePickup, true
	case V2GatewayConfirm:
		return V2GatewayActionPurposeConfirm, true
	case V2GatewayPackageRoute:
		return V2GatewayActionPurposePackageRoute, true
	case V2GatewayPackageStatus:
		return V2GatewayActionPurposePackageStatus, true
	case V2GatewayFeedback:
		return V2GatewayActionPurposeFeedback, true
	case V2GatewayFeedbackAsk:
		return V2GatewayActionPurposeFeedbackAsk, true
	case V2GatewayResolve:
		return V2GatewayActionPurposeResolve, true
	case V2GatewayExport:
		return V2GatewayActionPurposeExport, true
	default:
		return "", false
	}
}

func v2GatewayActionEventID(action V2GatewayAction, operation string) string {
	return v2DecisionIDs("ag-", strings.Join([]string{
		"esf/order/gateway/action", string(action.Purpose), operation, action.Order, action.RequestID,
	}, "\x00"))
}

func (g *V2Gateway) actionEvent(action V2GatewayAction, operation, eventAction string) (V2Event, error) {
	ev, err := NewV2Event(eventAction, action.Person, g.desk.Project(), action.IssuedAt.UTC(), nil)
	if err != nil {
		return ev, err
	}
	if err = ev.WithEventID(v2GatewayActionEventID(action, operation)); err != nil {
		return V2Event{}, err
	}
	return ev, nil
}

// verifyAction authenticates one signed gateway action for the expected
// purpose, project, tenant and enrolled policy person. The coordinator never
// trusts a claimed role or person: Person comes from the gateway-signed
// kernel-authenticated principal and is matched against the current policy.
func (g *V2Gateway) verifyAction(request V2GatewayRequest, expected V2GatewayActionPurpose) (V2GatewayAction, error) {
	if request.Action == nil || request.Intake != nil || request.Read != nil ||
		len(request.TeamInput) != 0 || request.Order != "" || request.Action.Purpose != expected {
		return V2GatewayAction{}, errV2GatewayActionPurpose
	}
	action := *request.Action
	decisionKey, keyErr := g.desk.v2DecisionGatewayKey()
	var decisionPub ed25519.PublicKey
	if keyErr == nil {
		decisionPub = decisionKey
	} else if !V2GatewayActionReadOnly(action.Purpose) {
		return action, keyErr
	}
	if err := VerifyV2GatewayAction(action, g.keys, decisionPub, g.desk.Project(), g.tenant, g.now(), g.replayWindow); err != nil {
		return action, err
	}
	person, ok := g.desk.policy.Approvals.People[action.Person]
	if !ok || person.GitHub == "" || person.Teams == "" || action.TeamsUserID != person.Teams {
		return action, errV2GatewayActionActor
	}
	return action, nil
}

// authorizeActionView resolves the gateway-derived read class against the
// current policy, order assignment and role state so a revoked role refuses
// reads, export and package status on the next request.
func (g *V2Gateway) authorizeActionView(action V2GatewayAction) (V2Order, error) {
	if action.Order == "" {
		return V2Order{}, errV2GatewayActionMalformed
	}
	if !slices.Contains([]string{V2RoleReader, V2RoleContributor, V2RoleReviewer, V2RoleTrial}, action.Role) {
		return V2Order{}, errV2DecisionIneligible
	}
	order, _, err := g.desk.Load(action.Order)
	if err != nil {
		return order, err
	}
	var proposal V2ProposalState
	if unitErr := order.Unit(v2ProposalUnit, &proposal); unitErr != nil && !errors.Is(unitErr, os.ErrNotExist) {
		return order, unitErr
	}
	var decisions V2DecisionState
	if unitErr := order.Unit(v2DecisionUnit, &decisions); unitErr != nil && !errors.Is(unitErr, os.ErrNotExist) {
		return order, unitErr
	}
	decisions.init()
	if _, err = g.desk.v2ViewAccess(order, proposal, decisions, action.Person, action.Role); err != nil {
		return order, errV2DecisionIneligible
	}
	return order, nil
}

func (g *V2Gateway) actionError(orderID string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, errV2DecisionUnavailable) || errors.Is(err, errV2DecisionIneligible) ||
		errors.Is(err, errV2DecisionStale) || errors.Is(err, errV2DecisionReload) ||
		errors.Is(err, errV2DecisionExpired) || errors.Is(err, errV2Stale) ||
		errors.Is(err, errV2Conflict) || errors.Is(err, errV2PackageEvidence) ||
		errors.Is(err, errV2PackageClosed) || errors.Is(err, errV2GatewayClosed) ||
		errors.Is(err, chat.ErrInvalidSignature) || errors.Is(err, chat.ErrUnverifiedTransport) ||
		errors.Is(err, chat.ErrExpiredCard) || errors.Is(err, chat.ErrBindingMismatch) ||
		errors.Is(err, chat.ErrStaleAction) || errors.Is(err, chat.ErrWrongPurpose) ||
		errors.Is(err, chat.ErrWrongProject) || errors.Is(err, chat.ErrWrongTenant) ||
		errors.Is(err, chat.ErrNonHumanActor) || errors.Is(err, chat.ErrMalformedAction) {
		return err
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "already closed") || strings.Contains(lower, "unknown or retired") ||
		strings.Contains(lower, "retired") || strings.Contains(lower, "is closed") {
		return fmt.Errorf("%w: %v", errV2GatewayClosed, err)
	}
	if orderID != "" {
		if order, _, loadErr := g.desk.Load(orderID); loadErr == nil && v2ClosedStage(order.Stage) {
			return fmt.Errorf("%w: %v", errV2GatewayClosed, err)
		}
	}
	return err
}

func (g *V2Gateway) dispatchAction(request V2GatewayRequest) V2GatewayResponse {
	response := V2GatewayResponse{Version: V2GatewayVersion}
	purpose, ok := v2GatewayActionPurposeForOperation(request.Operation)
	if !ok {
		response.Error = "wrong-purpose"
		return response
	}
	action, err := g.verifyAction(request, purpose)
	if err != nil {
		response.Error = v2GatewayErrorClass(err)
		return response
	}
	ctx := context.Background()
	switch request.Operation {
	case V2GatewayActionInspect:
		order, authErr := g.authorizeActionView(action)
		if authErr != nil {
			response.Error = v2GatewayErrorClass(g.actionError(action.Order, authErr))
			return response
		}
		_, head, headErr := g.desk.journal.head(order.ID)
		if headErr != nil {
			response.Error = v2GatewayErrorClass(headErr)
			return response
		}
		view, viewErr := g.gatewayViewFor(order, head, action.Person, action.Role)
		if viewErr != nil {
			response.Error = v2GatewayErrorClass(g.actionError(action.Order, viewErr))
			return response
		}
		response.OK, response.View = true, &view
	case V2GatewayInbox:
		if _, authErr := g.authorizeActionView(action); authErr != nil {
			response.Error = v2GatewayErrorClass(g.actionError(action.Order, authErr))
			return response
		}
		deliveries, err := g.desk.V2Inbox(action.Order, action.Person)
		if err != nil {
			response.Error = v2GatewayErrorClass(g.actionError(action.Order, err))
			return response
		}
		if deliveries == nil {
			deliveries = []V2Delivery{}
		}
		response.OK, response.Inbox = true, deliveries
	case V2GatewayAck:
		if action.Order == "" || action.Delivery == "" {
			response.Error = "malformed"
			return response
		}
		if _, authErr := g.authorizeActionView(action); authErr != nil {
			response.Error = v2GatewayErrorClass(g.actionError(action.Order, authErr))
			return response
		}
		ev, err := g.actionEvent(action, "ack", v2DecisionAck)
		if err != nil {
			response.Error = v2GatewayErrorClass(err)
			return response
		}
		delivery, receipt, err := g.desk.V2Acknowledge(action.Order, ev, action.Delivery)
		if err != nil {
			response.Error = v2GatewayErrorClass(g.actionError(action.Order, err))
			return response
		}
		response.OK, response.Delivery, response.Receipt = true, &delivery, &receipt
	case V2GatewayPickup:
		g.dispatchPickup(&response, ctx, action)
	case V2GatewayConfirm:
		g.dispatchConfirm(&response, ctx, action)
	case V2GatewayPackageRoute:
		if _, authErr := g.authorizeActionView(action); authErr != nil {
			response.Error = v2GatewayErrorClass(g.actionError(action.Order, authErr))
			return response
		}
		ev, err := g.actionEvent(action, "package-route", v2ClosureRoute)
		if err != nil {
			response.Error = v2GatewayErrorClass(err)
			return response
		}
		route, err := g.desk.V2RoutePackage(ctx, g.authority, action.Order, ev)
		if err != nil {
			response.Error = v2GatewayErrorClass(g.actionError(action.Order, err))
			return response
		}
		response.OK, response.PackageRoute = true, &route
	case V2GatewayPackageStatus:
		if _, authErr := g.authorizeActionView(action); authErr != nil {
			response.Error = v2GatewayErrorClass(g.actionError(action.Order, authErr))
			return response
		}
		status, err := g.desk.V2PackageStatusFor(action.Order)
		if err != nil {
			response.Error = v2GatewayErrorClass(g.actionError(action.Order, err))
			return response
		}
		response.OK, response.PackageStatus = true, &status
	case V2GatewayExport:
		if _, authErr := g.authorizeActionView(action); authErr != nil {
			response.Error = v2GatewayErrorClass(g.actionError(action.Order, authErr))
			return response
		}
		if action.CandidateDigest != "" && !evidenceDigestShapePattern.MatchString(action.CandidateDigest) {
			response.Error = v2GatewayErrorClass(errV2GatewayActionMalformed)
			return response
		}
		bundle, err := g.desk.V2ExportEvidence(action.Order, action.CandidateDigest)
		if err != nil {
			response.Error = v2GatewayErrorClass(g.actionError(action.Order, err))
			return response
		}
		response.OK, response.Bundle = true, &bundle
	case V2GatewayFeedback:
		if action.Order == "" || action.Claim == nil {
			response.Error = "malformed"
			return response
		}
		if _, authErr := g.authorizeActionView(action); authErr != nil {
			response.Error = v2GatewayErrorClass(g.actionError(action.Order, authErr))
			return response
		}
		advice := V2FeedbackAdvice{}
		if action.Advice != nil {
			advice = *action.Advice
		}
		outcome, err := g.desk.V2TriageFeedback(action.Order, action.IssuedAt.UTC(), action.Person, *action.Claim, advice)
		if err != nil {
			response.Error = v2GatewayErrorClass(g.actionError(action.Order, err))
			return response
		}
		response.OK, response.FeedbackOutcome = true, &outcome
	case V2GatewayFeedbackAsk:
		if action.Order == "" || action.Report == "" {
			response.Error = "malformed"
			return response
		}
		if _, authErr := g.authorizeActionView(action); authErr != nil {
			response.Error = v2GatewayErrorClass(g.actionError(action.Order, authErr))
			return response
		}
		ev, err := g.actionEvent(action, "feedback-ask", v2DecisionRoutes)
		if err != nil {
			response.Error = v2GatewayErrorClass(err)
			return response
		}
		route, err := g.desk.V2AskOwner(ctx, g.authority, action.Order, ev, action.Report)
		if err != nil {
			response.Error = v2GatewayErrorClass(g.actionError(action.Order, err))
			return response
		}
		response.OK, response.DecisionRoute = true, &route
	case V2GatewayResolve:
		if action.Order == "" || action.Resolution == nil {
			response.Error = "malformed"
			return response
		}
		if action.Report != "" && action.Resolution.Report != "" && action.Resolution.Report != action.Report {
			response.Error = "malformed"
			return response
		}
		resolution := *action.Resolution
		if resolution.Report == "" {
			resolution.Report = action.Report
		}
		ev, err := g.actionEvent(action, "resolve", v2ImpactResolve)
		if err != nil {
			response.Error = v2GatewayErrorClass(err)
			return response
		}
		outcome, err := g.desk.V2ResolveFeedbackAs(action.Order, ev, action.Person, resolution)
		if err != nil {
			response.Error = v2GatewayErrorClass(g.actionError(action.Order, err))
			return response
		}
		response.OK, response.FeedbackOutcome = true, &outcome
	default:
		response.Error = "unknown-operation"
	}
	return response
}

func (g *V2Gateway) dispatchPickup(response *V2GatewayResponse, ctx context.Context, action V2GatewayAction) {
	if action.Order == "" || action.Assignment == "" {
		response.Error = "malformed"
		return
	}
	mem, err := g.desk.v2DecisionLoad(action.Order)
	if err != nil {
		response.Error = v2GatewayErrorClass(g.actionError(action.Order, err))
		return
	}
	if v2ClosedStage(mem.order.Stage) {
		response.Error = v2GatewayErrorClass(errV2GatewayClosed)
		return
	}
	assignment, known := mem.state.Assignments[action.Assignment]
	if !known {
		response.Error = "unknown-assignment"
		return
	}
	if assignment.Resolved || assignment.Retired != "" {
		response.Error = v2GatewayErrorClass(errV2GatewayClosed)
		return
	}
	if !v2SubjectAssignment(mem.state, assignment) {
		response.Error = v2GatewayErrorClass(errV2DecisionStale)
		return
	}
	// One linked principal cannot fill two seats of the same subject, even
	// through a second alias or by taking over an eligible alternate's seat.
	if reviewers, reviewersErr := g.desk.v2Reviewers(mem.order); reviewersErr != nil {
		response.Error = v2GatewayErrorClass(g.actionError(action.Order, reviewersErr))
		return
	} else if principal := reviewers[action.Person]; principal != "" {
		for id, sibling := range mem.state.Assignments {
			if id == assignment.ID || sibling.SubjectDigest != assignment.SubjectDigest ||
				sibling.Retired != "" {
				continue
			}
			if sibling.Owner == action.Person {
				response.Error = v2GatewayErrorClass(errV2DecisionIneligible)
				return
			}
			for _, vote := range mem.state.Votes[sibling.ID] {
				if vote.Principal != "" && vote.Principal == principal {
					response.Error = v2GatewayErrorClass(errV2DecisionIneligible)
					return
				}
			}
		}
	}
	var (
		challenge chat.V2DecisionChallenge
		delivery  V2Delivery
		receipt   V2Receipt
		answerSet bool
	)
	switch assignment.Purpose {
	case chat.V2DecisionPackage:
		if action.Package == nil || action.Decision != nil {
			response.Error = "malformed"
			return
		}
		ev, eventErr := g.actionEvent(action, "pickup-package", v2ClosureIssue)
		if eventErr != nil {
			response.Error = v2GatewayErrorClass(eventErr)
			return
		}
		var issueReceipt V2Receipt
		challenge, issueReceipt, err = g.desk.V2IssuePackage(ctx, g.authority, action.Order, ev, assignment.ID, action.Person, *action.Package)
		receipt = issueReceipt
		answerSet = true
	case chat.V2DecisionScope, chat.V2DecisionCheckpoint, chat.V2DecisionDispute:
		if action.Decision == nil || action.Package != nil {
			response.Error = "malformed"
			return
		}
		ev, eventErr := g.actionEvent(action, "pickup-decision", v2DecisionIssue)
		if eventErr != nil {
			response.Error = v2GatewayErrorClass(eventErr)
			return
		}
		challenge, delivery, receipt, err = g.desk.V2Issue(ctx, g.authority, action.Order, ev, assignment.ID, action.Person, *action.Decision)
		answerSet = true
	default:
		response.Error = "malformed"
		return
	}
	if err != nil {
		response.Error = v2GatewayErrorClass(g.actionError(action.Order, err))
		return
	}
	fresh, loadErr := g.desk.v2DecisionLoad(action.Order)
	if loadErr != nil {
		response.Error = v2GatewayErrorClass(g.actionError(action.Order, loadErr))
		return
	}
	current := fresh.state.Assignments[assignment.ID]
	if delivery.ID == "" {
		delivery = fresh.state.Deliveries[current.Delivery]
	}
	presentation, presErr := g.desk.V2Presentation(action.Order, current.SubjectDigest)
	if presErr != nil {
		response.Error = v2GatewayErrorClass(g.actionError(action.Order, presErr))
		return
	}
	pickup := &V2GatewayPickupResult{
		Order: action.Order, Assignment: current, Presentation: presentation,
		Challenge: challenge, Delivery: delivery, Decision: action.Decision,
		Package: action.Package, RequiresConfirmation: true, Confirmed: false,
	}
	if !answerSet {
		response.Error = "malformed"
		return
	}
	response.OK, response.Pickup, response.Receipt = true, pickup, &receipt
}

func (g *V2Gateway) dispatchConfirm(response *V2GatewayResponse, ctx context.Context, action V2GatewayAction) {
	if action.Order == "" || action.Event == nil {
		response.Error = "malformed"
		return
	}
	event := *action.Event
	binding := event.Challenge.Binding
	if binding.OrderID != action.Order || binding.Project != g.desk.Project() {
		response.Error = v2GatewayErrorClass(errV2DecisionStale)
		return
	}
	if binding.Reviewer != action.Person {
		response.Error = v2GatewayErrorClass(errV2GatewayWrongPerson)
		return
	}
	if action.RequestID != event.Challenge.Nonce {
		response.Error = "malformed"
		return
	}
	confirmation := &V2GatewayConfirmation{Order: action.Order, Purpose: binding.Purpose, Assignment: binding.Assignment}
	switch binding.Purpose {
	case chat.V2DecisionPackage:
		if action.Package == nil || action.Decision != nil || action.Package.Verdict != event.Verdict {
			response.Error = v2GatewayErrorClass(errV2DecisionStale)
			return
		}
		outcome, err := g.desk.V2Dispose(ctx, g.authority, action.Order, V2PackageResponse{Event: event, Answer: *action.Package})
		if err != nil {
			response.Error = v2GatewayErrorClass(g.actionError(action.Order, err))
			return
		}
		confirmation.Package = &outcome
	case chat.V2DecisionScope, chat.V2DecisionCheckpoint, chat.V2DecisionDispute:
		if action.Decision == nil || action.Package != nil || action.Decision.Verdict != event.Verdict {
			response.Error = v2GatewayErrorClass(errV2DecisionStale)
			return
		}
		outcome, err := g.desk.V2Decide(ctx, g.authority, action.Order, V2DecisionResponse{Event: event, Answer: *action.Decision})
		if err != nil {
			response.Error = v2GatewayErrorClass(g.actionError(action.Order, err))
			return
		}
		confirmation.Decision = &outcome
	default:
		response.Error = v2GatewayErrorClass(errV2GatewayActionPurpose)
		return
	}
	response.OK, response.Confirmation = true, confirmation
}

func finishV2GatewayResponse(response V2GatewayResponse, result V2GatewayResult, view V2GatewayView, err error) V2GatewayResponse {
	if err != nil {
		response.Error = v2GatewayErrorClass(err)
		return response
	}
	response.OK = true
	if view.Order != "" {
		response.View = &view
	}
	if result.Order != "" {
		response.Result = &result
	}
	return response
}

// v2GatewayErrorClass maps a refusal to one stable class. The caller never
// learns which byte of a signed envelope failed.
func v2GatewayErrorClass(err error) string {
	switch {
	case errors.Is(err, errV2GatewayActionWrongKey):
		return "wrong-key"
	case errors.Is(err, errV2GatewayActionPurpose):
		return "wrong-purpose"
	case errors.Is(err, errV2GatewayActionStale):
		return "stale"
	case errors.Is(err, errV2GatewayActionExpired):
		return "expired"
	case errors.Is(err, errV2GatewayActionActor):
		return "unregistered"
	case errors.Is(err, errV2GatewayWrongPerson):
		return "wrong-person"
	case errors.Is(err, errV2GatewayClosed):
		return "closed"
	case errors.Is(err, errV2GatewayActionVersion), errors.Is(err, errV2GatewayActionMalformed):
		return "malformed"
	case errors.Is(err, errV2GatewayActionSignature):
		return "invalid-signature"
	case errors.Is(err, errV2DecisionIneligible):
		return "ineligible"
	case errors.Is(err, errV2DecisionUnavailable):
		return "unavailable"
	case errors.Is(err, errV2DecisionStale), errors.Is(err, errV2DecisionReload), errors.Is(err, errV2Stale), errors.Is(err, chat.ErrBindingMismatch):
		return "stale"
	case errors.Is(err, errV2DecisionExpired):
		return "expired"
	case errors.Is(err, errV2PackageClosed):
		return "closed"
	case errors.Is(err, errV2PackageEvidence):
		return "evidence-incomplete"
	case errors.Is(err, ErrOrderV2Trial):
		return "evidence-incomplete"
	case errors.Is(err, errV2DecisionUnrouted):
		return "unrouted"
	case errors.Is(err, chat.ErrUnverifiedTransport):
		return "wrong-key"
	case errors.Is(err, chat.ErrReadOnlyAssertion):
		return "read-only-assertion"
	case errors.Is(err, chat.ErrWrongPurpose), errors.Is(err, errV2GatewayWrongOperation):
		return "wrong-purpose"
	case errors.Is(err, chat.ErrWrongProject):
		return "wrong-project"
	case errors.Is(err, chat.ErrWrongTenant):
		return "wrong-tenant"
	case errors.Is(err, chat.ErrNonHumanActor):
		return "non-human"
	case errors.Is(err, chat.ErrInvalidSignature):
		return "invalid-signature"
	case errors.Is(err, chat.ErrStaleAction):
		return "stale"
	case errors.Is(err, chat.ErrExpiredCard):
		return "expired"
	case errors.Is(err, chat.ErrMalformedAction):
		return "malformed"
	case errors.Is(err, errV2GatewayUnregistered):
		return "unregistered"
	case errors.Is(err, errV2GatewayStaleRevision):
		return "stale-revision"
	case errors.Is(err, errV2GatewayUnknownParent):
		return "unknown-parent"
	case errors.Is(err, errV2GatewayUnknownCandidate), errors.Is(err, errV2GatewayCandidate):
		return "unknown-candidate"
	case errors.Is(err, errV2GatewayDrain):
		return "drain"
	case errors.Is(err, errV2GatewayOrdinary):
		return "not-ordinary-language"
	case errors.Is(err, errV2GatewayFrame):
		return "malformed"
	case errors.Is(err, errV2Conflict):
		return "conflict"
	case errors.Is(err, errV2Reconcile):
		return "reconcile"
	case errors.Is(err, os.ErrNotExist):
		return "not-found"
	default:
		return "refused"
	}
}

func writeV2GatewayFrame(w io.Writer, value any) error {
	return writeV2GatewayFrameLimit(w, value, v2GatewayFrameMax)
}

func writeV2GatewayResponseFrame(w io.Writer, value any) error {
	return writeV2GatewayFrameLimit(w, value, v2GatewayActionMaxResponse)
}

func writeV2GatewayFrameLimit(w io.Writer, value any, limit int) error {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) == 0 || len(raw) > limit {
		return errV2GatewayFrame
	}
	var head [4]byte
	binary.BigEndian.PutUint32(head[:], uint32(len(raw)))
	if _, err = w.Write(head[:]); err != nil {
		return err
	}
	if _, err = w.Write(raw); err != nil {
		return err
	}
	return nil
}

func readV2GatewayFrame(r io.Reader, value any) error {
	return readV2GatewayFrameLimit(r, value, v2GatewayFrameMax)
}

func readV2GatewayResponseFrame(r io.Reader, value any) error {
	return readV2GatewayFrameLimit(r, value, v2GatewayActionMaxResponse)
}

func readV2GatewayFrameLimit(r io.Reader, value any, limit int) error {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(head[:])
	if size == 0 || int64(size) > int64(limit) {
		return errV2GatewayFrame
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(r, raw); err != nil {
		return err
	}
	if err := decodeOrder(raw, value); err != nil {
		return errV2GatewayFrame
	}
	return nil
}

// CallV2Gateway performs one bounded request/response exchange. Each
// connection carries exactly one signed frame, so no bearer link or reusable
// session exists.
func CallV2Gateway(ctx context.Context, socket string, request V2GatewayRequest) (V2GatewayResponse, error) {
	var response V2GatewayResponse
	if !filepath.IsAbs(socket) {
		return response, errors.New("V2 gateway socket must be an absolute path")
	}
	ctx, cancel := context.WithTimeout(ctx, v2GatewayConnTimeout)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", socket)
	if err != nil {
		return response, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err = writeV2GatewayFrame(conn, request); err != nil {
		return response, err
	}
	if err = readV2GatewayResponseFrame(conn, &response); err != nil {
		return response, err
	}
	if response.Version != V2GatewayVersion {
		return response, errors.New("V2 gateway response version mismatch")
	}
	return response, nil
}

// SubmitV2Gateway sends one request envelope over the private socket.
func SubmitV2Gateway(ctx context.Context, socket string, intake chat.OrderIntake) (V2GatewayResult, error) {
	response, err := CallV2Gateway(ctx, socket, V2GatewayRequest{Version: V2GatewayVersion, Operation: V2GatewaySubmit, Intake: &intake})
	return v2GatewayResult(response, err)
}

// ContributeV2Gateway sends one contribution envelope over the private socket.
func ContributeV2Gateway(ctx context.Context, socket string, intake chat.OrderIntake) (V2GatewayResult, error) {
	response, err := CallV2Gateway(ctx, socket, V2GatewayRequest{Version: V2GatewayVersion, Operation: V2GatewayContribute, Intake: &intake})
	return v2GatewayResult(response, err)
}

// InspectV2Gateway sends one signed read assertion over the private socket.
func InspectV2Gateway(ctx context.Context, socket string, assertion chat.OrderReadAssertion) (V2GatewayView, error) {
	var view V2GatewayView
	response, err := CallV2Gateway(ctx, socket, V2GatewayRequest{Version: V2GatewayVersion, Operation: V2GatewayInspect, Read: &assertion})
	if err != nil {
		return view, err
	}
	if !response.OK {
		return view, &V2GatewayCallError{Class: response.Error}
	}
	if response.View == nil {
		return view, errV2GatewayFrame
	}
	return *response.View, nil
}

// TeamImportV2Gateway sends one signed team export over the private socket.
func TeamImportV2Gateway(ctx context.Context, socket, order string, data []byte) (V2GatewayResult, error) {
	response, err := CallV2Gateway(ctx, socket, V2GatewayRequest{Version: V2GatewayVersion, Operation: V2GatewayTeamImport, Order: order, TeamInput: data})
	return v2GatewayResult(response, err)
}

func v2GatewayResult(response V2GatewayResponse, err error) (V2GatewayResult, error) {
	var result V2GatewayResult
	if err != nil {
		return result, err
	}
	if !response.OK {
		return result, &V2GatewayCallError{Class: response.Error}
	}
	if response.Result == nil {
		return result, errV2GatewayFrame
	}
	return *response.Result, nil
}
