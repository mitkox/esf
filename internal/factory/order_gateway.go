package factory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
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
	tenant       string
	replayWindow time.Duration
	now          func() time.Time
}

// NewV2Gateway pins the purpose-bound keyring and the enrolled project facts.
// The desk must be able to sign: intake is a coordinator write.
func NewV2Gateway(desk *V2Desk, keys chat.OrderPurposeKeys) (*V2Gateway, error) {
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
		desk: desk, keys: keys, tenant: desk.policy.Approvals.Tenant,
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
	view = V2GatewayView{
		Version: V2GatewayVersion, Project: g.desk.Project(), Order: order.ID, Stage: order.Stage,
		Revision: order.Revision, Generation: order.Generation, Head: head, Updated: order.Updated,
		Person: member.Person, Role: role, Closed: v2ClosedStage(order.Stage),
		Contributions: len(order.Inputs),
		Reload:        a.Revision != order.Revision || a.Generation != order.Generation || a.Head != head,
	}
	if role != "reader" {
		if current, ok, err := order.CurrentCandidate(); err != nil {
			return view, err
		} else if ok {
			view.Candidate = &current
		}
	}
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
}

// V2GatewayResponse is one bounded response frame. Error carries only a
// stable class, never text, identity or a probe result.
type V2GatewayResponse struct {
	Version string           `json:"version"`
	OK      bool             `json:"ok"`
	Error   string           `json:"error,omitempty"`
	Result  *V2GatewayResult `json:"result,omitempty"`
	View    *V2GatewayView   `json:"view,omitempty"`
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
		writeV2GatewayFrame(conn, V2GatewayResponse{Version: V2GatewayVersion, Error: v2GatewayErrorClass(err)})
		return
	}
	response := g.dispatch(request)
	if err := writeV2GatewayFrame(conn, response); err != nil {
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
		if request.Intake == nil || request.Read != nil || len(request.TeamInput) != 0 {
			response.Error = "malformed"
			return response
		}
		result, err := g.Submit(*request.Intake)
		return finishV2GatewayResponse(response, result, V2GatewayView{}, err)
	case V2GatewayContribute:
		if request.Intake == nil || request.Read != nil || len(request.TeamInput) != 0 {
			response.Error = "malformed"
			return response
		}
		result, err := g.Contribute(*request.Intake)
		return finishV2GatewayResponse(response, result, V2GatewayView{}, err)
	case V2GatewayInspect:
		if request.Read == nil || request.Intake != nil || len(request.TeamInput) != 0 {
			response.Error = "malformed"
			return response
		}
		view, err := g.Inspect(*request.Read)
		return finishV2GatewayResponse(response, V2GatewayResult{}, view, err)
	case V2GatewayTeamImport:
		if request.Intake != nil || request.Read != nil || len(request.TeamInput) == 0 {
			response.Error = "malformed"
			return response
		}
		result, err := g.SubmitTeam(request.Order, request.TeamInput)
		return finishV2GatewayResponse(response, result, V2GatewayView{}, err)
	default:
		response.Error = "unknown-operation"
		return response
	}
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
	raw, err := json.Marshal(value)
	if err != nil || len(raw) == 0 || len(raw) > v2GatewayFrameMax {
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
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(head[:])
	if size == 0 || size > v2GatewayFrameMax {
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
	if err = readV2GatewayFrame(conn, &response); err != nil {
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
