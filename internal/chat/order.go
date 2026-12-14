package chat

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// OrderBinding fixes one reviewer's assignment and the content shown for
// confirmation. The coordinator derives it from the frozen order and policy.
type OrderBinding struct {
	OrderID        string `json:"order_id"`
	Stage          string `json:"stage"`
	Scope          string `json:"scope"`
	Revision       uint64 `json:"revision"`
	Generation     uint64 `json:"generation"`
	SubjectDigest  string `json:"subject_digest"`
	PolicyDigest   string `json:"policy_digest"`
	ContentDigest  string `json:"content_digest"`
	TenantID       string `json:"tenant_id"`
	ConversationID string `json:"conversation_id"`
	UserID         string `json:"user_id"`
	Reviewer       string `json:"reviewer"`
	Role           string `json:"role"`
}

// OrderChallenge is a factory-signed invitation to decide one exact subject.
type OrderChallenge struct {
	Version   int          `json:"version"`
	Binding   OrderBinding `json:"binding"`
	Nonce     string       `json:"nonce"`
	IssuedAt  time.Time    `json:"issued_at"`
	ExpiresAt time.Time    `json:"expires_at"`
	Signature string       `json:"signature,omitempty"`
}

// OrderEvent carries the Teams identity and decision observed independently
// by the trusted gateway. Only the gateway holds the event signing key.
type OrderEvent struct {
	Challenge      OrderChallenge `json:"challenge"`
	TenantID       string         `json:"tenant_id"`
	ConversationID string         `json:"conversation_id"`
	UserID         string         `json:"user_id"`
	AccountType    string         `json:"account_type"`
	Verdict        string         `json:"verdict"`
	MessageID      string         `json:"message_id"`
	ConfirmedAt    time.Time      `json:"confirmed_at"`
	Signature      string         `json:"signature,omitempty"`
}

var orderDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

var orderVerdicts = map[string][]string{
	"draft":  {"resolve"},
	"spec":   {"authorize", "revise", "decline"},
	"review": {"attest", "return", "reject"},
}

func (c OrderChallenge) validate() error {
	b := c.Binding
	lifetime := c.ExpiresAt.Sub(c.IssuedAt)
	switch {
	case c.Version != 1 || !validNonce(c.Nonce):
		return fmt.Errorf("%w: invalid challenge version or nonce", ErrMalformedAction)
	case c.IssuedAt.IsZero() || lifetime < MinCardExpiry || lifetime > MaxCardExpiry:
		return fmt.Errorf("%w: invalid challenge lifetime", ErrMalformedAction)
	case orderVerdicts[b.Stage] == nil || b.Revision == 0:
		return fmt.Errorf("%w: invalid order stage or revision", ErrMalformedAction)
	case !orderDigest.MatchString(b.SubjectDigest) || !orderDigest.MatchString(b.PolicyDigest) || !orderDigest.MatchString(b.ContentDigest):
		return fmt.Errorf("%w: invalid subject, policy or content digest", ErrMalformedAction)
	case !tenantIDPattern.MatchString(b.TenantID):
		return fmt.Errorf("%w: invalid Teams tenant", ErrMalformedAction)
	}
	for _, field := range []struct{ name, value string }{
		{"order_id", b.OrderID}, {"scope", b.Scope}, {"conversation_id", b.ConversationID},
		{"user_id", b.UserID}, {"reviewer", b.Reviewer}, {"role", b.Role},
	} {
		if !utf8.ValidString(field.value) || validateRequiredBindingValue(field.name, field.value) != nil {
			return fmt.Errorf("%w: invalid %s", ErrMalformedAction, field.name)
		}
	}
	return nil
}

// NewOrderChallenge issues a fresh nonce even for a renewal against the same
// frozen content. The coordinator must replace the prior nonce on renewal.
func NewOrderChallenge(binding OrderBinding, now time.Time, lifetime time.Duration, signer ed25519.PrivateKey) (OrderChallenge, error) {
	if len(signer) != ed25519.PrivateKeySize {
		return OrderChallenge{}, ErrInvalidSignature
	}
	nonce, err := randomNonce()
	if err != nil {
		return OrderChallenge{}, err
	}
	c := OrderChallenge{
		Version: 1, Binding: binding, Nonce: nonce,
		IssuedAt: now.UTC(), ExpiresAt: now.UTC().Add(lifetime),
	}
	if err := c.validate(); err != nil {
		return OrderChallenge{}, err
	}
	payload, err := c.payload()
	if err != nil {
		return OrderChallenge{}, err
	}
	c.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(signer, payload))
	return c, nil
}

func (c OrderChallenge) payload() ([]byte, error) {
	c.Signature = ""
	body, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	return append([]byte("esf.order.challenge.v1\n"), body...), nil
}

// OrderEventPayload returns the gateway signing bytes, including the complete
// factory signature. Both protocols use fixed JSON field order and UTC times.
func OrderEventPayload(event OrderEvent) ([]byte, error) {
	event.Signature = ""
	event.ConfirmedAt = event.ConfirmedAt.UTC()
	body, err := json.Marshal(event)
	if err != nil {
		return nil, err
	}
	return append([]byte("esf.order.event.v1\n"), body...), nil
}

func validOrderSignature(key ed25519.PublicKey, payload []byte, signature string) bool {
	if len(key) != ed25519.PublicKeySize || len(signature) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return false
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(signature)
	return err == nil && ed25519.Verify(key, payload, sig)
}

// VerifyOrderEvent authenticates one provider fact against an outstanding
// challenge loaded independently by the caller. The coordinator must check
// the current account link, authority and subject, then claim the nonce
// atomically with the decision. Concurrent retries may all verify here.
func VerifyOrderEvent(event OrderEvent, expected OrderChallenge, issuer, gateway ed25519.PublicKey, now time.Time, replayWindow time.Duration) error {
	c := event.Challenge
	if c != expected {
		return ErrBindingMismatch
	}
	if err := c.validate(); err != nil {
		return err
	}
	payload, err := c.payload()
	if err != nil || !validOrderSignature(issuer, payload, c.Signature) {
		return ErrInvalidSignature
	}
	payload, err = OrderEventPayload(event)
	if err != nil || issuer.Equal(gateway) || !validOrderSignature(gateway, payload, event.Signature) {
		return ErrUnverifiedTransport
	}
	switch {
	case event.TenantID != c.Binding.TenantID:
		return ErrWrongTenant
	case event.AccountType != AccountTypeUser:
		return ErrNonHumanActor
	case event.UserID != c.Binding.UserID || event.ConversationID != c.Binding.ConversationID:
		return ErrBindingMismatch
	case !utf8.ValidString(event.MessageID) || validateRequiredBindingValue("message_id", event.MessageID) != nil:
		return fmt.Errorf("%w: invalid Teams message ID", ErrMalformedAction)
	case !slices.Contains(orderVerdicts[c.Binding.Stage], event.Verdict):
		return fmt.Errorf("%w: verdict not available at this stage", ErrMalformedAction)
	case !now.Before(c.ExpiresAt):
		return ErrExpiredCard
	case replayWindow < MinReplayWindow || replayWindow > MaxReplayWindow:
		return fmt.Errorf("%w: invalid replay window", ErrMalformedAction)
	case event.ConfirmedAt.Before(c.IssuedAt) || event.ConfirmedAt.After(now) || now.Sub(c.IssuedAt) > replayWindow:
		return ErrStaleAction
	}
	return nil
}

// V2 team-order intake. The operator gateway that observed a human action
// signs one envelope per action. The coordinator pins one public key per
// purpose, so a read assertion or an envelope for another purpose can never
// authorize a command. Text is untrusted data: it is bounded here, never
// interpreted as instructions and never echoed in an error.
const (
	// OrderIntakeVersion pins the signed request/contribution envelope.
	OrderIntakeVersion = "esf/order/intake/v2"
	// OrderReadVersion pins the signed, short-lived read assertion.
	OrderReadVersion = "esf/order/read/v2"

	orderIntakeDomain = "esf.order.intake.v2\x00"
	orderReadDomain   = "esf.order.read.v2\n"

	// MaxOrderIntakeText bounds one human message. Larger text is refused
	// before the coordinator reads it as content.
	MaxOrderIntakeText = 8 << 10
	// MaxOrderIntakeBytes bounds the encoded envelope, including attribution.
	MaxOrderIntakeBytes = 64 << 10
	// MaxOrderReadLifetime keeps a private read assertion short lived.
	MaxOrderReadLifetime = time.Hour
)

// V2 intake refusals. Callers classify them with errors.Is; every message is
// fixed text and never carries the submitted content.
var (
	ErrWrongPurpose      = errors.New("chat: signed action purpose does not match the requested operation")
	ErrWrongProject      = errors.New("chat: signed action names a different project")
	ErrReadOnlyAssertion = errors.New("chat: read assertion cannot carry a command")
)

// OrderPurpose is the purpose a gateway key is pinned for. It is part of the
// signed bytes, so a purpose cannot be changed without invalidating the
// signature.
type OrderPurpose string

const (
	// OrderPurposeRequest starts one new V2 order from ordinary language.
	OrderPurposeRequest OrderPurpose = "request"
	// OrderPurposeContribute adds feedback to an existing V2 order.
	OrderPurposeContribute OrderPurpose = "contribute"
	// OrderPurposeInspect authorizes one private read and nothing else.
	OrderPurposeInspect OrderPurpose = "inspect"
)

// OrderPurposeKeys maps a pinned purpose to the only gateway key allowed to
// assert it. A key registered for one purpose cannot authorize another.
type OrderPurposeKeys map[OrderPurpose]ed25519.PublicKey

// OrderIntake is one authenticated human action addressed to the project. The
// gateway derives the person, team and sponsor aliases from the provider
// activity it verified; the coordinator maps them onto the enrolled project
// before accepting anything.
type OrderIntake struct {
	Version         string       `json:"version"`
	Purpose         OrderPurpose `json:"purpose"`
	Project         string       `json:"project"`
	TenantID        string       `json:"tenant_id"`
	Person          string       `json:"person"`
	TeamsUserID     string       `json:"teams_user_id"`
	AccountType     string       `json:"account_type"`
	ConversationID  string       `json:"conversation_id"`
	Team            string       `json:"team,omitempty"`
	Sponsor         string       `json:"sponsor,omitempty"`
	Order           string       `json:"order,omitempty"`
	Parent          string       `json:"parent,omitempty"`
	Revision        uint64       `json:"revision,omitempty"`
	CandidateDigest string       `json:"candidate_digest,omitempty"`
	Generation      uint64       `json:"generation,omitempty"`
	RequestID       string       `json:"request_id"`
	MessageID       string       `json:"message_id"`
	Text            string       `json:"text"`
	IssuedAt        time.Time    `json:"issued_at"`
	Digest          string       `json:"digest,omitempty"`
	Signature       string       `json:"signature,omitempty"`
}

// orderIntakeContent is the fixed projection covered by the content digest.
// Empty fields stay present so a missing value can never be confused with an
// omitted one.
type orderIntakeContent struct {
	Version         string
	Purpose         OrderPurpose
	Project         string
	TenantID        string
	Person          string
	TeamsUserID     string
	AccountType     string
	ConversationID  string
	Team            string
	Sponsor         string
	Order           string
	Parent          string
	Revision        uint64
	CandidateDigest string
	Generation      uint64
	RequestID       string
	MessageID       string
	Text            string
	IssuedAt        time.Time
}

func (in OrderIntake) content() orderIntakeContent {
	return orderIntakeContent{
		Version: in.Version, Purpose: in.Purpose, Project: in.Project, TenantID: in.TenantID,
		Person: in.Person, TeamsUserID: in.TeamsUserID, AccountType: in.AccountType,
		ConversationID: in.ConversationID,
		Team:           in.Team, Sponsor: in.Sponsor, Order: in.Order, Parent: in.Parent,
		Revision: in.Revision, CandidateDigest: in.CandidateDigest, Generation: in.Generation,
		RequestID: in.RequestID, MessageID: in.MessageID, Text: in.Text, IssuedAt: in.IssuedAt.UTC(),
	}
}

// ContentDigest returns the canonical SHA-256 digest of every authority-bearing
// envelope field. The gateway and the coordinator compute it independently.
func (in OrderIntake) ContentDigest() (string, error) {
	raw, err := json.Marshal(in.content())
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func orderIntakePayload(digest string) []byte {
	return []byte(orderIntakeDomain + digest)
}

// SignOrderIntake seals an envelope. Only the operator gateway holds the
// private key; the coordinator pins the matching public key by purpose.
func SignOrderIntake(in *OrderIntake, key ed25519.PrivateKey) error {
	if in == nil || len(key) != ed25519.PrivateKeySize {
		return ErrInvalidSignature
	}
	digest, err := in.ContentDigest()
	if err != nil {
		return err
	}
	in.Digest = digest
	in.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, orderIntakePayload(digest)))
	return nil
}

// VerifyOrderIntake authenticates one gateway envelope against the purpose-
// bound keyring and the enrolled project facts. It proves the gateway signed
// those bytes; the caller still maps the person, team and sponsor onto the
// current policy and never treats text as a command.
func VerifyOrderIntake(in OrderIntake, keys OrderPurposeKeys, project, tenant string, now time.Time, replayWindow time.Duration) error {
	if in.Version != OrderIntakeVersion {
		return fmt.Errorf("%w: unsupported intake envelope version", ErrMalformedAction)
	}
	switch in.Purpose {
	case OrderPurposeRequest, OrderPurposeContribute:
	case OrderPurposeInspect:
		return fmt.Errorf("%w: a read assertion cannot command intake", ErrReadOnlyAssertion)
	default:
		return fmt.Errorf("%w: signed purpose is not an intake command", ErrWrongPurpose)
	}
	key, ok := keys[in.Purpose]
	if !ok || len(key) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: no gateway key pinned for this purpose", ErrWrongPurpose)
	}
	// Authenticate the exact bytes before any semantic field is interpreted,
	// so an unsigned envelope cannot probe project or tenant facts.
	want, err := in.ContentDigest()
	if err != nil || want != in.Digest {
		return ErrInvalidSignature
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(in.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(key, orderIntakePayload(in.Digest), sig) {
		return ErrInvalidSignature
	}
	if project == "" || in.Project != project {
		return fmt.Errorf("%w: envelope names a different project", ErrWrongProject)
	}
	if !tenantIDPattern.MatchString(in.TenantID) || in.TenantID != tenant {
		return ErrWrongTenant
	}
	if in.AccountType != AccountTypeUser {
		return ErrNonHumanActor
	}
	if err := validateRequiredBindingValue("person", in.Person); err != nil {
		return fmt.Errorf("%w: %v", ErrMalformedAction, err)
	}
	for _, field := range []struct{ name, value string }{
		{"teams_user_id", in.TeamsUserID}, {"conversation_id", in.ConversationID},
		{"request_id", in.RequestID}, {"message_id", in.MessageID},
	} {
		if err := validateRequiredBindingValue(field.name, field.value); err != nil {
			return fmt.Errorf("%w: %v", ErrMalformedAction, err)
		}
	}
	for _, field := range []struct{ name, value string }{
		{"team", in.Team}, {"sponsor", in.Sponsor}, {"order", in.Order}, {"parent", in.Parent},
	} {
		if err := validateOptionalBindingValue(field.name, field.value); err != nil {
			return fmt.Errorf("%w: %v", ErrMalformedAction, err)
		}
	}
	if strings.TrimSpace(in.Text) == "" || len(in.Text) > MaxOrderIntakeText || !utf8.ValidString(in.Text) || strings.ContainsRune(in.Text, 0) {
		return fmt.Errorf("%w: text must be non-empty, valid UTF-8 and at most %d bytes", ErrMalformedAction, MaxOrderIntakeText)
	}
	if in.IssuedAt.IsZero() {
		return fmt.Errorf("%w: issued_at is required", ErrMalformedAction)
	}
	if replayWindow < MinReplayWindow || replayWindow > MaxReplayWindow {
		return fmt.Errorf("%w: invalid replay window", ErrMalformedAction)
	}
	if in.IssuedAt.After(now) || now.Sub(in.IssuedAt) > replayWindow {
		return ErrStaleAction
	}
	switch in.Purpose {
	case OrderPurposeRequest:
		if in.Order != "" || in.Parent != "" || in.Revision != 0 || in.CandidateDigest != "" || in.Generation != 0 {
			return fmt.Errorf("%w: a new request carries no order binding", ErrMalformedAction)
		}
	case OrderPurposeContribute:
		if in.Order == "" {
			return fmt.Errorf("%w: a contribution needs its order", ErrMalformedAction)
		}
		if in.CandidateDigest != "" && !orderDigest.MatchString(in.CandidateDigest) {
			return fmt.Errorf("%w: invalid candidate digest", ErrMalformedAction)
		}
		if in.CandidateDigest == "" && in.Generation != 0 {
			return fmt.Errorf("%w: candidate generation needs a digest", ErrMalformedAction)
		}
	}
	return nil
}

// OrderReadAssertion is a separate short-lived assertion for one private read.
// It binds the person's current role, the exact order, revision and signed
// journal head, and it cannot carry a command.
type OrderReadAssertion struct {
	Version        string       `json:"version"`
	Purpose        OrderPurpose `json:"purpose"`
	Project        string       `json:"project"`
	TenantID       string       `json:"tenant_id"`
	Person         string       `json:"person"`
	TeamsUserID    string       `json:"teams_user_id"`
	ConversationID string       `json:"conversation_id"`
	Team           string       `json:"team,omitempty"`
	Role           string       `json:"role"`
	Order          string       `json:"order"`
	Revision       uint64       `json:"revision"`
	Generation     uint64       `json:"generation"`
	Head           string       `json:"head"`
	IssuedAt       time.Time    `json:"issued_at"`
	ExpiresAt      time.Time    `json:"expires_at"`
	Signature      string       `json:"signature,omitempty"`
}

type orderReadContent struct {
	Version        string
	Purpose        OrderPurpose
	Project        string
	TenantID       string
	Person         string
	TeamsUserID    string
	ConversationID string
	Team           string
	Role           string
	Order          string
	Revision       uint64
	Generation     uint64
	Head           string
	IssuedAt       time.Time
	ExpiresAt      time.Time
}

func (a OrderReadAssertion) content() orderReadContent {
	return orderReadContent{
		Version: a.Version, Purpose: a.Purpose, Project: a.Project, TenantID: a.TenantID,
		Person: a.Person, TeamsUserID: a.TeamsUserID, ConversationID: a.ConversationID,
		Team: a.Team, Role: a.Role, Order: a.Order, Revision: a.Revision, Generation: a.Generation,
		Head: a.Head, IssuedAt: a.IssuedAt.UTC(), ExpiresAt: a.ExpiresAt.UTC(),
	}
}

func (a OrderReadAssertion) payload() ([]byte, error) {
	raw, err := json.Marshal(a.content())
	if err != nil {
		return nil, err
	}
	return append([]byte(orderReadDomain), raw...), nil
}

// SignOrderReadAssertion seals one short-lived read assertion. The read key is
// distinct from the command keys pinned in the same policy.
func SignOrderReadAssertion(a *OrderReadAssertion, key ed25519.PrivateKey) error {
	if a == nil || len(key) != ed25519.PrivateKeySize {
		return ErrInvalidSignature
	}
	payload, err := a.payload()
	if err != nil {
		return err
	}
	a.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, payload))
	return nil
}

// VerifyOrderReadAssertion authenticates a private read assertion. It proves
// the operator gateway issued exactly this read; it does not grant a command.
func VerifyOrderReadAssertion(a OrderReadAssertion, keys OrderPurposeKeys, project, tenant string, now time.Time, replayWindow time.Duration) error {
	if a.Version != OrderReadVersion {
		return fmt.Errorf("%w: unsupported read assertion version", ErrMalformedAction)
	}
	if a.Purpose != OrderPurposeInspect {
		return fmt.Errorf("%w: a command cannot be used as a read assertion", ErrWrongPurpose)
	}
	key, ok := keys[OrderPurposeInspect]
	if !ok || len(key) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: no read key pinned for inspection", ErrWrongPurpose)
	}
	payload, err := a.payload()
	if err != nil || len(a.Signature) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return ErrInvalidSignature
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(a.Signature)
	if err != nil || !ed25519.Verify(key, payload, sig) {
		return ErrInvalidSignature
	}
	if project == "" || a.Project != project {
		return fmt.Errorf("%w: assertion names a different project", ErrWrongProject)
	}
	if !tenantIDPattern.MatchString(a.TenantID) || a.TenantID != tenant {
		return ErrWrongTenant
	}
	for _, field := range []struct{ name, value string }{
		{"person", a.Person}, {"teams_user_id", a.TeamsUserID}, {"conversation_id", a.ConversationID},
		{"role", a.Role}, {"order", a.Order},
	} {
		if err := validateRequiredBindingValue(field.name, field.value); err != nil {
			return fmt.Errorf("%w: %v", ErrMalformedAction, err)
		}
	}
	if err := validateOptionalBindingValue("team", a.Team); err != nil {
		return fmt.Errorf("%w: %v", ErrMalformedAction, err)
	}
	if !orderDigest.MatchString(a.Head) {
		return fmt.Errorf("%w: invalid signed head digest", ErrMalformedAction)
	}
	if a.IssuedAt.IsZero() || a.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: assertion times are required", ErrMalformedAction)
	}
	lifetime := a.ExpiresAt.Sub(a.IssuedAt)
	if lifetime < MinCardExpiry || lifetime > MaxOrderReadLifetime {
		return fmt.Errorf("%w: assertion lifetime is outside the allowed window", ErrMalformedAction)
	}
	if replayWindow < MinReplayWindow || replayWindow > MaxReplayWindow {
		return fmt.Errorf("%w: invalid replay window", ErrMalformedAction)
	}
	if now.Before(a.IssuedAt) || now.Sub(a.IssuedAt) > replayWindow {
		return ErrStaleAction
	}
	if !now.Before(a.ExpiresAt) {
		return ErrExpiredCard
	}
	return nil
}

// ── V2 decision exchange ────────────────────────────────────────────────────
//
// A V2 decision binds the purpose, assigned person and role, exact subject,
// frozen answer, policy, scope revision, generation, nonce and deadline. The
// factory signs the invitation; the operator gateway signs the human event it
// observed. Both signatures are checked against keys pinned for this purpose,
// and the coordinator still rechecks eligibility at issue and at every counted
// vote. A read assertion never authorizes a decision.
const (
	// OrderDecisionV2Version pins the V2 decision challenge version.
	OrderDecisionV2Version = 2

	orderDecisionV2ChallengeDomain = "esf.order.decision.challenge.v2\n"
	orderDecisionV2EventDomain     = "esf.order.decision.event.v2\n"
)

// V2DecisionPurpose is the exact kind of action an invitation authorizes. It is
// covered by both signatures, so an invitation for one purpose can never decide
// another.
type V2DecisionPurpose string

const (
	// V2DecisionScope authorizes or declines a frozen scope revision.
	V2DecisionScope V2DecisionPurpose = "scope"
	// V2DecisionCheckpoint approves a sample or requests a specific correction.
	V2DecisionCheckpoint V2DecisionPurpose = "checkpoint"
	// V2DecisionDispute settles one competing interpretation.
	V2DecisionDispute V2DecisionPurpose = "dispute"
	// V2DecisionPackage decides one sealed candidate: accept it, return it with
	// a concrete correction, or reject it. Acceptance needs every assigned
	// judgment, trial receipt and accessible proof; a return needs a specific
	// correction; a rejection closes the candidate without success.
	V2DecisionPackage V2DecisionPurpose = "package"
)

var v2DecisionVerdicts = map[V2DecisionPurpose][]string{
	V2DecisionScope:      {"authorize", "revise", "decline"},
	V2DecisionCheckpoint: {"approve", "correct"},
	V2DecisionDispute:    {"uphold", "change"},
	V2DecisionPackage:    {"accept", "return", "reject"},
}

// VerdictAllowed reports whether one verdict belongs to this decision purpose.
func (p V2DecisionPurpose) VerdictAllowed(verdict string) bool {
	return slices.Contains(v2DecisionVerdicts[p], verdict)
}

// V2DecisionBinding fixes one assigned person, the exact subject and the exact
// frozen answer of a V2 decision. Revision is the order revision at which the
// subject was frozen; it is not the current order revision.
type V2DecisionBinding struct {
	Version        int               `json:"version"`
	Project        string            `json:"project"`
	OrderID        string            `json:"order_id"`
	Purpose        V2DecisionPurpose `json:"purpose"`
	Assignment     string            `json:"assignment"`
	Reviewer       string            `json:"reviewer"`
	Role           string            `json:"role"`
	TenantID       string            `json:"tenant_id"`
	ConversationID string            `json:"conversation_id"`
	UserID         string            `json:"user_id"`
	PolicyDigest   string            `json:"policy_digest"`
	ScopeRevision  uint64            `json:"scope_revision"`
	ScopeDigest    string            `json:"scope_digest"`
	Generation     uint64            `json:"generation"`
	SubjectDigest  string            `json:"subject_digest"`
	AnswerDigest   string            `json:"answer_digest"`
	DetailDigest   string            `json:"detail_digest"`
}

// V2DecisionChallenge is a factory-signed invitation to decide one exact V2
// subject with one frozen answer. A lost challenge is reissued; it is never
// extended.
type V2DecisionChallenge struct {
	Version   int               `json:"version"`
	Binding   V2DecisionBinding `json:"binding"`
	Nonce     string            `json:"nonce"`
	IssuedAt  time.Time         `json:"issued_at"`
	Deadline  time.Time         `json:"deadline"`
	Signature string            `json:"signature,omitempty"`
}

func (c V2DecisionChallenge) validate() error {
	b := c.Binding
	lifetime := c.Deadline.Sub(c.IssuedAt)
	switch {
	case c.Version != OrderDecisionV2Version || !validNonce(c.Nonce):
		return fmt.Errorf("%w: invalid V2 challenge version or nonce", ErrMalformedAction)
	case c.IssuedAt.IsZero() || lifetime < MinCardExpiry || lifetime > MaxCardExpiry:
		return fmt.Errorf("%w: invalid V2 challenge deadline", ErrMalformedAction)
	case b.Version != OrderDecisionV2Version || v2DecisionVerdicts[b.Purpose] == nil || b.ScopeRevision == 0:
		return fmt.Errorf("%w: invalid V2 decision purpose or scope revision", ErrMalformedAction)
	case !orderDigest.MatchString(b.PolicyDigest) || !orderDigest.MatchString(b.ScopeDigest) || !orderDigest.MatchString(b.SubjectDigest) || !orderDigest.MatchString(b.AnswerDigest) || !orderDigest.MatchString(b.DetailDigest):
		return fmt.Errorf("%w: invalid V2 decision digest", ErrMalformedAction)
	case !tenantIDPattern.MatchString(b.TenantID):
		return fmt.Errorf("%w: invalid Teams tenant", ErrMalformedAction)
	}
	for _, field := range []struct{ name, value string }{
		{"project", b.Project}, {"order_id", b.OrderID}, {"assignment", b.Assignment},
		{"reviewer", b.Reviewer}, {"role", b.Role}, {"conversation_id", b.ConversationID},
		{"user_id", b.UserID},
	} {
		if !utf8.ValidString(field.value) || validateRequiredBindingValue(field.name, field.value) != nil {
			return fmt.Errorf("%w: invalid %s", ErrMalformedAction, field.name)
		}
	}
	return nil
}

// NewV2DecisionChallenge signs one invitation with a fresh nonce. The caller
// supplies the exact deadline; a renewal must issue a new nonce and cannot
// extend an underlying grant.
func NewV2DecisionChallenge(binding V2DecisionBinding, now, deadline time.Time, signer ed25519.PrivateKey) (V2DecisionChallenge, error) {
	if len(signer) != ed25519.PrivateKeySize {
		return V2DecisionChallenge{}, ErrInvalidSignature
	}
	nonce, err := randomNonce()
	if err != nil {
		return V2DecisionChallenge{}, err
	}
	c := V2DecisionChallenge{
		Version: OrderDecisionV2Version, Binding: binding, Nonce: nonce,
		IssuedAt: now.UTC(), Deadline: deadline.UTC(),
	}
	if err = c.validate(); err != nil {
		return V2DecisionChallenge{}, err
	}
	payload, err := c.payload()
	if err != nil {
		return V2DecisionChallenge{}, err
	}
	c.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(signer, payload))
	return c, nil
}

func (c V2DecisionChallenge) payload() ([]byte, error) {
	c.Signature = ""
	body, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	return append([]byte(orderDecisionV2ChallengeDomain), body...), nil
}

// V2DecisionEvent carries the gateway-observed human verdict for one exact
// V2 challenge. The signed bytes include the complete factory challenge and its
// signature.
type V2DecisionEvent struct {
	Challenge      V2DecisionChallenge `json:"challenge"`
	TenantID       string              `json:"tenant_id"`
	ConversationID string              `json:"conversation_id"`
	UserID         string              `json:"user_id"`
	AccountType    string              `json:"account_type"`
	Verdict        string              `json:"verdict"`
	MessageID      string              `json:"message_id"`
	ConfirmedAt    time.Time           `json:"confirmed_at"`
	Signature      string              `json:"signature,omitempty"`
}

// V2DecisionEventPayload returns the gateway signing bytes for a V2 decision.
func V2DecisionEventPayload(event V2DecisionEvent) ([]byte, error) {
	event.Signature = ""
	event.ConfirmedAt = event.ConfirmedAt.UTC()
	body, err := json.Marshal(event)
	if err != nil {
		return nil, err
	}
	return append([]byte(orderDecisionV2EventDomain), body...), nil
}

// VerifyV2DecisionEvent authenticates one gateway event against the challenge
// the coordinator stored independently. It proves the gateway observed that
// verdict for that exact subject. The coordinator must still recheck the
// account link, role, current permissions, proof access and subject, then claim
// the nonce atomically with the decision.
func VerifyV2DecisionEvent(event V2DecisionEvent, expected V2DecisionChallenge, issuer, gateway ed25519.PublicKey, now time.Time, replayWindow time.Duration) error {
	c := event.Challenge
	if c != expected {
		return ErrBindingMismatch
	}
	if err := c.validate(); err != nil {
		return err
	}
	if len(issuer) != ed25519.PublicKeySize || len(gateway) != ed25519.PublicKeySize {
		return ErrInvalidSignature
	}
	payload, err := c.payload()
	if err != nil || !validOrderSignature(issuer, payload, c.Signature) {
		return ErrInvalidSignature
	}
	payload, err = V2DecisionEventPayload(event)
	if err != nil || issuer.Equal(gateway) || !validOrderSignature(gateway, payload, event.Signature) {
		return ErrUnverifiedTransport
	}
	switch {
	case event.TenantID != c.Binding.TenantID:
		return ErrWrongTenant
	case event.AccountType != AccountTypeUser:
		return ErrNonHumanActor
	case event.UserID != c.Binding.UserID || event.ConversationID != c.Binding.ConversationID:
		return ErrBindingMismatch
	case !utf8.ValidString(event.MessageID) || validateRequiredBindingValue("message_id", event.MessageID) != nil:
		return fmt.Errorf("%w: invalid Teams message ID", ErrMalformedAction)
	case !c.Binding.Purpose.VerdictAllowed(event.Verdict):
		return fmt.Errorf("%w: verdict not available for this decision purpose", ErrMalformedAction)
	case !now.Before(c.Deadline):
		return ErrExpiredCard
	case replayWindow < MinReplayWindow || replayWindow > MaxReplayWindow:
		return fmt.Errorf("%w: invalid replay window", ErrMalformedAction)
	case event.ConfirmedAt.Before(c.IssuedAt) || event.ConfirmedAt.After(now) || now.Sub(c.IssuedAt) > replayWindow:
		return ErrStaleAction
	}
	return nil
}
