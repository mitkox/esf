package factory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/spec"
)

type OrderRepository struct{ Source, Base, Slug string }
type OrderLimits struct {
	LifetimeSeconds, Parallel, Repairs, MaxAttempts  int
	MaxCostMicros, AttemptMicros, VerificationMicros int64
}
type OrderApprovals struct {
	GatewayKey []byte
	// DecisionKey is the optional gateway public key pinned for the V2 decision
	// purpose. When unset, V2 falls back to GatewayKey. The gateway's private
	// keys never enter ESF.
	DecisionKey []byte
	// ProofKey is the dedicated local proof service public key. New and lab V2
	// configurations require it with ProofKeyMode "dedicated"; the proof
	// service's private key never enters ESF.
	ProofKey []byte `json:"proof_key,omitempty"`
	// ProofKeyMode explicitly selects the proof verification key. "dedicated"
	// verifies acknowledgements with ProofKey; "legacy-read" is the explicit
	// compatibility path for old Teams-gateway deployments and falls back to
	// ReadPublicKey. An unset or invalid mode fails closed at proof time.
	ProofKeyMode                     string `json:"proof_key_mode,omitempty"`
	ProofSocket                      string
	Tenant, Conversation, ReviewPath string
	People                           map[string]OrderPerson
	Start, Final                     map[string]int
}

// UnmarshalJSON accepts both the documented snake_case names for the proof
// settings and the Go field names older JSON policy fixtures use. Unknown
// fields are still refused so a misspelled proof setting cannot silently fall
// back to the legacy read key.
func (a *OrderApprovals) UnmarshalJSON(raw []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	for _, pair := range [][2]string{{"ProofKey", "proof_key"}, {"ProofKeyMode", "proof_key_mode"}} {
		camel, snake := pair[0], pair[1]
		if value, ok := fields[camel]; ok {
			if _, duplicate := fields[snake]; duplicate {
				return errors.New("duplicate order approval proof field")
			}
			fields[snake] = value
			delete(fields, camel)
		}
	}
	normalized, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	type plain OrderApprovals
	var decoded plain
	decoder := json.NewDecoder(bytes.NewReader(normalized))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return err
	}
	*a = OrderApprovals(decoded)
	return nil
}

type OrderPerson struct {
	Teams, GitHub string
	Roles         []string
}
type OrderAuthority interface {
	ReadPermission(context.Context, forge.PermissionQuery) (forge.PermissionFact, error)
}
type OrderFeedback struct {
	ID, Text, Option, Check, Criterion, Item, ManualRole, Rubric string
}
type OrderAnswer struct {
	Question, Choice, Reason string
	Answers                  map[string]bool
	Feedback                 []OrderFeedback
}
type OrderVote struct {
	Event       chat.OrderEvent
	Content     OrderAnswer
	Facts       []forge.PermissionFact
	Checked     time.Time
	ProofAccess string
}
type ReviewWindow struct {
	Pending map[string]chat.OrderChallenge
	Votes   []OrderVote
}

// Collapse aliases across both providers before excluding every source's
// requester and sponsor. A missing author mapping makes the entire set unsafe.
func (cfg OrderApprovals) reviewers(s WorkOrder) map[string]string {
	links := map[string]string{}
	root := func(id string) string {
		for links[id] != "" {
			id = links[id]
		}
		return id
	}
	names := map[string]string{}
	for name, p := range cfg.People {
		if p.GitHub == "" || p.Teams == "" || name == "" || strings.TrimSpace(p.GitHub) != p.GitHub || strings.TrimSpace(p.Teams) != p.Teams || strings.TrimSpace(name) != name {
			continue
		}
		gh := "gh:" + strings.ToLower(p.GitHub)
		teams := "teams:" + strings.ToLower(p.Teams)
		if a, b := root(gh), root(teams); a != b {
			links[a] = b
		}
		names[name] = gh
	}
	excluded := map[string]bool{}
	for _, src := range s.Inputs {
		for _, id := range []string{src.Requester, src.Sponsor} {
			if names[id] == "" {
				return nil
			}
			excluded[root(names[id])] = true
		}
	}
	for name, gh := range names {
		id := root(gh)
		if excluded[id] {
			delete(names, name)
		} else {
			names[name] = id
		}
	}
	return names
}

func (d *OrderDesk) permission(ctx context.Context, a OrderAuthority, s WorkOrder, name, role string) ([]forge.PermissionFact, error) {
	person := d.policy.Approvals.People[name]
	if a == nil || d.policy.Approvals.reviewers(s)[name] == "" || !slices.Contains(person.Roles, role) || len(d.policy.Repositories) == 0 {
		return nil, errors.New("unlinked or ineligible human")
	}
	risk := d.cfg.RiskPolicySnapshot(d.policy.RiskPolicy)
	minimum, err := forge.ParseRepositoryPermission(d.cfg.ForgeConnector.GitHub.RepositoryPermission)
	if err != nil || risk.failClosedReason() != "" {
		return nil, errors.New("invalid work order permission policy")
	}
	for _, floor := range []string{forge.PermissionWrite, risk.Policy.RequiredPermission} {
		if !forge.MeetsRepositoryPermission(minimum, floor) {
			minimum = floor
		}
	}
	var facts []forge.PermissionFact
	for _, id := range slices.Sorted(maps.Keys(d.policy.Repositories)) {
		repo := d.policy.Repositories[id]
		fact, err := a.ReadPermission(ctx, forge.PermissionQuery{Repository: repo.Slug, Actor: person.GitHub, MinimumPermission: minimum})
		if err != nil || !fact.Verified || !fact.MeetsRequirement || fact.AccountType != "User" || fact.Repository != repo.Slug || fact.Provider != forge.ProviderGitHub || !strings.EqualFold(fact.Actor, person.GitHub) || !forge.MeetsRepositoryPermission(fact.Permission, minimum) {
			return nil, errors.New("current human permission not established")
		}
		facts = append(facts, fact)
	}
	return facts, nil
}

func (d *OrderDesk) decisionSubject(s WorkOrder) (stage, subject string, roles map[string]int, err error) {
	switch s.Stage {
	case "Draft":
		if len(s.Draft.Questions) > 0 {
			return "draft", orderSubject(s), d.policy.Approvals.Start, nil
		}
	case "SpecReview":
		return "spec", s.Scope.Digest, d.policy.Approvals.Start, nil
	case "ArtifactReady":
		return "review", s.Candidate.Digest, d.policy.Approvals.Final, nil
	}
	return "", "", nil, errors.New("no actionable review")
}

func (d *OrderDesk) reviewable(s WorkOrder) error {
	if err := d.reviewPolicy(s); err != nil {
		return err
	}
	if s.Stage == "ArtifactReady" {
		return d.verifyCandidate(s)
	}
	return nil
}
func (d *OrderDesk) reviewPolicy(s WorkOrder) error {
	if d.cfg.Orders.Mode != "protected" {
		return errors.New("protected work disabled")
	}
	if err := d.validateInputs(s, time.Now()); err != nil {
		return err
	}
	risk := d.cfg.RiskPolicySnapshot(d.policy.RiskPolicy)
	if risk.failClosedReason() != "" || s.Stage != "Draft" && s.RiskDigest != risk.Digest {
		return errors.New("unavailable or changed work order risk policy")
	}
	if s.Stage != "Draft" {
		if _, err := d.approvalFloor(risk); err != nil {
			return err
		}
	}
	if err := d.checkEnrollment(s); err != nil {
		return err
	}
	if s.Stage == "ArtifactReady" && !time.Now().Before(s.Expires) {
		return errors.New("grant expired")
	}
	return nil
}

// Issue records a separate action per actor and role. Renewals replace the
// prior challenge atomically without changing the subject.
func (d *OrderDesk) Issue(ctx context.Context, a OrderAuthority, id, reviewer, role string, answer OrderAnswer) (chat.OrderChallenge, error) {
	var s WorkOrder
	var empty chat.OrderChallenge
	seq, err := d.journal.load(id, &s)
	if err != nil {
		return empty, err
	}
	if err = d.reviewable(s); err != nil {
		return empty, err
	}
	stage, subject, roles, err := d.decisionSubject(s)
	if err != nil || roles[role] < 1 {
		return empty, errors.New("review role not requested")
	}
	if stage == "draft" {
		if _, err = d.resolution(s, reviewer, answer); err != nil {
			return empty, err
		}
	}
	if _, err = d.permission(ctx, a, s, reviewer, role); err != nil {
		return empty, err
	}
	if _, err = d.proofAccess(ctx, a, s, reviewer, role); err != nil {
		return empty, err
	}
	cfg := d.policy.Approvals
	person := cfg.People[reviewer]
	b := chat.OrderBinding{OrderID: id, Scope: s.Project, Stage: stage, Revision: s.Revision, Generation: s.Generation, SubjectDigest: subject, ContentDigest: digestOf(answer), PolicyDigest: s.Policy, TenantID: cfg.Tenant, ConversationID: cfg.Conversation, UserID: person.Teams, Reviewer: reviewer, Role: role}
	c, err := chat.NewOrderChallenge(b, time.Now(), chat.DefaultCardExpiry, d.journal.key)
	if err != nil {
		return empty, err
	}
	if s.Review.Pending == nil {
		s.Review.Pending = map[string]chat.OrderChallenge{}
	}
	s.Review.Pending[digestOf([]string{reviewer, role})] = c
	s.Updated = c.IssuedAt
	if err = d.journal.append(id, seq, "issue:"+c.Nonce, s); err != nil {
		return empty, err
	}
	return c, nil
}

type OrderResponse struct {
	Event   chat.OrderEvent
	Content OrderAnswer
}

func (d *OrderDesk) Decide(ctx context.Context, a OrderAuthority, id string, res OrderResponse) (string, error) {
	var s WorkOrder
	seq, err := d.journal.load(id, &s)
	if err != nil {
		return "", err
	}
	if err = d.reviewable(s); err != nil {
		return "", err
	}
	stage, subject, roles, err := d.decisionSubject(s)
	if err != nil {
		return "", err
	}
	b := res.Event.Challenge.Binding
	index := digestOf([]string{b.Reviewer, b.Role})
	expected := s.Review.Pending[index]
	now := time.Now().UTC()
	cfg := d.policy.Approvals
	if err = chat.VerifyOrderEvent(res.Event, expected, d.journal.pub, ed25519.PublicKey(cfg.GatewayKey), now, chat.DefaultReplayWindow); err != nil {
		return "", err
	}
	if b.OrderID != id || b.Stage != stage || b.SubjectDigest != subject || b.PolicyDigest != s.Policy || b.ContentDigest != digestOf(res.Content) || b.Scope != s.Project || b.Revision != s.Revision || b.Generation != s.Generation || b.UserID != cfg.People[b.Reviewer].Teams || roles[b.Role] < 1 {
		return "", errors.New("stale or changed decision")
	}
	delete(s.Review.Pending, index)
	vote := OrderVote{Event: res.Event, Content: res.Content}
	// Quorum checks the new vote and all retained votes together.
	if res.Event.Verdict != "authorize" && res.Event.Verdict != "attest" {
		if err = d.checkVote(ctx, a, s, &vote); err != nil {
			return "", err
		}
	}
	s.Updated = now
	switch res.Event.Verdict {
	case "resolve":
		questionDigest, err := d.resolution(s, b.Reviewer, res.Content)
		if err != nil {
			return "", err
		}
		if s.Choices == nil {
			s.Choices = map[string]string{}
		}
		if s.ChoiceDigests == nil {
			s.ChoiceDigests = map[string]string{}
		}
		s.ChoiceDigests[res.Content.Question] = questionDigest
		s.Choices[res.Content.Question] = res.Content.Choice
		s.Draft.Questions = nil
	case "revise":
		s.resetDraft()
	case "decline":
		s.Stage = "Rejected"
	case "reject", "return":
		if err = d.disposition(&s, []OrderVote{vote}, res.Event.Verdict); err != nil {
			return "", err
		}
		for _, f := range vote.Content.Feedback {
			if check, ok := feedbackCheck(d.policy.Catalog.Checks, f); ok {
				if s.ReturnedChecks == nil {
					s.ReturnedChecks = map[string]returnedCheck{}
				}
				s.ReturnedChecks[f.ID] = check
			}
		}
	case "authorize", "attest":
		if len(vote.Content.Feedback) != 0 {
			return "", errors.New("corrections require return")
		}
		lifetime := d.cfg.RiskPolicySnapshot(d.policy.RiskPolicy).Policy.ApprovalLifetime.Std()
		s.Review.Votes = slices.DeleteFunc(s.Review.Votes, func(v OrderVote) bool {
			old := v.Event.Challenge
			return !v.current(now, lifetime) || old.Binding.Reviewer == b.Reviewer && old.Binding.Role == b.Role
		})
		s.Review.Votes = append(s.Review.Votes, vote)
		complete, err := d.quorum(ctx, a, &s, roles)
		if err != nil {
			return "", err
		}
		vote = s.Review.Votes[len(s.Review.Votes)-1]
		if complete {
			if stage == "spec" {
				if err = d.begin(&s); err != nil {
					return "", err
				}
			} else if err = d.disposition(&s, s.Review.Votes, "attest"); err != nil {
				return "", err
			}
		}
	default:
		return "", errors.New("unsupported work order action")
	}
	s.Audit = append(s.Audit, vote)
	if s.Stage != "SpecReview" && s.Stage != "ArtifactReady" {
		s.Review = ReviewWindow{}
	}
	if err = d.journal.append(id, seq, "decision:"+expected.Nonce, s); err != nil {
		return "", err
	}
	return s.Stage, nil
}

func (d *OrderDesk) checkVote(ctx context.Context, a OrderAuthority, s WorkOrder, vote *OrderVote) error {
	b := vote.Event.Challenge.Binding
	facts, err := d.permission(ctx, a, s, b.Reviewer, b.Role)
	if err != nil {
		return err
	}
	proof, err := d.proofAccess(ctx, a, s, b.Reviewer, b.Role)
	if err != nil {
		return err
	}
	vote.Facts, vote.ProofAccess, vote.Checked = facts, proof, time.Now().UTC()
	return nil
}

func (d *OrderDesk) quorum(ctx context.Context, a OrderAuthority, s *WorkOrder, roles map[string]int) (bool, error) {
	risk := d.cfg.RiskPolicySnapshot(d.policy.RiskPolicy)
	required, err := d.approvalFloor(risk)
	if err != nil {
		return false, err
	}
	lifetime := risk.Policy.ApprovalLifetime.Std()
	counts := map[string]int{}
	users := map[string]bool{}
	people := d.policy.Approvals.reviewers(*s)
	manual := map[string][]string{}
	if s.Stage == "ArtifactReady" {
		for _, o := range d.obligations(*s) {
			if o.ManualRole != "" {
				manual[o.ManualRole] = append(manual[o.ManualRole], o.ID)
			}
		}
	}
	for i, v := range s.Review.Votes {
		b := v.Event.Challenge.Binding
		principal := people[b.Reviewer]
		if principal == "" || users[principal] || !v.current(time.Now(), lifetime) {
			return false, errors.New("repeat voter or expired vote")
		}
		users[principal] = true
		if len(v.Content.Answers) != len(manual[b.Role]) {
			return false, errors.New("manual answers must exactly cover the reviewer's role")
		}
		for _, id := range manual[b.Role] {
			if !v.Content.Answers[id] {
				return false, errors.New("negative or missing judgment requires return or rejection")
			}
		}
		if err := d.checkVote(ctx, a, *s, &s.Review.Votes[i]); err != nil {
			return false, err
		}
		counts[b.Role]++
	}
	// Earlier votes and the underlying grant can expire during remote checks.
	now := time.Now()
	if s.Stage == "ArtifactReady" && !now.Before(s.Expires) {
		return false, errors.New("grant expired while checking votes")
	}
	for _, v := range s.Review.Votes {
		if !v.current(now, lifetime) {
			return false, errors.New("approval expired while checking votes")
		}
	}
	for role, n := range roles {
		if n < 1 {
			return false, fmt.Errorf("invalid quorum for %s", role)
		}
		if counts[role] < n {
			return false, nil
		}
	}
	return len(roles) > 0 && len(users) >= required, nil
}

func orderJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// ── V2 package disposition (U13/KTD2/KTD5/KTD9) ─────────────────────────────
//
// A package decision is a V2 decision purpose of its own: accept, return with
// one concrete correction, or reject. Acceptance needs every seat of the
// current quorum, every assigned positive manual judgment, one clean trial
// receipt per assignment, accessible proof and no unresolved impact. The first
// complete disposition for one candidate wins under KTD2's conditional write;
// every later action sees the recorded outcome and changes nothing.
//
// The closed unit also stores the exact signed scope, candidate, trial,
// disposition and checkpoint records by digest, so an offline export stays
// verifiable after the active candidate has cleared.

const (
	v2ClosureUnit   = "closure_v2"
	v2ClosureSchema = "esf/order/closure/v2"

	v2ClosureRecord = "closure_record"
	v2ClosureRoute  = "closure_route"
	v2ClosureIssue  = "closure_issue"
	v2ClosureDecide = "closure_decide"
	v2ClosurePoint  = "closure_checkpoint"

	v2ClosureMaxCandidates = 64
	v2ClosureMaxTrials     = 32
	v2ClosureMaxHandled    = 256
	v2ClosureMaxCorrection = 4096

	// v2PackagePurpose is the opaque human-event purpose recorded in the
	// signed disposition. It never grants authority on its own.
	v2PackagePurpose = "package_review"
)

var (
	errV2PackageClosed   = errors.New("V2 candidate is already closed")
	errV2PackageEvidence = errors.New("V2 candidate evidence is incomplete")
)

// ErrV2DecisionStale and ErrV2DecisionReload expose the V2 decision write
// classes to CLI and gateway callers. A decision that exhausted its bounded
// reload attempts is reported as stale, never as an unclassified refusal.
var (
	ErrV2DecisionStale  = errV2DecisionStale
	ErrV2DecisionReload = errV2DecisionReload
)

// IsV2DecisionStale reports whether err belongs to the V2 decision
// stale/contention class. Contention that exhausted its bounded reloads maps to
// the stale exit class; an unavailable authority or a closed subject remains
// distinct.
func IsV2DecisionStale(err error) bool {
	return errors.Is(err, errV2DecisionStale) || errors.Is(err, errV2DecisionReload) || errors.Is(err, errV2Stale)
}

// v2DisposeRetryable reports whether a package decision write should reload the
// head and revalidate instead of denying the action.
func v2DisposeRetryable(err error) bool {
	return errors.Is(err, errV2DecisionStale) || errors.Is(err, errV2PackageClosed) ||
		errors.Is(err, errV2DecisionReload) || errors.Is(err, errV2Stale)
}

// V2PackageAnswer is the frozen package-review answer. A return names the
// failed obligation and the concrete correction; an acceptance covers exactly
// the manual judgments assigned to the reviewer's role and every one is
// positive; a rejection closes the candidate with an optional reason.
type V2PackageAnswer struct {
	Verdict    string          `json:"verdict"`
	Criterion  string          `json:"criterion,omitempty"`
	Correction string          `json:"correction,omitempty"`
	Reason     string          `json:"reason,omitempty"`
	Answers    map[string]bool `json:"answers,omitempty"`
}

// AnswerIDs returns the sorted manual judgment identifiers answered.
func (a V2PackageAnswer) AnswerIDs() []string {
	ids := make([]string, 0, len(a.Answers))
	for id := range a.Answers {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func (a V2PackageAnswer) validate(manual []string) error {
	if len(a.Reason) > 1024 || len(a.Correction) > v2ClosureMaxCorrection {
		return errors.New("V2 package answer exceeds its bounds")
	}
	switch a.Verdict {
	case "accept":
		if a.Criterion != "" || a.Correction != "" || a.Reason != "" {
			return errors.New("an acceptance carries no correction or rejection reason")
		}
		if len(a.Answers) != len(manual) {
			return errors.New("acceptance must answer exactly the reviewer's assigned judgments")
		}
		for _, id := range manual {
			if !a.Answers[id] {
				return errors.New("a negative or missing judgment requires a return or rejection")
			}
		}
	case "return":
		if a.Criterion == "" || strings.TrimSpace(a.Correction) == "" {
			return errors.New("a return needs a failed obligation and a concrete correction")
		}
		if len(a.Answers) != 0 || a.Reason != "" {
			return errors.New("a return carries only its correction")
		}
	case "reject":
		if a.Criterion != "" || a.Correction != "" || len(a.Answers) != 0 {
			return errors.New("a rejection carries no replacement conditions")
		}
	default:
		return errors.New("unknown V2 package verdict")
	}
	return nil
}

// V2CandidateEvidence is one durable, exportable candidate package. Every
// reference is a content-addressed blob, so a historical package and its
// receipts stay addressable after the active candidate changes.
type V2CandidateEvidence struct {
	Candidate   string   `json:"candidate"`
	Scope       string   `json:"scope"`        // signed scope seal blob
	ScopeDigest string   `json:"scope_digest"` // scope seal digest
	Seal        string   `json:"seal"`         // signed candidate seal blob
	Generation  uint64   `json:"generation"`
	Revision    uint64   `json:"revision"`
	Trials      []string `json:"trials,omitempty"`      // signed trial seal blobs, assignment order
	Disposition string   `json:"disposition,omitempty"` // signed disposition seal blob
	Outcome     string   `json:"outcome,omitempty"`
	Checkpoint  string   `json:"checkpoint,omitempty"` // signed checkpoint seal blob
}

func (e V2CandidateEvidence) validate() error {
	if !evidenceDigestShapePattern.MatchString(e.Candidate) || !evidenceDigestShapePattern.MatchString(e.ScopeDigest) ||
		e.Scope == "" || e.Seal == "" || e.Generation == 0 || e.Revision == 0 || len(e.Trials) > v2ClosureMaxTrials {
		return errors.New("invalid V2 candidate evidence")
	}
	switch e.Outcome {
	case "", evidence.OrderV2OutcomeAccepted, evidence.OrderV2OutcomeReturned, evidence.OrderV2OutcomeRejected:
	default:
		return errors.New("unknown V2 candidate outcome")
	}
	if e.Outcome != "" && e.Disposition == "" {
		return errors.New("a closed V2 candidate needs its signed disposition")
	}
	return nil
}

// v2ClosureState is the durable U13 unit state. Candidates and the return
// chain stay addressable by digest; the sequence preserves publication order
// so an export reproduces the exact signed history.
type v2ClosureState struct {
	Schema     string                         `json:"schema"`
	Order      string                         `json:"order"`
	Candidates map[string]V2CandidateEvidence `json:"candidates,omitempty"`
	Sequence   []string                       `json:"sequence,omitempty"`
	Handled    map[string]v2PackageHandled    `json:"handled,omitempty"`
}

// v2PackageHandled makes a lost reply recoverable. Retrying the same signed
// event returns the recorded outcome without a second vote or disposition.
type v2PackageHandled struct {
	EventDigest string    `json:"event_digest"`
	Candidate   string    `json:"candidate"`
	Verdict     string    `json:"verdict"`
	Outcome     string    `json:"outcome"`
	Stage       string    `json:"stage"`
	Complete    bool      `json:"complete"`
	Pending     []string  `json:"pending,omitempty"`
	Counted     int       `json:"counted,omitempty"`
	Disposition string    `json:"disposition,omitempty"`
	Correction  string    `json:"correction,omitempty"`
	At          time.Time `json:"at"`
}

func v2ClosureStateFor(order *V2Order) (v2ClosureState, error) {
	state := v2ClosureState{Schema: v2ClosureSchema}
	if err := order.Unit(v2ClosureUnit, &state); err != nil && !errors.Is(err, os.ErrNotExist) {
		return v2ClosureState{}, err
	}
	if state.Schema != "" && state.Schema != v2ClosureSchema {
		return v2ClosureState{}, errors.New("unknown V2 closure state schema")
	}
	state.Schema = v2ClosureSchema
	state.Order = order.ID
	if state.Candidates == nil {
		state.Candidates = map[string]V2CandidateEvidence{}
	}
	if state.Handled == nil {
		state.Handled = map[string]v2PackageHandled{}
	}
	for digest, entry := range state.Candidates {
		if digest != entry.Candidate || entry.validate() != nil {
			return v2ClosureState{}, errors.New("invalid V2 candidate evidence record")
		}
	}
	return state, nil
}

func (s v2ClosureState) store(order *V2Order) error {
	if s.Schema != v2ClosureSchema || s.Order != order.ID || len(s.Candidates) > v2ClosureMaxCandidates || len(s.Handled) > v2ClosureMaxHandled {
		return errors.New("invalid V2 closure state")
	}
	return order.PutUnit(v2ClosureUnit, s)
}

// v2ClosureStoreSeal keeps one signed record addressable by its content digest.
func (d *V2Desk) v2ClosureStoreSeal(seal evidence.OrderSeal) (string, error) {
	raw, err := json.Marshal(seal)
	if err != nil {
		return "", err
	}
	return d.StoreBlob(raw)
}

func (d *V2Desk) v2ClosureLoadSeal(blob string) (evidence.OrderSeal, error) {
	raw, err := d.Blob(blob)
	if err != nil {
		return evidence.OrderSeal{}, err
	}
	var seal evidence.OrderSeal
	if err := decodeOrder(raw, &seal); err != nil || seal.IsZero() {
		return evidence.OrderSeal{}, errors.New("stored V2 seal is invalid")
	}
	return seal, nil
}

func (d *V2Desk) v2ClosureSeal(seal evidence.OrderSeal, kind string, out any) error {
	if err := evidence.VerifyOrderSeal(seal, kind, []ed25519.PublicKey{d.journal.pub}, out); err != nil {
		return err
	}
	return nil
}

// V2RecordCandidate records the exact signed scope and candidate of the
// published candidate. It proves every exported attachment is retrievable and
// unchanged before review can start, so a later export never invents evidence.
func (d *V2Desk) V2RecordCandidate(id string, scopeSeal, candidateSeal evidence.OrderSeal) (V2CandidateEvidence, error) {
	var out V2CandidateEvidence
	if d == nil || !d.Protected() || len(d.journal.key) != ed25519.PrivateKeySize {
		return out, errors.New("protected V2 mode and the coordinator key are required")
	}
	order, _, err := d.Load(id)
	if err != nil {
		return out, err
	}
	var scope evidence.OrderV2Scope
	if err = d.v2ClosureSeal(scopeSeal, evidence.OrderKindScopeV2, &scope); err != nil {
		return out, fmt.Errorf("%w: authorized scope does not verify: %v", errV2PackageEvidence, err)
	}
	var candidate evidence.OrderV2Candidate
	if err = d.v2ClosureSeal(candidateSeal, evidence.OrderKindCandidateV2, &candidate); err != nil {
		return out, fmt.Errorf("%w: sealed candidate does not verify: %v", errV2PackageEvidence, err)
	}
	current, ok, err := order.CurrentCandidate()
	if err != nil || !ok || current.Digest != candidateSeal.Digest || current.Generation != candidate.Generation ||
		scope.OrderID != id || candidate.OrderID != id || candidate.ScopeDigest != scopeSeal.Digest {
		return out, fmt.Errorf("%w: candidate is not the published review subject", errV2PackageEvidence)
	}
	for path, digest := range candidate.Manifest {
		data, blobErr := d.Blob(digest)
		if blobErr != nil || digestOfBytes(data) != digest {
			return out, fmt.Errorf("%w: attachment %q is missing or altered", errV2PackageEvidence, path)
		}
	}
	scopeBlob, err := d.v2ClosureStoreSeal(scopeSeal)
	if err != nil {
		return out, err
	}
	candidateBlob, err := d.v2ClosureStoreSeal(candidateSeal)
	if err != nil {
		return out, err
	}
	event := d.v2InternalEvent(v2ClosureRecord, candidateSeal.Digest+"\x00"+scopeSeal.Digest, map[string]string{"candidate": candidateSeal.Digest})
	_, err = d.Update(id, event, func(o *V2Order) (string, error) {
		head, ok, headErr := o.CurrentCandidate()
		if headErr != nil || !ok || head.Digest != candidateSeal.Digest || head.Generation != candidate.Generation {
			return "", errV2DecisionStale
		}
		state, stateErr := v2ClosureStateFor(o)
		if stateErr != nil {
			return "", stateErr
		}
		if stored, exists := state.Candidates[candidateSeal.Digest]; exists {
			if stored.Seal != candidateBlob || stored.Scope != scopeBlob {
				return "", errV2Conflict
			}
			out = stored
			return "candidate-evidence-recorded", nil
		}
		if len(state.Candidates) >= v2ClosureMaxCandidates {
			return "", errors.New("V2 candidate evidence exceeds the bound")
		}
		entry := V2CandidateEvidence{
			Candidate: candidateSeal.Digest, Scope: scopeBlob, ScopeDigest: scopeSeal.Digest,
			Seal: candidateBlob, Generation: candidate.Generation, Revision: scope.Revision,
		}
		state.Candidates[entry.Candidate] = entry
		state.Sequence = append(state.Sequence, entry.Candidate)
		out = entry
		return "candidate-evidence-recorded", state.store(o)
	})
	if err != nil {
		return V2CandidateEvidence{}, err
	}
	return out, nil
}

// V2PackageRoute is the routed package-review subject: one assignment per
// required seat, each with its own durable delivery.
type V2PackageRoute struct {
	SubjectDigest string           `json:"subject_digest"`
	DetailDigest  string           `json:"detail_digest"`
	ScopeRevision uint64           `json:"scope_revision"`
	Generation    uint64           `json:"generation"`
	Candidate     string           `json:"candidate"`
	Assignments   []V2Assignment   `json:"assignments"`
	Deliveries    []V2Delivery     `json:"deliveries"`
	Blocked       []V2RoutingBlock `json:"blocked,omitempty"`
	Receipt       V2Receipt        `json:"receipt"`
}

// v2PackageSubject binds the package packet to the exact candidate and the
// authorized scope revision, so a replacement can never reuse an invitation.
func v2PackageSubject(order V2Order, frozen spec.V2Frozen, candidate V2CandidateRef, scopeRevision uint64, packet *V2DecisionPresentation) string {
	body := struct {
		Purpose       chat.V2DecisionPurpose
		Order         string
		ScopeDigest   string
		ScopeRevision uint64
		Candidate     string
		Generation    uint64
		Packet        string
	}{chat.V2DecisionPackage, order.ID, frozen.Digest, scopeRevision, candidate.Digest, candidate.Generation, digestOf(packet)}
	return digestOf(body)
}

func v2PackageRebuild(mem v2DecisionMem, subject string, receipt V2Receipt) V2PackageRoute {
	route := V2PackageRoute{SubjectDigest: subject, Receipt: receipt}
	for _, assignment := range mem.state.Assignments {
		if assignment.SubjectDigest != subject || assignment.Purpose != chat.V2DecisionPackage {
			continue
		}
		route.Assignments = append(route.Assignments, assignment)
		route.DetailDigest, route.ScopeRevision, route.Generation = assignment.DetailDigest, assignment.ScopeRevision, assignment.Generation
		if assignment.Blocked != "" {
			route.Blocked = append(route.Blocked, V2RoutingBlock{Role: assignment.Role, Owner: assignment.Owner, Reason: assignment.Blocked})
			continue
		}
		if delivery, ok := mem.state.Deliveries[assignment.Delivery]; ok {
			route.Deliveries = append(route.Deliveries, delivery)
		}
	}
	slices.SortFunc(route.Assignments, func(a, b V2Assignment) int {
		if a.Role != b.Role {
			return strings.Compare(a.Role, b.Role)
		}
		return strings.Compare(a.ID, b.ID)
	})
	slices.SortFunc(route.Deliveries, func(a, b V2Delivery) int { return strings.Compare(a.ID, b.ID) })
	return route
}

// v2PackageCandidate returns the published candidate and its recorded
// evidence. Both must exist before a package review can be routed.
func (d *V2Desk) v2PackageCandidate(order V2Order) (V2CandidateRef, V2CandidateEvidence, v2ClosureState, error) {
	candidate, ok, err := order.CurrentCandidate()
	if err != nil || !ok {
		return V2CandidateRef{}, V2CandidateEvidence{}, v2ClosureState{}, fmt.Errorf("%w: the order has no published candidate", errV2PackageEvidence)
	}
	state, err := v2ClosureStateFor(&order)
	if err != nil {
		return V2CandidateRef{}, V2CandidateEvidence{}, v2ClosureState{}, err
	}
	record, ok := state.Candidates[candidate.Digest]
	if !ok || record.Generation != candidate.Generation {
		return V2CandidateRef{}, V2CandidateEvidence{}, v2ClosureState{}, fmt.Errorf("%w: the candidate evidence is not recorded", errV2PackageEvidence)
	}
	if record.Outcome != "" {
		return candidate, record, state, errV2PackageClosed
	}
	return candidate, record, state, nil
}

// V2RoutePackage maps the current candidate to the required review seats and
// records one delivery per seat. It never decides anything.
func (d *V2Desk) V2RoutePackage(ctx context.Context, a OrderAuthority, id string, ev V2Event) (V2PackageRoute, error) {
	var route V2PackageRoute
	if err := ev.Validate(); err != nil {
		return route, err
	}
	if ev.Action != v2ClosureRoute {
		return route, errors.New("invalid V2 package route event")
	}
	if a == nil {
		return route, errV2DecisionUnavailable
	}
	mem, err := d.v2DecisionLoad(id)
	if err != nil {
		return route, err
	}
	if recorded, ok := mem.order.Actions[ev.ID]; ok {
		if recorded.EventDigest != ev.Digest {
			return route, errV2Conflict
		}
		for subject := range mem.state.Presentations {
			rebuilt := v2PackageRebuild(mem, subject, recorded)
			if len(rebuilt.Assignments) > 0 && rebuilt.Assignments[0].Route == ev.ID {
				return rebuilt, nil
			}
		}
		return route, errV2DecisionStale
	}
	proposal, err := d.ProposalStatus(id)
	if err != nil {
		return route, err
	}
	frozen, env := proposal.Frozen, proposal.Envelope
	if frozen.Digest == "" || !frozen.Sealed() || env.Digest == "" || !env.Sealed() {
		return route, errors.New("V2 order has no sealed frozen proposal or operator envelope")
	}
	if _, err = d.v2ApprovalFloor(frozen); err != nil {
		return route, err
	}
	if !slices.Contains([]string{V2StageVerified, V2StageTrial, V2StageReview}, mem.order.Stage) {
		return route, errors.New("V2 order is not awaiting package review")
	}
	candidate, record, _, err := d.v2PackageCandidate(mem.order)
	if err != nil {
		return route, err
	}
	scopeRevision := mem.state.v2PredictScopeRevision(frozen.Digest)
	packet, err := d.v2BuildPresentation(mem.order, proposal, chat.V2DecisionPackage, "", scopeRevision, func(p *V2DecisionPresentation) string {
		if p.Detail == nil {
			p.Detail = map[string]string{}
		}
		p.Detail["candidate"] = candidate.Digest
		p.Detail["candidate_generation"] = fmt.Sprint(candidate.Generation)
		p.Detail["scope_seal"] = record.ScopeDigest
		return v2PackageSubject(mem.order, frozen, candidate, scopeRevision, p)
	}, nil, nil, nil)
	if err != nil {
		return route, err
	}
	subject := packet.SubjectDigest
	if existing := v2PackageRebuild(mem, subject, V2Receipt{}); len(existing.Assignments) > 0 {
		return existing, nil
	}
	roles := slices.Sorted(maps.Keys(env.Roles))
	if len(roles) == 0 {
		return route, errors.New("V2 frozen envelope has no review roles")
	}
	busy := map[string]bool{}
	for _, people := range frozen.Roles {
		for _, person := range people {
			busy[person] = true
		}
	}
	var plans []v2RolePlan
	for _, role := range roles {
		requires := env.Roles[role]
		assigned := slices.Clone(frozen.Roles[role])
		slices.Sort(assigned)
		manual := v2ManualJudgments(frozen, role)
		if requires < 1 {
			plans = append(plans, v2RolePlan{Role: role, Requires: 1, Blocked: "invalid quorum for role"})
			continue
		}
		for seat := 0; seat < requires; seat++ {
			plan := v2RolePlan{Role: role, Seat: seat, Requires: 1, Manual: manual}
			if seat >= len(assigned) {
				plan.Blocked = "required role needs more assigned people"
				plans = append(plans, plan)
				continue
			}
			plan.Assigned = []string{assigned[seat]}
			for _, person := range v2RoleCandidates(env, role) {
				if slices.Contains(assigned, person) || busy[person] {
					continue
				}
				plan.Candidates = append(plan.Candidates, person)
			}
			plans = append(plans, plan)
		}
	}
	d.v2ChoosePlans(ctx, a, mem, V2DecisionTarget{Purpose: chat.V2DecisionPackage}, subject, plans)
	now := d.Now()
	receipt, err := d.v2DecisionMutate(mem, ev, func(o *V2Order, state *V2DecisionState) (string, error) {
		if o.Revision != mem.order.Revision {
			return "", errV2DecisionStale
		}
		current, currentRecord, _, currentErr := d.v2PackageCandidate(*o)
		if currentErr != nil || current.Digest != candidate.Digest || current.Generation != candidate.Generation ||
			currentRecord.ScopeDigest != record.ScopeDigest {
			return "", errV2PackageClosed
		}
		if len(state.Assignments)+len(plans) > v2DecisionMaxAssignments {
			return "", errors.New("V2 decision assignments exceed the bound")
		}
		scopeRevision := state.v2ScopeRevision(packet.ScopeDigest)
		if scopeRevision != packet.ScopeRevision {
			return "", errV2DecisionStale
		}
		if _, ok := state.Presentations[subject]; !ok {
			if len(state.Presentations) >= v2DecisionMaxAssignments {
				return "", errors.New("V2 decision presentations exceed the bound")
			}
			state.Presentations[subject] = packet
		}
		blocked := false
		var routed []string
		for _, plan := range plans {
			routed = append(routed, plan.Role)
			assignmentID := v2DecisionIDs("p2-", fmt.Sprintf("esf/order/decision/package\x00%s\x00%s\x00%s\x00%d", o.ID, subject, plan.Role, plan.Seat))
			assignment, exists := state.Assignments[assignmentID]
			if !exists {
				assignment = V2Assignment{
					ID: assignmentID, Route: ev.ID, Purpose: chat.V2DecisionPackage, Role: plan.Role,
					ScopeRevision: packet.ScopeRevision, Generation: packet.Generation,
					ScopeDigest: packet.ScopeDigest, SubjectDigest: subject, DetailDigest: packet.Digest,
					OrderV2ScopeSeal: packet.OrderV2ScopeSeal, OrderV2ScopeBlob: packet.OrderV2ScopeBlob,
					TrialInstructionsDigest: packet.TrialInstructionsDigest,
					PolicyDigest:            packet.PolicyDigest, Requires: plan.Requires, Manual: plan.Manual,
					Owner: plan.Owner, Alternates: plan.Alternates,
					Created: now, Updated: now,
				}
			}
			if assignment.Resolved || assignment.Retired != "" {
				return "", errors.New("V2 package assignment is already closed")
			}
			if assignment.OrderV2ScopeSeal != packet.OrderV2ScopeSeal || assignment.OrderV2ScopeBlob != packet.OrderV2ScopeBlob ||
				assignment.TrialInstructionsDigest != packet.TrialInstructionsDigest {
				return "", errV2DecisionStale
			}
			assignment.Blocked = plan.Blocked
			if plan.Blocked != "" {
				blocked = true
				assignment.Delivery = ""
			} else {
				if plan.Owner == "" {
					return "", errV2DecisionUnrouted
				}
				if assignment.Owner != plan.Owner {
					assignment.Owner = plan.Owner
					assignment.Attempt++
				}
				assignment.Alternates = plan.Alternates
				delivery, deliveryErr := d.v2EnsureDelivery(state, &assignment, now)
				if deliveryErr != nil {
					return "", deliveryErr
				}
				assignment.Delivery = delivery.ID
			}
			assignment.Updated = now
			state.Assignments[assignmentID] = assignment
		}
		if len(plans) == 0 {
			return "", errors.New("V2 package review has no roles to route")
		}
		if blocked {
			return "blocked", nil
		}
		state.Opens[subject] = V2OpenDecision{SubjectDigest: subject, Purpose: chat.V2DecisionPackage, Roles: routed, Opened: now}
		return "routed", nil
	})
	if err != nil {
		return route, err
	}
	fresh, err := d.v2DecisionLoad(id)
	if err != nil {
		return route, err
	}
	route = v2PackageRebuild(fresh, subject, receipt)
	route.Candidate = candidate.Digest
	if len(route.Blocked) > 0 {
		return route, fmt.Errorf("%w: %s", errV2DecisionUnrouted, route.Blocked[0].Reason)
	}
	return route, nil
}

// V2IssuePackage issues one short-lived invitation for an exact routed
// assignment and frozen answer. It rechecks the person's current authority.
func (d *V2Desk) V2IssuePackage(ctx context.Context, a OrderAuthority, id string, ev V2Event, assignmentID, person string, answer V2PackageAnswer) (chat.V2DecisionChallenge, V2Receipt, error) {
	var empty chat.V2DecisionChallenge
	var receipt V2Receipt
	if err := ev.Validate(); err != nil {
		return empty, receipt, err
	}
	if ev.Action != v2ClosureIssue {
		return empty, receipt, errors.New("invalid V2 package issue event")
	}
	if a == nil {
		return empty, receipt, errV2DecisionUnavailable
	}
	mem, err := d.v2DecisionLoad(id)
	if err != nil {
		return empty, receipt, err
	}
	if recorded, ok := mem.order.Actions[ev.ID]; ok {
		if recorded.EventDigest != ev.Digest {
			return empty, receipt, errV2Conflict
		}
		for _, challenge := range mem.state.Challenges {
			if challenge.Binding.Assignment == assignmentID && challenge.Binding.Reviewer == person {
				return challenge, recorded, nil
			}
		}
		return empty, receipt, errV2DecisionStale
	}
	assignment, known := mem.state.Assignments[assignmentID]
	if !known || assignment.Retired != "" {
		return empty, receipt, errors.New("V2 package assignment is unknown or retired")
	}
	if assignment.Purpose != chat.V2DecisionPackage || ev.Principal != person || person == "" {
		return empty, receipt, errV2DecisionStale
	}
	if !v2SubjectAssignment(mem.state, assignment) {
		return empty, receipt, errV2DecisionStale
	}
	if err = answer.validate(assignment.Manual); err != nil {
		return empty, receipt, err
	}
	proposal, err := d.ProposalStatus(id)
	if err != nil {
		return empty, receipt, err
	}
	if proposal.Frozen.Digest != assignment.ScopeDigest {
		return empty, receipt, errV2DecisionStale
	}
	if _, err = d.v2Authority(ctx, a, mem.order, proposal.Frozen, proposal.Envelope, person, assignment.Role, assignment.SubjectDigest); err != nil {
		return empty, receipt, err
	}
	if d.hasV2Profile() || d.cfg.Orders.V2ProfileFile != "" {
		record, scopeErr := d.CurrentOrderV2Scope(id)
		if scopeErr != nil || record.Seal.Digest != assignment.OrderV2ScopeSeal ||
			record.Blob != assignment.OrderV2ScopeBlob ||
			record.TrialInstructionsDigest != assignment.TrialInstructionsDigest {
			return empty, receipt, errV2DecisionStale
		}
		grant, grantErr := v2GrantForScopeSeal(mem.order, d.Now(), assignment.OrderV2ScopeSeal)
		if grantErr != nil || grant.ScopeDigest != assignment.ScopeDigest {
			return empty, receipt, errV2DecisionStale
		}
	}
	request, ok, err := mem.order.Request()
	if err != nil || !ok {
		return empty, receipt, errors.New("V2 order has no attributed request")
	}
	registered := d.policy.Approvals.People[person]
	now := d.Now()
	binding := chat.V2DecisionBinding{
		Version: chat.OrderDecisionV2Version, Project: mem.order.Project, OrderID: mem.order.ID,
		Purpose: assignment.Purpose, Assignment: assignment.ID, Reviewer: person, Role: assignment.Role,
		TenantID: d.policy.Approvals.Tenant, ConversationID: request.Conversation, UserID: registered.Teams,
		PolicyDigest: assignment.PolicyDigest, ScopeRevision: assignment.ScopeRevision, ScopeDigest: assignment.ScopeDigest,
		Generation: assignment.Generation, SubjectDigest: assignment.SubjectDigest,
		AnswerDigest: digestOf(answer), DetailDigest: assignment.DetailDigest,
	}
	challenge, err := chat.NewV2DecisionChallenge(binding, now, now.Add(chat.DefaultCardExpiry), d.journal.key)
	if err != nil {
		return empty, receipt, err
	}
	receipt, err = d.v2DecisionMutate(mem, ev, func(o *V2Order, state *V2DecisionState) (string, error) {
		current, exists := state.Assignments[assignmentID]
		if !exists || current.Retired != "" {
			return "", errV2PackageClosed
		}
		if current.SubjectDigest != assignment.SubjectDigest || current.ScopeDigest != assignment.ScopeDigest || current.PolicyDigest != assignment.PolicyDigest {
			return "", errV2DecisionStale
		}
		candidate, _, _, candidateErr := d.v2PackageCandidate(*o)
		if candidateErr != nil || candidate.Generation != assignment.Generation {
			return "", errV2PackageClosed
		}
		if current.Owner != person {
			v2RetireChallenge(state, current.ID, current.Owner, current.Role)
			v2RetireAssignmentDeliveries(state, current.ID, "reassigned")
			current.Owner = person
			current.Attempt++
		}
		active, ensureErr := d.v2EnsureDelivery(state, &current, now)
		if ensureErr != nil {
			return "", ensureErr
		}
		current.Delivery = active.ID
		current.Updated = now
		state.Assignments[current.ID] = current
		state.Challenges[v2ChallengeKey(current.ID, person, current.Role)] = challenge
		return "issued", nil
	})
	if err != nil {
		return empty, receipt, err
	}
	return challenge, receipt, nil
}

// V2PackageResponse is one gateway-observed package answer for one stored
// invitation. The frozen answer and the event verdict must agree.
type V2PackageResponse struct {
	Event  chat.V2DecisionEvent
	Answer V2PackageAnswer
}

// V2PackageOutcome is the durable result of one package action. Pending is set
// while accepted quorum is still incomplete; Historical marks a recorded
// outcome for a candidate the order has since replaced.
type V2PackageOutcome struct {
	Order       string                      `json:"order"`
	Candidate   string                      `json:"candidate"`
	Generation  uint64                      `json:"generation"`
	Outcome     string                      `json:"outcome,omitempty"`
	Stage       string                      `json:"stage"`
	Complete    bool                        `json:"complete"`
	Pending     []string                    `json:"pending,omitempty"`
	Counted     int                         `json:"counted,omitempty"`
	Historical  bool                        `json:"historical,omitempty"`
	Disposition evidence.OrderV2Disposition `json:"disposition,omitzero"`
	Seal        evidence.OrderSeal          `json:"seal,omitzero"`
	Correction  *V2Correction               `json:"correction,omitempty"`
	Receipt     V2Receipt                   `json:"receipt,omitzero"`
}

// V2PackageStatus reconstructs the current package obligations online from the
// sealed scope, the return history and the signed corrections. The offline
// path derives the same set from the exported bundle.
type V2PackageStatus struct {
	Order         string   `json:"order"`
	Stage         string   `json:"stage"`
	Candidate     string   `json:"candidate,omitempty"`
	Generation    uint64   `json:"generation,omitempty"`
	Revision      uint64   `json:"revision,omitempty"`
	Outcome       string   `json:"outcome,omitempty"`
	Pending       []string `json:"pending,omitempty"`
	Counted       int      `json:"counted,omitempty"`
	Corrections   []string `json:"corrections,omitempty"`
	Trials        []string `json:"trial_blockers,omitempty"`
	PendingTriage []string `json:"pending_triage,omitempty"`
	Hold          string   `json:"hold,omitempty"`
}

// V2PackageStatusFor reports what still keeps the current candidate open. It
// grants no work and changes nothing.
func (d *V2Desk) V2PackageStatusFor(id string) (V2PackageStatus, error) {
	var out V2PackageStatus
	order, _, err := d.Load(id)
	if err != nil {
		return out, err
	}
	out.Order, out.Stage, out.Hold = order.ID, order.Stage, order.Hold
	closure, err := v2ClosureStateFor(&order)
	if err != nil {
		return out, err
	}
	if candidate, ok, err := order.CurrentCandidate(); err == nil && ok {
		out.Candidate, out.Generation = candidate.Digest, candidate.Generation
		if record, ok := closure.Candidates[candidate.Digest]; ok {
			out.Revision, out.Outcome = record.Revision, record.Outcome
			if record.Outcome == "" && record.Disposition == "" {
				scope, _, _, _, docsErr := d.v2PackageDocs(record)
				if docsErr == nil {
					out.Corrections = v2PackageActiveCorrections(order, scope)
				}
			}
			if acceptance, trialErr := d.v2PackageTrials(order, record); trialErr == nil || len(acceptance.Blockers) > 0 {
				out.Trials = acceptance.Blockers
			}
		}
	}
	mem, err := d.v2DecisionLoad(id)
	if err != nil {
		return out, err
	}
	principals := map[string]bool{}
	for subject, open := range mem.state.Opens {
		if open.Purpose != chat.V2DecisionPackage {
			continue
		}
		for assignmentID, assignment := range mem.state.Assignments {
			if assignment.SubjectDigest != subject || assignment.Retired != "" || assignment.Blocked != "" {
				continue
			}
			votes := mem.state.Votes[assignmentID]
			for _, vote := range votes {
				if vote.Principal != "" {
					principals[vote.Principal] = true
				}
			}
			if assignment.Resolved {
				continue
			}
			out.Pending = appendUnique(out.Pending, assignment.Role)
		}
	}
	slices.Sort(out.Pending)
	out.Counted = len(principals)
	if impact, impactErr := v2ImpactStateFor(&order); impactErr == nil {
		out.PendingTriage = v2PendingFeedbackContributions(order, impact)
	}
	return out, nil
}

// V2Dispose accepts, returns or rejects the current candidate exactly once.
// A conditional journal write makes the first complete outcome win; every
// later action returns the recorded status and changes nothing.
func (d *V2Desk) V2Dispose(ctx context.Context, a OrderAuthority, id string, res V2PackageResponse) (V2PackageOutcome, error) {
	if a == nil {
		return V2PackageOutcome{}, errV2DecisionUnavailable
	}
	var last error
	for attempt := 0; attempt < v2DecisionRetryLimit; attempt++ {
		out, retry, err := d.v2DisposeOnce(ctx, a, id, res)
		if err == nil {
			return out, nil
		}
		last = err
		if !retry {
			return out, err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return out, ctxErr
		}
		// Another order write moved the head between validation and the
		// conditional append. Reload and fully revalidate the current head.
		time.Sleep(time.Duration(attempt+1) * v2DecisionRetryBackoff)
	}
	if last == nil {
		last = errV2DecisionStale
	}
	if errors.Is(last, errV2DecisionReload) || errors.Is(last, errV2Stale) {
		return V2PackageOutcome{}, fmt.Errorf("%w: %v", errV2DecisionStale, last)
	}
	return V2PackageOutcome{}, last
}

func (d *V2Desk) v2DisposeOnce(ctx context.Context, a OrderAuthority, id string, res V2PackageResponse) (V2PackageOutcome, bool, error) {
	var out V2PackageOutcome
	mem, err := d.v2DecisionLoad(id)
	if err != nil {
		return out, false, err
	}
	b := res.Event.Challenge.Binding
	if b.OrderID != id || b.Project != mem.order.Project || res.Answer.Verdict != res.Event.Verdict {
		return out, false, errV2DecisionStale
	}
	closure, err := v2ClosureStateFor(&mem.order)
	if err != nil {
		return out, false, err
	}
	if handled, ok := closure.Handled[res.Event.Challenge.Nonce]; ok {
		if handled.EventDigest != digestOf(res.Event) {
			return out, false, errV2Conflict
		}
		// Recheck current access before exposing a prior result.
		if assignment, known := mem.state.Assignments[b.Assignment]; known {
			if proposal, proposalErr := d.ProposalStatus(id); proposalErr == nil && proposal.Frozen.Digest == assignment.ScopeDigest {
				if _, authErr := d.v2Authority(ctx, a, mem.order, proposal.Frozen, proposal.Envelope, b.Reviewer, assignment.Role, assignment.SubjectDigest); authErr != nil {
					return out, false, authErr
				}
			}
		}
		out, err = d.v2PackageHandledOutcome(id, mem, closure, handled)
		if err == nil && out.Disposition.Generation != 0 && out.Outcome != "" && out.Seal.Digest != "" {
			if _, checkpointErr := d.v2PackageEnsureCheckpoint(id, out.Candidate, out.Seal, out.Receipt.Sequence); checkpointErr != nil && !errors.Is(checkpointErr, errV2PackageClosed) {
				return out, false, checkpointErr
			}
		}
		return out, false, err
	}
	assignment, known := mem.state.Assignments[b.Assignment]
	if !known || assignment.Purpose != chat.V2DecisionPackage || assignment.Role != b.Role || assignment.SubjectDigest != b.SubjectDigest ||
		assignment.ScopeDigest != b.ScopeDigest || assignment.ScopeRevision != b.ScopeRevision ||
		assignment.Generation != b.Generation || assignment.PolicyDigest != b.PolicyDigest || assignment.DetailDigest != b.DetailDigest {
		return out, false, errV2DecisionStale
	}
	expected, open := mem.state.Challenges[v2ChallengeKey(b.Assignment, b.Reviewer, b.Role)]
	if !open || assignment.Retired != "" {
		return d.v2PackageClosedSubject(ctx, a, id, mem, closure, res)
	}
	gatewayKey, err := d.v2DecisionGatewayKey()
	if err != nil {
		return out, false, err
	}
	if err = chat.VerifyV2DecisionEvent(res.Event, expected, d.journal.pub, gatewayKey, d.Now(), chat.DefaultReplayWindow); err != nil {
		return out, false, err
	}
	if digestOf(res.Answer) != b.AnswerDigest {
		return out, false, errV2DecisionStale
	}
	if err = res.Answer.validate(assignment.Manual); err != nil {
		return out, false, err
	}
	proposal, err := d.ProposalStatus(id)
	if err != nil {
		return out, false, err
	}
	if proposal.Frozen.Digest != assignment.ScopeDigest {
		return out, false, errV2DecisionStale
	}
	candidate, record, closure, err := d.v2PackageCandidate(mem.order)
	if errors.Is(err, errV2PackageClosed) {
		return d.v2PackageClosedSubject(ctx, a, id, mem, closure, res)
	}
	if err != nil {
		return out, false, err
	}
	if candidate.Generation != assignment.Generation {
		return out, false, errV2DecisionStale
	}
	if !slices.Contains([]string{V2StageVerified, V2StageTrial, V2StageReview}, mem.order.Stage) {
		return out, false, fmt.Errorf("%w: the order is not awaiting package review: %s", errV2PackageClosed, mem.order.Stage)
	}
	if mem.order.Hold != "" {
		return out, false, fmt.Errorf("%w: the order is held: %s", errV2PackageEvidence, mem.order.Hold)
	}
	if err = d.v2PackageRequireCurrent(mem.order, record); err != nil {
		return out, false, err
	}
	eligible, err := d.v2Authority(ctx, a, mem.order, proposal.Frozen, proposal.Envelope, b.Reviewer, assignment.Role, assignment.SubjectDigest)
	if err != nil {
		return out, false, err
	}
	positive := res.Answer.Verdict == "accept"
	risk := d.cfg.RiskPolicySnapshot(d.policy.RiskPolicy)
	if risk.failClosedReason() != "" {
		return out, false, errors.New("unavailable work order risk policy")
	}
	now := d.Now()
	lifetime := risk.Policy.ApprovalLifetime.Std()
	retired, retained, err := d.v2PackageRetained(ctx, a, mem, proposal, assignment, now, lifetime)
	if err != nil {
		return out, false, err
	}
	vote := V2DecisionVote{
		Assignment: assignment.ID, Event: res.Event, Answer: V2DecisionAnswer{
			Verdict: res.Answer.Verdict, Choice: res.Answer.Criterion, Correction: res.Answer.Correction,
			Reason: res.Answer.Reason, Answers: res.Answer.Answers,
		},
		Principal: eligible.Principal, Facts: eligible.Facts, ProofAccess: eligible.Proof, Checked: now,
	}
	current := slices.DeleteFunc(retained[assignment.ID], func(previous V2DecisionVote) bool {
		binding := previous.Event.Challenge.Binding
		return binding.Reviewer == b.Reviewer && binding.Role == b.Role || previous.Principal == eligible.Principal
	})
	retained[assignment.ID] = append(current, vote)
	complete, pending, counted := d.v2PackageQuorum(mem.state, assignment.SubjectDigest, retained, positive)
	scope, candidateDoc, scopeSeal, candidateSeal, err := d.v2PackageDocs(record)
	if err != nil {
		return out, false, err
	}
	if candidateDoc.PreviousReceipt != "" && record.Outcome == "" {
		history, historyErr := d.v2PackageHistory(closure, record)
		if historyErr != nil || len(history) == 0 || candidateDoc.PreviousReceipt != history[len(history)-1].Digest {
			return out, false, fmt.Errorf("%w: the candidate does not continue the return chain", errV2PackageEvidence)
		}
	}
	var disposition evidence.OrderV2Disposition
	var dispositionSeal evidence.OrderSeal
	var correction *V2Correction
	var correctionRecord *evidence.OrderV2Correction
	var trials []evidence.OrderSeal
	if res.Answer.Verdict == "accept" {
		if !complete {
			receipt, voteErr := d.v2PackagePendingVote(mem, res, expected, retired, retained, assignment, candidate, lifetime, pending, counted)
			if voteErr != nil {
				return out, v2DisposeRetryable(voteErr), voteErr
			}
			out = V2PackageOutcome{
				Order: id, Candidate: candidate.Digest, Generation: candidate.Generation, Stage: mem.order.Stage,
				Complete: false, Pending: pending, Counted: counted, Receipt: receipt,
			}
			return out, false, nil
		}
		events, eventErr := v2PackageAcceptEvents(mem.state, assignment.SubjectDigest, retained, vote)
		if eventErr != nil {
			return out, false, eventErr
		}
		if trialErr := d.v2PackageAcceptGate(mem.order, &mem.state, assignment.SubjectDigest, proposal.Frozen, scope, closure, record, scopeSeal, candidateSeal, events, now, counted); trialErr != nil {
			return out, false, trialErr
		}
		acceptance, trialErr := d.v2PackageTrials(mem.order, record)
		if trialErr != nil {
			return out, false, trialErr
		}
		trials = acceptance.Seals
		history, historyErr := d.v2PackageHistory(closure, record)
		if historyErr != nil {
			return out, false, historyErr
		}
		disposition, dispositionSeal, err = d.v2PackageDisposition(scope, candidateDoc, record, history, trials, events, nil)
	} else {
		history, historyErr := d.v2PackageHistory(closure, record)
		if historyErr != nil {
			return out, false, historyErr
		}
		events := []evidence.OrderV2HumanEvent{{
			ID:    v2DecisionIDs("h-", fmt.Sprintf("esf/order/closure/event\x00%s\x00%s", id, digestOf(res.Event))),
			Actor: b.Reviewer, Role: assignment.Role, Purpose: v2PackagePurpose, Subject: evidence.OrderV2OutcomeSubject,
			Answer: res.Answer.Verdict, Digest: digestOf(res.Event),
		}}
		if res.Answer.Verdict == "return" {
			correction, correctionRecord, err = d.v2PackageCorrection(mem.order, scope, proposal.Frozen, assignment, res.Answer, res.Event)
			if err != nil {
				return out, false, err
			}
		}
		var corrections []evidence.OrderV2Correction
		if correctionRecord != nil {
			corrections = append(corrections, *correctionRecord)
		}
		disposition, dispositionSeal, err = d.v2PackageDisposition(scope, candidateDoc, record, history, nil, events, corrections)
	}
	if err != nil {
		return out, false, err
	}
	dispositionBlob, err := d.v2ClosureStoreSeal(dispositionSeal)
	if err != nil {
		return out, false, err
	}
	now = d.Now()
	receipt, err := d.v2DecisionMutate(mem, d.v2PackageEvent(v2ClosureDecide, dispositionSeal.Digest), func(o *V2Order, state *V2DecisionState) (string, error) {
		if o.Revision != mem.order.Revision {
			return "", errV2DecisionReload
		}
		if digestOf(d.policy) != assignment.PolicyDigest {
			return "", errV2DecisionStale
		}
		freshened, exists := state.Assignments[assignment.ID]
		if !exists || freshened.Retired != "" {
			return "", errV2PackageClosed
		}
		if freshened.SubjectDigest != assignment.SubjectDigest || freshened.ScopeDigest != assignment.ScopeDigest || freshened.PolicyDigest != assignment.PolicyDigest {
			return "", errV2DecisionStale
		}
		storedChallenge, stillOpen := state.Challenges[v2ChallengeKey(b.Assignment, b.Reviewer, b.Role)]
		if !stillOpen || storedChallenge != expected || !d.Now().Before(expected.Deadline) {
			return "", errV2DecisionExpired
		}
		for _, votes := range retained {
			for _, kept := range votes {
				seat := state.Assignments[kept.Assignment]
				if reason := v2VoteInvalid(*o, seat, kept, d.Now(), lifetime); reason != "" {
					return "", errV2DecisionExpired
				}
			}
		}
		for id, votes := range retained {
			seat, exists := state.Assignments[id]
			if !exists || seat.Retired != "" {
				continue
			}
			if len(votes) > v2DecisionMaxVotes {
				return "", errors.New("V2 decision votes exceed the bound")
			}
			state.Votes[id] = votes
		}
		state.Retired = append(state.Retired, retired...)
		if len(state.Retired) > v2DecisionMaxRetired {
			state.Retired = state.Retired[len(state.Retired)-v2DecisionMaxRetired:]
		}
		currentCandidate, currentRecord, currentClosure, currentErr := d.v2PackageCandidate(*o)
		if currentErr != nil || currentCandidate.Digest != candidate.Digest {
			return "", errV2PackageClosed
		}
		if res.Answer.Verdict == "accept" {
			acceptance, trialErr := d.v2PackageTrials(*o, currentRecord)
			if trialErr != nil {
				return "", trialErr
			}
			if !slices.Equal(trialSealDigests(acceptance.Seals), trialSealDigests(trials)) {
				return "", errV2DecisionStale
			}
			if gateErr := d.v2PackageImpactGate(*o, state, assignment.SubjectDigest); gateErr != nil {
				return "", gateErr
			}
		}
		v2RetireChallenge(state, assignment.ID, b.Reviewer, b.Role)
		v2CloseSubject(state, assignment.SubjectDigest, res.Answer.Verdict)
		outcome := res.Answer.Verdict
		switch res.Answer.Verdict {
		case "accept":
			outcome = evidence.OrderV2OutcomeAccepted
		case "return":
			outcome = evidence.OrderV2OutcomeReturned
		case "reject":
			outcome = evidence.OrderV2OutcomeRejected
		}
		entry := currentRecord
		entry.Disposition, entry.Outcome = dispositionBlob, outcome
		if len(trials) > 0 {
			entry.Trials = nil
			for _, seal := range trials {
				blob, storeErr := d.v2ClosureStoreSeal(seal)
				if storeErr != nil {
					return "", storeErr
				}
				entry.Trials = append(entry.Trials, blob)
			}
		}
		currentClosure.Candidates[entry.Candidate] = entry
		if correctionRecord != nil {
			impact, impactErr := v2ImpactStateFor(o)
			if impactErr != nil {
				return "", impactErr
			}
			appended := false
			for _, stored := range impact.Corrections {
				if stored.ID == correctionRecord.ID && stored.Digest == correctionRecord.Digest {
					appended = true
				}
			}
			if !appended {
				if len(impact.Corrections) >= v2ImpactMaxCorrections {
					return "", errors.New("V2 correction history exceeds the bound")
				}
				impact.Corrections = append(impact.Corrections, *correction)
			}
			if storeErr := impact.store(o); storeErr != nil {
				return "", storeErr
			}
		}
		if markErr := v2PackageMarkCandidate(o, entry.Candidate, outcome); markErr != nil {
			return "", markErr
		}
		o.Hold = ""
		switch outcome {
		case evidence.OrderV2OutcomeAccepted:
			if transitionErr := o.Transition(V2StageAccepted, "candidate accepted", d.v2PackageEvent(v2ClosureDecide, dispositionSeal.Digest)); transitionErr != nil {
				return "", transitionErr
			}
		case evidence.OrderV2OutcomeReturned:
			if transitionErr := o.Transition(V2StageReturned, "candidate returned with a correction", d.v2PackageEvent(v2ClosureDecide, dispositionSeal.Digest)); transitionErr != nil {
				return "", transitionErr
			}
		case evidence.OrderV2OutcomeRejected:
			if transitionErr := o.Transition(V2StageRejected, "candidate rejected", d.v2PackageEvent(v2ClosureDecide, dispositionSeal.Digest)); transitionErr != nil {
				return "", transitionErr
			}
		}
		if len(currentClosure.Handled) >= v2ClosureMaxHandled {
			var oldest string
			var oldestAt time.Time
			for nonce, prior := range currentClosure.Handled {
				if oldest == "" || prior.At.Before(oldestAt) {
					oldest, oldestAt = nonce, prior.At
				}
			}
			delete(currentClosure.Handled, oldest)
		}
		currentClosure.Handled[res.Event.Challenge.Nonce] = v2PackageHandled{
			EventDigest: digestOf(res.Event), Candidate: entry.Candidate, Verdict: res.Answer.Verdict,
			Outcome: outcome, Stage: o.Stage, Complete: true, Pending: pending, Counted: counted,
			Disposition: dispositionBlob, Correction: v2PackageCorrectionID(correction), At: now,
		}
		if storeErr := currentClosure.store(o); storeErr != nil {
			return "", storeErr
		}
		out = V2PackageOutcome{
			Order: id, Candidate: entry.Candidate, Generation: entry.Generation, Outcome: outcome,
			Stage: o.Stage, Complete: true, Pending: pending, Counted: counted,
			Disposition: disposition, Seal: dispositionSeal, Correction: correction,
		}
		return outcome, nil
	})
	if err != nil {
		return out, v2DisposeRetryable(err), err
	}
	out.Receipt = receipt
	if out.Outcome != "" {
		if _, checkpointErr := d.v2PackageEnsureCheckpoint(id, out.Candidate, out.Seal, receipt.Sequence); checkpointErr != nil {
			return out, false, checkpointErr
		}
		out.Historical = false
	}
	return out, false, nil
}

func (d *V2Desk) v2PackageEvent(action, seed string) V2Event {
	return d.v2InternalEvent(action, seed, nil)
}

func v2EvidenceObligation(scope evidence.OrderV2Scope, id string) (evidence.OrderV2Obligation, bool) {
	for _, obligation := range scope.Obligations {
		if obligation.ID == id {
			return obligation, true
		}
	}
	return evidence.OrderV2Obligation{}, false
}

// v2PackageDocs decodes the recorded scope and candidate and rechecks their
// binding. The documents always come from the signed seals, never from a
// worker summary.
func (d *V2Desk) v2PackageDocs(record V2CandidateEvidence) (evidence.OrderV2Scope, evidence.OrderV2Candidate, evidence.OrderSeal, evidence.OrderSeal, error) {
	scopeSeal, err := d.v2ClosureLoadSeal(record.Scope)
	if err != nil {
		return evidence.OrderV2Scope{}, evidence.OrderV2Candidate{}, evidence.OrderSeal{}, evidence.OrderSeal{}, err
	}
	candidateSeal, err := d.v2ClosureLoadSeal(record.Seal)
	if err != nil {
		return evidence.OrderV2Scope{}, evidence.OrderV2Candidate{}, evidence.OrderSeal{}, evidence.OrderSeal{}, err
	}
	var scope evidence.OrderV2Scope
	if err = d.v2ClosureSeal(scopeSeal, evidence.OrderKindScopeV2, &scope); err != nil {
		return evidence.OrderV2Scope{}, evidence.OrderV2Candidate{}, evidence.OrderSeal{}, evidence.OrderSeal{}, err
	}
	var candidate evidence.OrderV2Candidate
	if err = d.v2ClosureSeal(candidateSeal, evidence.OrderKindCandidateV2, &candidate); err != nil {
		return evidence.OrderV2Scope{}, evidence.OrderV2Candidate{}, evidence.OrderSeal{}, evidence.OrderSeal{}, err
	}
	if candidate.ScopeDigest != record.ScopeDigest || candidate.Generation != record.Generation ||
		scopeSeal.Digest != record.ScopeDigest || candidateSeal.Digest != record.Candidate {
		return evidence.OrderV2Scope{}, evidence.OrderV2Candidate{}, evidence.OrderSeal{}, evidence.OrderSeal{}, errors.New("recorded candidate evidence does not match its signed subjects")
	}
	return scope, candidate, scopeSeal, candidateSeal, nil
}

// v2PackageHistory reproduces the exact signed return chain before one
// candidate. Every earlier candidate must have closed with a return.
func (d *V2Desk) v2PackageHistory(closure v2ClosureState, record V2CandidateEvidence) ([]evidence.OrderSeal, error) {
	var history []evidence.OrderSeal
	for _, digest := range closure.Sequence {
		entry, ok := closure.Candidates[digest]
		if !ok {
			return nil, errors.New("V2 candidate sequence names an unknown record")
		}
		if entry.Generation >= record.Generation {
			break
		}
		if entry.Outcome == "" && entry.Disposition == "" {
			// A superseded or trial-defect-withdrawn candidate was never
			// disposed and carries no return receipt.
			continue
		}
		if entry.Outcome != evidence.OrderV2OutcomeReturned || entry.Disposition == "" {
			return nil, errors.New("V2 return chain has a candidate without a returned disposition")
		}
		seal, err := d.v2ClosureLoadSeal(entry.Disposition)
		if err != nil {
			return nil, err
		}
		var row evidence.OrderV2Disposition
		if err = d.v2ClosureSeal(seal, evidence.OrderKindDispositionV2, &row); err != nil {
			return nil, err
		}
		if row.OrderID != closure.Order || row.Generation != entry.Generation {
			return nil, errors.New("V2 return disposition does not identify its candidate")
		}
		history = append(history, seal)
	}
	return history, nil
}

// v2PackageRetained rechecks every seat of the subject before any vote is
// counted. A voter revoked while the last vote is confirmed cannot stay in
// quorum.
func (d *V2Desk) v2PackageRetained(ctx context.Context, a OrderAuthority, mem v2DecisionMem, proposal V2ProposalState, assignment V2Assignment, now time.Time, lifetime time.Duration) ([]V2RetiredVote, map[string][]V2DecisionVote, error) {
	retained := map[string][]V2DecisionVote{}
	var retired []V2RetiredVote
	for id, sibling := range mem.state.Assignments {
		if sibling.SubjectDigest != assignment.SubjectDigest || sibling.Purpose != chat.V2DecisionPackage || sibling.Retired != "" || sibling.Blocked != "" {
			continue
		}
		var kept []V2DecisionVote
		for _, vote := range mem.state.Votes[id] {
			reviewer := vote.Event.Challenge.Binding.Reviewer
			if reason := v2VoteInvalid(mem.order, sibling, vote, now, lifetime); reason != "" {
				retired = append(retired, V2RetiredVote{Assignment: id, Reviewer: reviewer, Reason: reason, At: now})
				continue
			}
			if _, voterErr := d.v2Authority(ctx, a, mem.order, proposal.Frozen, proposal.Envelope, reviewer, sibling.Role, assignment.SubjectDigest); voterErr != nil {
				if errors.Is(voterErr, errV2DecisionUnavailable) {
					return nil, nil, voterErr
				}
				retired = append(retired, V2RetiredVote{Assignment: id, Reviewer: reviewer, Reason: "revoked", At: now})
				continue
			}
			kept = append(kept, vote)
		}
		retained[id] = kept
	}
	return retired, retained, nil
}

// v2PackageQuorum counts distinct linked principals and required seats.
func (d *V2Desk) v2PackageQuorum(state V2DecisionState, subject string, retained map[string][]V2DecisionVote, positive bool) (bool, []string, int) {
	allResolved := true
	principals := map[string]bool{}
	pending := map[string]bool{}
	for id, votes := range retained {
		sibling, ok := state.Assignments[id]
		if !ok || sibling.SubjectDigest != subject {
			continue
		}
		counted, seats, err := v2CountVotes(sibling, votes, positive)
		if err != nil {
			allResolved = false
			pending[sibling.Role] = true
			continue
		}
		for _, principal := range seats {
			principals[principal] = true
		}
		if counted < sibling.Requires {
			allResolved = false
			pending[sibling.Role] = true
		}
	}
	roles := make([]string, 0, len(pending))
	for role := range pending {
		roles = append(roles, role)
	}
	slices.Sort(roles)
	return !positive || allResolved, roles, len(principals)
}

// v2PackageAcceptEvents turns the counted votes into the exact human events
// the signed disposition carries: one positive judgment per manual obligation
// and one package acceptance.
func v2PackageAcceptEvents(state V2DecisionState, subject string, retained map[string][]V2DecisionVote, current V2DecisionVote) ([]evidence.OrderV2HumanEvent, error) {
	answered := map[string]bool{}
	var events []evidence.OrderV2HumanEvent
	for _, id := range slices.Sorted(maps.Keys(retained)) {
		seat := state.Assignments[id]
		if seat.SubjectDigest != subject || seat.Purpose != chat.V2DecisionPackage {
			continue
		}
		for _, vote := range retained[id] {
			for _, manual := range vote.Answer.AnswerIDs() {
				if !vote.Answer.Answers[manual] || answered[manual] {
					continue
				}
				answered[manual] = true
				events = append(events, evidence.OrderV2HumanEvent{
					ID:    v2DecisionIDs("h-", "esf/order/closure/judgment\x00"+subject+"\x00"+manual+"\x00"+digestOf(vote.Event)),
					Actor: vote.Event.Challenge.Binding.Reviewer, Role: seat.Role, Purpose: v2PackagePurpose,
					Subject: manual, Answer: evidence.OrderV2AnswerPass, Digest: digestOf(vote.Event),
				})
			}
		}
	}
	currentSeat, ok := state.Assignments[current.Assignment]
	if !ok {
		return nil, errors.New("V2 acceptance vote has no assignment")
	}
	events = append(events, evidence.OrderV2HumanEvent{
		ID:    v2DecisionIDs("h-", "esf/order/closure/outcome\x00"+subject+"\x00"+digestOf(current.Event)),
		Actor: current.Event.Challenge.Binding.Reviewer, Role: currentSeat.Role, Purpose: v2PackagePurpose,
		Subject: evidence.OrderV2OutcomeSubject, Answer: evidence.OrderV2AnswerAccept, Digest: digestOf(current.Event),
	})
	slices.SortFunc(events, func(a, b evidence.OrderV2HumanEvent) int {
		if a.Subject != b.Subject {
			return strings.Compare(a.Subject, b.Subject)
		}
		return strings.Compare(a.ID, b.ID)
	})
	return events, nil
}

// v2PackageManualCoverage reports the manual obligations that still need a
// positive judgment.
func v2PackageManualCoverage(scope evidence.OrderV2Scope, events []evidence.OrderV2HumanEvent) []string {
	judged := map[string]bool{}
	for _, event := range events {
		if event.Answer == evidence.OrderV2AnswerPass {
			judged[event.Subject] = true
		}
	}
	var missing []string
	for _, obligation := range scope.Obligations {
		if obligation.Manual && !judged[obligation.ID] {
			missing = append(missing, obligation.ID)
		}
	}
	slices.Sort(missing)
	return missing
}

// v2PackageAcceptGate refuses acceptance until every non-decidable condition
// holds: positive manual judgments, clean trials, accessible and complete
// machine evidence and no unresolved impact.
func (d *V2Desk) v2PackageAcceptGate(order V2Order, state *V2DecisionState, subject string, frozen spec.V2Frozen, scope evidence.OrderV2Scope, closure v2ClosureState, record V2CandidateEvidence, scopeSeal, candidateSeal evidence.OrderSeal, events []evidence.OrderV2HumanEvent, now time.Time, counted int) error {
	if order.Hold != "" {
		return fmt.Errorf("%w: the order is held: %s", errV2PackageEvidence, order.Hold)
	}
	if missing := v2PackageManualCoverage(scope, events); len(missing) > 0 {
		return fmt.Errorf("%w: acceptance is missing the manual judgment for %s", errV2PackageEvidence, strings.Join(missing, ", "))
	}
	for id := range state.Opens {
		if id != subject {
			return fmt.Errorf("%w: another decision is still open", errV2PackageEvidence)
		}
	}
	for _, correction := range state.Corrections {
		if correction.Pending {
			return fmt.Errorf("%w: a sample correction is still pending", errV2PackageEvidence)
		}
	}
	impact, err := v2ImpactStateFor(&order)
	if err != nil {
		return err
	}
	for _, report := range impact.Reports {
		if report.Resolved == "" && report.Hold != "" {
			return fmt.Errorf("%w: unresolved impact keeps readiness withheld", errV2PackageEvidence)
		}
	}
	if pending := v2PendingFeedbackContributions(order, impact); len(pending) > 0 {
		return fmt.Errorf("%w: feedback triage is pending for %s", errV2PackageEvidence, strings.Join(pending, ", "))
	}
	missing, missingErr := d.v2CandidateMissingCorrections(order, record)
	if missingErr != nil {
		return fmt.Errorf("%w: candidate corrections are unreadable: %v", errV2PackageEvidence, missingErr)
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: acceptance is missing active corrections %s", errV2PackageEvidence, strings.Join(missing, ", "))
	}
	required, err := d.v2ApprovalFloor(frozen)
	if err != nil {
		return err
	}
	if counted < required {
		return fmt.Errorf("%w: acceptance needs %d distinct eligible principals", errV2PackageEvidence, required)
	}
	seats := 0
	for _, sibling := range state.Assignments {
		if sibling.SubjectDigest == subject && sibling.Purpose == chat.V2DecisionPackage &&
			sibling.Retired == "" && sibling.Blocked == "" {
			seats++
		}
	}
	if seats > required && counted < seats {
		return fmt.Errorf("%w: acceptance needs %d distinct linked principals for %d seats", errV2PackageEvidence, seats, seats)
	}
	acceptance, err := d.v2PackageTrials(order, record)
	if err != nil {
		return err
	}
	if len(acceptance.Seals) == 0 {
		return fmt.Errorf("%w: acceptance needs one complete trial receipt per assignment", errV2PackageEvidence)
	}
	bundle, err := d.v2PackageBundle(closure, record, false, "")
	if err != nil {
		return err
	}
	verdict, err := evidence.VerifyOrderV2(bundle, evidence.OrderV2VerifyOptions{
		PublicKeys: []ed25519.PublicKey{d.journal.pub}, AsOf: now,
		ActiveCandidate: candidateSeal.Digest, ActiveGeneration: record.Generation,
	})
	if err != nil {
		return fmt.Errorf("%w: the candidate does not verify: %v", errV2PackageEvidence, err)
	}
	if !verdict.MachineReady || !verdict.Complete {
		return fmt.Errorf("%w: the candidate evidence is incomplete or not ready", errV2PackageEvidence)
	}
	if err = v2PackageScopeMatches(scope, scopeSeal, candidateSeal, record); err != nil {
		return err
	}
	return nil
}

func v2PackageScopeMatches(scope evidence.OrderV2Scope, scopeSeal, candidateSeal evidence.OrderSeal, record V2CandidateEvidence) error {
	if scopeSeal.Digest != record.ScopeDigest || candidateSeal.Digest != record.Candidate {
		return fmt.Errorf("%w: candidate evidence names another subject", errV2PackageEvidence)
	}
	if scope.OrderID == "" || scope.Revision == 0 {
		return fmt.Errorf("%w: authorized scope is incomplete", errV2PackageEvidence)
	}
	return nil
}

// v2PackageTrials is the committed trial gate for one recorded candidate.
func (d *V2Desk) v2PackageTrials(order V2Order, record V2CandidateEvidence) (V2TrialAcceptance, error) {
	var acceptance V2TrialAcceptance
	scopeSeal, err := d.v2ClosureLoadSeal(record.Scope)
	if err != nil {
		return acceptance, err
	}
	candidateSeal, err := d.v2ClosureLoadSeal(record.Seal)
	if err != nil {
		return acceptance, err
	}
	acceptance, err = d.CheckOrderV2Trial(order.ID, scopeSeal, candidateSeal)
	if err != nil {
		return acceptance, err
	}
	if err := acceptance.Err(); err != nil {
		return acceptance, err
	}
	return acceptance, nil
}

// v2PackageDisposition seals one complete disposition for the recorded
// candidate. The previous receipt is the last returned disposition, so the
// offline verifier can rebuild the same chain.
func (d *V2Desk) v2PackageDisposition(scope evidence.OrderV2Scope, candidate evidence.OrderV2Candidate, record V2CandidateEvidence, history []evidence.OrderSeal, trials []evidence.OrderSeal, events []evidence.OrderV2HumanEvent, corrections []evidence.OrderV2Correction) (evidence.OrderV2Disposition, evidence.OrderSeal, error) {
	var disposition evidence.OrderV2Disposition
	previous := ""
	if len(history) > 0 {
		previous = history[len(history)-1].Digest
	}
	if candidate.PreviousReceipt != previous {
		return disposition, evidence.OrderSeal{}, fmt.Errorf("%w: the candidate does not continue the return chain", errV2PackageEvidence)
	}
	outcome := ""
	for _, event := range events {
		switch event.Answer {
		case evidence.OrderV2AnswerAccept:
			outcome = evidence.OrderV2OutcomeAccepted
		case evidence.OrderV2AnswerReturn:
			outcome = evidence.OrderV2OutcomeReturned
		case evidence.OrderV2AnswerReject:
			outcome = evidence.OrderV2OutcomeRejected
		}
	}
	if outcome == "" {
		return disposition, evidence.OrderSeal{}, errors.New("V2 disposition has no package decision")
	}
	disposition = evidence.OrderV2Disposition{
		OrderID: scope.OrderID, Revision: scope.Revision, Generation: candidate.Generation,
		CandidateDigest: record.Candidate, PreviousReceipt: previous, Outcome: outcome,
		HumanEvents: events, Corrections: corrections,
	}
	for _, seal := range trials {
		disposition.TrialRefs = append(disposition.TrialRefs, seal.Digest)
	}
	sealed, err := evidence.SealOrder(evidence.OrderKindDispositionV2, disposition, d.journal.key)
	if err != nil {
		return disposition, evidence.OrderSeal{}, err
	}
	return disposition, sealed, nil
}

// v2PackageCorrection retains one returned correction across replacements. The
// same failed obligation amends the existing signed correction instead of
// creating a second, weaker record.
func (d *V2Desk) v2PackageCorrection(order V2Order, scope evidence.OrderV2Scope, frozen spec.V2Frozen, assignment V2Assignment, answer V2PackageAnswer, event chat.V2DecisionEvent) (*V2Correction, *evidence.OrderV2Correction, error) {
	obligation, ok := v2EvidenceObligation(scope, answer.Criterion)
	if !ok {
		return nil, nil, errors.New("a return must name an authorized obligation")
	}
	impact, err := v2ImpactStateFor(&order)
	if err != nil {
		return nil, nil, err
	}
	reviewer := event.Challenge.Binding.Reviewer
	now := d.Now()
	// A later return for the same obligation is a distinct correction event:
	// the offline contract refuses a repeated correction ID across returns, so
	// both conditions stay verifiable and Prior records the earlier one.
	prior := ""
	for _, active := range v2ActiveCorrections(impact) {
		if active.Requirement == answer.Criterion {
			prior = active.Digest
		}
	}
	rubric := ""
	manual := obligation.Manual
	if binding, ok := frozen.Checks[answer.Criterion]; ok {
		rubric, manual = binding.Rubric, binding.ManualRole != ""
	}
	correction := V2Correction{
		Schema: v2ImpactSchema,
		ID:     v2DecisionIDs("cr2-", fmt.Sprintf("esf/order/closure/correction\x00%s\x00%s\x00%s", order.ID, answer.Criterion, digestOf(event))),
		Order:  order.ID, ScopeDigest: frozen.Digest, Generation: order.Generation,
		Requirement: answer.Criterion, Check: obligation.Check, Rubric: rubric, Manual: manual,
		Authors: []string{reviewer}, Contributions: []string{digestOf(event)}, Examples: []string{answer.Correction},
		Prior: prior, Text: answer.Correction, At: now,
	}
	if err = correction.seal(d.journal.key); err != nil {
		return nil, nil, err
	}
	if len(impact.Corrections) >= v2ImpactMaxCorrections {
		return nil, nil, errors.New("V2 correction history exceeds the bound")
	}
	record := evidence.OrderV2Correction{
		ID: correction.ID, Criterion: answer.Criterion, Check: obligation.Check,
		Source: digestOf(event), Digest: correction.Digest,
	}
	return &correction, &record, nil
}

// v2PackageImpactGate rechecks the non-decidable impact state inside the
// write: a contribution committed first keeps acceptance withheld.
func (d *V2Desk) v2PackageImpactGate(order V2Order, state *V2DecisionState, subject string) error {
	if order.Hold != "" {
		return fmt.Errorf("%w: the order is held: %s", errV2PackageEvidence, order.Hold)
	}
	for id := range state.Opens {
		if id != subject {
			return fmt.Errorf("%w: another decision is still open", errV2PackageEvidence)
		}
	}
	for _, correction := range state.Corrections {
		if correction.Pending {
			return fmt.Errorf("%w: a sample correction is still pending", errV2PackageEvidence)
		}
	}
	impact, err := v2ImpactStateFor(&order)
	if err != nil {
		return err
	}
	for _, report := range impact.Reports {
		if report.Resolved == "" && report.Hold != "" {
			return fmt.Errorf("%w: unresolved impact keeps readiness withheld", errV2PackageEvidence)
		}
	}
	if pending := v2PendingFeedbackContributions(order, impact); len(pending) > 0 {
		return fmt.Errorf("%w: feedback triage is pending for %s", errV2PackageEvidence, strings.Join(pending, ", "))
	}
	return nil
}

// v2PackageRequireCurrent verifies that a profile-backed package subject still
// binds the current signed scope seal and current grant generation.
func (d *V2Desk) v2PackageRequireCurrent(order V2Order, record V2CandidateEvidence) error {
	if !d.hasV2Profile() && d.cfg.Orders.V2ProfileFile == "" {
		return nil
	}
	current, err := d.CurrentOrderV2Scope(order.ID)
	if err != nil || current.Seal.Digest != record.ScopeDigest {
		return fmt.Errorf("%w: the sealed scope is no longer current", errV2DecisionStale)
	}
	grant, err := v2GrantForScopeSeal(order, d.Now(), current.Seal.Digest)
	if err != nil || grant.ScopeDigest == "" || grant.OrderV2ScopeSeal != current.Seal.Digest {
		return fmt.Errorf("%w: the grant is no longer current", errV2DecisionStale)
	}
	return nil
}

// v2GrantForScopeSeal returns the one unexpired grant bound to the exact
// sealed scope subject. A replacement scope seals a new subject and retires
// prior grants; the initial qualification generation may lead the authorization
// generation by one, so the scope seal (not a mutable order counter) is the
// binding checked here.
func v2GrantForScopeSeal(order V2Order, now time.Time, scopeSeal string) (V2Grant, error) {
	if scopeSeal == "" {
		return V2Grant{}, errors.New("current grant needs a sealed scope")
	}
	var decisions V2DecisionState
	if err := order.Unit(v2DecisionUnit, &decisions); err != nil {
		return V2Grant{}, errors.New("V2 order has no decision state")
	}
	decisions.init()
	var grants []V2Grant
	for _, grant := range decisions.Grants {
		if grant.Order != order.ID || grant.OrderV2ScopeSeal != scopeSeal {
			continue
		}
		grants = append(grants, grant)
	}
	if len(grants) != 1 {
		return V2Grant{}, errors.New("V2 order needs exactly one current grant for its sealed scope")
	}
	if !now.Before(grants[0].Expires) {
		return V2Grant{}, errors.New("V2 grant expired")
	}
	return grants[0], nil
}

// v2PackagePendingVote commits one counted acceptance vote that does not yet
// complete quorum. The vote, its receipt and the retirement of expired seats
// are one signed transition.
func (d *V2Desk) v2PackagePendingVote(mem v2DecisionMem, res V2PackageResponse, expected chat.V2DecisionChallenge, retired []V2RetiredVote, retained map[string][]V2DecisionVote, assignment V2Assignment, candidate V2CandidateRef, lifetime time.Duration, pending []string, counted int) (V2Receipt, error) {
	reviewer := res.Event.Challenge.Binding.Reviewer
	return d.v2DecisionMutate(mem, d.v2PackageEvent(v2ClosureDecide, digestOf(res.Event)), func(o *V2Order, state *V2DecisionState) (string, error) {
		if o.Revision != mem.order.Revision {
			return "", errV2DecisionReload
		}
		if digestOf(d.policy) != assignment.PolicyDigest {
			return "", errV2DecisionStale
		}
		freshened, exists := state.Assignments[assignment.ID]
		if !exists || freshened.Retired != "" || freshened.SubjectDigest != assignment.SubjectDigest {
			return "", errV2PackageClosed
		}
		stored, ok := state.Challenges[v2ChallengeKey(assignment.ID, reviewer, assignment.Role)]
		if !ok || stored != expected || !d.Now().Before(expected.Deadline) {
			return "", errV2DecisionExpired
		}
		for _, votes := range retained {
			for _, kept := range votes {
				seat := state.Assignments[kept.Assignment]
				if reason := v2VoteInvalid(*o, seat, kept, d.Now(), lifetime); reason != "" {
					return "", errV2DecisionExpired
				}
			}
		}
		for id, votes := range retained {
			seat, exists := state.Assignments[id]
			if !exists || seat.Retired != "" {
				continue
			}
			if len(votes) > v2DecisionMaxVotes {
				return "", errors.New("V2 decision votes exceed the bound")
			}
			state.Votes[id] = votes
			if resolved, _, countErr := v2CountVotes(seat, votes, true); countErr == nil && resolved >= seat.Requires {
				seat.Resolved = true
				seat.Updated = d.Now()
				v2RetireAssignmentDeliveries(state, id, "decided")
				state.Assignments[id] = seat
			}
		}
		state.Retired = append(state.Retired, retired...)
		if len(state.Retired) > v2DecisionMaxRetired {
			state.Retired = state.Retired[len(state.Retired)-v2DecisionMaxRetired:]
		}
		v2RetireChallenge(state, assignment.ID, reviewer, assignment.Role)
		closure, closureErr := v2ClosureStateFor(o)
		if closureErr != nil {
			return "", closureErr
		}
		if len(closure.Handled) >= v2ClosureMaxHandled {
			var oldest string
			var oldestAt time.Time
			for nonce, prior := range closure.Handled {
				if oldest == "" || prior.At.Before(oldestAt) {
					oldest, oldestAt = nonce, prior.At
				}
			}
			delete(closure.Handled, oldest)
		}
		closure.Handled[res.Event.Challenge.Nonce] = v2PackageHandled{
			EventDigest: digestOf(res.Event), Candidate: candidate.Digest, Verdict: res.Answer.Verdict,
			Stage: o.Stage, Complete: false, Pending: slices.Clone(pending), Counted: counted, At: d.Now(),
		}
		if storeErr := closure.store(o); storeErr != nil {
			return "", storeErr
		}
		return "pending quorum", nil
	})
}

// v2PackageHandledOutcome rebuilds a lost reply from the durable record.
func (d *V2Desk) v2PackageHandledOutcome(id string, mem v2DecisionMem, closure v2ClosureState, handled v2PackageHandled) (V2PackageOutcome, error) {
	out := V2PackageOutcome{
		Order: id, Candidate: handled.Candidate, Outcome: handled.Outcome, Stage: handled.Stage,
		Complete: handled.Complete, Pending: slices.Clone(handled.Pending), Counted: handled.Counted,
	}
	if record, ok := closure.Candidates[handled.Candidate]; ok {
		out.Generation = record.Generation
	}
	if handled.Disposition != "" {
		seal, err := d.v2ClosureLoadSeal(handled.Disposition)
		if err != nil {
			return out, err
		}
		var disposition evidence.OrderV2Disposition
		if err = d.v2ClosureSeal(seal, evidence.OrderKindDispositionV2, &disposition); err != nil {
			return out, err
		}
		out.Disposition, out.Seal = disposition, seal
	}
	if handled.Correction != "" {
		impact, err := v2ImpactStateFor(&mem.order)
		if err != nil {
			return out, err
		}
		var latest *V2Correction
		for _, candidate := range impact.Corrections {
			if candidate.ID == handled.Correction || candidate.Digest == handled.Correction {
				copied := candidate
				latest = &copied
			}
		}
		out.Correction = latest
	}
	if current, ok, err := mem.order.CurrentCandidate(); err == nil && ok && current.Digest != handled.Candidate {
		out.Historical = true
	}
	return out, nil
}

// v2PackageClosedSubject returns the recorded outcome for an already closed
// candidate (or order) without changing anything. The event must still verify
// against the challenge the coordinator signed.
func (d *V2Desk) v2PackageClosedSubject(ctx context.Context, a OrderAuthority, id string, mem v2DecisionMem, closure v2ClosureState, res V2PackageResponse) (V2PackageOutcome, bool, error) {
	var out V2PackageOutcome
	b := res.Event.Challenge.Binding
	if b.OrderID != id || b.Project != mem.order.Project || b.Purpose != chat.V2DecisionPackage {
		return out, false, errV2DecisionStale
	}
	gatewayKey, err := d.v2DecisionGatewayKey()
	if err != nil {
		return out, false, err
	}
	if err = chat.VerifyV2DecisionEvent(res.Event, res.Event.Challenge, d.journal.pub, gatewayKey, d.Now(), chat.DefaultReplayWindow); err != nil {
		return out, false, err
	}
	assignment, known := mem.state.Assignments[b.Assignment]
	if !known {
		return out, false, errV2DecisionStale
	}
	if proposal, proposalErr := d.ProposalStatus(id); proposalErr == nil && proposal.Frozen.Digest == assignment.ScopeDigest {
		if _, authErr := d.v2Authority(ctx, a, mem.order, proposal.Frozen, proposal.Envelope, b.Reviewer, assignment.Role, assignment.SubjectDigest); authErr != nil {
			return out, false, authErr
		}
	}
	var record V2CandidateEvidence
	found := false
	for _, digest := range closure.Sequence {
		entry := closure.Candidates[digest]
		if entry.Generation != b.Generation || entry.Outcome == "" {
			continue
		}
		record, found = entry, true
	}
	if !found {
		return out, false, errV2DecisionStale
	}
	out = V2PackageOutcome{
		Order: id, Candidate: record.Candidate, Generation: record.Generation, Outcome: record.Outcome,
		Stage: mem.order.Stage, Complete: true, Historical: true,
	}
	if record.Disposition != "" {
		seal, loadErr := d.v2ClosureLoadSeal(record.Disposition)
		if loadErr != nil {
			return out, false, loadErr
		}
		var disposition evidence.OrderV2Disposition
		if loadErr = d.v2ClosureSeal(seal, evidence.OrderKindDispositionV2, &disposition); loadErr != nil {
			return out, false, loadErr
		}
		out.Disposition, out.Seal = disposition, seal
	}
	return out, false, nil
}

// v2PackageEnsureCheckpoint seals and records the external freshness anchor for
// one closed candidate. It is idempotent, so a lost reply never issues a
// second anchor.
func (d *V2Desk) v2PackageEnsureCheckpoint(id, candidateDigest string, dispositionSeal evidence.OrderSeal, sequence uint64) (evidence.OrderSeal, error) {
	order, head, err := d.Load(id)
	if err != nil {
		return evidence.OrderSeal{}, err
	}
	if sequence == 0 {
		sequence = head
	}
	if sequence == 0 {
		return evidence.OrderSeal{}, errors.New("cannot anchor a decision without a committed sequence")
	}
	closure, err := v2ClosureStateFor(&order)
	if err != nil {
		return evidence.OrderSeal{}, err
	}
	record, ok := closure.Candidates[candidateDigest]
	if !ok || record.Outcome == "" || record.Disposition == "" {
		return evidence.OrderSeal{}, errors.New("cannot anchor an open or unknown candidate")
	}
	if record.Checkpoint != "" {
		return d.v2ClosureLoadSeal(record.Checkpoint)
	}
	scope, _, _, _, err := d.v2PackageDocs(record)
	if err != nil {
		return evidence.OrderSeal{}, err
	}
	var disposition evidence.OrderV2Disposition
	if err = d.v2ClosureSeal(dispositionSeal, evidence.OrderKindDispositionV2, &disposition); err != nil {
		return evidence.OrderSeal{}, err
	}
	history, err := d.v2PackageHistory(closure, record)
	if err != nil {
		return evidence.OrderSeal{}, err
	}
	var corrections []string
	for _, seal := range history {
		var row evidence.OrderV2Disposition
		if err = d.v2ClosureSeal(seal, evidence.OrderKindDispositionV2, &row); err != nil {
			return evidence.OrderSeal{}, err
		}
		for _, correction := range row.Corrections {
			corrections = append(corrections, correction.Digest)
		}
	}
	for _, correction := range disposition.Corrections {
		corrections = append(corrections, correction.Digest)
	}
	checkpoint := evidence.OrderV2Checkpoint{
		OrderID: id, Revision: scope.Revision, Generation: record.Generation, Sequence: sequence,
		Candidate: record.Candidate, Disposition: dispositionSeal.Digest,
		Trials: append([]string(nil), disposition.TrialRefs...), Corrections: corrections, ObservedAt: d.Now(),
	}
	sealed, err := evidence.SealOrder(evidence.OrderKindCheckpointV2, checkpoint, d.journal.key)
	if err != nil {
		return evidence.OrderSeal{}, err
	}
	blob, err := d.v2ClosureStoreSeal(sealed)
	if err != nil {
		return evidence.OrderSeal{}, err
	}
	event := d.v2PackageEvent(v2ClosurePoint, dispositionSeal.Digest)
	_, err = d.Update(id, event, func(o *V2Order) (string, error) {
		fresh, freshErr := v2ClosureStateFor(o)
		if freshErr != nil {
			return "", freshErr
		}
		entry, exists := fresh.Candidates[candidateDigest]
		if !exists || entry.Disposition != record.Disposition {
			return "", errV2PackageClosed
		}
		if entry.Checkpoint != "" {
			return "checkpoint-recorded", nil
		}
		entry.Checkpoint = blob
		fresh.Candidates[candidateDigest] = entry
		return "checkpoint-recorded", fresh.store(o)
	})
	if err != nil {
		return evidence.OrderSeal{}, err
	}
	return sealed, nil
}

// v2PackageMarkCandidate records the winning disposition on the immutable
// candidate reference, so later comments and exports see the same status.
func v2PackageMarkCandidate(order *V2Order, candidateDigest, outcome string) error {
	history, err := order.CandidateHistory()
	if err != nil {
		return err
	}
	matched := false
	for index := range history {
		if history[index].Digest == candidateDigest {
			history[index].Disposition = outcome
			matched = true
		}
	}
	if !matched {
		return errors.New("closed V2 candidate is not in the candidate history")
	}
	if err = order.PutUnit(v2UnitCandidateHistory, history); err != nil {
		return err
	}
	current, ok, err := order.CurrentCandidate()
	if err != nil {
		return err
	}
	if ok && current.Digest == candidateDigest {
		current.Disposition = outcome
		return order.PutUnit(v2UnitCandidate, current)
	}
	return nil
}

func trialSealDigests(seals []evidence.OrderSeal) []string {
	digests := make([]string, 0, len(seals))
	for _, seal := range seals {
		digests = append(digests, seal.Digest)
	}
	slices.Sort(digests)
	return digests
}

func v2PackageCorrectionID(correction *V2Correction) string {
	if correction == nil {
		return ""
	}
	return correction.ID
}

// v2PackageActiveCorrections names the corrections that still bind the order.
func v2PackageActiveCorrections(order V2Order, scope evidence.OrderV2Scope) []string {
	impact, err := v2ImpactStateFor(&order)
	if err != nil {
		return nil
	}
	var ids []string
	for _, correction := range v2ActiveCorrections(impact) {
		if _, ok := v2EvidenceObligation(scope, correction.Requirement); ok || scope.OrderID == "" {
			ids = append(ids, correction.ID)
		}
	}
	slices.Sort(ids)
	return ids
}
