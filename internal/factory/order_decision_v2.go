package factory

// V2 decision routing (KTD2/KTD5/U7).
//
// V2 decisions are separate from the V1 person-and-role pending key. A subject
// is mapped to the policy's owners and eligible alternates, each invitation is
// delivered through a durable, idempotent delivery list, and the short-lived
// challenge is issued only when a person picks the decision up. Every counted
// vote is rechecked against the current policy, repository permissions, proof
// access and risk thresholds. Only an explicit, current decision by an
// eligible person advances work.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/spec"
)

const (
	v2DecisionUnit   = "decisions"
	v2DecisionSchema = "esf/order/decision/state/v2"

	v2DecisionRoutes  = "decision_route"
	v2DecisionIssue   = "decision_issue"
	v2DecisionReissue = "decision_reassign"
	v2DecisionAck     = "decision_ack"
	v2DecisionConfirm = "decision_confirm"

	v2DecisionMaxAssignments = 128
	v2DecisionMaxDeliveries  = 512
	v2DecisionMaxVotes       = 32
	v2DecisionMaxCorrections = 64
	v2DecisionMaxRetired     = 256
	v2DecisionMaxHandled     = 512
	v2DecisionMaxAnswerIDs   = 64
	v2DecisionMaxCorrection  = 4096
	v2DecisionAlternates     = 4
	// v2DecisionRetryLimit bounds reload-and-revalidate attempts when another
	// writer moves the journal head between validation and the conditional
	// append (KTD2).
	v2DecisionRetryLimit   = 8
	v2DecisionRetryBackoff = 2 * time.Millisecond
)

var (
	errV2DecisionUnavailable = errors.New("V2 decision authority is unavailable")
	errV2DecisionUnrouted    = errors.New("V2 decision cannot be routed to an eligible owner")
	errV2DecisionStale       = errors.New("V2 decision subject or authority changed")
	errV2DecisionReload      = errors.New("V2 decision needs a reload after concurrent contention")
	errV2DecisionExpired     = errors.New("V2 decision authorization expired")
	errV2DecisionIneligible  = errors.New("person is not eligible to decide this subject")
	errV2DecisionSample      = errors.New("sample is not the current sample for this checkpoint")
)

// V2CheckpointSubject is the exact sample gate the owner is deciding. The
// sample, producer tree and fixture digests are bound into the subject so a
// replacement sample cannot reuse an old approval.
type V2CheckpointSubject struct {
	Checkpoint string `json:"checkpoint"`
	Sample     string `json:"sample"`
	Producer   string `json:"producer"`
	Fixture    string `json:"fixture"`
}

func (s V2CheckpointSubject) validate() error {
	if !orderName.MatchString(s.Checkpoint) || !evidenceDigestShapePattern.MatchString(s.Sample) ||
		!evidenceDigestShapePattern.MatchString(s.Producer) || !evidenceDigestShapePattern.MatchString(s.Fixture) {
		return errors.New("invalid V2 checkpoint subject")
	}
	return nil
}

// V2DisputeSubject is one competing interpretation shown to its owner: the
// question, the alternatives, the affected requirements, the consequence and a
// recommendation.
type V2DisputeSubject struct {
	Question       string   `json:"question"`
	Options        []string `json:"options"`
	Affected       []string `json:"affected,omitempty"`
	Consequence    string   `json:"consequence"`
	Recommendation string   `json:"recommendation"`
	Team           string   `json:"team,omitempty"`
}

func (s V2DisputeSubject) validate() error {
	if strings.TrimSpace(s.Question) == "" || len(s.Question) > 2048 || strings.TrimSpace(s.Consequence) == "" || len(s.Consequence) > 2048 || strings.TrimSpace(s.Recommendation) == "" || len(s.Recommendation) > 2048 {
		return errors.New("V2 dispute needs a question, consequence and recommendation")
	}
	if len(s.Options) < 2 || len(s.Options) > 8 {
		return errors.New("V2 dispute needs two to eight alternatives")
	}
	seen := map[string]bool{}
	for _, option := range s.Options {
		if strings.TrimSpace(option) == "" || len(option) > 256 || seen[option] {
			return errors.New("V2 dispute has an empty or duplicate alternative")
		}
		seen[option] = true
	}
	if len(s.Affected) > 32 {
		return errors.New("V2 dispute names too many affected requirements")
	}
	return nil
}

// V2DecisionTarget selects the subject to route. Scope decisions read the
// frozen proposal; checkpoint and dispute decisions carry their exact subject
// material. Recipient is an optional routing preference that must itself be an
// eligible owner.
type V2DecisionTarget struct {
	Purpose    chat.V2DecisionPurpose `json:"purpose"`
	Recipient  string                 `json:"recipient,omitempty"`
	Checkpoint V2CheckpointSubject    `json:"checkpoint,omitempty"`
	Dispute    V2DisputeSubject       `json:"dispute,omitempty"`
}

// V2DecisionAnswer is the frozen human answer bound into the challenge. The
// verdict is inside the frozen content, so a gateway cannot substitute one
// action for another.
type V2DecisionAnswer struct {
	Verdict     string          `json:"verdict"`
	Choice      string          `json:"choice,omitempty"`
	Correction  string          `json:"correction,omitempty"`
	ScopeChange bool            `json:"scope_change,omitempty"`
	Reason      string          `json:"reason,omitempty"`
	Answers     map[string]bool `json:"answers,omitempty"`
}

func (a V2DecisionAnswer) validate(purpose chat.V2DecisionPurpose) error {
	if !purpose.VerdictAllowed(a.Verdict) {
		return errors.New("answer verdict does not belong to this decision purpose")
	}
	if len(a.Reason) > 1024 || len(a.Correction) > v2DecisionMaxCorrection || len(a.AnswerIDs()) > v2DecisionMaxAnswerIDs {
		return errors.New("V2 decision answer exceeds its bounds")
	}
	if purpose == chat.V2DecisionCheckpoint {
		if a.Verdict == "correct" && strings.TrimSpace(a.Correction) == "" {
			return errors.New("a sample correction needs specific corrected behavior")
		}
		if a.Verdict == "approve" && (a.Correction != "" || a.ScopeChange) {
			return errors.New("an approval carries no correction or scope change")
		}
	}
	if purpose != chat.V2DecisionCheckpoint && (a.Correction != "" || a.ScopeChange) {
		return errors.New("only a sample correction can request a scope change")
	}
	if a.Choice != "" && len(a.Choice) > 256 {
		return errors.New("V2 decision choice is too long")
	}
	return nil
}

// AnswerIDs returns the sorted manual judgment identifiers answered.
func (a V2DecisionAnswer) AnswerIDs() []string {
	ids := make([]string, 0, len(a.Answers))
	for id := range a.Answers {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// V2Assignment maps one subject and role to a primary owner and eligible
// alternates. The subject never changes when an owner is replaced.
type V2Assignment struct {
	ID                      string                 `json:"id"`
	Route                   string                 `json:"route"`
	Purpose                 chat.V2DecisionPurpose `json:"purpose"`
	Role                    string                 `json:"role"`
	ScopeRevision           uint64                 `json:"scope_revision"`
	Generation              uint64                 `json:"generation"`
	ScopeDigest             string                 `json:"scope_digest"`
	OrderV2ScopeSeal        string                 `json:"order_v2_scope_seal,omitempty"`
	OrderV2ScopeBlob        string                 `json:"order_v2_scope_blob,omitempty"`
	TrialInstructionsDigest string                 `json:"trial_instructions_digest,omitempty"`
	SubjectDigest           string                 `json:"subject_digest"`
	DetailDigest            string                 `json:"detail_digest"`
	PolicyDigest            string                 `json:"policy_digest"`
	Requires                int                    `json:"requires"`
	Manual                  []string               `json:"manual,omitempty"`
	Owner                   string                 `json:"owner"`
	Alternates              []string               `json:"alternates,omitempty"`
	Delivery                string                 `json:"delivery"`
	Attempt                 int                    `json:"attempt"`
	Resolved                bool                   `json:"resolved,omitempty"`
	Retired                 string                 `json:"retired,omitempty"`
	Blocked                 string                 `json:"blocked,omitempty"`
	Created                 time.Time              `json:"created"`
	Updated                 time.Time              `json:"updated"`
}

// V2Delivery is one durable invitation. Redelivery keeps the same ID; a
// reassignment retires it and creates a new one for the unchanged subject.
type V2Delivery struct {
	ID            string                 `json:"id"`
	Assignment    string                 `json:"assignment"`
	Purpose       chat.V2DecisionPurpose `json:"purpose"`
	Role          string                 `json:"role"`
	Recipient     string                 `json:"recipient"`
	SubjectDigest string                 `json:"subject_digest"`
	IssuedAt      time.Time              `json:"issued_at"`
	Deadline      time.Time              `json:"deadline"`
	Acknowledged  time.Time              `json:"acknowledged,omitempty"`
	Retired       string                 `json:"retired,omitempty"`
}

// V2DecisionVote is one counted decision with the fresh facts that supported
// it. The signed event remains the durable record; Facts and ProofAccess are
// the observations made for this count.
type V2DecisionVote struct {
	Assignment  string                 `json:"assignment"`
	Event       chat.V2DecisionEvent   `json:"event"`
	Answer      V2DecisionAnswer       `json:"answer"`
	Principal   string                 `json:"principal"`
	Facts       []forge.PermissionFact `json:"facts,omitempty"`
	ProofAccess string                 `json:"proof_access,omitempty"`
	Checked     time.Time              `json:"checked"`
}

// V2PresentedTask is the owner-readable summary of one proposed task.
type V2PresentedTask struct {
	ID, Kind, Owner, Repository, Summary, Risk string
}

// V2PresentedSource attributes a recorded request contribution without
// exposing its full private text in the decision packet.
type V2PresentedSource struct {
	ID       string `json:"id"`
	Author   string `json:"author"`
	Revision uint64 `json:"revision"`
	Kind     string `json:"kind,omitempty"`
}

// V2DecisionPresentation is the exact packet shown to the owner. It carries
// requested and proposed behavior, exclusions, interfaces, risks, limits, cost,
// checkpoints and links to full supporting detail.
type V2DecisionPresentation struct {
	Schema                  string                 `json:"schema"`
	Project                 string                 `json:"project"`
	Order                   string                 `json:"order"`
	Purpose                 chat.V2DecisionPurpose `json:"purpose"`
	Role                    string                 `json:"role"`
	ScopeRevision           uint64                 `json:"scope_revision"`
	Generation              uint64                 `json:"generation"`
	PolicyDigest            string                 `json:"policy_digest"`
	ScopeDigest             string                 `json:"scope_digest"`
	OrderV2ScopeSeal        string                 `json:"order_v2_scope_seal,omitempty"`
	OrderV2ScopeBlob        string                 `json:"order_v2_scope_blob,omitempty"`
	TrialInstructionsDigest string                 `json:"trial_instructions_digest,omitempty"`
	SubjectDigest           string                 `json:"subject_digest"`

	Requested     string               `json:"requested"`
	Contributions []V2PresentedSource  `json:"contributions,omitempty"`
	Proposed      []string             `json:"proposed,omitempty"`
	Examples      []spec.V2Example     `json:"examples,omitempty"`
	Exclusions    []string             `json:"exclusions,omitempty"`
	Interfaces    map[string]string    `json:"interfaces,omitempty"`
	Risks         []string             `json:"risks,omitempty"`
	MaxRisk       string               `json:"max_risk,omitempty"`
	Limits        spec.V2Limits        `json:"limits"`
	Budget        spec.V2Budget        `json:"budget"`
	EstimatedCost spec.V2Cost          `json:"estimated_cost"`
	Checkpoints   []spec.V2Checkpoint  `json:"checkpoints,omitempty"`
	Tasks         []V2PresentedTask    `json:"tasks,omitempty"`
	Gaps          []spec.V2Gap         `json:"gaps,omitempty"`
	Manual        []string             `json:"manual,omitempty"`
	Detail        map[string]string    `json:"detail"`
	Checkpoint    *V2CheckpointSubject `json:"checkpoint,omitempty"`
	Dispute       *V2DisputeSubject    `json:"dispute,omitempty"`
	Digest        string               `json:"digest"`
}

func (p *V2DecisionPresentation) seal() {
	c := *p
	c.Digest = ""
	p.Digest = digestOf(c)
}

// V2OpenDecision records one unanswered subject. Integration stays paused
// while any subject is open.
type V2OpenDecision struct {
	SubjectDigest string                 `json:"subject_digest"`
	Purpose       chat.V2DecisionPurpose `json:"purpose"`
	Roles         []string               `json:"roles"`
	Opened        time.Time              `json:"opened"`
}

// V2SampleCorrection is a durable, specific correction request. A repair must
// present a fresh sample; a request beyond the grant returns to planning.
type V2SampleCorrection struct {
	ID            string    `json:"id"`
	Checkpoint    string    `json:"checkpoint"`
	SubjectDigest string    `json:"subject_digest"`
	Sample        string    `json:"sample"`
	Text          string    `json:"text"`
	ScopeChange   bool      `json:"scope_change,omitempty"`
	Pending       bool      `json:"pending"`
	At            time.Time `json:"at"`
}

// V2Grant is the one authorization a clean scope approval produces. A retry
// recovers this record; it is never issued twice for one scope revision.
type V2Grant struct {
	Schema                  string    `json:"schema"`
	ID                      string    `json:"id"`
	Order                   string    `json:"order"`
	ScopeDigest             string    `json:"scope_digest"`
	OrderV2ScopeSeal        string    `json:"order_v2_scope_seal,omitempty"`
	OrderV2ScopeBlob        string    `json:"order_v2_scope_blob,omitempty"`
	TrialInstructionsDigest string    `json:"trial_instructions_digest,omitempty"`
	ProfileDigest           string    `json:"profile_digest,omitempty"`
	PolicyDigest            string    `json:"policy_digest"`
	SubjectDigest           string    `json:"subject_digest"`
	Decision                string    `json:"decision"`
	ScopeRevision           uint64    `json:"scope_revision"`
	Generation              uint64    `json:"generation"`
	Principals              []string  `json:"principals"`
	ApprovedAt              time.Time `json:"approved_at"`
	Expires                 time.Time `json:"expires"`
	Start                   string    `json:"start_request"`
}

// V2Dispatch records the recoverable start request for a committed grant.
type V2Dispatch struct {
	EventID string    `json:"event_id"`
	Grant   string    `json:"grant"`
	Start   string    `json:"start_request"`
	Status  string    `json:"status"`
	At      time.Time `json:"at"`
}

// V2RetiredVote records why a prior vote no longer counts.
type V2RetiredVote struct {
	Assignment string    `json:"assignment"`
	Reviewer   string    `json:"reviewer"`
	Reason     string    `json:"reason"`
	At         time.Time `json:"at"`
}

// V2HandledDecision makes a lost confirmation reply recoverable. Retrying the
// same signed event returns the recorded outcome without a second grant.
type V2HandledDecision struct {
	Nonce         string          `json:"nonce"`
	EventDigest   string          `json:"event_digest"`
	EventID       string          `json:"event_id"`
	Assignment    string          `json:"assignment"`
	SubjectDigest string          `json:"subject_digest"`
	Verdict       string          `json:"verdict"`
	Stage         string          `json:"stage"`
	Counted       int             `json:"counted,omitempty"`
	Complete      bool            `json:"complete"`
	Pending       []string        `json:"pending,omitempty"`
	Retired       []V2RetiredVote `json:"retired,omitempty"`
	Correction    string          `json:"correction,omitempty"`
	Resolution    string          `json:"resolution"`
	At            time.Time       `json:"at"`
}

// V2DecisionState is the durable decision unit. Every map is bounded by the
// route and confirmation paths before it is written.
type V2DecisionState struct {
	Schema        string                              `json:"schema"`
	Presentations map[string]V2DecisionPresentation   `json:"presentations,omitempty"`
	Assignments   map[string]V2Assignment             `json:"assignments,omitempty"`
	Deliveries    map[string]V2Delivery               `json:"deliveries,omitempty"`
	Challenges    map[string]chat.V2DecisionChallenge `json:"challenges,omitempty"`
	Votes         map[string][]V2DecisionVote         `json:"votes,omitempty"`
	Corrections   []V2SampleCorrection                `json:"corrections,omitempty"`
	Grants        map[string]V2Grant                  `json:"grants,omitempty"`
	Dispatch      map[string]V2Dispatch               `json:"dispatch,omitempty"`
	Opens         map[string]V2OpenDecision           `json:"opens,omitempty"`
	Handled       map[string]V2HandledDecision        `json:"handled,omitempty"`
	Retired       []V2RetiredVote                     `json:"retired,omitempty"`
	RetiredGrants []V2Grant                           `json:"retired_grants,omitempty"`
	Resume        string                              `json:"resume,omitempty"`
	// ScopeRevisions numbers each frozen scope digest for the lifetime of the
	// order. A checkpoint or dispute decision binds the revision it belongs to.
	ScopeRevisions    map[string]uint64 `json:"scope_revisions,omitempty"`
	NextScopeRevision uint64            `json:"next_scope_revision,omitempty"`
}

func (s *V2DecisionState) init() {
	s.Schema = v2DecisionSchema
	if s.Presentations == nil {
		s.Presentations = map[string]V2DecisionPresentation{}
	}
	if s.Assignments == nil {
		s.Assignments = map[string]V2Assignment{}
	}
	if s.Deliveries == nil {
		s.Deliveries = map[string]V2Delivery{}
	}
	if s.Challenges == nil {
		s.Challenges = map[string]chat.V2DecisionChallenge{}
	}
	if s.Votes == nil {
		s.Votes = map[string][]V2DecisionVote{}
	}
	if s.Grants == nil {
		s.Grants = map[string]V2Grant{}
	}
	if s.Dispatch == nil {
		s.Dispatch = map[string]V2Dispatch{}
	}
	if s.Opens == nil {
		s.Opens = map[string]V2OpenDecision{}
	}
	if s.Handled == nil {
		s.Handled = map[string]V2HandledDecision{}
	}
	if s.ScopeRevisions == nil {
		s.ScopeRevisions = map[string]uint64{}
	}
}

// v2ScopeRevision returns the stable revision number of a frozen scope digest,
// minting the next number once. A later unrelated order revision never renumber
// an already routed scope.
func (s *V2DecisionState) v2ScopeRevision(digest string) uint64 {
	if revision, ok := s.ScopeRevisions[digest]; ok && revision > 0 {
		return revision
	}
	s.NextScopeRevision++
	s.ScopeRevisions[digest] = s.NextScopeRevision
	return s.NextScopeRevision
}

// v2PredictScopeRevision returns the revision a route would mint without
// mutating the state.
func (s V2DecisionState) v2PredictScopeRevision(digest string) uint64 {
	if revision, ok := s.ScopeRevisions[digest]; ok && revision > 0 {
		return revision
	}
	return s.NextScopeRevision + 1
}

func (s V2DecisionState) valid() error {
	if s.Schema != v2DecisionSchema {
		return errors.New("invalid V2 decision state")
	}
	return nil
}

type v2DecisionMem struct {
	order V2Order
	state V2DecisionState
	seq   uint64
}

func (d *V2Desk) v2DecisionLoad(id string) (v2DecisionMem, error) {
	var mem v2DecisionMem
	order, seq, err := d.Load(id)
	if err != nil {
		return mem, err
	}
	var state V2DecisionState
	if err = order.Unit(v2DecisionUnit, &state); err != nil && !errors.Is(err, os.ErrNotExist) {
		return mem, err
	}
	if len(state.Handled) > 0 || state.Schema != "" {
		if err = state.valid(); err != nil {
			return mem, err
		}
	}
	state.init()
	mem = v2DecisionMem{order: order, state: state, seq: seq}
	return mem, nil
}

// v2DecisionMutate applies one conditional transition. The caller validates
// external facts first; the mutation refuses when the order moved or the
// frozen subject changed in the meantime.
func (d *V2Desk) v2DecisionMutate(mem v2DecisionMem, ev V2Event, fn func(*V2Order, *V2DecisionState) (string, error)) (V2Receipt, error) {
	var receipt V2Receipt
	if err := ev.Validate(); err != nil {
		return receipt, err
	}
	if ev.Project != d.policy.Project {
		return receipt, errors.New("V2 decision event names another project")
	}
	receipt, err := d.Update(mem.order.ID, ev, func(o *V2Order) (string, error) {
		if o.Revision != mem.order.Revision {
			return "", errV2DecisionReload
		}
		var state V2DecisionState
		if unitErr := o.Unit(v2DecisionUnit, &state); unitErr != nil && !errors.Is(unitErr, os.ErrNotExist) {
			return "", unitErr
		}
		state.init()
		outcome, mutateErr := fn(o, &state)
		if mutateErr != nil {
			return "", mutateErr
		}
		if putErr := o.PutUnit(v2DecisionUnit, state); putErr != nil {
			return "", putErr
		}
		return outcome, nil
	})
	return receipt, err
}

func v2DecisionIDs(prefix, seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return prefix + hex.EncodeToString(sum[:12])
}

func v2ChallengeKey(assignment, reviewer, role string) string {
	return v2DecisionIDs("k2-", strings.Join([]string{"esf/order/decision/challenge", assignment, reviewer, role}, "\x00"))
}

func v2DeliveryID(assignment, recipient string, attempt int) string {
	return v2DecisionIDs("d2-", fmt.Sprintf("esf/order/decision/delivery\x00%s\x00%s\x00%d", assignment, recipient, attempt))
}

// v2DecisionGatewayKey returns the gateway key pinned for the decision
// purpose. It falls back to the V1 event key only when the operator has not
// configured a distinct decision key; a configured key of the wrong length is
// refused rather than silently replaced.
func (d *V2Desk) v2DecisionGatewayKey() (ed25519.PublicKey, error) {
	raw := d.policy.Approvals.DecisionKey
	if len(raw) > 0 {
		if len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("V2 decision gateway key has length %d, want %d", len(raw), ed25519.PublicKeySize)
		}
		return ed25519.PublicKey(slices.Clone(raw)), nil
	}
	if len(d.policy.Approvals.GatewayKey) != ed25519.PublicKeySize {
		return nil, errors.New("V2 decision gateway key is unavailable")
	}
	return ed25519.PublicKey(slices.Clone(d.policy.Approvals.GatewayKey)), nil
}

// v2Reviewers collapses linked GitHub/Teams identities and excludes every
// alias of the recorded requester or sponsor. A missing mapping makes the whole
// set unusable rather than silently widening who may decide.
func (d *V2Desk) v2Reviewers(order V2Order) (map[string]string, error) {
	request, ok, err := order.Request()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("V2 order has no attributed request")
	}
	links := map[string]string{}
	root := func(id string) string {
		for links[id] != "" {
			id = links[id]
		}
		return id
	}
	names := map[string]string{}
	for name, person := range d.policy.Approvals.People {
		if person.GitHub == "" || person.Teams == "" || name == "" || strings.TrimSpace(person.GitHub) != person.GitHub || strings.TrimSpace(person.Teams) != person.Teams || strings.TrimSpace(name) != name {
			continue
		}
		gh := "gh:" + strings.ToLower(person.GitHub)
		teams := "teams:" + strings.ToLower(person.Teams)
		if a, b := root(gh), root(teams); a != b {
			links[a] = b
		}
		names[name] = gh
	}
	excluded := map[string]bool{}
	for _, id := range []string{request.Author, request.Sponsor} {
		if id == "" {
			continue
		}
		if names[id] == "" {
			return nil, errV2DecisionIneligible
		}
		excluded[root(names[id])] = true
	}
	for name, gh := range names {
		if excluded[root(gh)] {
			delete(names, name)
		} else {
			names[name] = root(gh)
		}
	}
	return names, nil
}

// v2ApprovalFloor evaluates the risk policy for a frozen scope. An undeclared
// work type, an unavailable policy, a scope tier above the operator ceiling or
// too few distinct seats denies the authority.
func (d *V2Desk) v2ApprovalFloor(frozen spec.V2Frozen) (int, error) {
	risk := d.cfg.RiskPolicySnapshot(d.policy.RiskPolicy)
	if risk.failClosedReason() != "" {
		return 0, errors.New("unavailable work order risk policy")
	}
	decision := risk.Provisional(d.policy.WorkType, d.policy.Project, d.policy.Environment)
	if decision.FailClosed || !d.policy.MaxRisk.Valid() || decision.Tier.Rank() > d.policy.MaxRisk.Rank() {
		return 0, errors.New("work type or environment exceeds the approved risk policy")
	}
	scopeTier := RiskTier(frozen.MaxRisk)
	if !scopeTier.Valid() || scopeTier.Rank() > d.policy.MaxRisk.Rank() {
		return 0, errors.New("frozen scope risk exceeds the operator ceiling")
	}
	required := max(1, decision.RequiredApprovals)
	seats := 0
	for _, people := range frozen.Roles {
		seats += len(people)
	}
	if seats < required {
		return 0, errors.New("scope roles do not meet the provisional approval minimum")
	}
	return required, nil
}

func (d *V2Desk) v2Permission(ctx context.Context, a OrderAuthority, name string) ([]forge.PermissionFact, error) {
	if a == nil {
		return nil, errV2DecisionUnavailable
	}
	person := d.policy.Approvals.People[name]
	if person.GitHub == "" || person.Teams == "" || len(d.policy.Repositories) == 0 {
		return nil, errV2DecisionIneligible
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
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errV2DecisionUnavailable, err)
		}
		if !fact.Verified || !fact.MeetsRequirement || fact.AccountType != "User" || fact.Repository != repo.Slug ||
			fact.Provider != forge.ProviderGitHub || !strings.EqualFold(fact.Actor, person.GitHub) ||
			!forge.MeetsRepositoryPermission(fact.Permission, minimum) {
			return nil, errV2DecisionIneligible
		}
		facts = append(facts, fact)
	}
	return facts, nil
}

func (d *V2Desk) v2ProofAccess(ctx context.Context, a OrderAuthority, order V2Order, person, role, subject string, frozen spec.V2Frozen) (string, error) {
	if a == nil {
		return "", errV2DecisionUnavailable
	}
	request, ok, err := order.Request()
	if err != nil {
		return "", err
	}
	if !ok {
		return "", errors.New("V2 order has no attributed request")
	}
	attachments := map[string]string{"request.json": digestOf(request), "scope.json": frozen.Digest}
	if candidate, current, candidateErr := order.CurrentCandidate(); candidateErr != nil {
		return "", candidateErr
	} else if current {
		attachments["candidate.json"] = candidate.Digest
	}
	gateway, ok := a.(orderProofAuthority)
	if !ok {
		resolved, err := d.policy.Approvals.proofGateway(d.policy.ReadPublicKey)
		if err != nil {
			return "", err
		}
		gateway = resolved
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	registered := d.policy.Approvals.People[person]
	return gateway.confirmProof(ctx, orderProofRequest{
		Version: OrderProofVersion, Nonce: hex.EncodeToString(nonce[:]), Deadline: deadline.UTC(),
		Project: order.Project, Order: order.ID, Subject: subject, User: person, Role: role,
		Tenant: d.policy.Approvals.Tenant, Teams: registered.Teams, GitHub: registered.GitHub, Evidence: attachments,
	})
}

// v2Eligible is one person's fresh authority for one assignment role.
type v2Eligible struct {
	Person    string
	Principal string
	Facts     []forge.PermissionFact
	Proof     string
}

// v2Authority rechecks every authority-bearing fact for one person: enrollment,
// linked identity, requester/sponsor alias exclusion, the role on both the
// operator registry and the frozen envelope, current repository permissions,
// proof access and the risk thresholds.
func (d *V2Desk) v2Authority(ctx context.Context, a OrderAuthority, order V2Order, frozen spec.V2Frozen, env spec.V2Envelope, person, role, subject string) (v2Eligible, error) {
	var eligible v2Eligible
	if a == nil {
		return eligible, errV2DecisionUnavailable
	}
	humans, err := d.v2Reviewers(order)
	if err != nil {
		return eligible, err
	}
	principal := humans[person]
	if principal == "" {
		return eligible, errV2DecisionIneligible
	}
	registered, ok := d.policy.Approvals.People[person]
	if !ok || !slices.Contains(registered.Roles, role) || registered.GitHub == "" || registered.Teams == "" {
		return eligible, errV2DecisionIneligible
	}
	if p, ok := env.People[person]; !ok || !slices.Contains(p.Roles, role) {
		return eligible, errV2DecisionIneligible
	}
	if _, err = d.v2ApprovalFloor(frozen); err != nil {
		return eligible, err
	}
	facts, err := d.v2Permission(ctx, a, person)
	if err != nil {
		return eligible, err
	}
	proof, err := d.v2ProofAccess(ctx, a, order, person, role, subject, frozen)
	if err != nil {
		return eligible, err
	}
	return v2Eligible{Person: person, Principal: principal, Facts: facts, Proof: proof}, nil
}

// v2ManualJudgments returns the manual example IDs assigned to one role. A
// counted vote must positively cover exactly this set.
func v2ManualJudgments(frozen spec.V2Frozen, role string) []string {
	var ids []string
	for _, example := range frozen.Examples {
		binding, ok := frozen.Checks[example.ID]
		if ok && binding.ManualRole == role {
			ids = append(ids, example.ID)
		}
	}
	slices.Sort(ids)
	return ids
}

// v2RoleHolder reports whether a person may hold a role in the frozen scope.
func v2RoleHolder(env spec.V2Envelope, person, role string) bool {
	p, ok := env.People[person]
	return ok && slices.Contains(p.Roles, role)
}

// v2RoleCandidates returns every envelope holder of a role in stable order.
func v2RoleCandidates(env spec.V2Envelope, role string) []string {
	var people []string
	for name, p := range env.People {
		if slices.Contains(p.Roles, role) {
			people = append(people, name)
		}
	}
	slices.Sort(people)
	return people
}

// v2OwnerRole picks the role a checkpoint owner decides under. A manual check
// role wins so the packet's assigned judgment is covered; otherwise the first
// sorted envelope role applies.
func v2OwnerRole(env spec.V2Envelope, frozen spec.V2Frozen, owner string) string {
	person, ok := env.People[owner]
	if !ok {
		return ""
	}
	roles := slices.Clone(person.Roles)
	slices.Sort(roles)
	for _, role := range roles {
		if len(v2ManualJudgments(frozen, role)) > 0 {
			return role
		}
	}
	if len(roles) > 0 {
		return roles[0]
	}
	return ""
}

// v2BuildPresentation composes the exact packet the owner sees. The digest is
// sealed after the subject digest is known.
func (d *V2Desk) v2BuildPresentation(order V2Order, proposal V2ProposalState, purpose chat.V2DecisionPurpose, role string, scopeRevision uint64, subjectFn func(*V2DecisionPresentation) string, checkpoint *V2CheckpointSubject, dispute *V2DisputeSubject, manual []string) (V2DecisionPresentation, error) {
	request, ok, err := order.Request()
	if err != nil {
		return V2DecisionPresentation{}, err
	}
	if !ok {
		return V2DecisionPresentation{}, errors.New("V2 order has no attributed request")
	}
	frozen, env := proposal.Frozen, proposal.Envelope
	packet := V2DecisionPresentation{
		Schema: "esf/order/decision/packet/v2", Project: order.Project, Order: order.ID,
		Purpose: purpose, Role: role, ScopeRevision: scopeRevision, Generation: order.Generation,
		PolicyDigest: digestOf(d.policy), ScopeDigest: frozen.Digest, Requested: request.Text,
		Exclusions: slices.Clone(frozen.Exclusions),
		Risks:      slices.Clone(frozen.Risks), MaxRisk: frozen.MaxRisk,
		Limits: env.Limits, Budget: env.Budget, EstimatedCost: frozen.Cost,
		Checkpoints: slices.Clone(frozen.Checkpoints), Gaps: slices.Clone(frozen.Gaps),
		Manual: slices.Clone(manual), Checkpoint: checkpoint, Dispute: dispute,
		Detail: map[string]string{
			"order": order.ID, "request": digestOf(request), "scope": frozen.Digest,
			"envelope": env.Digest, "evidence": frozen.EvidenceDigest, "draft": frozen.DraftDigest,
			"discovery": proposal.DiscoveryDigest,
		},
	}
	for _, id := range slices.Sorted(maps.Keys(order.Inputs)) {
		c := order.Inputs[id]
		packet.Contributions = append(packet.Contributions, V2PresentedSource{ID: id, Author: c.Author, Revision: c.Revision, Kind: c.Kind})
	}
	for _, example := range frozen.Examples {
		packet.Proposed = append(packet.Proposed, example.Requirement+": "+example.Then+" ("+example.Expected+" "+example.Unit+")")
	}
	packet.Examples = slices.Clone(frozen.Examples)
	packet.Interfaces = map[string]string{}
	for name, iface := range env.Interfaces {
		packet.Interfaces[name] = iface.Version
	}
	for _, task := range frozen.Tasks {
		packet.Tasks = append(packet.Tasks, V2PresentedTask{ID: task.ID, Kind: task.Kind, Owner: task.Owner, Repository: task.Repository, Summary: task.Summary, Risk: task.Risk})
	}
	if d.hasV2Profile() || d.cfg.Orders.V2ProfileFile != "" {
		record, scopeErr := d.CurrentOrderV2Scope(order.ID)
		if scopeErr != nil {
			return V2DecisionPresentation{}, scopeErr
		}
		if record.FrozenDigest != frozen.Digest || record.EnvelopeDigest != env.Digest {
			return V2DecisionPresentation{}, errors.New("V2 decision subject does not match the sealed evidence scope")
		}
		packet.OrderV2ScopeSeal = record.Seal.Digest
		packet.OrderV2ScopeBlob = record.Blob
		packet.TrialInstructionsDigest = record.TrialInstructionsDigest
		packet.Detail["profile"] = record.ProfileDigest
		packet.Detail["order_v2_scope_seal"] = record.Seal.Digest
		packet.Detail["order_v2_scope_blob"] = record.Blob
		packet.Detail["trial_instructions_digest"] = record.TrialInstructionsDigest
	} else if record, scopeErr := d.CurrentOrderV2Scope(order.ID); scopeErr == nil &&
		record.FrozenDigest == frozen.Digest && record.EnvelopeDigest == env.Digest {
		packet.OrderV2ScopeSeal = record.Seal.Digest
		packet.OrderV2ScopeBlob = record.Blob
		packet.TrialInstructionsDigest = record.TrialInstructionsDigest
		packet.Detail["order_v2_scope_seal"] = record.Seal.Digest
		packet.Detail["trial_instructions_digest"] = record.TrialInstructionsDigest
	}
	packet.SubjectDigest = subjectFn(&packet)
	packet.seal()
	return packet, nil
}

// v2PresentationSubject is the deterministic subject identity for one packet.
func v2PresentationSubject(purpose chat.V2DecisionPurpose, order V2Order, frozen spec.V2Frozen, scopeRevision uint64, packet *V2DecisionPresentation) string {
	body := struct {
		Purpose       chat.V2DecisionPurpose
		Order         string
		ScopeDigest   string
		ScopeRevision uint64
		Generation    uint64
		Packet        string
	}{purpose, order.ID, frozen.Digest, scopeRevision, order.Generation, digestOf(packet)}
	return digestOf(body)
}

// V2RoutingBlock is a visible reason a subject could not be routed to an
// eligible owner. It is stored on the assignment, never silently dropped.
type V2RoutingBlock struct {
	Role   string `json:"role"`
	Owner  string `json:"owner,omitempty"`
	Reason string `json:"reason"`
}

// V2DecisionRoute is the outcome of routing one decision subject.
type V2DecisionRoute struct {
	SubjectDigest string           `json:"subject_digest"`
	DetailDigest  string           `json:"detail_digest"`
	ScopeRevision uint64           `json:"scope_revision"`
	Generation    uint64           `json:"generation"`
	Assignments   []V2Assignment   `json:"assignments"`
	Deliveries    []V2Delivery     `json:"deliveries"`
	Blocked       []V2RoutingBlock `json:"blocked,omitempty"`
	Receipt       V2Receipt        `json:"receipt"`
}

type v2RolePlan struct {
	Role       string
	Seat       int
	Requires   int
	Assigned   []string
	Candidates []string
	Manual     []string
	Owner      string
	Alternates []string
	Blocked    string
}

// v2RouteMaterial validates the current order state and composes the exact
// subject packet plus the required role plans. It never mutates the journal.
func (d *V2Desk) v2RouteMaterial(mem v2DecisionMem, target V2DecisionTarget) (V2DecisionPresentation, string, []v2RolePlan, error) {
	var empty V2DecisionPresentation
	proposal, err := d.ProposalStatus(mem.order.ID)
	if err != nil {
		return empty, "", nil, err
	}
	frozen, env := proposal.Frozen, proposal.Envelope
	if frozen.Digest == "" || !frozen.Sealed() {
		return empty, "", nil, errors.New("V2 order has no sealed frozen proposal")
	}
	if env.Digest == "" || !env.Sealed() {
		return empty, "", nil, errors.New("V2 order has no sealed operator envelope")
	}
	if _, err = d.v2ApprovalFloor(frozen); err != nil {
		return empty, "", nil, err
	}
	scopeRevision := mem.state.v2PredictScopeRevision(frozen.Digest)
	var plans []v2RolePlan
	var packet V2DecisionPresentation
	switch target.Purpose {
	case chat.V2DecisionScope:
		if mem.order.Stage != V2StageScopeReview {
			return empty, "", nil, errors.New("V2 order is not awaiting scope authorization")
		}
		for _, grant := range mem.state.Grants {
			if grant.ScopeDigest == frozen.Digest {
				return empty, "", nil, errors.New("V2 scope revision is already authorized")
			}
		}
		roles := slices.Sorted(maps.Keys(env.Roles))
		if len(roles) == 0 {
			return empty, "", nil, errors.New("V2 scope has no review roles")
		}
		busy := map[string]bool{}
		for _, people := range frozen.Roles {
			for _, person := range people {
				busy[person] = true
			}
		}
		for _, role := range roles {
			requires := env.Roles[role]
			assigned := slices.Clone(frozen.Roles[role])
			slices.Sort(assigned)
			// One assignment per seat: each seat counts one distinct
			// principal, and the spec already assigned distinct people.
			for seat := range requires {
				plan := v2RolePlan{Role: role, Seat: seat, Requires: 1}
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
			if requires < 1 {
				plans = append(plans, v2RolePlan{Role: role, Requires: 1, Blocked: "invalid quorum for role"})
			}
		}
		packet, err = d.v2BuildPresentation(mem.order, proposal, target.Purpose, "", scopeRevision, func(p *V2DecisionPresentation) string {
			return v2PresentationSubject(target.Purpose, mem.order, frozen, scopeRevision, p)
		}, nil, nil, nil)
		if err != nil {
			return empty, "", nil, err
		}
	case chat.V2DecisionCheckpoint:
		if mem.order.Stage != V2StageRunning && mem.order.Stage != V2StageHeld {
			return empty, "", nil, errors.New("V2 order is not running a checkpoint")
		}
		if err = target.Checkpoint.validate(); err != nil {
			return empty, "", nil, err
		}
		for _, correction := range mem.state.Corrections {
			if correction.Checkpoint == target.Checkpoint.Checkpoint && correction.Pending && correction.Sample == target.Checkpoint.Sample {
				return empty, "", nil, errV2DecisionSample
			}
		}
		var checkpoint spec.V2Checkpoint
		found := false
		for _, candidate := range frozen.Checkpoints {
			if candidate.ID == target.Checkpoint.Checkpoint {
				checkpoint, found = candidate, true
				break
			}
		}
		if !found {
			return empty, "", nil, errV2DecisionSample
		}
		role := v2OwnerRole(env, frozen, checkpoint.Owner)
		manual := v2ManualJudgments(frozen, role)
		plan := v2RolePlan{Role: role, Requires: 1, Manual: manual}
		if checkpoint.Owner == "" || role == "" {
			plan.Blocked = "checkpoint owner has no eligible role in the frozen scope"
		} else {
			plan.Assigned = []string{checkpoint.Owner}
			for _, person := range v2RoleCandidates(env, role) {
				if person != checkpoint.Owner {
					plan.Candidates = append(plan.Candidates, person)
				}
			}
		}
		plans = []v2RolePlan{plan}
		subject := target.Checkpoint
		packet, err = d.v2BuildPresentation(mem.order, proposal, target.Purpose, role, scopeRevision, func(p *V2DecisionPresentation) string {
			return v2PresentationSubject(target.Purpose, mem.order, frozen, scopeRevision, p)
		}, &subject, nil, manual)
		if err != nil {
			return empty, "", nil, err
		}
	case chat.V2DecisionDispute:
		if mem.order.Stage != V2StageRunning && mem.order.Stage != V2StageHeld {
			return empty, "", nil, errors.New("V2 order is not running a dispute")
		}
		if err = target.Dispute.validate(); err != nil {
			return empty, "", nil, err
		}
		plan := v2RolePlan{Requires: 1}
		owner := ""
		if target.Dispute.Team != "" {
			team, ok := d.policy.Teams[target.Dispute.Team]
			if !ok {
				plan.Blocked = "affected team is not enrolled for cross-team ownership"
			} else if team.Owner == "" {
				plan.Blocked = "affected team has no owner"
			} else {
				owner = team.Owner
				plan.Role = v2OwnerRole(env, frozen, owner)
				if plan.Role == "" {
					plan.Blocked = "cross-team owner is not an eligible decision maker"
				}
			}
		} else if target.Recipient != "" {
			owner = target.Recipient
			if person, ok := env.People[owner]; ok && len(person.Roles) > 0 {
				plan.Role = slices.Sorted(slices.Values(person.Roles))[0]
			} else {
				plan.Blocked = "requested dispute owner has no eligible role"
			}
		} else {
			plan.Blocked = "dispute names no affected team or owner"
		}
		if plan.Role != "" {
			plan.Assigned = []string{owner}
			for _, person := range v2RoleCandidates(env, plan.Role) {
				if person != owner {
					plan.Candidates = append(plan.Candidates, person)
				}
			}
		}
		plans = []v2RolePlan{plan}
		subject := target.Dispute
		packet, err = d.v2BuildPresentation(mem.order, proposal, target.Purpose, plan.Role, scopeRevision, func(p *V2DecisionPresentation) string {
			return v2PresentationSubject(target.Purpose, mem.order, frozen, scopeRevision, p)
		}, nil, &subject, nil)
		if err != nil {
			return empty, "", nil, err
		}
	default:
		return empty, "", nil, errors.New("unsupported V2 decision purpose")
	}
	return packet, packet.SubjectDigest, plans, nil
}

// v2ChoosePlans selects an eligible owner and up to a small set of eligible
// alternates for every role, rechecking each candidate's current authority.
func (d *V2Desk) v2ChoosePlans(ctx context.Context, a OrderAuthority, mem v2DecisionMem, target V2DecisionTarget, subject string, plans []v2RolePlan) {
	proposal, proposalErr := d.ProposalStatus(mem.order.ID)
	if proposalErr != nil {
		for i := range plans {
			plans[i].Blocked = "frozen proposal is unavailable"
		}
		return
	}
	frozen, env := proposal.Frozen, proposal.Envelope
	check := func(person, role string) error {
		_, err := d.v2Authority(ctx, a, mem.order, frozen, env, person, role, subject)
		return err
	}
	for i := range plans {
		plan := &plans[i]
		if plan.Blocked != "" || plan.Role == "" {
			continue
		}
		var order []string
		if target.Recipient != "" {
			order = append(order, target.Recipient)
		}
		order = append(order, plan.Assigned...)
		order = append(order, plan.Candidates...)
		seen := map[string]bool{}
		var alternates []string
		for _, person := range order {
			if person == "" || seen[person] || !v2RoleHolder(env, person, plan.Role) {
				continue
			}
			seen[person] = true
			if err := check(person, plan.Role); err != nil {
				if errors.Is(err, errV2DecisionUnavailable) {
					plan.Blocked = err.Error()
					break
				}
				continue
			}
			if plan.Owner == "" {
				plan.Owner = person
				continue
			}
			if len(alternates) < v2DecisionAlternates {
				alternates = append(alternates, person)
			}
		}
		plan.Alternates = alternates
		if plan.Owner == "" && plan.Blocked == "" {
			plan.Blocked = "no currently eligible owner or alternate"
		}
	}
}

// V2Route maps a new decision subject to the policy's owners and eligible
// alternates, records one durable invitation per role and opens the subject.
// Opening a checkpoint or dispute pauses integration on the order.
func (d *V2Desk) V2Route(ctx context.Context, a OrderAuthority, id string, ev V2Event, target V2DecisionTarget) (V2DecisionRoute, error) {
	var route V2DecisionRoute
	if err := ev.Validate(); err != nil {
		return route, err
	}
	if ev.Action != v2DecisionRoutes {
		return route, errors.New("invalid V2 decision route event")
	}
	mem, err := d.v2DecisionLoad(id)
	if err != nil {
		return route, err
	}
	if recorded, ok := mem.order.Actions[ev.ID]; ok {
		if recorded.EventDigest != ev.Digest {
			return route, errV2Conflict
		}
		route, err = d.v2RebuildRoute(id, ev.ID, recorded)
		if err != nil {
			return route, err
		}
		if len(route.Blocked) > 0 {
			return route, fmt.Errorf("%w: %s", errV2DecisionUnrouted, route.Blocked[0].Reason)
		}
		return route, nil
	}
	if a == nil {
		return route, errV2DecisionUnavailable
	}
	packet, subject, plans, err := d.v2RouteMaterial(mem, target)
	if err != nil {
		return route, err
	}
	d.v2ChoosePlans(ctx, a, mem, target, subject, plans)
	now := d.Now()
	receipt, err := d.v2DecisionMutate(mem, ev, func(o *V2Order, state *V2DecisionState) (string, error) {
		if o.Stage != mem.order.Stage {
			return "", errV2DecisionStale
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
		var roles []string
		for _, plan := range plans {
			roles = append(roles, plan.Role)
			assignmentID := v2DecisionIDs("a2-", fmt.Sprintf("esf/order/decision/assignment\x00%s\x00%s\x00%s\x00%d", o.ID, subject, plan.Role, plan.Seat))
			assignment, exists := state.Assignments[assignmentID]
			if !exists {
				assignment = V2Assignment{
					ID: assignmentID, Route: ev.ID, Purpose: target.Purpose, Role: plan.Role,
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
				return "", errors.New("V2 decision assignment is already closed")
			}
			if assignment.OrderV2ScopeSeal != packet.OrderV2ScopeSeal || assignment.OrderV2ScopeBlob != packet.OrderV2ScopeBlob ||
				assignment.TrialInstructionsDigest != packet.TrialInstructionsDigest {
				return "", errV2DecisionStale
			}
			assignment.Blocked = plan.Blocked
			if plan.Blocked == "" {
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
			} else {
				assignment.Delivery = ""
			}
			assignment.Updated = now
			state.Assignments[assignmentID] = assignment
		}
		if len(plans) == 0 {
			return "", errors.New("V2 decision has no roles to route")
		}
		for _, plan := range plans {
			if plan.Blocked != "" {
				// A routing block is visible but never pauses integration: no
				// eligible person exists to release the hold.
				return "blocked", nil
			}
		}
		state.Opens[subject] = V2OpenDecision{SubjectDigest: subject, Purpose: target.Purpose, Roles: roles, Opened: now}
		if target.Purpose != chat.V2DecisionScope {
			if o.Stage == V2StageRunning {
				state.Resume = V2StageRunning
			} else if o.Stage == V2StageHeld && state.Resume == "" {
				return "", errors.New("V2 order is held without a known resume stage")
			}
			if o.Stage != V2StageHeld {
				if transitionErr := o.Transition(V2StageHeld, "decision:"+subject, ev); transitionErr != nil {
					return "", transitionErr
				}
			}
			o.Hold = "decision:" + subject
		} else if o.Stage != V2StageScopeReview {
			return "", errors.New("V2 scope routing left its review stage")
		}
		return "routed", nil
	})
	if err != nil {
		return route, err
	}
	route, err = d.v2RebuildRoute(id, ev.ID, receipt)
	if err != nil {
		return route, err
	}
	if len(route.Blocked) > 0 {
		return route, fmt.Errorf("%w: %s", errV2DecisionUnrouted, route.Blocked[0].Reason)
	}
	return route, nil
}

// v2EnsureDelivery keeps one active invitation for the assignment owner. A
// redelivery keeps the original delivery ID; a changed owner gets a new one.
func (d *V2Desk) v2EnsureDelivery(state *V2DecisionState, assignment *V2Assignment, now time.Time) (V2Delivery, error) {
	if assignment.Delivery != "" {
		if existing, ok := state.Deliveries[assignment.Delivery]; ok && existing.Retired == "" && existing.Recipient == assignment.Owner && !now.After(existing.Deadline) {
			return existing, nil
		}
		if existing, ok := state.Deliveries[assignment.Delivery]; ok && existing.Retired == "" {
			existing.Retired = "owner-changed"
			state.Deliveries[existing.ID] = existing
		}
	}
	if len(state.Deliveries) >= v2DecisionMaxDeliveries {
		return V2Delivery{}, errors.New("V2 decision deliveries exceed the bound")
	}
	id := v2DeliveryID(assignment.ID, assignment.Owner, assignment.Attempt)
	if existing, ok := state.Deliveries[id]; ok && existing.Retired == "" {
		return existing, nil
	}
	delivery := V2Delivery{
		ID: id, Assignment: assignment.ID, Purpose: assignment.Purpose, Role: assignment.Role,
		Recipient: assignment.Owner, SubjectDigest: assignment.SubjectDigest,
		IssuedAt: now, Deadline: now.Add(chat.MaxCardExpiry),
	}
	state.Deliveries[id] = delivery
	return delivery, nil
}

// v2RebuildRoute materializes a route result from durable state so a retried
// event returns the same assignments and deliveries.
func (d *V2Desk) v2RebuildRoute(id, routeEvent string, receipt V2Receipt) (V2DecisionRoute, error) {
	var route V2DecisionRoute
	mem, err := d.v2DecisionLoad(id)
	if err != nil {
		return route, err
	}
	for _, assignment := range mem.state.Assignments {
		if assignment.Route != routeEvent {
			continue
		}
		route.Assignments = append(route.Assignments, assignment)
		route.SubjectDigest, route.DetailDigest = assignment.SubjectDigest, assignment.DetailDigest
		route.ScopeRevision, route.Generation = assignment.ScopeRevision, assignment.Generation
		if assignment.Blocked != "" {
			route.Blocked = append(route.Blocked, V2RoutingBlock{Role: assignment.Role, Owner: assignment.Owner, Reason: assignment.Blocked})
			continue
		}
		if delivery, ok := mem.state.Deliveries[assignment.Delivery]; ok {
			route.Deliveries = append(route.Deliveries, delivery)
		}
	}
	slices.SortFunc(route.Assignments, func(a, b V2Assignment) int { return strings.Compare(a.Role, b.Role) })
	slices.SortFunc(route.Deliveries, func(a, b V2Delivery) int { return strings.Compare(a.ID, b.ID) })
	route.Receipt = receipt
	return route, nil
}

func v2FindAssignment(state V2DecisionState, assignment string) (V2Assignment, error) {
	value, ok := state.Assignments[assignment]
	if !ok {
		return V2Assignment{}, errors.New("V2 decision assignment is unknown")
	}
	if value.Resolved || value.Retired != "" {
		return V2Assignment{}, errors.New("V2 decision assignment is already closed")
	}
	return value, nil
}

func v2SubjectAssignment(state V2DecisionState, assignment V2Assignment) bool {
	open, ok := state.Opens[assignment.SubjectDigest]
	if !ok {
		return false
	}
	return slices.Contains(open.Roles, assignment.Role)
}

// v2RetireChallenge removes one outstanding invitation. A decision event can
// only be accepted against the exact challenge the coordinator still holds.
func v2RetireChallenge(state *V2DecisionState, assignment, reviewer, role string) {
	delete(state.Challenges, v2ChallengeKey(assignment, reviewer, role))
}

func v2RetireAssignmentDeliveries(state *V2DecisionState, assignment, reason string) {
	for id, delivery := range state.Deliveries {
		if delivery.Assignment == assignment && delivery.Retired == "" {
			delivery.Retired = reason
			state.Deliveries[id] = delivery
		}
	}
}

// V2Issue issues the short-lived challenge when an eligible person is ready to
// act. Picking up as an alternate reassigns the unchanged subject and retires
// the old delivery.
func (d *V2Desk) V2Issue(ctx context.Context, a OrderAuthority, id string, ev V2Event, assignmentID, person string, answer V2DecisionAnswer) (chat.V2DecisionChallenge, V2Delivery, V2Receipt, error) {
	var empty chat.V2DecisionChallenge
	var delivery V2Delivery
	var receipt V2Receipt
	if err := ev.Validate(); err != nil {
		return empty, delivery, receipt, err
	}
	if ev.Action != v2DecisionIssue {
		return empty, delivery, receipt, errors.New("invalid V2 decision issue event")
	}
	if a == nil {
		return empty, delivery, receipt, errV2DecisionUnavailable
	}
	mem, err := d.v2DecisionLoad(id)
	if err != nil {
		return empty, delivery, receipt, err
	}
	if recorded, ok := mem.order.Actions[ev.ID]; ok {
		if recorded.EventDigest != ev.Digest {
			return empty, delivery, receipt, errV2Conflict
		}
		for _, candidate := range mem.state.Challenges {
			if candidate.Binding.Assignment == assignmentID && candidate.Binding.Reviewer == person {
				if stored, ok := mem.state.Deliveries[mem.state.Assignments[assignmentID].Delivery]; ok {
					return candidate, stored, recorded, nil
				}
			}
		}
		return empty, delivery, receipt, errV2DecisionStale
	}
	assignment, err := v2FindAssignment(mem.state, assignmentID)
	if err != nil {
		return empty, delivery, receipt, err
	}
	if ev.Principal != person || person == "" {
		return empty, delivery, receipt, errors.New("V2 decision pickup names another person")
	}
	if !v2SubjectAssignment(mem.state, assignment) {
		return empty, delivery, receipt, errV2DecisionStale
	}
	if err = answer.validate(assignment.Purpose); err != nil {
		return empty, delivery, receipt, err
	}
	proposal, err := d.ProposalStatus(id)
	if err != nil {
		return empty, delivery, receipt, err
	}
	if proposal.Frozen.Digest != assignment.ScopeDigest {
		return empty, delivery, receipt, errV2DecisionStale
	}
	if _, err = d.v2Authority(ctx, a, mem.order, proposal.Frozen, proposal.Envelope, person, assignment.Role, assignment.SubjectDigest); err != nil {
		return empty, delivery, receipt, err
	}
	registered := d.policy.Approvals.People[person]
	request, ok, err := mem.order.Request()
	if err != nil || !ok {
		return empty, delivery, receipt, errors.New("V2 order has no attributed request")
	}
	binding := chat.V2DecisionBinding{
		Version: chat.OrderDecisionV2Version, Project: mem.order.Project, OrderID: mem.order.ID,
		Purpose: assignment.Purpose, Assignment: assignment.ID, Reviewer: person, Role: assignment.Role,
		TenantID: d.policy.Approvals.Tenant, ConversationID: request.Conversation, UserID: registered.Teams,
		PolicyDigest: assignment.PolicyDigest, ScopeRevision: assignment.ScopeRevision, ScopeDigest: assignment.ScopeDigest,
		Generation: assignment.Generation, SubjectDigest: assignment.SubjectDigest,
		AnswerDigest: digestOf(answer), DetailDigest: assignment.DetailDigest,
	}
	now := d.Now()
	challenge, err := chat.NewV2DecisionChallenge(binding, now, now.Add(chat.DefaultCardExpiry), d.journal.key)
	if err != nil {
		return empty, delivery, receipt, err
	}
	receipt, err = d.v2DecisionMutate(mem, ev, func(o *V2Order, state *V2DecisionState) (string, error) {
		if o.Revision != mem.order.Revision {
			return "", errV2DecisionStale
		}
		current, findErr := v2FindAssignment(*state, assignmentID)
		if findErr != nil {
			return "", findErr
		}
		if current.SubjectDigest != assignment.SubjectDigest || current.ScopeDigest != assignment.ScopeDigest || current.PolicyDigest != assignment.PolicyDigest {
			return "", errV2DecisionStale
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
		delivery = active
		return "issued", nil
	})
	if err != nil {
		return empty, delivery, receipt, err
	}
	return challenge, delivery, receipt, nil
}

// V2Reassign retires the current invitation and reissues for the unchanged
// subject. An empty person picks the first currently eligible alternate and
// requires the incumbent to have lost eligibility.
func (d *V2Desk) V2Reassign(ctx context.Context, a OrderAuthority, id string, ev V2Event, assignmentID, person, reason string) (V2Delivery, V2Receipt, error) {
	var delivery V2Delivery
	var receipt V2Receipt
	if err := ev.Validate(); err != nil {
		return delivery, receipt, err
	}
	if ev.Action != v2DecisionReissue {
		return delivery, receipt, errors.New("invalid V2 decision reassignment event")
	}
	if a == nil {
		return delivery, receipt, errV2DecisionUnavailable
	}
	mem, err := d.v2DecisionLoad(id)
	if err != nil {
		return delivery, receipt, err
	}
	if recorded, ok := mem.order.Actions[ev.ID]; ok {
		if recorded.EventDigest != ev.Digest {
			return delivery, receipt, errV2Conflict
		}
		for _, stored := range mem.state.Deliveries {
			if stored.Assignment == assignmentID && stored.Retired == "" {
				return stored, recorded, nil
			}
		}
		return delivery, receipt, errV2DecisionStale
	}
	assignment, err := v2FindAssignment(mem.state, assignmentID)
	if err != nil {
		return delivery, receipt, err
	}
	if !v2SubjectAssignment(mem.state, assignment) {
		return delivery, receipt, errV2DecisionStale
	}
	proposal, err := d.ProposalStatus(id)
	if err != nil {
		return delivery, receipt, err
	}
	if proposal.Frozen.Digest != assignment.ScopeDigest {
		return delivery, receipt, errV2DecisionStale
	}
	now := d.Now()
	if person == "" {
		if _, ownerErr := d.v2Authority(ctx, a, mem.order, proposal.Frozen, proposal.Envelope, assignment.Owner, assignment.Role, assignment.SubjectDigest); ownerErr == nil {
			return delivery, receipt, errors.New("the assigned owner remains eligible")
		}
		alternates := append(slices.Clone(assignment.Alternates), v2RoleCandidates(proposal.Envelope, assignment.Role)...)
		seen := map[string]bool{assignment.Owner: true}
		for _, candidate := range alternates {
			if candidate == "" || seen[candidate] || !v2RoleHolder(proposal.Envelope, candidate, assignment.Role) {
				continue
			}
			seen[candidate] = true
			if _, candidateErr := d.v2Authority(ctx, a, mem.order, proposal.Frozen, proposal.Envelope, candidate, assignment.Role, assignment.SubjectDigest); candidateErr == nil {
				person = candidate
				break
			}
		}
		if person == "" {
			return delivery, receipt, fmt.Errorf("%w: no eligible alternate for role %q", errV2DecisionUnrouted, assignment.Role)
		}
	} else if _, err = d.v2Authority(ctx, a, mem.order, proposal.Frozen, proposal.Envelope, person, assignment.Role, assignment.SubjectDigest); err != nil {
		return delivery, receipt, err
	}
	if reason == "" {
		reason = "reassigned"
	}
	receipt, err = d.v2DecisionMutate(mem, ev, func(o *V2Order, state *V2DecisionState) (string, error) {
		if o.Revision != mem.order.Revision {
			return "", errV2DecisionStale
		}
		current, findErr := v2FindAssignment(*state, assignmentID)
		if findErr != nil {
			return "", findErr
		}
		if current.SubjectDigest != assignment.SubjectDigest {
			return "", errV2DecisionStale
		}
		v2RetireChallenge(state, current.ID, current.Owner, current.Role)
		for key, challenge := range state.Challenges {
			if challenge.Binding.Assignment == current.ID {
				delete(state.Challenges, key)
			}
		}
		v2RetireAssignmentDeliveries(state, current.ID, "reassigned:"+reason)
		current.Owner = person
		current.Attempt++
		current.Alternates = slices.DeleteFunc(slices.Clone(current.Alternates), func(alternate string) bool { return alternate == person })
		current.Updated = now
		active, ensureErr := d.v2EnsureDelivery(state, &current, now)
		if ensureErr != nil {
			return "", ensureErr
		}
		current.Delivery = active.ID
		state.Assignments[current.ID] = current
		delivery = active
		return "reassigned", nil
	})
	if err != nil {
		return delivery, receipt, err
	}
	return delivery, receipt, nil
}

// V2Inbox returns the current pending invitations for one person. Repeated
// collection returns the same delivery IDs; acknowledged or retired
// invitations do not reappear.
func (d *V2Desk) V2Inbox(id, person string) ([]V2Delivery, error) {
	mem, err := d.v2DecisionLoad(id)
	if err != nil {
		return nil, err
	}
	if person == "" {
		return nil, errors.New("V2 inbox needs a recipient")
	}
	now := d.Now()
	seen := map[string]bool{}
	var pending []V2Delivery
	for _, delivery := range mem.state.Deliveries {
		if delivery.Recipient != person || delivery.Retired != "" || !delivery.Acknowledged.IsZero() || !now.Before(delivery.Deadline) || seen[delivery.ID] {
			continue
		}
		assignment, ok := mem.state.Assignments[delivery.Assignment]
		if !ok || assignment.Resolved || assignment.Retired != "" || assignment.Blocked != "" {
			continue
		}
		if !v2SubjectAssignment(mem.state, assignment) {
			continue
		}
		seen[delivery.ID] = true
		pending = append(pending, delivery)
	}
	slices.SortFunc(pending, func(a, b V2Delivery) int {
		if !a.IssuedAt.Equal(b.IssuedAt) {
			return a.IssuedAt.Compare(b.IssuedAt)
		}
		return strings.Compare(a.ID, b.ID)
	})
	return pending, nil
}

// V2Acknowledge records that the gateway delivered one invitation. Delivery
// grants no authority; a refresh or lost acknowledgement still shows one action
// and keeps the original delivery ID.
func (d *V2Desk) V2Acknowledge(id string, ev V2Event, deliveryID string) (V2Delivery, V2Receipt, error) {
	var delivery V2Delivery
	var receipt V2Receipt
	if err := ev.Validate(); err != nil {
		return delivery, receipt, err
	}
	if ev.Action != v2DecisionAck {
		return delivery, receipt, errors.New("invalid V2 decision acknowledgement event")
	}
	mem, err := d.v2DecisionLoad(id)
	if err != nil {
		return delivery, receipt, err
	}
	if recorded, ok := mem.order.Actions[ev.ID]; ok {
		if recorded.EventDigest != ev.Digest {
			return delivery, receipt, errV2Conflict
		}
		delivery, ok = mem.state.Deliveries[deliveryID]
		if !ok {
			return delivery, receipt, errV2DecisionStale
		}
		return delivery, recorded, nil
	}
	stored, ok := mem.state.Deliveries[deliveryID]
	if !ok {
		return delivery, receipt, errors.New("unknown V2 delivery")
	}
	if stored.Recipient != ev.Principal {
		return delivery, receipt, errors.New("delivery acknowledgement names another recipient")
	}
	if stored.Retired != "" {
		return delivery, receipt, errors.New("V2 delivery is retired")
	}
	receipt, err = d.v2DecisionMutate(mem, ev, func(o *V2Order, state *V2DecisionState) (string, error) {
		current, exists := state.Deliveries[deliveryID]
		if !exists || current.Recipient != ev.Principal {
			return "", errV2DecisionStale
		}
		if current.Acknowledged.IsZero() {
			current.Acknowledged = d.Now()
			state.Deliveries[deliveryID] = current
		}
		delivery = current
		return "acknowledged", nil
	})
	if err != nil {
		return delivery, receipt, err
	}
	return delivery, receipt, nil
}

// V2DecisionStatus is a read-only view of pending and settled decisions for
// the private console and health checks.
type V2DecisionStatus struct {
	Order, Stage, Hold string
	Opens              []V2OpenDecision
	Assignments        []V2Assignment
	Deliveries         []V2Delivery
	Corrections        []V2SampleCorrection
	Grants             []V2Grant
	RetiredGrants      []V2Grant
	Dispatch           []V2Dispatch
	Counts             map[string]int
	Retired            []V2RetiredVote
}

// V2DecisionStatusFor returns the decision state without private answer text.
func (d *V2Desk) V2DecisionStatusFor(id string) (V2DecisionStatus, error) {
	var status V2DecisionStatus
	mem, err := d.v2DecisionLoad(id)
	if err != nil {
		return status, err
	}
	status.Order, status.Stage, status.Hold = mem.order.ID, mem.order.Stage, mem.order.Hold
	for _, open := range mem.state.Opens {
		status.Opens = append(status.Opens, open)
	}
	slices.SortFunc(status.Opens, func(a, b V2OpenDecision) int { return strings.Compare(a.SubjectDigest, b.SubjectDigest) })
	for _, assignment := range mem.state.Assignments {
		status.Assignments = append(status.Assignments, assignment)
	}
	slices.SortFunc(status.Assignments, func(a, b V2Assignment) int { return strings.Compare(a.ID, b.ID) })
	for _, delivery := range mem.state.Deliveries {
		status.Deliveries = append(status.Deliveries, delivery)
	}
	slices.SortFunc(status.Deliveries, func(a, b V2Delivery) int { return strings.Compare(a.ID, b.ID) })
	status.Corrections = slices.Clone(mem.state.Corrections)
	for _, grant := range mem.state.Grants {
		status.Grants = append(status.Grants, grant)
	}
	status.Grants = append(status.Grants, mem.state.RetiredGrants...)
	slices.SortFunc(status.Grants, func(a, b V2Grant) int { return strings.Compare(a.SubjectDigest, b.SubjectDigest) })
	status.RetiredGrants = slices.Clone(mem.state.RetiredGrants)
	for _, dispatch := range mem.state.Dispatch {
		status.Dispatch = append(status.Dispatch, dispatch)
	}
	slices.SortFunc(status.Dispatch, func(a, b V2Dispatch) int { return strings.Compare(a.EventID, b.EventID) })
	status.Counts = map[string]int{}
	for assignment, votes := range mem.state.Votes {
		status.Counts[assignment] = len(votes)
	}
	status.Retired = slices.Clone(mem.state.Retired)
	return status, nil
}

// V2DecisionResponse is one signed human confirmation plus the frozen answer
// the coordinator independently recomputes and compares.
type V2DecisionResponse struct {
	Event  chat.V2DecisionEvent
	Answer V2DecisionAnswer
}

// V2DecisionOutcome reports what one confirmation changed. Pending means the
// vote is durable but quorum is not complete; Complete means the subject was
// settled, a grant was issued or a correction was recorded.
type V2DecisionOutcome struct {
	Order      string                 `json:"order"`
	Assignment string                 `json:"assignment"`
	Purpose    chat.V2DecisionPurpose `json:"purpose"`
	Verdict    string                 `json:"verdict"`
	Stage      string                 `json:"stage"`
	Resolution string                 `json:"resolution"`
	Counted    int                    `json:"counted"`
	Complete   bool                   `json:"complete"`
	Pending    []string               `json:"pending,omitempty"`
	Retired    []V2RetiredVote        `json:"retired,omitempty"`
	Grant      *V2Grant               `json:"grant,omitempty"`
	Dispatch   *V2Dispatch            `json:"dispatch,omitempty"`
	Correction *V2SampleCorrection    `json:"correction,omitempty"`
	Receipt    V2Receipt              `json:"receipt"`
}

func v2DecisionEventID(event chat.V2DecisionEvent) string {
	return v2DecisionIDs("e2-", "esf/order/decision/event\x00"+digestOf(event))
}

// v2VoteInvalid reports why a retained vote no longer binds the current
// subject or has expired. An empty reason means the vote is still current.
func v2VoteInvalid(order V2Order, assignment V2Assignment, vote V2DecisionVote, now time.Time, lifetime time.Duration) string {
	b := vote.Event.Challenge.Binding
	switch {
	case b.OrderID != order.ID || b.Assignment != assignment.ID || b.SubjectDigest != assignment.SubjectDigest ||
		b.ScopeDigest != assignment.ScopeDigest || b.ScopeRevision != assignment.ScopeRevision ||
		b.Generation != assignment.Generation || b.PolicyDigest != assignment.PolicyDigest || b.Purpose != assignment.Purpose:
		return "subject-changed"
	case !now.Before(vote.Event.Challenge.Deadline):
		return "challenge-expired"
	case !now.Before(vote.Event.ConfirmedAt.Add(lifetime)):
		return "authorization-expired"
	}
	return ""
}

// v2CountVotes counts distinct linked principals and enforces exact manual
// judgment coverage for one role.
func v2CountVotes(assignment V2Assignment, votes []V2DecisionVote, requireManual bool) (int, []string, error) {
	principals := map[string]bool{}
	for _, vote := range votes {
		if vote.Principal == "" {
			return 0, nil, errors.New("counted vote has no linked principal")
		}
		if requireManual {
			if len(vote.Answer.Answers) != len(assignment.Manual) {
				return 0, nil, errors.New("manual answers must exactly cover the reviewer's role")
			}
			for _, id := range assignment.Manual {
				if !vote.Answer.Answers[id] {
					return 0, nil, errors.New("negative or missing judgment requires a correction or change")
				}
			}
		}
		principals[vote.Principal] = true
	}
	names := make([]string, 0, len(principals))
	for principal := range principals {
		names = append(names, principal)
	}
	slices.Sort(names)
	return len(names), names, nil
}

// v2CloseSubject retires every invitation and assignment for one subject.
func v2CloseSubject(state *V2DecisionState, subject, reason string) {
	for id, assignment := range state.Assignments {
		if assignment.SubjectDigest != subject {
			continue
		}
		if assignment.Retired == "" {
			assignment.Retired = reason
		}
		assignment.Resolved = true
		state.Assignments[id] = assignment
	}
	for key, challenge := range state.Challenges {
		if challenge.Binding.SubjectDigest == subject {
			delete(state.Challenges, key)
		}
	}
	for id, delivery := range state.Deliveries {
		if delivery.SubjectDigest == subject && delivery.Retired == "" {
			delivery.Retired = reason
			state.Deliveries[id] = delivery
		}
	}
	delete(state.Opens, subject)
}

// v2OpenHold computes the durable hold a still-paused order carries.
func v2OpenHold(state V2DecisionState) string {
	if len(state.Opens) > 0 {
		keys := slices.Sorted(maps.Keys(state.Opens))
		return "decision:" + keys[0]
	}
	for _, correction := range state.Corrections {
		if correction.Pending {
			return "checkpoint-correction:" + correction.ID
		}
	}
	return ""
}

// v2ResumeBlocker reports why a resolved impact hold still cannot resume the
// recorded stage: another open subject that is not a stage-local checkpoint
// gate, or a pending correction. A checkpoint gate stays pending by design
// while the resumed stage continues and blocks only its dependent work.
func v2ResumeBlocker(state V2DecisionState) string {
	for _, subject := range slices.Sorted(maps.Keys(state.Opens)) {
		if state.Opens[subject].Purpose == chat.V2DecisionCheckpoint {
			continue
		}
		return "decision:" + subject
	}
	for _, correction := range state.Corrections {
		if correction.Pending {
			return "checkpoint-correction:" + correction.ID
		}
	}
	return ""
}

// v2SettleHold resumes the order only when no subject or correction remains.
func v2SettleHold(order *V2Order, state *V2DecisionState, ev V2Event, reason string) error {
	hold := v2OpenHold(*state)
	if hold != "" {
		order.Hold = hold
		if order.Stage != V2StageHeld {
			return order.Transition(V2StageHeld, reason, ev)
		}
		return nil
	}
	order.Hold = ""
	resume := state.Resume
	if resume == "" {
		resume = V2StageRunning
	}
	state.Resume = ""
	if order.Stage == resume {
		return nil
	}
	return order.Transition(resume, reason, ev)
}

// V2Decide accepts one explicit decision. It verifies the exact stored
// challenge, recomputes the frozen answer, rechecks every counted voter and the
// risk policy, then commits one atomic transition with its receipt.
//
// A concurrent writer can move the journal head between validation and the
// conditional append. Instead of denying that legitimate confirmation, the
// call reloads the current head and revalidates the sequence, challenge, frozen
// subject and current eligibility a bounded number of times. A replay of the
// same signed event returns its recorded outcome; an authority failure, a
// changed subject or an exhausted retry budget still denies.
func (d *V2Desk) V2Decide(ctx context.Context, a OrderAuthority, id string, res V2DecisionResponse) (V2DecisionOutcome, error) {
	for attempt := 0; ; attempt++ {
		out, err := d.v2DecideOnce(ctx, a, id, res)
		if err == nil || (!errors.Is(err, errV2DecisionReload) && !errors.Is(err, errV2Stale)) || attempt >= v2DecisionRetryLimit {
			return out, err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return out, ctxErr
		}
		time.Sleep(time.Duration(attempt+1) * v2DecisionRetryBackoff)
	}
}

func (d *V2Desk) v2DecideOnce(ctx context.Context, a OrderAuthority, id string, res V2DecisionResponse) (V2DecisionOutcome, error) {
	var out V2DecisionOutcome
	if a == nil {
		return out, errV2DecisionUnavailable
	}
	mem, err := d.v2DecisionLoad(id)
	if err != nil {
		return out, err
	}
	b := res.Event.Challenge.Binding
	if handled, ok := mem.state.Handled[res.Event.Challenge.Nonce]; ok {
		if handled.EventDigest != digestOf(res.Event) {
			return out, errV2Conflict
		}
		// Recheck current access before exposing the prior result. This holds
		// even after a scope revision: a voter who is no longer eligible does
		// not get a stale outcome, while a still-eligible voter keeps the
		// lost-reply recovery path.
		prior, known := mem.state.Assignments[handled.Assignment]
		if !known {
			return out, errV2DecisionStale
		}
		proposal, proposalErr := d.ProposalStatus(id)
		if proposalErr != nil {
			return out, proposalErr
		}
		if proposal.Frozen.Digest == "" || !proposal.Frozen.Sealed() {
			return out, errV2DecisionStale
		}
		if err = d.v2RequireDecisionScope(mem.order, proposal, prior); err != nil {
			return out, err
		}
		if _, authorityErr := d.v2Authority(ctx, a, mem.order, proposal.Frozen, proposal.Envelope, res.Event.Challenge.Binding.Reviewer, prior.Role, prior.SubjectDigest); authorityErr != nil {
			return out, authorityErr
		}
		fresh, _, loadErr := d.Load(id)
		if loadErr != nil {
			return out, loadErr
		}
		mem.order = fresh
		return d.v2HandledOutcome(mem, handled)
	}
	if b.OrderID != id || b.Project != mem.order.Project {
		return out, errV2DecisionStale
	}
	expected, ok := mem.state.Challenges[v2ChallengeKey(b.Assignment, b.Reviewer, b.Role)]
	if !ok {
		return out, errV2DecisionStale
	}
	gatewayKey, err := d.v2DecisionGatewayKey()
	if err != nil {
		return out, err
	}
	if err = chat.VerifyV2DecisionEvent(res.Event, expected, d.journal.pub, gatewayKey, d.Now(), chat.DefaultReplayWindow); err != nil {
		return out, err
	}
	assignment, err := v2FindAssignment(mem.state, b.Assignment)
	if err != nil {
		return out, err
	}
	if assignment.Purpose != b.Purpose || assignment.Role != b.Role ||
		assignment.SubjectDigest != b.SubjectDigest || assignment.DetailDigest != b.DetailDigest ||
		assignment.ScopeDigest != b.ScopeDigest || assignment.ScopeRevision != b.ScopeRevision ||
		assignment.Generation != b.Generation || assignment.PolicyDigest != b.PolicyDigest ||
		assignment.Blocked != "" {
		return out, errV2DecisionStale
	}
	if !v2SubjectAssignment(mem.state, assignment) {
		return out, errV2DecisionStale
	}
	for _, sibling := range mem.state.Assignments {
		if sibling.SubjectDigest == assignment.SubjectDigest && sibling.Blocked != "" {
			return out, fmt.Errorf("%w: %s", errV2DecisionUnrouted, sibling.Blocked)
		}
	}
	if err = res.Answer.validate(assignment.Purpose); err != nil {
		return out, err
	}
	if digestOf(res.Answer) != b.AnswerDigest || res.Answer.Verdict != res.Event.Verdict {
		return out, errV2DecisionStale
	}
	proposal, err := d.ProposalStatus(id)
	if err != nil {
		return out, err
	}
	if proposal.Frozen.Digest != assignment.ScopeDigest {
		return out, errV2DecisionStale
	}
	if err = d.v2RequireDecisionScope(mem.order, proposal, assignment); err != nil {
		return out, err
	}
	if assignment.Purpose == chat.V2DecisionScope && res.Answer.Verdict == "authorize" && !d.Protected() {
		return out, errors.New("only protected V2 mode can authorize a scope")
	}
	// Recheck the current voter before counting anything.
	eligible, err := d.v2Authority(ctx, a, mem.order, proposal.Frozen, proposal.Envelope, b.Reviewer, b.Role, assignment.SubjectDigest)
	if err != nil {
		return out, err
	}
	risk := d.cfg.RiskPolicySnapshot(d.policy.RiskPolicy)
	now := d.Now()
	lifetime := risk.Policy.ApprovalLifetime.Std()
	positive := res.Answer.Verdict == "authorize" || res.Answer.Verdict == "approve" || res.Answer.Verdict == "uphold"
	// Recheck every seat of the subject, not only this assignment: a voter
	// revoked while the last vote is checked must not remain in quorum.
	var retiredVotes []V2RetiredVote
	retainedByAssignment := map[string][]V2DecisionVote{}
	for id, sibling := range mem.state.Assignments {
		if sibling.SubjectDigest != assignment.SubjectDigest || sibling.Retired != "" || sibling.Blocked != "" {
			continue
		}
		var kept []V2DecisionVote
		for _, vote := range mem.state.Votes[id] {
			reviewer := vote.Event.Challenge.Binding.Reviewer
			if reason := v2VoteInvalid(mem.order, sibling, vote, now, lifetime); reason != "" {
				retiredVotes = append(retiredVotes, V2RetiredVote{Assignment: id, Reviewer: reviewer, Reason: reason, At: now})
				continue
			}
			if _, voterErr := d.v2Authority(ctx, a, mem.order, proposal.Frozen, proposal.Envelope, reviewer, sibling.Role, assignment.SubjectDigest); voterErr != nil {
				if errors.Is(voterErr, errV2DecisionUnavailable) {
					return out, voterErr
				}
				retiredVotes = append(retiredVotes, V2RetiredVote{Assignment: id, Reviewer: reviewer, Reason: "revoked", At: now})
				continue
			}
			kept = append(kept, vote)
		}
		retainedByAssignment[id] = kept
	}
	vote := V2DecisionVote{
		Assignment: assignment.ID, Event: res.Event, Answer: res.Answer, Principal: eligible.Principal,
		Facts: eligible.Facts, ProofAccess: eligible.Proof, Checked: now,
	}
	currentVotes := slices.DeleteFunc(retainedByAssignment[assignment.ID], func(previous V2DecisionVote) bool {
		binding := previous.Event.Challenge.Binding
		return binding.Reviewer == b.Reviewer && binding.Role == b.Role || previous.Principal == eligible.Principal
	})
	retainedByAssignment[assignment.ID] = append(currentVotes, vote)
	allResolved := true
	principals := map[string]bool{}
	pendingSet := map[string]bool{}
	for id := range retainedByAssignment {
		sibling := mem.state.Assignments[id]
		counted, seatPrincipals, countErr := v2CountVotes(sibling, retainedByAssignment[id], positive)
		if countErr != nil {
			return out, countErr
		}
		for _, principal := range seatPrincipals {
			principals[principal] = true
		}
		if counted < sibling.Requires {
			allResolved = false
			pendingSet[sibling.Role] = true
		}
	}
	complete := !positive || allResolved
	var pending []string
	if positive {
		for role := range pendingSet {
			pending = append(pending, role)
		}
		slices.Sort(pending)
	}
	eventID := v2DecisionEventID(res.Event)
	confirm, err := NewV2Event(v2DecisionConfirm, b.Reviewer, mem.order.Project, d.Now(), map[string]string{"event": eventID, "nonce": res.Event.Challenge.Nonce})
	if err != nil {
		return out, err
	}
	if err = confirm.WithEventID(eventID); err != nil {
		return out, err
	}
	var correction *V2SampleCorrection
	var grant *V2Grant
	var dispatch *V2Dispatch
	stage := mem.order.Stage
	resolution := "pending quorum"
	receipt, err := d.v2DecisionMutate(mem, confirm, func(o *V2Order, state *V2DecisionState) (string, error) {
		if o.Revision != mem.order.Revision {
			return "", errV2DecisionStale
		}
		if digestOf(d.policy) != assignment.PolicyDigest {
			return "", errV2DecisionStale
		}
		var stored V2ProposalState
		if unitErr := o.Unit(v2ProposalUnit, &stored); unitErr != nil || stored.Frozen.Digest != assignment.ScopeDigest {
			return "", errV2DecisionStale
		}
		storedChallenge, ok := state.Challenges[v2ChallengeKey(b.Assignment, b.Reviewer, b.Role)]
		if !ok || storedChallenge != expected {
			return "", errV2DecisionStale
		}
		if !d.Now().Before(expected.Deadline) {
			return "", errV2DecisionExpired
		}
		writeNow := d.Now()
		for _, votes := range retainedByAssignment {
			for _, vote := range votes {
				seat := state.Assignments[vote.Assignment]
				if reason := v2VoteInvalid(*o, seat, vote, writeNow, lifetime); reason != "" {
					return "", errV2DecisionExpired
				}
			}
		}
		current, findErr := v2FindAssignment(*state, assignment.ID)
		if findErr != nil {
			return "", findErr
		}
		for id, votes := range retainedByAssignment {
			seat, exists := state.Assignments[id]
			if !exists || seat.Retired != "" {
				continue
			}
			if len(votes) > v2DecisionMaxVotes {
				return "", errors.New("V2 decision votes exceed the bound")
			}
			state.Votes[id] = votes
			counted, _, countErr := v2CountVotes(seat, votes, positive)
			if countErr != nil {
				return "", countErr
			}
			seat.Resolved = counted >= seat.Requires
			seat.Updated = writeNow
			if seat.Resolved {
				seat.Delivery = ""
				v2RetireAssignmentDeliveries(state, id, "decided")
			}
			state.Assignments[id] = seat
		}
		state.Retired = append(state.Retired, retiredVotes...)
		if len(state.Retired) > v2DecisionMaxRetired {
			state.Retired = state.Retired[len(state.Retired)-v2DecisionMaxRetired:]
		}
		v2RetireChallenge(state, current.ID, b.Reviewer, b.Role)
		switch {
		case !positive:
			var applyErr error
			resolution, correction, applyErr = d.v2ApplyImmediate(o, state, current, res.Answer, confirm)
			if applyErr != nil {
				return "", applyErr
			}
			complete = true
		case !allResolved:
			complete = false
			resolution = "pending quorum"
		default:
			current.Resolved = true
			current.Updated = writeNow
			state.Assignments[current.ID] = current
			v2RetireAssignmentDeliveries(state, current.ID, "decided")
			switch current.Purpose {
			case chat.V2DecisionScope:
				allResolved := true
				for _, sibling := range state.Assignments {
					if sibling.SubjectDigest == current.SubjectDigest && !sibling.Resolved && sibling.Retired == "" {
						allResolved = false
						break
					}
				}
				if !allResolved {
					resolution = "pending quorum"
					complete = false
					break
				}
				grant, dispatch, resolution, err = d.v2FinalizeScope(o, state, current.SubjectDigest, eventID, writeNow, confirm)
				if err != nil {
					return "", err
				}
				complete = true
			case chat.V2DecisionCheckpoint:
				resolution = "sample approved"
				v2CloseSubject(state, current.SubjectDigest, "approved")
				for i, pendingCorrection := range state.Corrections {
					if pendingCorrection.Checkpoint == current.SubjectDigestOfCheckpoint(*state) && pendingCorrection.Pending {
						pendingCorrection.Pending = false
						state.Corrections[i] = pendingCorrection
					}
				}
				if settleErr := v2SettleHold(o, state, confirm, "checkpoint approved"); settleErr != nil {
					return "", settleErr
				}
				complete = true
			case chat.V2DecisionDispute:
				resolution = "existing scope upheld"
				v2CloseSubject(state, current.SubjectDigest, "upheld")
				// A dispute opened from team feedback carries a mirrored impact
				// hold. Settle that report in this same transition so the
				// approved promise resumes independent work without a later
				// resolve call.
				impactResolved, _, impactErr := d.v2ResolveDisputeImpact(o, state, current.SubjectDigest, "uphold", res.Answer.Reason, confirm, writeNow)
				if impactErr != nil {
					return "", impactErr
				}
				if !impactResolved {
					if settleErr := v2SettleHold(o, state, confirm, "dispute upheld"); settleErr != nil {
						return "", settleErr
					}
				}
				complete = true
			}
		}
		if len(state.Handled) >= v2DecisionMaxHandled {
			var oldest string
			var oldestAt time.Time
			for nonce, prior := range state.Handled {
				if oldest == "" || prior.At.Before(oldestAt) {
					oldest, oldestAt = nonce, prior.At
				}
			}
			delete(state.Handled, oldest)
		}
		state.Handled[res.Event.Challenge.Nonce] = V2HandledDecision{
			Nonce: res.Event.Challenge.Nonce, EventDigest: digestOf(res.Event), EventID: eventID,
			Assignment: assignment.ID, SubjectDigest: assignment.SubjectDigest, Verdict: res.Answer.Verdict,
			Stage: o.Stage, Counted: len(principals), Complete: complete, Pending: pending,
			Retired: retiredVotes, Correction: correctionID(correction), Resolution: resolution, At: writeNow,
		}
		stage = o.Stage
		out = V2DecisionOutcome{
			Order: o.ID, Assignment: assignment.ID, Purpose: assignment.Purpose, Verdict: res.Answer.Verdict,
			Stage: o.Stage, Resolution: resolution, Counted: len(principals), Complete: complete, Pending: pending,
			Retired: retiredVotes, Grant: grant, Dispatch: dispatch, Correction: correction,
		}
		return resolution, nil
	})
	if err != nil {
		return out, err
	}
	out.Receipt = receipt
	out.Stage = stage
	return out, nil
}

// SubjectDigestOfCheckpoint returns the checkpoint identifier of a sample
// subject. It is only used to resolve pending corrections for the same gate.
func (a V2Assignment) SubjectDigestOfCheckpoint(state V2DecisionState) string {
	if packet, ok := state.Presentations[a.SubjectDigest]; ok && packet.Checkpoint != nil {
		return packet.Checkpoint.Checkpoint
	}
	return ""
}

func correctionID(correction *V2SampleCorrection) string {
	if correction == nil {
		return ""
	}
	return correction.ID
}

// v2ApplyImmediate applies a revise, decline, correction or change verdict.
func (d *V2Desk) v2ApplyImmediate(o *V2Order, state *V2DecisionState, assignment V2Assignment, answer V2DecisionAnswer, ev V2Event) (string, *V2SampleCorrection, error) {
	switch answer.Verdict {
	case "revise":
		v2CloseSubject(state, assignment.SubjectDigest, "revise")
		state.Resume = ""
		o.Hold = ""
		if err := o.Transition(V2StageDraft, "scope returned to planning", ev); err != nil {
			return "", nil, err
		}
		return "scope returned to planning", nil, nil
	case "decline":
		v2CloseSubject(state, assignment.SubjectDigest, "declined")
		state.Resume = ""
		o.Hold = ""
		if err := o.Transition(V2StageRejected, "scope declined", ev); err != nil {
			return "", nil, err
		}
		return "scope rejected", nil, nil
	case "change":
		for subject := range state.Opens {
			v2CloseSubject(state, subject, "scope-change")
		}
		if _, _, impactErr := d.v2ResolveDisputeImpact(o, state, assignment.SubjectDigest, "change", answer.Reason, ev, d.Now()); impactErr != nil {
			return "", nil, impactErr
		}
		state.Resume = ""
		o.Hold = ""
		if err := o.Transition(V2StageDraft, "dispute requires revised scope", ev); err != nil {
			return "", nil, err
		}
		return "revised scope required", nil, nil
	case "correct":
		packet := state.Presentations[assignment.SubjectDigest]
		sample := ""
		checkpoint := ""
		if packet.Checkpoint != nil {
			sample, checkpoint = packet.Checkpoint.Sample, packet.Checkpoint.Checkpoint
		}
		correction := V2SampleCorrection{
			ID:         v2DecisionIDs("c2-", strings.Join([]string{"esf/order/decision/correction", o.ID, assignment.SubjectDigest, answer.Correction}, "\x00")),
			Checkpoint: checkpoint, SubjectDigest: assignment.SubjectDigest, Sample: sample,
			Text: answer.Correction, ScopeChange: answer.ScopeChange, Pending: !answer.ScopeChange, At: d.Now(),
		}
		state.Corrections = append(state.Corrections, correction)
		if len(state.Corrections) > v2DecisionMaxCorrections {
			state.Corrections = state.Corrections[len(state.Corrections)-v2DecisionMaxCorrections:]
		}
		v2CloseSubject(state, assignment.SubjectDigest, "correction")
		if answer.ScopeChange {
			for subject := range state.Opens {
				v2CloseSubject(state, subject, "scope-change")
			}
			state.Resume = ""
			o.Hold = ""
			if err := o.Transition(V2StageDraft, "sample correction requires revised scope", ev); err != nil {
				return "", nil, err
			}
			return "revised scope required", &correction, nil
		}
		o.Hold = "checkpoint-correction:" + correction.ID
		if o.Stage != V2StageHeld {
			if err := o.Transition(V2StageHeld, "sample correction keeps integration paused", ev); err != nil {
				return "", nil, err
			}
		}
		return "sample correction recorded", &correction, nil
	}
	return "no-op", nil, nil
}

// v2FinalizeScope issues exactly one grant and one recoverable start request
// for a completed scope authorization.
func (d *V2Desk) v2FinalizeScope(o *V2Order, state *V2DecisionState, subject, eventID string, now time.Time, ev V2Event) (*V2Grant, *V2Dispatch, string, error) {
	var votes []V2DecisionVote
	for id, assignment := range state.Assignments {
		if assignment.SubjectDigest != subject || assignment.Purpose != chat.V2DecisionScope {
			continue
		}
		votes = append(votes, state.Votes[id]...)
	}
	if len(votes) == 0 {
		return nil, nil, "", errors.New("scope authorization counted no votes")
	}
	risk := d.cfg.RiskPolicySnapshot(d.policy.RiskPolicy)
	if risk.failClosedReason() != "" {
		return nil, nil, "", errors.New("unavailable work order risk policy")
	}
	lifetime := time.Duration(d.policy.Limits.LifetimeSeconds) * time.Second
	if lifetime <= 0 {
		return nil, nil, "", errors.New("scope grant has no lifetime")
	}
	expires := now.Add(lifetime)
	principals := map[string]bool{}
	var digests []string
	for _, vote := range votes {
		until := vote.Event.ConfirmedAt.Add(risk.Policy.ApprovalLifetime.Std())
		if until.Before(expires) {
			expires = until
		}
		principals[vote.Principal] = true
		digests = append(digests, digestOf(vote.Event))
	}
	if !now.Before(expires) {
		return nil, nil, "", errors.New("approval expired before the grant could be issued")
	}
	seats := 0
	for _, assignment := range state.Assignments {
		if assignment.SubjectDigest == subject && assignment.Purpose == chat.V2DecisionScope {
			seats++
		}
	}
	if len(principals) < seats {
		return nil, nil, "", errors.New("scope quorum needs distinct eligible principals")
	}
	slices.Sort(digests)
	names := make([]string, 0, len(principals))
	for principal := range principals {
		names = append(names, principal)
	}
	slices.Sort(names)
	packet, ok := state.Presentations[subject]
	if !ok || packet.Digest == "" {
		return nil, nil, "", errors.New("scope decision has no sealed presentation")
	}
	if d.hasV2Profile() || d.cfg.Orders.V2ProfileFile != "" {
		if packet.OrderV2ScopeSeal == "" || packet.TrialInstructionsDigest == "" || packet.OrderV2ScopeBlob == "" {
			return nil, nil, "", errors.New("scope decision has no linked sealed evidence scope")
		}
		record, scopeErr := d.CurrentOrderV2Scope(o.ID)
		if scopeErr != nil {
			return nil, nil, "", scopeErr
		}
		if record.Seal.Digest != packet.OrderV2ScopeSeal || record.Blob != packet.OrderV2ScopeBlob ||
			record.TrialInstructionsDigest != packet.TrialInstructionsDigest || record.FrozenDigest != packet.ScopeDigest {
			return nil, nil, "", errors.New("scope decision no longer binds the current sealed evidence scope")
		}
	}
	decision := digestOf(struct {
		Subject string
		Votes   []string
	}{subject, digests})
	grantID := v2DecisionIDs("g2-", strings.Join([]string{"esf/order/decision/grant", o.ID, subject, decision}, "\x00"))
	grant := V2Grant{
		Schema: "esf/order/decision/grant/v2", ID: grantID, Order: o.ID,
		ScopeDigest: packet.ScopeDigest, PolicyDigest: digestOf(d.policy),
		OrderV2ScopeSeal: packet.OrderV2ScopeSeal, OrderV2ScopeBlob: packet.OrderV2ScopeBlob,
		TrialInstructionsDigest: packet.TrialInstructionsDigest,
		SubjectDigest:           subject, Decision: decision, ScopeRevision: packet.ScopeRevision,
		Generation: packet.Generation, Principals: names,
		ApprovedAt: now, Expires: expires,
	}
	if d.hasV2Profile() {
		grant.ProfileDigest = d.profile.Digest()
	}
	grant.Start = v2DecisionIDs("s2-", strings.Join([]string{"esf/order/decision/start", o.ID, grantID}, "\x00"))
	var retired []V2Grant
	for priorSubject, prior := range state.Grants {
		if prior.Order == o.ID && (prior.ScopeDigest != grant.ScopeDigest || prior.OrderV2ScopeSeal != grant.OrderV2ScopeSeal) {
			retired = append(retired, prior)
			delete(state.Grants, priorSubject)
		}
	}
	if len(retired) > 0 {
		slices.SortFunc(retired, func(a, b V2Grant) int { return strings.Compare(a.ID, b.ID) })
		state.RetiredGrants = append(state.RetiredGrants, retired...)
		if len(state.RetiredGrants) > 64 {
			state.RetiredGrants = state.RetiredGrants[len(state.RetiredGrants)-64:]
		}
	}
	state.Grants[subject] = grant
	dispatch := V2Dispatch{EventID: eventID, Grant: grant.ID, Start: grant.Start, Status: "pending", At: now}
	state.Dispatch[eventID] = dispatch
	v2CloseSubject(state, subject, "authorized")
	state.Resume = ""
	o.Hold = ""
	o.Expires = expires
	if err := o.Transition(V2StageApproved, "scope authorized", ev); err != nil {
		return nil, nil, "", err
	}
	return &grant, &dispatch, "scope authorized", nil
}

// v2HandledOutcome reconstructs a lost confirmation reply from durable state.
func (d *V2Desk) v2HandledOutcome(mem v2DecisionMem, handled V2HandledDecision) (V2DecisionOutcome, error) {
	out := V2DecisionOutcome{
		Order: mem.order.ID, Assignment: handled.Assignment, Verdict: handled.Verdict,
		Stage: handled.Stage, Resolution: handled.Resolution, Counted: handled.Counted, Complete: handled.Complete,
		Pending: slices.Clone(handled.Pending), Retired: slices.Clone(handled.Retired),
	}
	if assignment, ok := mem.state.Assignments[handled.Assignment]; ok {
		out.Purpose = assignment.Purpose
	}
	if grant, ok := mem.state.Grants[handled.SubjectDigest]; ok {
		copied := grant
		out.Grant = &copied
	}
	if dispatch, ok := mem.state.Dispatch[handled.EventID]; ok {
		copied := dispatch
		out.Dispatch = &copied
	}
	for i := range mem.state.Corrections {
		if mem.state.Corrections[i].ID == handled.Correction {
			copied := mem.state.Corrections[i]
			out.Correction = &copied
		}
	}
	if recorded, ok := mem.order.Actions[handled.EventID]; ok {
		out.Receipt = recorded
	}
	if out.Receipt.EventID == "" {
		for _, receipt := range mem.order.Actions {
			if receipt.EventDigest != "" && receipt.Action == v2DecisionConfirm && receipt.Stage == handled.Stage {
				out.Receipt = receipt
			}
		}
	}
	return out, nil
}

// V2Presentation returns the exact stored packet for one routed subject. The
// private console and gateway display it; it grants no authority.
func (d *V2Desk) V2Presentation(id, subject string) (V2DecisionPresentation, error) {
	mem, err := d.v2DecisionLoad(id)
	if err != nil {
		return V2DecisionPresentation{}, err
	}
	packet, ok := mem.state.Presentations[subject]
	if !ok {
		return V2DecisionPresentation{}, errors.New("unknown V2 decision subject")
	}
	return packet, nil
}
