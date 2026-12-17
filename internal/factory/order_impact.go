package factory

// V2 feedback reconciliation (KTD6/U9).
//
// Feedback never rewrites the authorized scope. A report is matched against the
// sealed proposal's mappings between requirements, checks, inputs, paths,
// interfaces, owners and consumers. Only a checked mapping can justify
// continued work; a planner suggestion, a comment or a report alone cannot. An
// unmapped subject, or a mapping with dangling edges, holds the remainder and
// surfaces the missing fact.
//
// A defect covered by the sealed scope becomes one signed correction event even
// when no reviewer formally returns a package. The correction binds the
// authors, source contributions, examples and affected promise/check, is
// mirrored into the durable decision state so every replacement packet carries
// it, and survives reauthorization. Only an explicit owner event that names the
// original correction or return receipt, its authority and reason may supersede
// it.
//
// Affected attempts receive a new task generation through the U8 reopen seam:
// an old lease can no longer settle, cancellation is requested and only the
// cost/cleanup report is accepted. Proven reuse of an already confirmed output
// is signed only after every relevant dimension is compared and the patch is
// replayed against the same inputs.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/spec"
)

const (
	v2ImpactUnit      = "impact"
	v2ImpactState     = "esf/order/impact/state/v2"
	v2ImpactSchema    = "esf/order/impact/v2"
	v2ImpactDomain    = "esf/order/impact/correction/v2\x00"
	v2ReuseDomain     = "esf/order/impact/reuse/v2\x00"
	v2SupersedeDomain = "esf/order/impact/supersede/v2\x00"

	v2ImpactReconcile = "impact_reconcile"
	v2ImpactAsk       = "impact_ask"
	v2ImpactResolve   = "impact_resolve"
	v2ImpactAdvance   = "impact_advance"
	v2ImpactReuse     = "impact_reuse"
	v2ImpactSupersede = "impact_supersede"
	v2ImpactFence     = "impact_fence"

	v2ImpactMaxReports     = 256
	v2ImpactMaxCorrections = 64
	v2ImpactMaxDifferences = 32
	v2ImpactMaxReuse       = 128
	v2ImpactMaxText        = 2048

	// v2ImpactDifferenceRework marks a replacement of returned or trial-defect
	// work. Its replacement may repeat the same frozen proposal under a fresh
	// authorization generation; a requested scope change may not.
	v2ImpactDifferenceRework = "rework"
)

// appendUnique keeps attributed identifiers and examples in first-seen order
// while refusing duplicates.
func appendUnique(values []string, extra ...string) []string {
	for _, value := range extra {
		if value == "" || slices.Contains(values, value) {
			continue
		}
		values = append(values, value)
	}
	return values
}

// v2JoinSorted renders an identifier set for an owner-facing reason.
func v2JoinSorted(values []string) string {
	if len(values) == 0 {
		return "none"
	}
	copied := slices.Clone(values)
	slices.Sort(copied)
	return strings.Join(copied, ", ")
}

var (
	errV2ImpactClosed   = errors.New("closed candidate: no work against that decision")
	errV2ReuseMismatch  = errors.New("confirmed output cannot be reused: a compared dimension changed")
	errV2ReuseUnproven  = errors.New("reuse needs a replacement scope, fresh authorization and a matching replay")
	errV2CorrectionGone = errors.New("correction is unknown or already superseded")
)

// V2FeedbackClass is the KTD6 feedback table. Each class fixes what work may
// continue and which durable outcome is required.
type V2FeedbackClass string

const (
	// V2FeedbackTransportRetry returns the recorded response without new work.
	V2FeedbackTransportRetry V2FeedbackClass = "transport-retry"
	// V2FeedbackCoveredCorrection links reports of one defect to one obligation.
	V2FeedbackCoveredCorrection V2FeedbackClass = "covered-correction"
	// V2FeedbackCompetingInterpretation holds affected work and asks the owner.
	V2FeedbackCompetingInterpretation V2FeedbackClass = "competing-interpretation"
	// V2FeedbackPromiseUpheld resumes valid work after the approved behavior stands.
	V2FeedbackPromiseUpheld V2FeedbackClass = "promise-upheld"
	// V2FeedbackNewScope freezes the difference and requires fresh authorization.
	V2FeedbackNewScope V2FeedbackClass = "new-behavior-input-check-access"
	// V2FeedbackUnknownImpact holds the remainder and surfaces the missing fact.
	V2FeedbackUnknownImpact V2FeedbackClass = "unknown-impact"
	// V2FeedbackTrialDefect withdraws readiness, retains the correction and requalifies.
	V2FeedbackTrialDefect V2FeedbackClass = "covered-trial-defect"
	// V2FeedbackClosedCandidate returns the recorded status and offers no work.
	V2FeedbackClosedCandidate V2FeedbackClass = "closed-candidate"
)

// V2FeedbackBoundary is the concrete time-zone example a competing
// interpretation turns on. At is the UTC instant; OffsetMinutes is the site's
// offset. The comparison shows which calendar date each reading falls on.
type V2FeedbackBoundary struct {
	At            time.Time `json:"at"`
	OffsetMinutes int       `json:"offset_minutes"`
}

func (b V2FeedbackBoundary) validate() error {
	if b.At.IsZero() || b.OffsetMinutes < -14*60 || b.OffsetMinutes > 14*60 {
		return errors.New("feedback boundary needs an instant and a plausible offset")
	}
	return nil
}

func (b V2FeedbackBoundary) local() time.Time {
	return b.At.In(time.FixedZone("site", b.OffsetMinutes*60))
}

// Comparison names the local and UTC dates so the owner sees the boundary.
func (b V2FeedbackBoundary) Comparison() string {
	local, utc := b.local(), b.At.UTC()
	sign := "+"
	offset := b.OffsetMinutes
	if offset < 0 {
		sign, offset = "-", -offset
	}
	return fmt.Sprintf("%s at UTC%s%02d:%02d is %s UTC: the local date is %s the recorded UTC date",
		local.Format("2006-01-02 15:04"), sign, offset/60, offset%60, utc.Format("2006-01-02 15:04"),
		v2DateRelation(local, utc))
}

func v2DateRelation(local, utc time.Time) string {
	switch {
	case local.Format("2006-01-02") == utc.Format("2006-01-02"):
		return "the same as"
	case local.YearDay() == utc.YearDay()+1 || (local.YearDay() == 1 && utc.YearDay() >= 365):
		return "one day ahead of"
	default:
		return "different from"
	}
}

// V2FeedbackClaim is the coordinator's record of what one or more reporters
// ask the desk to change or explain. A claim carries no authority: Kind and the
// named subject are checked against the sealed scope before anything happens.
type V2FeedbackClaim struct {
	Contributions []string            `json:"contributions"`
	Kind          string              `json:"kind,omitempty"` // defect, interpretation or request
	Requirement   string              `json:"requirement,omitempty"`
	Check         string              `json:"check,omitempty"`
	Parameters    map[string]string   `json:"parameters,omitempty"`
	Example       string              `json:"example,omitempty"`
	Options       []string            `json:"options,omitempty"`
	Boundary      *V2FeedbackBoundary `json:"boundary,omitempty"`
	Paths         []string            `json:"paths,omitempty"`
	Interfaces    []string            `json:"interfaces,omitempty"`
	Consumers     []string            `json:"consumers,omitempty"`
	Behavior      string              `json:"behavior,omitempty"`
	Input         string              `json:"input,omitempty"`
	NewCheck      string              `json:"new_check,omitempty"`
	Access        string              `json:"access,omitempty"`
	Candidate     string              `json:"candidate,omitempty"`
	Generation    uint64              `json:"generation,omitempty"`
	DuplicateOf   string              `json:"duplicate_of,omitempty"`
}

func (c *V2FeedbackClaim) normalise() {
	if c.Kind == "" {
		if c.hasScopeRequest() {
			c.Kind = "request"
		} else {
			c.Kind = "defect"
		}
	}
}

func (c V2FeedbackClaim) hasScopeRequest() bool {
	return strings.TrimSpace(c.Behavior) != "" || strings.TrimSpace(c.Input) != "" ||
		strings.TrimSpace(c.NewCheck) != "" || strings.TrimSpace(c.Access) != ""
}

func (c V2FeedbackClaim) validate() error {
	if len(c.Contributions) == 0 || len(c.Contributions) > 16 {
		return errors.New("V2 feedback needs one to sixteen attributed contributions")
	}
	seen := map[string]bool{}
	for _, id := range c.Contributions {
		if !orderName.MatchString(id) || seen[id] {
			return errors.New("V2 feedback has an invalid or repeated contribution")
		}
		seen[id] = true
	}
	switch c.Kind {
	case "defect", "interpretation", "request":
	default:
		return errors.New("V2 feedback has an unknown kind")
	}
	for _, text := range []string{c.Requirement, c.Check, c.Example, c.Behavior, c.Input, c.NewCheck, c.Access, c.DuplicateOf} {
		if len(text) > v2ImpactMaxText {
			return errors.New("V2 feedback text exceeds its bound")
		}
	}
	if len(c.Options) > 8 || len(c.Paths) > 32 || len(c.Interfaces) > 32 || len(c.Consumers) > 32 {
		return errors.New("V2 feedback lists too many values")
	}
	unique := map[string]bool{}
	for _, option := range c.Options {
		if strings.TrimSpace(option) == "" || len(option) > 256 || unique[option] {
			return errors.New("V2 feedback has an empty or repeated alternative")
		}
		unique[option] = true
	}
	for _, values := range [][]string{c.Paths, c.Interfaces, c.Consumers} {
		for _, value := range values {
			if strings.TrimSpace(value) == "" || len(value) > 256 {
				return errors.New("V2 feedback names an empty or oversized value")
			}
		}
	}
	if c.Boundary != nil {
		if err := c.Boundary.validate(); err != nil {
			return err
		}
	}
	if c.Candidate != "" && (!evidenceDigestShapePattern.MatchString(c.Candidate) || c.Generation == 0) {
		return errors.New("a trial claim binds the exact candidate digest and generation")
	}
	return nil
}

// V2FeedbackAdvice is the coordinator's recommendation shown to the mapped
// owner. The comparison and consequence are derived from the sealed mapping.
type V2FeedbackAdvice struct {
	Recommendation string `json:"recommendation,omitempty"`
	Consequence    string `json:"consequence,omitempty"`
	Recipient      string `json:"recipient,omitempty"`
	Team           string `json:"team,omitempty"`
}

// validate bounds owner-readable advice. A recommendation or consequence is
// free text; the recipient and team are identifiers. Nothing here grants work.
func (a V2FeedbackAdvice) validate() error {
	for _, field := range []struct {
		name  string
		value string
		max   int
	}{
		{"recommendation", a.Recommendation, v2ImpactMaxText},
		{"consequence", a.Consequence, v2ImpactMaxText},
		{"recipient", a.Recipient, 200},
		{"team", a.Team, 200},
	} {
		if len(field.value) > field.max || strings.ContainsAny(field.value, "\x00\r\n") {
			return fmt.Errorf("V2 feedback advice %s is invalid", field.name)
		}
		if field.value != "" && strings.TrimSpace(field.value) != field.value {
			return fmt.Errorf("V2 feedback advice %s is not canonical", field.name)
		}
	}
	return nil
}

// V2ImpactNode is one checked mapping member.
type V2ImpactNode struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// V2ImpactSet is the affected set derived from the sealed mappings, including
// every dependent. Evidence names the checked edges per task; a task with no
// evidence cannot be declared independent.
type V2ImpactSet struct {
	Affected    []V2ImpactNode      `json:"affected,omitempty"`
	Roots       []string            `json:"roots,omitempty"`
	Held        []string            `json:"held,omitempty"`
	Independent []string            `json:"independent,omitempty"`
	Unknown     []string            `json:"unknown,omitempty"`
	Mappings    []string            `json:"mappings,omitempty"`
	Evidence    map[string][]string `json:"evidence,omitempty"`
}

// V2FeedbackClassification is the deterministic reading of a claim against the
// current sealed scope. It grants no work.
type V2FeedbackClassification struct {
	Schema         string            `json:"schema"`
	Order          string            `json:"order"`
	Class          V2FeedbackClass   `json:"class"`
	Reason         string            `json:"reason"`
	Comparison     string            `json:"comparison,omitempty"`
	Consequence    string            `json:"consequence,omitempty"`
	Recommendation string            `json:"recommendation,omitempty"`
	Contributions  []V2Contribution  `json:"contributions"`
	Authors        []string          `json:"authors"`
	Correction     string            `json:"correction,omitempty"`
	Duplicate      bool              `json:"duplicate,omitempty"`
	Impact         V2ImpactSet       `json:"impact"`
	Decision       *V2DecisionTarget `json:"decision,omitempty"`
	Owner          string            `json:"owner,omitempty"`
	FrozenDigest   string            `json:"frozen_digest,omitempty"`
	Generation     uint64            `json:"generation"`
	Candidate      string            `json:"candidate,omitempty"`
	Replayed       bool              `json:"replayed,omitempty"`
}

// V2Correction is the signed correction event. It is created from a covered
// defect report even when no reviewer formally returns a package. A later
// report of the same defect amends it under the same ID with Prior set to the
// previous digest, so the original event stays verifiable.
type V2Correction struct {
	Schema        string    `json:"schema"`
	ID            string    `json:"id"`
	Order         string    `json:"order"`
	ScopeDigest   string    `json:"scope_digest"`
	Generation    uint64    `json:"generation"`
	Requirement   string    `json:"requirement"`
	Check         string    `json:"check,omitempty"`
	Rubric        string    `json:"rubric,omitempty"`
	Manual        bool      `json:"manual,omitempty"`
	Authors       []string  `json:"authors"`
	Contributions []string  `json:"contributions"`
	Examples      []string  `json:"examples"`
	Text          string    `json:"text"`
	Prior         string    `json:"prior,omitempty"`
	At            time.Time `json:"at"`
	Digest        string    `json:"digest"`
	Signature     []byte    `json:"signature"`
}

func (c *V2Correction) seal(key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize || c.Digest != "" || len(c.Signature) > 0 {
		return errors.New("correction is already sealed")
	}
	c.Digest = digestOf(*c)
	c.Signature = ed25519.Sign(key, []byte(v2ImpactDomain+c.Digest))
	return nil
}

// Sealed reports whether the stored bytes still match the signature.
func (c V2Correction) Sealed(pub ed25519.PublicKey) bool {
	if c.Digest == "" || len(pub) != ed25519.PublicKeySize {
		return false
	}
	copy := c
	copy.Digest, copy.Signature = "", nil
	return digestOf(copy) == c.Digest && ed25519.Verify(pub, []byte(v2ImpactDomain+c.Digest), c.Signature)
}

// V2Supersession is an explicit owner event that retires one correction. It
// names the original correction or return receipt, the owner's authority and a
// reason; a policy string or unrelated owner cannot remove a correction.
type V2Supersession struct {
	Schema     string    `json:"schema"`
	Order      string    `json:"order"`
	Correction string    `json:"correction"`
	Prior      string    `json:"prior"`
	Receipt    string    `json:"receipt"`
	Authority  string    `json:"authority"`
	Reason     string    `json:"reason"`
	At         time.Time `json:"at"`
	Digest     string    `json:"digest"`
	Signature  []byte    `json:"signature"`
}

func (s *V2Supersession) seal(key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return errors.New("missing supersession authority")
	}
	s.Digest = digestOf(*s)
	s.Signature = ed25519.Sign(key, []byte(v2SupersedeDomain+s.Digest))
	return nil
}

// Sealed reports whether the supersession bytes still match the signature.
func (s V2Supersession) Sealed(pub ed25519.PublicKey) bool {
	if s.Digest == "" {
		return false
	}
	copy := s
	copy.Digest, copy.Signature = "", nil
	return digestOf(copy) == s.Digest && ed25519.Verify(pub, []byte(v2SupersedeDomain+s.Digest), s.Signature)
}

// V2FeedbackRecord is the persisted classification, the reason, the held task
// set and the affected invitations. A report is immutable except for its
// resolution.
type V2FeedbackRecord struct {
	ID              string           `json:"id"`
	Claim           string           `json:"claim"`
	Contributions   []string         `json:"contributions"`
	Authors         []string         `json:"authors"`
	Class           V2FeedbackClass  `json:"class"`
	Reason          string           `json:"reason"`
	Comparison      string           `json:"comparison,omitempty"`
	Consequence     string           `json:"consequence,omitempty"`
	Recommendation  string           `json:"recommendation,omitempty"`
	Owner           string           `json:"owner,omitempty"`
	Correction      string           `json:"correction,omitempty"`
	Marker          string           `json:"marker,omitempty"`
	Dispute         V2DisputeSubject `json:"dispute,omitempty"`
	DecisionSubject string           `json:"decision_subject,omitempty"`
	ResumeStage     string           `json:"resume_stage,omitempty"`
	Hold            string           `json:"hold,omitempty"`
	Impact          V2ImpactSet      `json:"impact"`
	Difference      string           `json:"difference,omitempty"`
	Candidate       string           `json:"candidate,omitempty"`
	Generation      uint64           `json:"generation"`
	FrozenDigest    string           `json:"frozen_digest,omitempty"`
	Resolved        string           `json:"resolved,omitempty"`
	Resolution      string           `json:"resolution,omitempty"`
	At              time.Time        `json:"at"`
}

// V2ReusableOutput is one already confirmed output whose task the replacement
// scope leaves unchanged. It becomes usable only through a signed reuse record.
type V2ReusableOutput struct {
	Task    string   `json:"task"`
	Attempt string   `json:"attempt"`
	Output  string   `json:"output"`
	Paths   []string `json:"paths,omitempty"`
	// Record is the confirmed output itself, kept addressable by the impact
	// unit so a proven reuse still has its result if a new admission resets
	// the execution unit before the reuse link is signed.
	Record V2TaskOutput `json:"record"`
}

// V2ScopeDifference freezes a requested difference while the prior scope stays
// intact. It shows reusable outputs, rework and a cost range; the replacement
// digest and the new generation appear only after fresh authorization.
type V2ScopeDifference struct {
	Schema string `json:"schema"`
	ID     string `json:"id"`
	Order  string `json:"order"`
	Report string `json:"report"`
	// Kind distinguishes a replacement for returned/trial-defect work (which
	// may reuse the same frozen proposal under a new authorization generation)
	// from a requested scope change that needs a different frozen proposal.
	Kind            string             `json:"kind,omitempty"`
	PriorScope      string             `json:"prior_scope"`
	PriorGeneration uint64             `json:"prior_generation"`
	PriorGrant      string             `json:"prior_grant,omitempty"`
	PriorFrozen     spec.V2Frozen      `json:"prior_frozen"`
	Replacement     string             `json:"replacement,omitempty"`
	Affected        []V2ImpactNode     `json:"affected,omitempty"`
	Held            []string           `json:"held,omitempty"`
	Independent     []string           `json:"independent,omitempty"`
	Reusable        []V2ReusableOutput `json:"reusable,omitempty"`
	Rework          []string           `json:"rework,omitempty"`
	Outstanding     []string           `json:"outstanding,omitempty"`
	CostMinMicros   int64              `json:"cost_min_micros"`
	CostMaxMicros   int64              `json:"cost_max_micros"`
	Model           string             `json:"model,omitempty"`
	Tools           string             `json:"tools,omitempty"`
	PolicyDigest    string             `json:"policy_digest"`
	Corrections     string             `json:"corrections,omitempty"`
	Status          string             `json:"status"`
	At              time.Time          `json:"at"`
}

// V2ReuseRequest states every compared dimension. The in-memory replay is
// trusted code; the desk only records the proof it was handed.
type V2ReuseRequest struct {
	Difference   string            `json:"difference"`
	Task         string            `json:"task"`
	Output       string            `json:"output"`
	Inputs       string            `json:"inputs"`
	Choices      string            `json:"choices"`
	Checks       string            `json:"checks"`
	Base         string            `json:"base"`
	Paths        []string          `json:"paths"`
	Contracts    string            `json:"contracts"`
	Dependencies map[string]string `json:"dependencies,omitempty"`
	Model        string            `json:"model"`
	Tools        string            `json:"tools"`
	Policy       string            `json:"policy"`
	Corrections  string            `json:"corrections"`
	Replayed     string            `json:"replayed"`
}

// V2ReuseRecord is the signed link between an already confirmed output and the
// newly authorized task.
type V2ReuseRecord struct {
	Schema       string            `json:"schema"`
	ID           string            `json:"id"`
	Order        string            `json:"order"`
	Difference   string            `json:"difference"`
	Task         string            `json:"task"`
	Output       string            `json:"output"`
	Attempt      string            `json:"attempt"`
	Generation   uint64            `json:"generation"`
	Grant        string            `json:"grant"`
	Inputs       string            `json:"inputs"`
	Choices      string            `json:"choices"`
	Checks       string            `json:"checks"`
	Base         string            `json:"base"`
	Paths        []string          `json:"paths"`
	Contracts    string            `json:"contracts"`
	Dependencies map[string]string `json:"dependencies,omitempty"`
	Model        string            `json:"model"`
	Tools        string            `json:"tools"`
	Policy       string            `json:"policy"`
	Corrections  string            `json:"corrections,omitempty"`
	Replayed     string            `json:"replayed"`
	At           time.Time         `json:"at"`
	Digest       string            `json:"digest"`
	Signature    []byte            `json:"signature"`
}

func (r *V2ReuseRecord) seal(key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return errors.New("missing reuse authority")
	}
	r.Digest = digestOf(*r)
	r.Signature = ed25519.Sign(key, []byte(v2ReuseDomain+r.Digest))
	return nil
}

// Sealed reports whether the reuse record still matches its signature.
func (r V2ReuseRecord) Sealed(pub ed25519.PublicKey) bool {
	if r.Digest == "" {
		return false
	}
	copy := r
	copy.Digest, copy.Signature = "", nil
	return digestOf(copy) == r.Digest && ed25519.Verify(pub, []byte(v2ReuseDomain+r.Digest), r.Signature)
}

// V2ImpactState is the durable U9 unit state. A lost reply recovers the same
// report, correction and difference from here.
type V2ImpactState struct {
	Schema         string                      `json:"schema"`
	Order          string                      `json:"order"`
	Reports        map[string]V2FeedbackRecord `json:"reports,omitempty"`
	ByContribution map[string]string           `json:"by_contribution,omitempty"`
	Corrections    []V2Correction              `json:"corrections,omitempty"`
	Supersessions  []V2Supersession            `json:"supersessions,omitempty"`
	Differences    []V2ScopeDifference         `json:"differences,omitempty"`
	Reuse          []V2ReuseRecord             `json:"reuse,omitempty"`
	At             time.Time                   `json:"at,omitempty"`
}

func v2ImpactStateFor(order *V2Order) (V2ImpactState, error) {
	state := V2ImpactState{Schema: v2ImpactState}
	if err := order.Unit(v2ImpactUnit, &state); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return V2ImpactState{}, err
		}
	}
	if state.Schema != "" && state.Schema != v2ImpactState {
		return V2ImpactState{}, errors.New("unknown V2 impact state schema")
	}
	state.Schema = v2ImpactState
	state.Order = order.ID
	if state.Reports == nil {
		state.Reports = map[string]V2FeedbackRecord{}
	}
	if state.ByContribution == nil {
		state.ByContribution = map[string]string{}
	}
	return state, nil
}

func (s V2ImpactState) store(order *V2Order) error {
	if s.Schema != v2ImpactState {
		return errors.New("invalid V2 impact state")
	}
	return order.PutUnit(v2ImpactUnit, s)
}

// V2ActiveCorrections returns the latest signed correction per obligation ID,
// excluding any explicitly superseded event. Only this set is a check on later
// candidates.
func (d *V2Desk) V2ActiveCorrections(id string) ([]V2Correction, error) {
	order, _, err := d.Load(id)
	if err != nil {
		return nil, err
	}
	state, err := v2ImpactStateFor(&order)
	if err != nil {
		return nil, err
	}
	return v2ActiveCorrections(state), nil
}

func v2ActiveCorrections(state V2ImpactState) []V2Correction {
	return v2CorrectionObligations(state)
}

// V2ClassifyFeedback matches a claim against the sealed scope. It performs no
// transition and grants no work.
func (d *V2Desk) V2ClassifyFeedback(id string, claim V2FeedbackClaim) (V2FeedbackClassification, error) {
	claim.normalise()
	if err := claim.validate(); err != nil {
		return V2FeedbackClassification{}, err
	}
	order, _, err := d.Load(id)
	if err != nil {
		return V2FeedbackClassification{}, err
	}
	return d.v2ClassifyFeedback(order, claim)
}

func (d *V2Desk) v2ClassifyFeedback(order V2Order, claim V2FeedbackClaim) (V2FeedbackClassification, error) {
	contributions, err := order.V2FeedbackContributions(claim.Contributions)
	if err != nil {
		return V2FeedbackClassification{}, err
	}
	impact, err := v2ImpactStateFor(&order)
	if err != nil {
		return V2FeedbackClassification{}, err
	}
	out := V2FeedbackClassification{
		Schema: v2ImpactSchema, Order: order.ID, Contributions: contributions,
		Generation: order.Generation, Impact: V2ImpactSet{Evidence: map[string][]string{}},
	}
	for _, contribution := range contributions {
		out.Authors = appendUnique(out.Authors, contribution.Author)
	}
	// A repeated report recovers the recorded class without new work.
	for _, contribution := range contributions {
		report, ok := impact.ByContribution[contribution.ID]
		if !ok {
			continue
		}
		record, ok := impact.Reports[report]
		if !ok {
			continue
		}
		out.Class, out.Reason, out.Comparison = record.Class, record.Reason, record.Comparison
		out.Consequence, out.Recommendation, out.Owner = record.Consequence, record.Recommendation, record.Owner
		out.Correction, out.Impact, out.Generation = record.Correction, record.Impact, record.Generation
		out.FrozenDigest, out.Candidate = record.FrozenDigest, record.Candidate
		out.Replayed = true
		return out, nil
	}
	if reason, closed := v2ClosedCandidate(order, claim); closed {
		out.Class, out.Reason = V2FeedbackClosedCandidate, reason
		return out, nil
	}
	proposal, err := v2AttemptProposal(order)
	if err != nil {
		out.Class = V2FeedbackUnknownImpact
		out.Reason = "the order has no sealed scope mapping; only proven-independent work can continue"
		out.Impact.Unknown = []string{"sealed_frozen_proposal"}
		return out, nil
	}
	frozen := proposal.Frozen
	out.FrozenDigest = frozen.Digest
	out.Impact = v2ImpactSetFor(frozen, claim)
	out.Owner = v2MappedOwner(frozen, out.Impact)
	out.Candidate = claim.Candidate
	if claim.hasScopeRequest() || claim.Kind == "request" {
		return d.v2ClassifyScopeRequest(out, claim)
	}
	if claim.Kind == "interpretation" {
		return v2ClassifyInterpretation(out, frozen, claim)
	}
	return v2ClassifyDefect(out, order, frozen, claim)
}

func (d *V2Desk) v2ClassifyScopeRequest(out V2FeedbackClassification, claim V2FeedbackClaim) (V2FeedbackClassification, error) {
	out.Class = V2FeedbackNewScope
	var requested []string
	for _, part := range []struct{ name, value string }{
		{"behavior", claim.Behavior}, {"input", claim.Input}, {"check", claim.NewCheck}, {"access", claim.Access},
	} {
		if strings.TrimSpace(part.value) != "" {
			requested = append(requested, part.name+": "+strings.TrimSpace(part.value))
		}
	}
	if claim.Requirement == "" && len(requested) == 0 {
		return V2FeedbackClassification{}, errors.New("a scope request needs a changed behavior, input, check or access")
	}
	out.Reason = "the request changes approved behavior, inputs, checks or access; the current format stays intact until fresh authorization"
	if len(requested) > 0 {
		out.Comparison = strings.Join(requested, "; ")
	}
	out.Consequence = fmt.Sprintf("Affected work (%s) is frozen. Independent work continues only where the sealed mapping proves it. New authorization is required before the change takes effect.", v2JoinSorted(out.Impact.Held))
	out.Decision = nil
	return out, nil
}

func v2ClassifyInterpretation(out V2FeedbackClassification, frozen spec.V2Frozen, claim V2FeedbackClaim) (V2FeedbackClassification, error) {
	if len(out.Impact.Roots) == 0 && len(out.Impact.Unknown) > 0 {
		out.Class = V2FeedbackUnknownImpact
		out.Reason = "no sealed mapping covers the reported requirement; the missing fact is surfaced and the remainder waits"
		return out, nil
	}
	if len(claim.Options) < 2 {
		out.Class = V2FeedbackUnknownImpact
		out.Reason = "a competing interpretation needs at least two concrete alternatives"
		out.Impact.Unknown = appendUnique(out.Impact.Unknown, "interpretation alternatives")
		out.Impact.Held = v2AllTasks(frozen)
		out.Impact.Independent = nil
		return out, nil
	}
	if choice := v2SealedChoice(frozen, claim); choice != "" {
		out.Class = V2FeedbackPromiseUpheld
		out.Reason = "the approved scope already settles this reading at " + choice + "; no work or charge is repeated"
		out.Comparison = "approved: " + choice
		return out, nil
	}
	if len(out.Impact.Unknown) > 0 {
		out.Class = V2FeedbackUnknownImpact
		out.Reason = "the sealed mapping is incomplete for this report; only positively independent work may continue"
		return out, nil
	}
	out.Class = V2FeedbackCompetingInterpretation
	out.Reason = "two readings of the same sealed requirement compete; the affected work and its dependents wait for the mapped owner"
	out.Comparison = v2InterpretationComparison(claim)
	out.Consequence = v2ImpactConsequence(out.Impact)
	out.Decision = &V2DecisionTarget{Purpose: "dispute", Dispute: v2DisputeForClaim(claim, out.Impact), Recipient: out.Owner}
	return out, nil
}

func v2ClassifyDefect(out V2FeedbackClassification, order V2Order, frozen spec.V2Frozen, claim V2FeedbackClaim) (V2FeedbackClassification, error) {
	if len(out.Impact.Roots) == 0 && len(out.Impact.Unknown) > 0 {
		out.Class = V2FeedbackUnknownImpact
		out.Reason = "no sealed mapping covers the reported requirement; the missing fact is surfaced and the remainder waits"
		return out, nil
	}
	if len(out.Impact.Unknown) > 0 {
		out.Class = V2FeedbackUnknownImpact
		out.Reason = "the sealed mapping is incomplete for this report; only positively independent work may continue"
		return out, nil
	}
	example, ok := v2ClaimExample(frozen, claim)
	if !ok {
		out.Class = V2FeedbackUnknownImpact
		out.Reason = "the report names no sealed approved requirement; a planner suggestion cannot justify work"
		out.Impact.Unknown = appendUnique(out.Impact.Unknown, "requirement:"+claim.Requirement)
		out.Impact.Held = v2AllTasks(frozen)
		out.Impact.Independent = nil
		return out, nil
	}
	binding, ok := frozen.Checks[example.ID]
	if !ok || !v2ValidBinding(binding) {
		out.Class = V2FeedbackNewScope
		out.Reason = "the approved scope has no check or rubric covering the reported defect; a new check requires fresh authorization"
		out.Comparison = "missing check for " + example.ID
		return out, nil
	}
	if claim.Check != "" && claim.Check != binding.Family {
		out.Class = V2FeedbackCompetingInterpretation
		out.Reason = fmt.Sprintf("the report invokes check %q but the sealed requirement is covered by %q; the two readings need one owner decision", claim.Check, binding.Family)
		out.Comparison = v2InterpretationComparison(claim)
		out.Consequence = v2ImpactConsequence(out.Impact)
		out.Decision = &V2DecisionTarget{Purpose: "dispute", Dispute: v2DisputeForClaim(claim, out.Impact), Recipient: out.Owner}
		return out, nil
	}
	if len(claim.Parameters) > 0 && !maps.Equal(claim.Parameters, binding.Parameters) {
		out.Class = V2FeedbackCompetingInterpretation
		out.Reason = "the report supplies different check parameters than the approved binding; the examples do not cover the same defect"
		out.Comparison = v2InterpretationComparison(claim)
		out.Consequence = v2ImpactConsequence(out.Impact)
		out.Decision = &V2DecisionTarget{Purpose: "dispute", Dispute: v2DisputeForClaim(claim, out.Impact), Recipient: out.Owner}
		return out, nil
	}
	// Trial and review comments target the exact displayed candidate.
	if claim.Candidate != "" && (order.Stage == V2StageTrial || order.Stage == V2StageReview) {
		out.Class = V2FeedbackTrialDefect
		out.Reason = "a covered defect in the exact candidate under trial withdraws readiness; the correction is retained and the affected work is requalified"
		out.Consequence = "The candidate cannot be accepted; affected tasks receive a new generation and the package needs a fresh qualification."
		return out, nil
	}
	out.Class = V2FeedbackCoveredCorrection
	out.Reason = "the approved " + binding.Family + " check covers this defect; both authors and examples are linked to one correction"
	out.Consequence = "Unaffected work continues; the affected tasks are retried under a new generation that carries the correction."
	return out, nil
}

func v2SealedChoice(frozen spec.V2Frozen, claim V2FeedbackClaim) string {
	for _, option := range claim.Options {
		for _, chosen := range frozen.Choices {
			if chosen == option {
				return chosen
			}
		}
	}
	return ""
}

func v2InterpretationComparison(claim V2FeedbackClaim) string {
	var parts []string
	if len(claim.Options) > 0 {
		parts = append(parts, "alternatives: "+strings.Join(claim.Options, " / "))
	}
	if claim.Boundary != nil {
		parts = append(parts, claim.Boundary.Comparison())
	}
	if len(claim.Examples()) > 0 {
		parts = append(parts, "examples: "+strings.Join(claim.Examples(), " / "))
	}
	return strings.Join(parts, "; ")
}

// Examples returns the concrete examples a claim carries.
func (c V2FeedbackClaim) Examples() []string {
	var out []string
	if strings.TrimSpace(c.Example) != "" {
		out = append(out, c.Example)
	}
	return out
}

func v2ImpactConsequence(set V2ImpactSet) string {
	if len(set.Held) > 0 {
		return "Affected work and every dependent wait: " + v2JoinSorted(set.Held) + ". Independent work continues only where the sealed mapping proves it."
	}
	return "No work may continue until the missing mapping is supplied."
}

func v2DisputeForClaim(claim V2FeedbackClaim, set V2ImpactSet) V2DisputeSubject {
	options := slices.Clone(claim.Options)
	if len(options) < 2 {
		options = []string{"keep the approved behavior", "change the approved behavior"}
	}
	affected := make([]string, 0, len(set.Affected))
	for _, node := range set.Affected {
		affected = append(affected, node.Kind+":"+node.ID)
	}
	slices.Sort(affected)
	if len(affected) > 32 {
		affected = affected[:32]
	}
	return V2DisputeSubject{
		Question:       v2DisputeQuestion(claim, set),
		Options:        options,
		Affected:       affected,
		Consequence:    v2ImpactConsequence(set),
		Recommendation: "Keep the approved scope unless the comparison shows the request must change; record the decision from the shared packet.",
	}
}

func v2DisputeQuestion(claim V2FeedbackClaim, set V2ImpactSet) string {
	if claim.Requirement != "" {
		return "Which reading of " + claim.Requirement + " applies to the requested behavior?"
	}
	if len(set.Roots) > 0 {
		return "Which reading of the affected work applies?"
	}
	return "Which reading of the approved requirement applies?"
}

func v2MappedOwner(frozen spec.V2Frozen, set V2ImpactSet) string {
	for _, id := range set.Roots {
		if task, ok := findV2Task(frozen.Tasks, id); ok && task.Owner != "" {
			return task.Owner
		}
	}
	return ""
}

// V2ImpactSetFor exposes the checked mapping for one claim. Tests and the
// workflow use the same derivation the classifier used.
func v2ImpactSetFor(frozen spec.V2Frozen, claim V2FeedbackClaim) V2ImpactSet {
	set := V2ImpactSet{Evidence: map[string][]string{}}
	tasks := v2TaskIndex(frozen.Tasks)
	add := func(kind, id string) {
		for _, node := range set.Affected {
			if node.Kind == kind && node.ID == id {
				return
			}
		}
		set.Affected = append(set.Affected, V2ImpactNode{Kind: kind, ID: id})
	}
	roots := map[string]bool{}
	mapping := func(edge string) {
		if !slices.Contains(set.Mappings, edge) {
			set.Mappings = append(set.Mappings, edge)
		}
	}
	record := func(task, edge string) {
		set.Evidence[task] = appendUnique(set.Evidence[task], edge)
	}
	examples := map[string]bool{}
	claimExample, hasClaimExample := v2ClaimExample(frozen, claim)
	if hasClaimExample {
		examples[claimExample.ID] = true
	}
	if claim.Requirement != "" && !hasClaimExample {
		if _, ok := tasks[claim.Requirement]; ok {
			roots[claim.Requirement] = true
			add("task", claim.Requirement)
			mapping("task:" + claim.Requirement + "->sealed:task")
		}
	}
	if claim.Check != "" {
		for _, example := range frozen.Examples {
			if binding, ok := frozen.Checks[example.ID]; ok && binding.Family == claim.Check {
				examples[example.ID] = true
			}
		}
	}
	for _, example := range frozen.Examples {
		if !examples[example.ID] {
			continue
		}
		add("requirement", example.ID)
		mapping("example:" + example.ID + "->sealed")
		for _, source := range example.Sources {
			add("input", source)
			mapping("example:" + example.ID + "->input:" + source)
		}
		if binding, ok := frozen.Checks[example.ID]; ok {
			add("check", binding.Family)
			mapping("example:" + example.ID + "->check:" + binding.Family)
			if binding.ManualRole != "" {
				add("owner", binding.ManualRole)
				mapping("check:" + binding.Family + "->owner:" + binding.ManualRole)
			}
		}
		for _, taskID := range example.Tasks {
			_, ok := tasks[taskID]
			if !ok {
				set.Unknown = appendUnique(set.Unknown, "example "+example.ID+" names unmapped task "+taskID)
				continue
			}
			roots[taskID] = true
			mapping("example:" + example.ID + "->task:" + taskID)
			record(taskID, "example:"+example.ID)
		}
	}
	for _, path := range claim.Paths {
		matched := false
		for _, task := range frozen.Tasks {
			if !slices.ContainsFunc(append(slices.Clone(task.Reads), task.Writes...), func(value string) bool {
				return value == path || strings.HasPrefix(path, value+"/") || strings.HasPrefix(value, path+"/")
			}) {
				continue
			}
			matched = true
			roots[task.ID] = true
			add("path", path)
			mapping("task:" + task.ID + "->path:" + path)
			record(task.ID, "path:"+path)
		}
		if !matched {
			set.Unknown = appendUnique(set.Unknown, "no sealed task maps path "+path)
		}
	}
	for _, name := range claim.Interfaces {
		matched := false
		for _, task := range frozen.Tasks {
			if _, ok := task.Provides[name]; ok {
				matched = true
				roots[task.ID] = true
				record(task.ID, "interface:"+name)
			}
			if _, ok := task.Requires[name]; ok {
				matched = true
				roots[task.ID] = true
				record(task.ID, "interface:"+name)
			}
		}
		add("interface", name)
		if !matched {
			set.Unknown = appendUnique(set.Unknown, "no sealed task maps interface "+name)
		}
	}
	for _, consumer := range claim.Consumers {
		matched := false
		for _, task := range frozen.Tasks {
			if !slices.Contains(task.Consumers, consumer) {
				continue
			}
			matched = true
			roots[task.ID] = true
			record(task.ID, "consumer:"+consumer)
		}
		add("consumer", consumer)
		if !matched {
			set.Unknown = appendUnique(set.Unknown, "no sealed task maps consumer "+consumer)
		}
	}
	for taskID := range roots {
		task, ok := tasks[taskID]
		if !ok {
			continue
		}
		add("task", taskID)
		if task.Owner != "" {
			add("owner", task.Owner)
			record(taskID, "owner:"+task.Owner)
			mapping("task:" + taskID + "->owner:" + task.Owner)
		}
		for _, path := range append(slices.Clone(task.Reads), task.Writes...) {
			add("path", path)
			record(taskID, "path:"+path)
		}
		for name := range task.Provides {
			add("interface", name)
			record(taskID, "provides:"+name)
			mapping("task:" + taskID + "->provides:" + name)
		}
		for name := range task.Requires {
			add("interface", name)
			record(taskID, "requires:"+name)
			mapping("task:" + taskID + "->requires:" + name)
		}
		for _, consumer := range task.Consumers {
			add("consumer", consumer)
			record(taskID, "consumer:"+consumer)
			mapping("task:" + taskID + "->consumer:" + consumer)
		}
	}
	// Record the complete checked graph so an independent task carries positive
	// evidence rather than an absence of a planner suggestion.
	for _, example := range frozen.Examples {
		if binding, ok := frozen.Checks[example.ID]; ok {
			add("check", binding.Family)
			for _, source := range example.Sources {
				add("input", source)
			}
			mapping("example:" + example.ID + "->check:" + binding.Family)
		}
		if example.Check.Family != "" {
			mapping("example:" + example.ID + "->request:" + example.Check.Family)
		}
	}
	for _, task := range frozen.Tasks {
		record(task.ID, "task:"+task.ID+"->sealed")
		if task.Owner != "" {
			record(task.ID, "task:"+task.ID+"->owner:"+task.Owner)
		}
		for _, path := range append(slices.Clone(task.Reads), task.Writes...) {
			add("path", path)
			record(task.ID, "task:"+task.ID+"->path:"+path)
			mapping("task:" + task.ID + "->path:" + path)
		}
		for name := range task.Provides {
			add("interface", name)
			record(task.ID, "task:"+task.ID+"->provides:"+name)
			mapping("task:" + task.ID + "->provides:" + name)
		}
		for name := range task.Requires {
			add("interface", name)
			record(task.ID, "task:"+task.ID+"->requires:"+name)
			mapping("task:" + task.ID + "->requires:" + name)
		}
		for _, dep := range task.Depends {
			record(task.ID, "task:"+task.ID+"->depends:"+dep)
			mapping("task:" + task.ID + "->depends:" + dep)
		}
		for _, prerequisite := range task.Prerequisites {
			record(task.ID, "task:"+task.ID+"->waits:"+prerequisite)
			mapping("task:" + task.ID + "->waits:" + prerequisite)
		}
		for _, consumer := range task.Consumers {
			add("consumer", consumer)
			record(task.ID, "task:"+task.ID+"->consumer:"+consumer)
			mapping("task:" + task.ID + "->consumer:" + consumer)
		}
	}
	for _, example := range frozen.Examples {
		for _, taskID := range example.Tasks {
			record(taskID, "task:"+taskID+"->example:"+example.ID)
			mapping("example:" + example.ID + "->task:" + taskID)
		}
	}
	// Close over code ancestry, scheduling prerequisites and interfaces.
	held := map[string]bool{}
	for id := range roots {
		held[id] = true
	}
	changed := true
	for changed {
		changed = false
		for _, task := range frozen.Tasks {
			if held[task.ID] {
				continue
			}
			if slices.ContainsFunc(task.Depends, func(dep string) bool { return held[dep] }) {
				held[task.ID] = true
				changed = true
				record(task.ID, "dependent-on:"+v2FirstHeld(task.Depends, held))
				continue
			}
			if v2TaskWaitsOnHeld(task, frozen, held) {
				held[task.ID] = true
				changed = true
				record(task.ID, "dependent-on-prerequisite")
				continue
			}
			if v2SharesHeldInterface(task, frozen.Tasks, held) {
				held[task.ID] = true
				changed = true
				record(task.ID, "dependent-interface")
			}
		}
	}
	// Completeness of the checked mapping. A dangling edge means the desk
	// cannot prove any task independent of the reported difference.
	for _, task := range frozen.Tasks {
		for _, dep := range task.Depends {
			if _, ok := tasks[dep]; !ok {
				set.Unknown = appendUnique(set.Unknown, "task "+task.ID+" depends on unmapped task "+dep)
			}
		}
		for _, prerequisite := range task.Prerequisites {
			if _, ok := tasks[prerequisite]; ok {
				continue
			}
			if _, ok := v2CheckpointByID(frozen, prerequisite); !ok {
				set.Unknown = appendUnique(set.Unknown, "task "+task.ID+" waits on unmapped prerequisite "+prerequisite)
			}
		}
		for name := range task.Requires {
			providers := v2InterfaceProviders(frozen.Tasks, name)
			if len(providers) != 1 {
				set.Unknown = appendUnique(set.Unknown, fmt.Sprintf("interface %q has %d sealed providers", name, len(providers)))
			}
		}
	}
	for _, example := range frozen.Examples {
		if len(example.Tasks) == 0 {
			continue
		}
		if _, ok := frozen.Checks[example.ID]; !ok {
			set.Unknown = appendUnique(set.Unknown, "example "+example.ID+" has no approved check binding")
		}
	}
	var ids []string
	for id := range held {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	set.Held = ids
	if len(set.Unknown) > 0 {
		set.Held = v2AllTasks(frozen)
		set.Independent = nil
	} else {
		for _, task := range frozen.Tasks {
			if !held[task.ID] {
				set.Independent = append(set.Independent, task.ID)
			}
		}
	}
	slices.Sort(set.Roots)
	for id := range roots {
		if !slices.Contains(set.Roots, id) {
			set.Roots = append(set.Roots, id)
		}
	}
	slices.Sort(set.Roots)
	slices.Sort(set.Mappings)
	slices.Sort(set.Unknown)
	slices.SortFunc(set.Affected, func(a, b V2ImpactNode) int {
		if a.Kind == b.Kind {
			return strings.Compare(a.ID, b.ID)
		}
		return strings.Compare(a.Kind, b.Kind)
	})
	if len(set.Evidence) == 0 {
		set.Evidence = nil
	}
	return set
}

func v2FirstHeld(deps []string, held map[string]bool) string {
	for _, dep := range deps {
		if held[dep] {
			return dep
		}
	}
	return ""
}

func v2TaskWaitsOnHeld(task spec.V2Task, frozen spec.V2Frozen, held map[string]bool) bool {
	for _, prerequisite := range task.Prerequisites {
		if held[prerequisite] {
			return true
		}
		checkpoint, ok := v2CheckpointByID(frozen, prerequisite)
		if !ok {
			continue
		}
		for _, wait := range checkpoint.WaitsFor {
			if held[wait] {
				return true
			}
		}
	}
	return false
}

// v2SharesHeldInterface reports a consumer of a held provider. A change to a
// consumer does not invalidate the provider's confirmed output, so the edge is
// checked in that one direction only.
func v2SharesHeldInterface(task spec.V2Task, tasks []spec.V2Task, held map[string]bool) bool {
	for name := range task.Requires {
		for _, other := range tasks {
			if !held[other.ID] {
				continue
			}
			if _, ok := other.Provides[name]; ok {
				return true
			}
		}
	}
	return false
}

func v2InterfaceProviders(tasks []spec.V2Task, name string) []string {
	var providers []string
	for _, task := range tasks {
		if _, ok := task.Provides[name]; ok {
			providers = append(providers, task.ID)
		}
	}
	return providers
}

func v2CheckpointByID(frozen spec.V2Frozen, id string) (spec.V2Checkpoint, bool) {
	for _, checkpoint := range frozen.Checkpoints {
		if checkpoint.ID == id {
			return checkpoint, true
		}
	}
	return spec.V2Checkpoint{}, false
}

func v2ClaimExample(frozen spec.V2Frozen, claim V2FeedbackClaim) (spec.V2Example, bool) {
	if claim.Requirement != "" {
		for _, example := range frozen.Examples {
			if example.ID == claim.Requirement || example.Requirement == claim.Requirement {
				return example, true
			}
		}
		return spec.V2Example{}, false
	}
	if claim.Check != "" {
		for _, example := range frozen.Examples {
			if binding, ok := frozen.Checks[example.ID]; ok && binding.Family == claim.Check {
				return example, true
			}
		}
	}
	return spec.V2Example{}, false
}

func v2ValidBinding(binding spec.V2CheckBinding) bool {
	if strings.TrimSpace(binding.Family) == "" {
		return false
	}
	if binding.ManualRole != "" {
		return strings.TrimSpace(binding.Rubric) != ""
	}
	return strings.TrimSpace(binding.Expected) != "" && strings.TrimSpace(binding.Unit) != ""
}

func v2AllTasks(frozen spec.V2Frozen) []string {
	var ids []string
	for _, task := range frozen.Tasks {
		ids = append(ids, task.ID)
	}
	slices.Sort(ids)
	return ids
}

func v2ClosedCandidate(order V2Order, claim V2FeedbackClaim) (string, bool) {
	if slices.Contains([]string{V2StageAccepted, V2StageRejected, V2StageCancelled}, order.Stage) {
		return "the order is " + strings.ToLower(order.Stage) + "; the recorded outcome stands and a separate request is needed", true
	}
	if claim.Candidate == "" {
		return "", false
	}
	history, err := order.CandidateHistory()
	if err != nil {
		return "", false
	}
	for idx := len(history) - 1; idx >= 0; idx-- {
		ref := history[idx]
		if ref.Digest != claim.Candidate || ref.Generation != claim.Generation {
			continue
		}
		if ref.Disposition == "" {
			continue
		}
		return "the candidate was " + ref.Disposition + "; its recorded status stands and a deliberate new submission is needed", true
	}
	return "", false
}

// V2FeedbackOutcome is the durable result of reconciliation.
type V2FeedbackOutcome struct {
	Schema             string             `json:"schema"`
	Order              string             `json:"order"`
	Report             string             `json:"report,omitempty"`
	Class              V2FeedbackClass    `json:"class"`
	Reason             string             `json:"reason"`
	Comparison         string             `json:"comparison,omitempty"`
	Consequence        string             `json:"consequence,omitempty"`
	Recommendation     string             `json:"recommendation,omitempty"`
	Owner              string             `json:"owner,omitempty"`
	Correction         *V2Correction      `json:"correction,omitempty"`
	Duplicate          bool               `json:"duplicate,omitempty"`
	Impact             V2ImpactSet        `json:"impact"`
	Hold               string             `json:"hold,omitempty"`
	Stage              string             `json:"stage"`
	Decision           *V2DecisionTarget  `json:"decision,omitempty"`
	DecisionSubject    string             `json:"decision_subject,omitempty"`
	Difference         *V2ScopeDifference `json:"difference,omitempty"`
	Fenced             []V2Reopened       `json:"fenced,omitempty"`
	Replayed           bool               `json:"replayed,omitempty"`
	ReadinessWithdrawn bool               `json:"readiness_withdrawn,omitempty"`
	Requalify          []string           `json:"requalify,omitempty"`
	Resumed            bool               `json:"resumed,omitempty"`
	Refreshed          []V2Delivery       `json:"refreshed,omitempty"`
	Resolved           string             `json:"resolved,omitempty"`
}

// V2ReconcileFeedback persists one classification and performs only the work
// its class permits. It never changes the frozen proposal; a requested change
// is frozen as a difference and needs fresh authorization.
func (d *V2Desk) V2ReconcileFeedback(id string, ev V2Event, claim V2FeedbackClaim, advice V2FeedbackAdvice) (V2FeedbackOutcome, error) {
	if err := ev.Validate(); err != nil {
		return V2FeedbackOutcome{}, err
	}
	if ev.Project != d.policy.Project || ev.Action != v2ImpactReconcile {
		return V2FeedbackOutcome{}, errors.New("invalid V2 feedback event")
	}
	claim.normalise()
	if err := claim.validate(); err != nil {
		return V2FeedbackOutcome{}, err
	}
	if err := advice.validate(); err != nil {
		return V2FeedbackOutcome{}, err
	}
	classification, err := d.V2ClassifyFeedback(id, claim)
	if err != nil {
		return V2FeedbackOutcome{}, err
	}
	if classification.Replayed {
		return d.v2FeedbackOutcomeFor(id, classification.Contributions[0].ID)
	}
	if classification.Class == V2FeedbackClosedCandidate {
		closedOrder, _, _ := d.Load(id)
		return V2FeedbackOutcome{
			Schema: v2ImpactSchema, Order: id, Stage: closedOrder.Stage, Hold: closedOrder.Hold,
			Class: classification.Class, Reason: classification.Reason, Impact: classification.Impact,
		}, nil
	}
	reportID := v2ImpactReportID(ev.ID)
	claimDigest := digestOf(claim)
	_, err = d.Update(id, ev, func(order *V2Order) (string, error) {
		state, err := v2ImpactStateFor(order)
		if err != nil {
			return "", err
		}
		if _, ok := state.Reports[reportID]; ok {
			return "replayed", nil
		}
		for _, contribution := range claim.Contributions {
			if existing, ok := state.ByContribution[contribution]; ok {
				return "replayed:" + existing, nil
			}
		}
		cls, err := d.v2ClassifyFeedback(*order, claim)
		if err != nil {
			return "", err
		}
		if cls.Class == V2FeedbackClosedCandidate {
			return "closed", nil
		}
		var decisions V2DecisionState
		_ = order.Unit(v2DecisionUnit, &decisions)
		decisions.init()
		record := V2FeedbackRecord{
			ID: reportID, Claim: claimDigest, Contributions: slices.Clone(claim.Contributions),
			Authors: cls.Authors, Class: cls.Class, Reason: cls.Reason,
			Comparison: cls.Comparison, Consequence: adviceConsequence(cls.Consequence, advice),
			Recommendation: advice.Recommendation, Owner: cls.Owner,
			Impact: cls.Impact, Candidate: claim.Candidate, Generation: order.Generation,
			FrozenDigest: cls.FrozenDigest, At: d.Now(),
		}
		if record.Recommendation == "" {
			record.Recommendation = "Keep the approved scope unless the comparison shows the requested change is required."
		}
		var correction *V2Correction
		switch cls.Class {
		case V2FeedbackCoveredCorrection, V2FeedbackTrialDefect:
			correction, err = d.v2CreateCorrection(*order, &state, cls, claim, d.Now())
			if err != nil {
				return "", err
			}
			record.Correction = correction.ID
			if cls.Class == V2FeedbackTrialDefect {
				record.ResumeStage = order.Stage
				record.Hold = "trial-defect:" + correction.ID
				order.Hold = record.Hold
				resume := order.Stage
				if order.Stage != V2StageHeld {
					if err = order.Transition(V2StageHeld, "covered trial defect withdraws readiness", ev); err != nil {
						return "", err
					}
				}
				decisions.Resume = resume
				record.Marker = correction.ID
				d.v2MirrorCorrection(&decisions, *correction, true)
			} else {
				d.v2MirrorCorrection(&decisions, *correction, false)
			}
		case V2FeedbackCompetingInterpretation, V2FeedbackUnknownImpact:
			record.Hold = "impact:" + reportID
			record.Dispute = v2DisputeForClaim(claim, cls.Impact)
			record.Dispute.Recommendation = record.Recommendation
			if cls.Consequence != "" {
				record.Dispute.Consequence = adviceConsequence(cls.Consequence, advice)
			}
			if advice.Team != "" {
				record.Dispute.Team = advice.Team
			}
			if advice.Recipient != "" {
				record.Owner = advice.Recipient
			}
			resume := order.Stage
			if order.Stage == V2StageHeld && decisions.Resume != "" {
				resume = decisions.Resume
			}
			if resume == V2StageHeld || resume == "" {
				resume = V2StageRunning
			}
			// Acceptance and new admission may not advance while a disputed
			// meaning is unresolved. The marker is the durable pending hold
			// that survives the owner's decision; only V2ResolveFeedback may
			// clear it. Independent work proven by the sealed mapping is
			// recorded for the scheduler; this unit never restarts affected
			// work on its own.
			record.Marker = v2DecisionIDs("h2-", "esf/order/impact/hold\x00"+reportID)
			consequence := adviceConsequence(cls.Consequence, advice)
			if cls.Comparison != "" {
				consequence = cls.Comparison + ". " + consequence
			}
			record.Dispute.Consequence = consequence
			v2MirrorImpactHold(&decisions, record.Marker, record.Hold+" "+record.Reason, d.Now())
			order.Hold = record.Hold
			if order.Stage != V2StageHeld {
				if err = order.Transition(V2StageHeld, "unresolved feedback blocks acceptance", ev); err != nil {
					return "", err
				}
			}
			decisions.Resume = resume
			record.ResumeStage = resume
		case V2FeedbackNewScope:
			difference, diffErr := d.v2FreezeDifference(*order, &state, reportID, cls, claim, d.Now())
			if diffErr != nil {
				return "", diffErr
			}
			record.Difference = difference.ID
			record.Hold = "scope-change:" + difference.ID
			record.ResumeStage = order.Stage
			if difference.Status == "awaiting-replacement" {
				order.Hold = record.Hold
			}
		}
		state.Reports[reportID] = record
		for _, contribution := range claim.Contributions {
			state.ByContribution[contribution] = reportID
		}
		state.At = d.Now()
		if putErr := state.store(order); putErr != nil {
			return "", putErr
		}
		if putErr := order.PutUnit(v2DecisionUnit, decisions); putErr != nil {
			return "", putErr
		}
		return "reconciled:" + string(cls.Class), nil
	})
	if err != nil {
		return V2FeedbackOutcome{}, err
	}
	out, err := d.v2FeedbackOutcomeFor(id, claim.Contributions[0])
	if err != nil {
		if classification.Class == V2FeedbackClosedCandidate {
			closedOrder, _, _ := d.Load(id)
			return V2FeedbackOutcome{
				Schema: v2ImpactSchema, Order: id, Stage: closedOrder.Stage, Hold: closedOrder.Hold,
				Class: V2FeedbackClosedCandidate, Reason: classification.Reason,
			}, nil
		}
		return out, err
	}
	fenced, err := d.v2FenceAffected(out)
	if err != nil {
		return out, err
	}
	out.Fenced = fenced
	return out, nil
}

func adviceConsequence(derived string, advice V2FeedbackAdvice) string {
	if strings.TrimSpace(advice.Consequence) != "" {
		return advice.Consequence
	}
	return derived
}

func v2ImpactReportID(eventID string) string {
	return v2DecisionIDs("r2-", "esf/order/impact/report\x00"+eventID)
}

// v2FeedbackOutcomeFor rebuilds a durable outcome from the impact unit.
func (d *V2Desk) v2FeedbackOutcomeFor(id, contribution string) (V2FeedbackOutcome, error) {
	order, _, err := d.Load(id)
	if err != nil {
		return V2FeedbackOutcome{}, err
	}
	state, err := v2ImpactStateFor(&order)
	if err != nil {
		return V2FeedbackOutcome{}, err
	}
	report := state.ByContribution[contribution]
	record, ok := state.Reports[report]
	if !ok {
		return V2FeedbackOutcome{}, errors.New("V2 feedback report is missing")
	}
	out := V2FeedbackOutcome{
		Schema: v2ImpactSchema, Order: id, Report: report, Class: record.Class,
		Reason: record.Reason, Comparison: record.Comparison, Consequence: record.Consequence,
		Recommendation: record.Recommendation, Owner: record.Owner, Impact: record.Impact,
		Hold: order.Hold, Stage: order.Stage, DecisionSubject: record.DecisionSubject,
		ReadinessWithdrawn: record.Class == V2FeedbackTrialDefect, Requalify: slices.Clone(record.Impact.Held),
		Resolved: record.Resolved,
	}
	if record.Correction != "" {
		for idx := len(state.Corrections) - 1; idx >= 0; idx-- {
			if state.Corrections[idx].ID == record.Correction {
				copied := state.Corrections[idx]
				out.Correction = &copied
				out.Duplicate = copied.Prior != ""
				break
			}
		}
	}
	if record.Difference != "" {
		for idx := range state.Differences {
			if state.Differences[idx].ID == record.Difference {
				copied := state.Differences[idx]
				out.Difference = &copied
				break
			}
		}
	}
	if record.Class == V2FeedbackCompetingInterpretation || record.Class == V2FeedbackUnknownImpact {
		out.Decision = &V2DecisionTarget{Purpose: "dispute", Dispute: record.Dispute, Recipient: record.Owner}
	}
	if order.Stage == V2StageAccepted || order.Stage == V2StageRejected || order.Stage == V2StageCancelled {
		out.Class = V2FeedbackClosedCandidate
	}
	return out, nil
}

// v2FenceAffected gives every affected task a new generation through the U8
// reopen seam: old leases can no longer settle and cancellation is requested.
func (d *V2Desk) v2FenceAffected(out V2FeedbackOutcome) ([]V2Reopened, error) {
	switch out.Class {
	case V2FeedbackCoveredCorrection, V2FeedbackTrialDefect, V2FeedbackCompetingInterpretation,
		V2FeedbackUnknownImpact, V2FeedbackNewScope:
	default:
		return nil, nil
	}
	report := out.Report
	if report == "" {
		return nil, nil
	}
	var fenced []V2Reopened
	for _, task := range out.Impact.Roots {
		event := d.v2InternalEvent(v2ImpactFence, report+"/"+task, map[string]string{"report": report, "task": task})
		reopened, err := d.V2ReopenTask(out.Order, event, task, "feedback:"+string(out.Class))
		if err != nil {
			return fenced, err
		}
		fenced = append(fenced, reopened...)
	}
	return fenced, nil
}

func (d *V2Desk) v2CreateCorrection(order V2Order, state *V2ImpactState, cls V2FeedbackClassification, claim V2FeedbackClaim, now time.Time) (*V2Correction, error) {
	example, ok := v2ClaimExampleFromFrozen(order, claim)
	if !ok {
		return nil, errors.New("a correction needs a sealed requirement mapping")
	}
	binding, ok := v2FrozenOf(order)
	if !ok {
		return nil, errors.New("a correction needs the sealed proposal")
	}
	check, ok := binding.Checks[example.ID]
	if !ok {
		return nil, errors.New("a correction needs an approved check or rubric")
	}
	// The same defect reported with another example amends one correction.
	for _, existing := range v2ActiveCorrections(*state) {
		if existing.Requirement != example.ID || existing.Check != check.Family {
			continue
		}
		amended := existing
		amended.Prior = existing.Digest
		amended.Digest, amended.Signature = "", nil
		for _, author := range cls.Authors {
			amended.Authors = appendUnique(amended.Authors, author)
		}
		for _, contribution := range claim.Contributions {
			amended.Contributions = appendUnique(amended.Contributions, contribution)
		}
		for _, exampleText := range claim.Examples() {
			amended.Examples = appendUnique(amended.Examples, exampleText)
		}
		amended.Text = v2CorrectionText(amended)
		amended.At = now
		if err := amended.seal(d.journal.key); err != nil {
			return nil, err
		}
		state.Corrections = append(state.Corrections, amended)
		return &amended, nil
	}
	id := v2DecisionIDs("cr2-", strings.Join([]string{"esf/order/impact/correction", order.ID, example.ID, check.Family}, "\x00"))
	correction := V2Correction{
		Schema: v2ImpactSchema, ID: id, Order: order.ID, ScopeDigest: cls.FrozenDigest,
		Generation: order.Generation, Requirement: example.ID, Check: check.Family,
		Rubric: check.Rubric, Manual: check.ManualRole != "",
		Authors: slices.Clone(cls.Authors), Contributions: slices.Clone(claim.Contributions),
		Examples: claim.Examples(), At: now,
	}
	correction.Text = v2CorrectionText(correction)
	if err := correction.seal(d.journal.key); err != nil {
		return nil, err
	}
	state.Corrections = append(state.Corrections, correction)
	if len(state.Corrections) > v2ImpactMaxCorrections {
		state.Corrections = state.Corrections[len(state.Corrections)-v2ImpactMaxCorrections:]
	}
	return &correction, nil
}

func v2CorrectionText(correction V2Correction) string {
	return "Correction " + correction.ID + ": requirement " + correction.Requirement +
		" fails the approved check " + correction.Check + `. Retain this obligation in every replacement until an authorized owner supersedes it.`
}

func v2ClaimExampleFromFrozen(order V2Order, claim V2FeedbackClaim) (spec.V2Example, bool) {
	frozen, ok := v2FrozenOf(order)
	if !ok {
		return spec.V2Example{}, false
	}
	return v2ClaimExample(frozen, claim)
}

func v2FrozenOf(order V2Order) (spec.V2Frozen, bool) {
	var state V2ProposalState
	if err := order.Unit(v2ProposalUnit, &state); err != nil {
		return spec.V2Frozen{}, false
	}
	if state.Frozen.Digest == "" || !state.Frozen.Sealed() {
		return spec.V2Frozen{}, false
	}
	return state.Frozen, true
}

func (d *V2Desk) v2MirrorCorrection(state *V2DecisionState, correction V2Correction, pending bool) {
	entry := V2SampleCorrection{
		ID: correction.ID, Checkpoint: correction.Requirement, SubjectDigest: "impact:" + correction.ID,
		Text: correction.Text, Pending: pending, At: correction.At,
	}
	for idx := range state.Corrections {
		if state.Corrections[idx].ID != correction.ID {
			continue
		}
		state.Corrections[idx] = entry
		return
	}
	state.Corrections = append(state.Corrections, entry)
	if len(state.Corrections) > v2DecisionMaxCorrections {
		state.Corrections = state.Corrections[len(state.Corrections)-v2DecisionMaxCorrections:]
	}
}

// v2MirrorImpactHold records a durable pending hold in the decision unit. The
// committed hold calculation only understands pending corrections, so the
// unresolved impact is carried in that same bounded shape. Only U9 resolution
// clears it.
func v2MirrorImpactHold(state *V2DecisionState, id, text string, at time.Time) {
	entry := V2SampleCorrection{ID: id, Checkpoint: "impact", SubjectDigest: "impact:" + id, Text: v2BoundedReason(text), Pending: true, At: at}
	for idx := range state.Corrections {
		if state.Corrections[idx].ID == id {
			state.Corrections[idx] = entry
			return
		}
	}
	state.Corrections = append(state.Corrections, entry)
	if len(state.Corrections) > v2DecisionMaxCorrections {
		state.Corrections = state.Corrections[len(state.Corrections)-v2DecisionMaxCorrections:]
	}
}

// v2DifferencePins returns the model/tool digest pair recorded on a rework or
// scope-difference binding. The validated credential-free profile is the sole
// V2 pin source; legacy runtime pins are only a fallback for profile-less
// library fixtures.
func (d *V2Desk) v2DifferencePins() (string, string) {
	if d != nil && d.profile != nil {
		p := d.profile.Programs
		model := digestOf(d.policy.Runtime.Model + "\x00" + d.policy.Runtime.Harness + "\x00" + p.Planning.Digest + "\x00" + p.Feedback.Digest)
		tools := digestOf([]string{p.Planning.Digest, p.Feedback.Digest, p.Builder.Digest, p.Installer.Digest, p.Verifier.Digest, p.Observer.Digest, p.Sanitizer.Digest})
		return model, tools
	}
	return digestOf(d.policy.Runtime.Model + "\x00" + d.policy.Runtime.Harness), digestOf([]string{
		d.policy.Runtime.Builder.Digest, d.policy.Runtime.Installer.Digest,
		d.policy.Runtime.Verifier.Digest, d.policy.Runtime.Planner.Digest,
	})
}

// v2FreezeDifference records the requested change against the intact prior
// scope, the reusable confirmed outputs, the rework and a cost range.
func (d *V2Desk) v2FreezeDifference(order V2Order, state *V2ImpactState, report string, cls V2FeedbackClassification, claim V2FeedbackClaim, now time.Time) (V2ScopeDifference, error) {
	proposal, proposalErr := v2AttemptProposal(order)
	if proposalErr != nil {
		return V2ScopeDifference{}, errors.New("a scope difference needs the sealed proposal")
	}
	frozen := proposal.Frozen
	grant, grantErr := v2CurrentGrant(order, now)
	execution, err := v2ExecutionState(&order)
	if err != nil {
		return V2ScopeDifference{}, err
	}
	tasks := v2TaskIndex(frozen.Tasks)
	difference := V2ScopeDifference{
		Schema: v2ImpactSchema, ID: v2DecisionIDs("d2-", "esf/order/impact/difference\x00"+report),
		Order: order.ID, Report: report, PriorScope: frozen.Digest, PriorGeneration: order.Generation,
		PriorFrozen: frozen, Affected: slices.Clone(cls.Impact.Affected),
		Held: slices.Clone(cls.Impact.Held), Independent: slices.Clone(cls.Impact.Independent),
		Rework: slices.Clone(cls.Impact.Held), PolicyDigest: digestOf(d.policy),
		Corrections: digestOf(v2ActiveCorrections(*state)), At: now,
	}
	if grantErr == nil {
		difference.PriorGrant = grant.ID
	}
	difference.Model, difference.Tools = d.v2DifferencePins()
	for _, taskID := range cls.Impact.Independent {
		output, ok := execution.Outputs[taskID]
		if !ok {
			continue
		}
		difference.Reusable = append(difference.Reusable, V2ReusableOutput{
			Task: taskID, Attempt: output.Attempt,
			Output: v2OutputDigest(output), Paths: slices.Clone(output.Paths),
			Record: output,
		})
	}
	slices.SortFunc(difference.Reusable, func(a, b V2ReusableOutput) int { return strings.Compare(a.Task, b.Task) })
	for _, attempt := range execution.Attempts {
		if attempt.Status != V2AttemptAdmitted && attempt.Status != V2AttemptRunning {
			continue
		}
		if attempt.Uncertain {
			continue
		}
		difference.Outstanding = append(difference.Outstanding, attempt.ID)
	}
	slices.Sort(difference.Outstanding)
	for _, taskID := range cls.Impact.Held {
		task, ok := tasks[taskID]
		if !ok {
			continue
		}
		difference.CostMaxMicros += d.v2AttemptLimit(task.Kind, proposal.Envelope)
	}
	difference.CostMinMicros = 0
	if len(difference.Outstanding) > 0 {
		difference.Status = "draining"
	} else {
		difference.Status = "awaiting-replacement"
	}
	state.Differences = append(state.Differences, difference)
	if len(state.Differences) > v2ImpactMaxDifferences {
		state.Differences = state.Differences[len(state.Differences)-v2ImpactMaxDifferences:]
	}
	return difference, nil
}

// V2AskOwner routes the one dispute for a recorded competing interpretation.
// The packet carries the comparison, consequences and recommendation.
func (d *V2Desk) V2AskOwner(ctx context.Context, a OrderAuthority, id string, ev V2Event, report string) (V2DecisionRoute, error) {
	var route V2DecisionRoute
	if err := ev.Validate(); err != nil {
		return route, err
	}
	order, _, err := d.Load(id)
	if err != nil {
		return route, err
	}
	state, err := v2ImpactStateFor(&order)
	if err != nil {
		return route, err
	}
	record, ok := state.Reports[report]
	if !ok {
		return route, errors.New("unknown V2 feedback report")
	}
	if record.Class != V2FeedbackCompetingInterpretation {
		return route, errors.New("only a competing interpretation asks the mapped owner")
	}
	if record.DecisionSubject != "" {
		decisions, loadErr := d.v2DecisionLoad(id)
		if loadErr != nil {
			return route, loadErr
		}
		if _, open := decisions.state.Opens[record.DecisionSubject]; !open {
			return route, errors.New("the dispute subject is already closed")
		}
	}
	target := V2DecisionTarget{Purpose: "dispute", Dispute: record.Dispute, Recipient: record.Owner}
	route, err = d.V2Route(ctx, a, id, ev, target)
	if err != nil {
		return route, err
	}
	askEvent := d.v2InternalEvent(v2ImpactAsk, report+"/"+route.SubjectDigest, map[string]string{"report": report, "subject": route.SubjectDigest})
	if _, err = d.Update(id, askEvent, func(o *V2Order) (string, error) {
		current, loadErr := v2ImpactStateFor(o)
		if loadErr != nil {
			return "", loadErr
		}
		entry, exists := current.Reports[report]
		if !exists {
			return "", errors.New("V2 feedback report disappeared")
		}
		entry.DecisionSubject = route.SubjectDigest
		entry.Hold = "decision:" + route.SubjectDigest
		current.Reports[report] = entry
		return "asked", current.store(o)
	}); err != nil {
		return route, err
	}
	return route, nil
}

// V2FeedbackResolution is the durable resolution of one recorded report.
type V2FeedbackResolution struct {
	Report  string `json:"report"`
	Verdict string `json:"verdict"` // uphold or change
	Choice  string `json:"choice,omitempty"`
	Reason  string `json:"reason"`
}

// V2ResolveFeedback applies an owner resolution. An upheld promise resumes
// valid work, trial or review without repeating a completed effect or charge;
// a change keeps the order on the revised-scope path.
func (d *V2Desk) V2ResolveFeedback(id string, ev V2Event, res V2FeedbackResolution) (V2FeedbackOutcome, error) {
	if err := ev.Validate(); err != nil {
		return V2FeedbackOutcome{}, err
	}
	if ev.Project != d.policy.Project || ev.Action != v2ImpactResolve {
		return V2FeedbackOutcome{}, errors.New("invalid V2 feedback resolution event")
	}
	if res.Verdict != "uphold" && res.Verdict != "change" {
		return V2FeedbackOutcome{}, errors.New("V2 feedback resolution needs uphold or change")
	}
	if strings.TrimSpace(res.Report) == "" {
		return V2FeedbackOutcome{}, errors.New("V2 feedback resolution needs a report")
	}
	var refreshed []V2Delivery
	var resumed bool
	var replayed bool
	var replayResolved string
	var replayRefreshed []V2Delivery
	_, err := d.Update(id, ev, func(order *V2Order) (string, error) {
		state, err := v2ImpactStateFor(order)
		if err != nil {
			return "", err
		}
		record, ok := state.Reports[res.Report]
		if !ok {
			return "", errors.New("unknown V2 feedback report")
		}
		var decisions V2DecisionState
		_ = order.Unit(v2DecisionUnit, &decisions)
		decisions.init()
		if record.Resolved != "" {
			// The owner's decision already settled the report atomically. Report
			// the same durable state so a retried resolution stays idempotent.
			replayed, replayResolved = true, record.Resolved
			if frozen, frozenOK := v2FrozenOf(*order); frozenOK {
				replayRefreshed = d.v2AffectedActiveDeliveries(decisions, frozen, record.Impact.Held)
			}
			return "replayed", nil
		}
		switch res.Verdict {
		case "uphold":
			if err = d.v2RequireUpheld(decisions, record); err != nil {
				return "", err
			}
			d.v2ClearImpactCorrection(&decisions, record.Correction)
			d.v2ClearImpactCorrection(&decisions, record.Marker)
			order.Hold = ""
			resume := record.ResumeStage
			if resume == "" {
				resume = V2StageRunning
			}
			if order.Stage != resume {
				if err = order.Transition(resume, "approved behavior upheld", ev); err != nil {
					return "", err
				}
			}
			decisions.Resume = ""
			frozen, frozenOK := v2FrozenOf(*order)
			if !frozenOK {
				return "", errors.New("V2 order has no sealed proposal")
			}
			refreshed, err = d.v2RefreshInvitations(&decisions, frozen, record.Impact.Held, d.Now())
			if err != nil {
				return "", err
			}
			record.Resolved, record.Resolution = res.Verdict, "approved behavior upheld"
			resumed = true
		case "change":
			record.Resolved, record.Resolution = res.Verdict, "revised scope required"
			record.Class = V2FeedbackNewScope
			d.v2ClearImpactCorrection(&decisions, record.Correction)
			d.v2ClearImpactCorrection(&decisions, record.Marker)
		}
		record.Reason = v2BoundedReason(record.Reason + "; " + res.Reason)
		state.Reports[res.Report] = record
		if putErr := state.store(order); putErr != nil {
			return "", putErr
		}
		if putErr := order.PutUnit(v2DecisionUnit, decisions); putErr != nil {
			return "", putErr
		}
		return "resolved:" + res.Verdict, nil
	})
	if err != nil {
		return V2FeedbackOutcome{}, err
	}
	out := V2FeedbackOutcome{
		Schema: v2ImpactSchema, Order: id, Report: res.Report, Resumed: resumed,
		Refreshed: refreshed, Resolved: res.Verdict,
	}
	if replayed {
		out.Replayed, out.Resolved, out.Refreshed = true, replayResolved, replayRefreshed
	}
	order, _, loadErr := d.Load(id)
	if loadErr == nil {
		out.Stage = order.Stage
		out.Hold = order.Hold
	}
	if state, loadErr := d.v2FeedbackState(id); loadErr == nil {
		if record, ok := state.Reports[res.Report]; ok {
			out.Class, out.Reason, out.Impact = record.Class, record.Reason, record.Impact
			if replayed {
				resume := record.ResumeStage
				if resume == "" {
					resume = V2StageRunning
				}
				out.Resumed = replayResolved == "uphold" && out.Stage == resume && out.Hold == ""
			}
		}
	}
	return out, nil
}

// V2ResolveFeedbackAs applies an owner resolution only when person is the
// report's mapped owner under the current policy and still holds a role. A
// different local principal, an unenrolled/revoked owner, an unknown report or
// a closed/unknown mapping is refused; no resolution is silently recorded.
func (d *V2Desk) V2ResolveFeedbackAs(id string, ev V2Event, person string, res V2FeedbackResolution) (V2FeedbackOutcome, error) {
	var out V2FeedbackOutcome
	if err := ev.Validate(); err != nil {
		return out, err
	}
	if ev.Project != d.policy.Project || ev.Action != v2ImpactResolve || ev.Principal != person || person == "" || person != strings.TrimSpace(person) {
		return out, errors.New("invalid V2 feedback resolution event")
	}
	registered, ok := d.policy.Approvals.People[person]
	if !ok || registered.GitHub == "" || registered.Teams == "" || len(registered.Roles) == 0 {
		return out, errV2DecisionIneligible
	}
	order, _, err := d.Load(id)
	if err != nil {
		return out, err
	}
	if v2ClosedStage(order.Stage) {
		return out, errV2GatewayClosed
	}
	state, err := v2ImpactStateFor(&order)
	if err != nil {
		return out, err
	}
	record, ok := state.Reports[res.Report]
	if !ok {
		return out, errors.New("unknown V2 feedback report")
	}
	if record.Owner == "" || record.Owner != person {
		return out, errV2DecisionIneligible
	}
	return d.V2ResolveFeedback(id, ev, res)
}

func (d *V2Desk) v2FeedbackState(id string) (V2ImpactState, error) {
	order, _, err := d.Load(id)
	if err != nil {
		return V2ImpactState{}, err
	}
	return v2ImpactStateFor(&order)
}

func (d *V2Desk) v2RequireUpheld(state V2DecisionState, record V2FeedbackRecord) error {
	if record.DecisionSubject == "" {
		return errors.New("the report has no routed decision subject")
	}
	for _, assignment := range state.Assignments {
		if assignment.SubjectDigest == record.DecisionSubject && assignment.Retired == "" && !assignment.Resolved {
			return errors.New("the mapped owner has not decided the dispute")
		}
	}
	for _, handled := range state.Handled {
		if handled.SubjectDigest == record.DecisionSubject && handled.Verdict == "uphold" && handled.Complete {
			return nil
		}
	}
	return errors.New("no complete uphold decision is recorded for this report")
}

func (d *V2Desk) v2ClearImpactCorrection(state *V2DecisionState, correction string) {
	if correction == "" {
		return
	}
	for idx := range state.Corrections {
		if state.Corrections[idx].ID == correction {
			state.Corrections[idx].Pending = false
		}
	}
}

// v2ResolveDisputeImpact settles the impact report linked to a completed
// dispute decision inside the same journal transition. It clears the mirrored
// pending hold, records the owner's resolution and, for an upheld promise,
// refreshes the affected invitations. That lets independent work resume from
// the decision itself instead of waiting for a later resolve call. A decision
// with no impact report is a no-op.
func (d *V2Desk) v2ResolveDisputeImpact(order *V2Order, decisions *V2DecisionState, subject, verdict, reason string, ev V2Event, now time.Time) (bool, []V2Delivery, error) {
	state, err := v2ImpactStateFor(order)
	if err != nil {
		return false, nil, err
	}
	report := ""
	for id, record := range state.Reports {
		if record.DecisionSubject != subject {
			continue
		}
		if report != "" {
			return false, nil, errors.New("multiple V2 feedback reports share one decision subject")
		}
		report = id
	}
	if report == "" {
		return false, nil, nil
	}
	record := state.Reports[report]
	if record.Resolved != "" {
		return true, nil, nil
	}
	d.v2ClearImpactCorrection(decisions, record.Correction)
	d.v2ClearImpactCorrection(decisions, record.Marker)
	record.Resolved = verdict
	switch verdict {
	case "uphold":
		record.Resolution = "approved behavior upheld"
		resume := record.ResumeStage
		if resume == "" {
			resume = V2StageRunning
		}
		if blocker := v2ResumeBlocker(*decisions); blocker != "" {
			// Another open decision or pending correction still blocks the
			// order. Keep it held and surface the remaining blocker instead of
			// resuming a stage the team cannot use yet.
			order.Hold = blocker
			if order.Stage != V2StageHeld {
				if err = order.Transition(V2StageHeld, "remaining decision blocks resume", ev); err != nil {
					return false, nil, err
				}
			}
			break
		}
		order.Hold = ""
		if len(decisions.Opens) == 0 {
			decisions.Resume = ""
		}
		if order.Stage != resume {
			if err = order.Transition(resume, "approved behavior upheld", ev); err != nil {
				return false, nil, err
			}
		}
	case "change":
		record.Resolution = "revised scope required"
		record.Class = V2FeedbackNewScope
	default:
		return false, nil, errors.New("invalid V2 dispute verdict")
	}
	if trimmed := strings.TrimSpace(reason); trimmed != "" {
		record.Reason = v2BoundedReason(record.Reason + "; " + trimmed)
	}
	var refreshed []V2Delivery
	if verdict == "uphold" {
		if frozen, ok := v2FrozenOf(*order); ok {
			if refreshed, err = d.v2RefreshInvitations(decisions, frozen, record.Impact.Held, now); err != nil {
				return false, nil, err
			}
		}
	}
	state.Reports[report] = record
	state.At = now
	if err = state.store(order); err != nil {
		return false, nil, err
	}
	return true, refreshed, nil
}

// v2AffectedActiveDeliveries returns the invitations already issued for the
// affected tasks without creating new deliveries. A replayed resolution uses it
// to report the same state after a lost reply.
func (d *V2Desk) v2AffectedActiveDeliveries(state V2DecisionState, frozen spec.V2Frozen, held []string) []V2Delivery {
	var deliveries []V2Delivery
	for _, assignment := range state.Assignments {
		if assignment.Retired != "" || assignment.Resolved || assignment.Purpose == "scope" {
			continue
		}
		if !v2InvitationAffected(state, assignment, frozen, held) {
			continue
		}
		delivery, ok := state.Deliveries[assignment.Delivery]
		if !ok || delivery.Retired != "" {
			continue
		}
		deliveries = append(deliveries, delivery)
	}
	slices.SortFunc(deliveries, func(a, b V2Delivery) int { return strings.Compare(a.ID, b.ID) })
	return deliveries
}

func (d *V2Desk) v2RefreshInvitations(state *V2DecisionState, frozen spec.V2Frozen, held []string, now time.Time) ([]V2Delivery, error) {
	var refreshed []V2Delivery
	ids := make([]string, 0, len(state.Assignments))
	for id := range state.Assignments {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		assignment := state.Assignments[id]
		if assignment.Retired != "" || assignment.Resolved || assignment.Purpose == "scope" {
			continue
		}
		if !v2InvitationAffected(*state, assignment, frozen, held) {
			continue
		}
		v2RetireAssignmentDeliveries(state, id, "impact-refreshed")
		assignment.Delivery = ""
		assignment.Attempt++
		assignment.Updated = now
		delivery, err := d.v2EnsureDelivery(state, &assignment, now)
		if err != nil {
			return refreshed, err
		}
		assignment.Delivery = delivery.ID
		state.Assignments[id] = assignment
		refreshed = append(refreshed, delivery)
	}
	slices.SortFunc(refreshed, func(a, b V2Delivery) int { return strings.Compare(a.ID, b.ID) })
	return refreshed, nil
}

func v2InvitationAffected(state V2DecisionState, assignment V2Assignment, frozen spec.V2Frozen, held []string) bool {
	packet, ok := state.Presentations[assignment.SubjectDigest]
	if !ok {
		return false
	}
	if packet.Checkpoint != nil {
		checkpoint, found := v2CheckpointByID(frozen, packet.Checkpoint.Checkpoint)
		if !found {
			return false
		}
		return slices.ContainsFunc(checkpoint.WaitsFor, func(task string) bool { return slices.Contains(held, task) })
	}
	if packet.Dispute != nil {
		return slices.ContainsFunc(packet.Dispute.Affected, func(node string) bool {
			_, id, found := strings.Cut(node, ":")
			return found && slices.Contains(held, id)
		})
	}
	return false
}

// V2AdvanceDifference closes the draining phase and returns the order to scope
// review under a new generation. It refuses while authorized independent work
// is still running or before the replacement scope is sealed.
func (d *V2Desk) V2AdvanceDifference(id string, ev V2Event) (V2ScopeDifference, error) {
	if err := ev.Validate(); err != nil {
		return V2ScopeDifference{}, err
	}
	if ev.Project != d.policy.Project || ev.Action != v2ImpactAdvance {
		return V2ScopeDifference{}, errors.New("invalid V2 difference event")
	}
	var advanced V2ScopeDifference
	_, err := d.Update(id, ev, func(order *V2Order) (string, error) {
		state, err := v2ImpactStateFor(order)
		if err != nil {
			return "", err
		}
		idx := -1
		for i := len(state.Differences) - 1; i >= 0; i-- {
			if state.Differences[i].Replacement == "" {
				idx = i
				break
			}
		}
		if idx < 0 {
			return "", errors.New("no frozen scope difference is waiting")
		}
		difference := state.Differences[idx]
		execution, err := v2ExecutionState(order)
		if err != nil {
			return "", err
		}
		for _, attemptID := range difference.Outstanding {
			attempt, ok := execution.Attempts[attemptID]
			if !ok {
				continue
			}
			if attempt.Status == V2AttemptAdmitted || attempt.Status == V2AttemptRunning {
				return "", errors.New("authorized independent work is still draining")
			}
		}
		frozen, ok := v2FrozenOf(*order)
		if !ok {
			return "", errors.New("V2 order has no sealed replacement scope")
		}
		if frozen.Digest == difference.PriorScope && difference.Kind != v2ImpactDifferenceRework {
			return "", errors.New("the replacement scope is not frozen yet")
		}
		order.Generation++
		difference.Replacement = frozen.Digest
		difference.Status = "awaiting-authorization"
		difference.Outstanding = nil
		state.Differences[idx] = difference
		order.Hold = ""
		if order.Stage != V2StageScopeReview {
			if err = order.Transition(V2StageScopeReview, "revised scope awaits fresh authorization", ev); err != nil {
				return "", err
			}
		}
		var decisions V2DecisionState
		_ = order.Unit(v2DecisionUnit, &decisions)
		decisions.init()
		v2RetireStaleSubjects(&decisions, frozen.Digest)
		decisions.Resume = ""
		if putErr := order.PutUnit(v2DecisionUnit, decisions); putErr != nil {
			return "", putErr
		}
		advanced = difference
		return "advanced", state.store(order)
	})
	if err != nil {
		return V2ScopeDifference{}, err
	}
	return advanced, nil
}

// v2RetireStaleSubjects removes invitations bound to the prior scope revision.
// An old answer can never satisfy the new revision.
func v2RetireStaleSubjects(state *V2DecisionState, current string) {
	for id, assignment := range state.Assignments {
		if assignment.ScopeDigest == current || assignment.Retired != "" {
			continue
		}
		assignment.Retired = "scope-changed"
		state.Assignments[id] = assignment
		v2RetireAssignmentDeliveries(state, id, "scope-changed")
	}
	for key, challenge := range state.Challenges {
		if assignment, ok := state.Assignments[challenge.Binding.Assignment]; ok && assignment.ScopeDigest != current {
			delete(state.Challenges, key)
		}
	}
	for subject, open := range state.Opens {
		if decisionsStillOpen(*state, subject) {
			continue
		}
		_ = open
		delete(state.Opens, subject)
	}
}

func decisionsStillOpen(state V2DecisionState, subject string) bool {
	for _, assignment := range state.Assignments {
		if assignment.SubjectDigest == subject && assignment.Retired == "" && !assignment.Resolved {
			return true
		}
	}
	return false
}

// V2ReuseOutput signs a reuse link only after every compared dimension matches
// and the trusted replay reproduced the recorded output tree. The carried
// output releases dependents under the new authorization without a second
// attempt or charge.
func (d *V2Desk) V2ReuseOutput(id string, ev V2Event, req V2ReuseRequest) (V2ReuseRecord, error) {
	var record V2ReuseRecord
	if err := ev.Validate(); err != nil {
		return record, err
	}
	if ev.Project != d.policy.Project || ev.Action != v2ImpactReuse {
		return record, errors.New("invalid V2 reuse event")
	}
	if len(d.journal.key) != ed25519.PrivateKeySize {
		return record, errors.New("V2 reuse needs the coordinator key")
	}
	_, err := d.Update(id, ev, func(order *V2Order) (string, error) {
		state, err := v2ImpactStateFor(order)
		if err != nil {
			return "", err
		}
		difference, idx, err := v2DifferenceForReuse(state, req.Difference)
		if err != nil {
			return "", err
		}
		frozen, ok := v2FrozenOf(*order)
		if !ok {
			return "", errors.New("V2 reuse needs the sealed replacement scope")
		}
		if difference.Replacement != frozen.Digest {
			return "", errV2ReuseUnproven
		}
		if frozen.Digest == difference.PriorScope && difference.Kind != v2ImpactDifferenceRework {
			return "", errV2ReuseUnproven
		}
		grant, err := v2CurrentGrant(*order, d.Now())
		if err != nil {
			return "", errV2ReuseUnproven
		}
		if grant.ScopeDigest != frozen.Digest {
			return "", errV2ReuseUnproven
		}
		task, ok := findV2Task(frozen.Tasks, req.Task)
		if !ok {
			return "", errV2ReuseMismatch
		}
		priorTask, ok := findV2Task(difference.PriorFrozen.Tasks, req.Task)
		if !ok || v2TaskShape(task) != v2TaskShape(priorTask) {
			return "", errV2ReuseMismatch
		}
		prior, ok := v2Reusable(difference, req.Task, req.Output)
		if !ok {
			return "", errV2ReuseMismatch
		}
		execution, err := v2ExecutionState(order)
		if err != nil {
			return "", err
		}
		output, ok := execution.Outputs[req.Task]
		if !ok {
			// The recorded result stays addressable even if a new admission
			// reset the execution unit between authorization and reuse.
			if v2OutputDigest(prior.Record) != prior.Output {
				return "", errV2ReuseMismatch
			}
			output = prior.Record
		} else if v2OutputDigest(output) != prior.Output {
			return "", errV2ReuseMismatch
		}
		policy := digestOf(d.policy)
		checks := v2TaskChecksDigest(frozen, task)
		priorChecks := v2TaskChecksDigest(difference.PriorFrozen, priorTask)
		contracts := v2TaskContractsDigest(task)
		choices := digestOf(frozen.Choices)
		priorChoices := digestOf(difference.PriorFrozen.Choices)
		corrections := digestOf(v2ActiveCorrections(state))
		switch {
		case req.Inputs != output.InputTree:
			return "", fmt.Errorf("%w: input tree", errV2ReuseMismatch)
		case req.Inputs == "":
			return "", fmt.Errorf("%w: inputs are unproven", errV2ReuseMismatch)
		case req.Choices != choices || choices != priorChoices:
			return "", fmt.Errorf("%w: resolved choices", errV2ReuseMismatch)
		case req.Checks != checks || checks != priorChecks:
			return "", fmt.Errorf("%w: checks or rubric", errV2ReuseMismatch)
		case req.Contracts != contracts:
			return "", fmt.Errorf("%w: interfaces", errV2ReuseMismatch)
		case req.Base == "" || req.Base != d.v2TaskBase(task):
			return "", fmt.Errorf("%w: base revision", errV2ReuseMismatch)
		case !slices.Equal(req.Paths, prior.Paths):
			return "", fmt.Errorf("%w: paths", errV2ReuseMismatch)
		case req.Model != difference.Model || req.Tools != difference.Tools:
			return "", fmt.Errorf("%w: model or tools", errV2ReuseMismatch)
		case req.Policy != policy || policy != difference.PolicyDigest:
			return "", fmt.Errorf("%w: policy", errV2ReuseMismatch)
		case req.Corrections != corrections:
			return "", fmt.Errorf("%w: corrections", errV2ReuseMismatch)
		case req.Replayed != output.OutputTree:
			return "", fmt.Errorf("%w: replay did not reproduce the recorded output tree", errV2ReuseMismatch)
		}
		if err = v2DependenciesMatch(task, frozen, execution, req.Dependencies); err != nil {
			return "", err
		}
		record = V2ReuseRecord{
			Schema: v2ImpactSchema, ID: v2DecisionIDs("u2-", "esf/order/impact/reuse\x00"+ev.ID),
			Order: order.ID, Difference: difference.ID, Task: req.Task, Output: prior.Output,
			Attempt: prior.Attempt, Generation: order.Generation, Grant: grant.ID,
			Inputs: req.Inputs, Choices: req.Choices, Checks: req.Checks, Base: req.Base,
			Paths: slices.Clone(req.Paths), Contracts: req.Contracts,
			Dependencies: maps.Clone(req.Dependencies), Model: req.Model, Tools: req.Tools,
			Policy: req.Policy, Corrections: req.Corrections, Replayed: req.Replayed, At: d.Now(),
		}
		if err = record.seal(d.journal.key); err != nil {
			return "", err
		}
		if err = v2CarryOutput(&execution, *order, grant, frozen, output, task); err != nil {
			return "", err
		}
		if err = execution.store(order); err != nil {
			return "", err
		}
		state.Reuse = append(state.Reuse, record)
		if len(state.Reuse) > v2ImpactMaxReuse {
			state.Reuse = state.Reuse[len(state.Reuse)-v2ImpactMaxReuse:]
		}
		difference.Status = "reusing"
		state.Differences[idx] = difference
		return "reused:" + req.Task, state.store(order)
	})
	if err != nil {
		return V2ReuseRecord{}, err
	}
	return record, nil
}

func v2DifferenceForReuse(state V2ImpactState, id string) (V2ScopeDifference, int, error) {
	for idx := len(state.Differences) - 1; idx >= 0; idx-- {
		if state.Differences[idx].ID == id {
			return state.Differences[idx], idx, nil
		}
	}
	return V2ScopeDifference{}, -1, errV2ReuseUnproven
}

func v2Reusable(difference V2ScopeDifference, task, output string) (V2ReusableOutput, bool) {
	for _, candidate := range difference.Reusable {
		if candidate.Task == task && candidate.Output == output {
			return candidate, true
		}
	}
	return V2ReusableOutput{}, false
}

func v2TaskShape(task spec.V2Task) string {
	return digestOf(struct {
		Kind, Repository, Owner string
		Reads, Writes           []string
		Depends, Prerequisites  []string
		Provides, Requires      map[string]string
	}{task.Kind, task.Repository, task.Owner, task.Reads, task.Writes, task.Depends, task.Prerequisites, task.Provides, task.Requires})
}

func v2TaskChecksDigest(frozen spec.V2Frozen, task spec.V2Task) string {
	var bindings []spec.V2CheckBinding
	for _, example := range frozen.Examples {
		if !slices.Contains(example.Tasks, task.ID) {
			continue
		}
		if binding, ok := frozen.Checks[example.ID]; ok {
			bindings = append(bindings, binding)
		}
	}
	slices.SortFunc(bindings, func(a, b spec.V2CheckBinding) int { return strings.Compare(a.Family, b.Family) })
	return digestOf(bindings)
}

func v2TaskContractsDigest(task spec.V2Task) string {
	return digestOf(struct {
		Provides, Requires map[string]string
	}{task.Provides, task.Requires})
}

func (d *V2Desk) v2TaskBase(task spec.V2Task) string {
	repository, ok := d.policy.Repositories[task.Repository]
	if !ok {
		return ""
	}
	return repository.Base
}

func v2DependenciesMatch(task spec.V2Task, frozen spec.V2Frozen, execution V2ExecutionState, supplied map[string]string) error {
	tasks := v2TaskIndex(frozen.Tasks)
	required := map[string]bool{}
	for _, dep := range task.Depends {
		required[dep] = true
	}
	for _, prerequisite := range task.Prerequisites {
		if _, ok := tasks[prerequisite]; ok {
			required[prerequisite] = true
		}
	}
	for dep := range required {
		output, ok := execution.Outputs[dep]
		if !ok {
			return fmt.Errorf("%w: dependency %q has no confirmed output", errV2ReuseMismatch, dep)
		}
		if supplied[dep] != v2OutputDigest(output) {
			return fmt.Errorf("%w: dependency %q", errV2ReuseMismatch, dep)
		}
	}
	for dep := range supplied {
		if !required[dep] {
			return fmt.Errorf("%w: unexpected dependency %q", errV2ReuseMismatch, dep)
		}
	}
	return nil
}

// V2SupersessionRequest is one explicit owner event retiring a correction.
type V2SupersessionRequest struct {
	Correction string `json:"correction"`
	Receipt    string `json:"receipt"`
	Authority  string `json:"authority"`
	Reason     string `json:"reason"`
}

// V2SupersedeCorrection removes one correction from every later candidate. The
// receipt names the original correction or return receipt, the authority must
// be an eligible owner, and a reason is mandatory.
func (d *V2Desk) V2SupersedeCorrection(id string, ev V2Event, in V2SupersessionRequest) (V2Correction, error) {
	var superseded V2Correction
	if err := ev.Validate(); err != nil {
		return superseded, err
	}
	if ev.Project != d.policy.Project || ev.Action != v2ImpactSupersede {
		return superseded, errors.New("invalid V2 supersession event")
	}
	if len(d.journal.key) != ed25519.PrivateKeySize {
		return superseded, errors.New("V2 supersession needs the coordinator key")
	}
	in.Reason = v2BoundedReason(in.Reason)
	if strings.TrimSpace(in.Correction) == "" || strings.TrimSpace(in.Receipt) == "" || strings.TrimSpace(in.Reason) == "" {
		return superseded, errors.New("supersession needs the correction, its receipt and a reason")
	}
	if !v2EligibleOwner(d.policy, in.Authority) {
		return superseded, errors.New("supersession needs an eligible owner authority")
	}
	_, err := d.Update(id, ev, func(order *V2Order) (string, error) {
		state, err := v2ImpactStateFor(order)
		if err != nil {
			return "", err
		}
		var active *V2Correction
		for idx := len(state.Corrections) - 1; idx >= 0; idx-- {
			correction := state.Corrections[idx]
			if correction.ID != in.Correction && correction.Digest != in.Correction {
				continue
			}
			for _, event := range state.Supersessions {
				if event.Correction == correction.ID {
					return "", errV2CorrectionGone
				}
			}
			copied := correction
			active = &copied
			break
		}
		if active == nil {
			return "", errV2CorrectionGone
		}
		if !v2SupersessionReceipt(*order, *active, in.Receipt) {
			return "", errors.New("supersession does not name the original correction or return receipt")
		}
		event := V2Supersession{
			Schema: v2ImpactSchema, Order: order.ID, Correction: active.ID, Prior: active.Digest,
			Receipt: in.Receipt, Authority: in.Authority, Reason: in.Reason, At: d.Now(),
		}
		if err = event.seal(d.journal.key); err != nil {
			return "", err
		}
		state.Supersessions = append(state.Supersessions, event)
		var decisions V2DecisionState
		_ = order.Unit(v2DecisionUnit, &decisions)
		decisions.init()
		d.v2ClearImpactCorrection(&decisions, active.ID)
		if v2OpenHold(decisions) == "" && order.Hold != "" {
			order.Hold = ""
			resume := decisions.Resume
			if resume == "" {
				resume = V2StageRunning
			}
			decisions.Resume = ""
			if order.Stage == V2StageHeld {
				if err = order.Transition(resume, "correction superseded", ev); err != nil {
					return "", err
				}
			}
		}
		if putErr := order.PutUnit(v2DecisionUnit, decisions); putErr != nil {
			return "", putErr
		}
		superseded = *active
		return "superseded", state.store(order)
	})
	if err != nil {
		return V2Correction{}, err
	}
	return superseded, nil
}

func v2EligibleOwner(policy OrderPolicy, person string) bool {
	if strings.TrimSpace(person) == "" {
		return false
	}
	if registered, ok := policy.Approvals.People[person]; ok {
		if slices.ContainsFunc(registered.Roles, func(role string) bool { return role == "owner" || role == "operator" }) {
			return true
		}
	}
	for _, team := range policy.Teams {
		if team.Owner == person {
			return true
		}
	}
	return false
}

func v2SupersessionReceipt(order V2Order, correction V2Correction, receipt string) bool {
	if receipt == correction.Digest || receipt == correction.ID {
		return true
	}
	if recorded, ok := order.Actions[receipt]; ok && strings.Contains(recorded.Action, "return") {
		return true
	}
	return false
}
